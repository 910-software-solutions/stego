package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	client "github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"github.com/910-software-solutions/stego/registry/runtime/rowversion"
)

// Field describes one public request property. Types are string, string-list,
// integer, and boolean. The CLI never accepts arbitrary headers or destinations.
// RelativeFlag accepts a positive duration and sends this string field as an
// absolute UTC RFC 3339 timestamp. It is exclusive with Flag and body files.
type Field struct {
	Flag, Key, Type, RelativeFlag string
	Required, Nullable            bool
	// Old are the earlier names of the field that the API still takes. The CLI takes each one in the place of the
	// present name, says so on standard error, and sends the present name (ST-SUP-RC20-OC73).
	Old []OldField
}

// OldField is an earlier name of a field: its flag, empty for a secret field, and its member.
type OldField struct{ Flag, Key string }

type PathParameter struct{ Flag, Key string }

// IdempotentWrites states that the service keeps the Idempotency-Key of this POST or PATCH command: its OpenAPI
// operation carries the Idempotency-Key header parameter (the idempotency component). Then the CLI sends the write
// again one time, with the same key, after a transport failure, an expired request or a 5xx answer that carries
// Idempotency-Kept: 1. The CLI sends a new key with each POST and PATCH in either case. IdempotentWritesFrom sets it from the OpenAPI document.
//
// Tenant states that the operation takes the required header Stego-Tenant, because the service takes the tenant of a
// request from a membership of the person: the CLI sends the tenant of --tenant, or the one that login kept
// (ST-SUP-RC04-OC41). IdempotentWritesFrom sets it too.
type Command struct {
	Name                                            []string
	Method, Path                                    string
	ID, Query, Confirm, Sensitive, IdempotentWrites bool
	Tenant                                          bool
	PathParameters                                  []PathParameter
	Fields                                          []Field
	BodyFields                                      []Field
	Success, EmptyResponses                         []int
	// RowVersion states that the command changes a stored row and names the version of it in If-Match: the version of
	// --if-version, or, with RowRead, the one that a read of the row at the same path gives just before the change
	// (ST-SUP-RC04-OC42).
	RowVersion, RowRead bool
}
type Application struct {
	VersionCommand                                    bool
	ConfigEnv, ConfigName, OIDCClientID, IdentityPath string
	Commands                                          []Command
	Resources                                         []ApplyResource
}

var word = regexp.MustCompile(`^[a-z][a-zA-Z0-9-]{0,63}$`)
var pathPart = regexp.MustCompile(`^[a-zA-Z0-9._~!$&'()*+,;=:@-]+$`)
var property = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
var envName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,255}$`)
var errArguments = errors.New("invalid command arguments; use --help")

func validate(app Application) error {
	if app.IdentityPath != "" {
		probe := Application{ConfigEnv: app.ConfigEnv, ConfigName: app.ConfigName, Commands: []Command{{Name: []string{"identity-check"}, Method: "GET", Path: app.IdentityPath, Success: []int{200}}}}
		if err := validate(probe); err != nil {
			return errors.New("invalid CLI identity route")
		}
	}
	if app.OIDCClientID != "" && !safeClientID(app.OIDCClientID) {
		return errors.New("invalid OIDC client ID")
	}
	if !envName.MatchString(app.ConfigEnv) || !word.MatchString(app.ConfigName) || (len(app.Commands) == 0 && len(app.Resources) == 0 && app.IdentityPath == "" && !app.VersionCommand) || len(app.Commands) > 128 {
		return errors.New("invalid CLI definition")
	}
	seen := map[string]bool{}
	for _, c := range app.Commands {
		if len(c.Name) < 1 || len(c.Name) > 4 {
			return errors.New("invalid CLI command name")
		}
		for _, name := range c.Name {
			if !word.MatchString(name) {
				return errors.New("invalid CLI command name")
			}
		}
		if app.VersionCommand && c.Name[0] == "version" {
			return errors.New("reserved CLI version command")
		}
		if app.IdentityPath != "" && c.Name[0] == "whoami" {
			return errors.New("reserved CLI identity command")
		}
		if c.Name[0] == "apply" || c.Name[0] == "login" || c.Name[0] == "logout" || c.Name[0] == "help" {
			return errors.New("reserved CLI command name")
		}
		name := strings.Join(c.Name, " ")
		for other := range seen {
			if name == other || strings.HasPrefix(name, other+" ") || strings.HasPrefix(other, name+" ") {
				return errors.New("ambiguous CLI command")
			}
		}
		seen[name] = true
		u, err := url.Parse(c.Path)
		if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(c.Path, "/") || strings.HasPrefix(c.Path, "//") || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(c.Path, "%\\\x00\r\n") || len(c.Path) > 1024 {
			return errors.New("invalid CLI route")
		}
		parameters := map[string]bool{}
		pathFlags := map[string]bool{}
		if len(c.PathParameters) > 8 {
			return errors.New("too many CLI path parameters")
		}
		for _, p := range c.PathParameters {
			if !word.MatchString(p.Flag) || !property.MatchString(p.Key) || p.Key == "id" || reservedFlag(p.Flag) || parameters[p.Key] || pathFlags[p.Flag] || strings.Count(c.Path, "{"+p.Key+"}") != 1 {
				return errors.New("invalid CLI path parameter")
			}
			parameters[p.Key], pathFlags[p.Flag] = true, true
		}
		for _, part := range strings.Split(strings.TrimPrefix(c.Path, "/"), "/") {
			if part == "{id}" && c.ID {
				continue
			}
			if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") && parameters[part[1:len(part)-1]] {
				continue
			}
			if part == "." || part == ".." || !pathPart.MatchString(part) {
				return errors.New("invalid CLI route segment")
			}
		}
		if c.ID != (strings.Count(c.Path, "{id}") == 1) {
			return errors.New("invalid CLI route parameter")
		}
		switch c.Method {
		case "GET", "POST", "PATCH", "PUT", "DELETE":
		default:
			return errors.New("invalid CLI method")
		}
		if c.IdempotentWrites && c.Method != "POST" && c.Method != "PATCH" {
			return errors.New("invalid CLI idempotent write")
		}
		if (c.RowVersion && c.Method != "POST" && c.Method != "PUT" && c.Method != "PATCH" && c.Method != "DELETE") || (c.RowRead && (!c.RowVersion || !c.ID)) {
			return errors.New("invalid CLI row version")
		}
		if len(c.Success) == 0 || len(c.Success) > 4 || len(c.Fields) > 64 {
			return errors.New("invalid CLI command limits")
		}
		for _, code := range c.Success {
			if code < 200 || code > 299 {
				return errors.New("invalid CLI success code")
			}
		}
		if len(c.EmptyResponses) > len(c.Success) {
			return errors.New("invalid empty response codes")
		}
		emptyCodes := map[int]bool{}
		for _, code := range c.EmptyResponses {
			found := false
			for _, success := range c.Success {
				if code == success {
					found = true
				}
			}
			if !found || emptyCodes[code] {
				return errors.New("invalid empty response code")
			}
			emptyCodes[code] = true
		}
		flags, keys := map[string]bool{tenantFlag: c.Tenant}, map[string]bool{}
		if c.Tenant && pathFlags[tenantFlag] {
			return errors.New("invalid CLI path parameter")
		}
		for _, f := range c.Fields {
			if !word.MatchString(f.Flag) || !property.MatchString(f.Key) || flags[f.Flag] || keys[f.Key] || reservedFlag(f.Flag) || pathFlags[f.Flag] {
				return errors.New("invalid CLI field")
			}
			flags[f.Flag], keys[f.Key] = true, true
			if f.RelativeFlag != "" {
				if f.Type != "string" || c.Query || (c.Method != "POST" && c.Method != "PUT" && c.Method != "PATCH") || !word.MatchString(f.RelativeFlag) || reservedFlag(f.RelativeFlag) || flags[f.RelativeFlag] || pathFlags[f.RelativeFlag] {
					return errors.New("invalid relative timestamp flag")
				}
				flags[f.RelativeFlag] = true
			}
			for _, old := range f.Old {
				if !word.MatchString(old.Flag) || !property.MatchString(old.Key) || flags[old.Flag] || keys[old.Key] || reservedFlag(old.Flag) || pathFlags[old.Flag] || c.Query {
					return errors.New("invalid old name of a CLI field")
				}
				flags[old.Flag], keys[old.Key] = true, true
			}
			switch f.Type {
			case "string", "string-list", "integer", "boolean":
			default:
				return errors.New("invalid CLI field type")
			}
		}
		// A body field, a secret, has no flag: only --body FILE gives it (ST-SUP-RC04-OC32).
		for _, f := range c.BodyFields {
			if f.Flag != "" || f.RelativeFlag != "" || !property.MatchString(f.Key) || keys[f.Key] || c.Query || (c.Method != "POST" && c.Method != "PUT" && c.Method != "PATCH") {
				return errors.New("invalid CLI body field")
			}
			keys[f.Key] = true
			for _, old := range f.Old {
				if old.Flag != "" || !property.MatchString(old.Key) || keys[old.Key] {
					return errors.New("invalid old name of a CLI field")
				}
				keys[old.Key] = true
			}
			switch f.Type {
			case "string", "string-list", "integer", "boolean":
			default:
				return errors.New("invalid CLI field type")
			}
		}
		if !c.Query && len(c.Fields) > 0 && (c.Method == "GET" || c.Method == "DELETE") {
			return errors.New("CLI read and delete fields require query mode")
		}
	}
	return validateApply(app.Resources)
}

// ifVersionFlag is the flag of the version of the row that a change was made on.
const ifVersionFlag = "if-version"

func reservedFlag(flag string) bool {
	return flag == "body" || flag == "yes" || flag == "help" || flag == "output-file" || flag == "no-browser" || flag == ifVersionFlag
}

// Options is what varies with the CLI of a service: the generated main program gives it to RunWith.
type Options struct {
	// CompilerBuild is the JSON of the buildidentity.Record of the stego compiler that generated the CLI, which the
	// version command reports. It is not proof of artifact integrity or of the state of application code.
	CompilerBuild string
	// Trace, when it is not nil, observes each HTTPS request of the CLI, to the service and to the OIDC provider,
	// such as TraceClientHTTP of the telemetry runtime registry/runtime/tracing.
	Trace client.Tracer
}

// optionsKey is the context key of the Options of one run.
type optionsKey struct{}

// runOptions gives the Options that RunWith put in ctx, or none.
func runOptions(ctx context.Context) Options {
	options, _ := ctx.Value(optionsKey{}).(Options)
	return options
}

// newClient opens the HTTPS client of one origin with the policy of the CLI: it refuses a CA file that is a symbolic
// link and sends the Idempotency-Key header only on a POST and a PATCH (ST-SUP-RC04-OC31), and it traces each request
// with the Trace of the Options of the run.
func newClient(ctx context.Context, base, ca string) (*client.Client, error) {
	return client.New(client.Options{BaseURL: base, CAFile: ca, Timeout: 15 * time.Second, RefuseLinks: true, IdempotencyKey: client.KeyWritesOnly, Trace: runOptions(ctx).Trace})
}

// Run performs one command with no Options: the version command reports no compiler build, and no request is traced.
func Run(ctx context.Context, app Application, args []string, output io.Writer) error {
	return RunWith(ctx, app, args, output, Options{})
}

// RunWith performs one command. Cancellation bounds network work. Configuration
// stores a token-file reference or a private OIDC session.
func RunWith(ctx context.Context, app Application, args []string, output io.Writer, options Options) error {
	if ctx == nil || output == nil {
		return errors.New("CLI context and output are required")
	}
	ctx = context.WithValue(ctx, optionsKey{}, options)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validate(app); err != nil {
		return err
	}
	if len(args) > 256 {
		return errArguments
	}
	size := 0
	for _, arg := range args {
		size += len(arg)
		if len(arg) > 4096 || size > 65536 || !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) {
			return errArguments
		}
	}
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "help")) {
		names := []string{"login --url URL --token-file FILE [--ca-file FILE]", "login --url URL --issuer-url URL [--client-id ID] [--no-browser] [--ca-file FILE] [--issuer-ca-file FILE]", "logout"}
		if app.VersionCommand {
			names = append(names, "version")
		}
		if app.IdentityPath != "" {
			names = append(names, "whoami [--show-token | --show-token-decoded] [--output-file FILE]")
		}
		if len(app.Resources) > 0 {
			names = append(names, "apply -f FILE [--dry-run] [-o json]")
		}
		if takesTenant(app) {
			names[0] += " [--tenant ID]"
			names[1] += " [--tenant ID]"
		}
		for _, c := range app.Commands {
			names = append(names, strings.Join(c.Name, " "))
		}
		sort.Strings(names)
		_, err := fmt.Fprintln(output, strings.Join(names, "\n"))
		return err
	}
	if args[0] == "version" && app.VersionCommand {
		return versionReport(ctx, args[1:], output)
	}
	if args[0] == "whoami" && app.IdentityPath != "" {
		return whoami(ctx, app, args[1:], output)
	}
	if args[0] == "apply" {
		return runApply(ctx, app, args[1:], output)
	}
	if args[0] == "login" {
		return login(ctx, app, args[1:], output)
	}
	if args[0] == "logout" {
		if len(args) != 1 {
			return errArguments
		}
		return logout(ctx, app)
	}
	var selected *Command
	for i := range app.Commands {
		c := &app.Commands[i]
		if len(args) < len(c.Name) {
			continue
		}
		match := true
		for j, name := range c.Name {
			if args[j] != name {
				match = false
				break
			}
		}
		if match {
			selected = c
			break
		}
	}
	if selected == nil {
		return errArguments
	}
	c := *selected
	arguments := args[len(c.Name):]
	fields := map[string]Field{}
	for _, f := range c.Fields {
		fields[f.Flag] = f
		if f.RelativeFlag != "" {
			fields[f.RelativeFlag] = f
		}
	}
	if len(arguments) == 1 && arguments[0] == "--help" {
		var names []string
		for _, f := range c.Fields {
			names = append(names, "--"+f.Flag+" ("+f.Type+")")
			if f.RelativeFlag != "" {
				names = append(names, "--"+f.RelativeFlag+" DURATION (exclusive with --"+f.Flag+")")
			}
		}
		for _, p := range c.PathParameters {
			names = append(names, "--"+p.Flag+" ID (required)")
		}
		if c.Sensitive {
			names = append(names, "--output-file FILE (required)")
		} else {
			names = append(names, "--output-file FILE (- selects stdout)")
		}
		if c.Method == "POST" || c.Method == "PUT" || c.Method == "PATCH" {
			names = append(names, "--body FILE")
		}
		if c.Confirm {
			names = append(names, "--yes")
		}
		if c.RowRead {
			names = append(names, "--if-version VERSION (the version of the row that you saw; without it, the command reads the row first)")
		} else if c.RowVersion {
			names = append(names, "--if-version VERSION (the version of the row that you saw; a row that exists needs it)")
		}
		if c.Tenant {
			names = append(names, "--tenant ID (default: the tenant that login --tenant kept)")
		}
		sort.Strings(names)
		_, err := fmt.Fprintln(output, strings.Join(names, "\n"))
		return err
	}
	values, positions, err := parse(arguments, c.Confirm)
	if err != nil {
		return err
	}
	if (c.ID && len(positions) != 1) || (!c.ID && len(positions) != 0) {
		return errArguments
	}
	route := c.Path
	if c.ID {
		if !identifier.MatchString(positions[0]) {
			return errArguments
		}
		route = strings.Replace(route, "{id}", url.PathEscape(positions[0]), 1)
	}
	for _, p := range c.PathParameters {
		value, ok := values[p.Flag]
		if !ok || !identifier.MatchString(value) {
			return errArguments
		}
		route = strings.Replace(route, "{"+p.Key+"}", url.PathEscape(value), 1)
		delete(values, p.Flag)
	}
	version, versionSet := values[ifVersionFlag]
	delete(values, ifVersionFlag)
	if versionSet {
		if n, err := strconv.ParseInt(version, 10, 64); !c.RowVersion || err != nil || n < 1 {
			return errArguments
		}
	}
	tenantID, given := "", false
	if c.Tenant {
		if tenantID, given = values[tenantFlag]; given && !validTenant(tenantID) {
			return errTenant
		}
		delete(values, tenantFlag)
	}
	outputFile, outputSet := values["output-file"]
	delete(values, "output-file")
	if outputSet && outputFile == "" {
		return errors.New("this command requires --output-file FILE; use - only for explicit stdout output")
	}
	// The answer of a Sensitive command holds a secret: it goes only to a private file, never to stdout (security review of PR #460, I1).
	if c.Sensitive && (!outputSet || outputFile == "-") {
		return errors.New("this command answer holds a secret and requires --output-file FILE; stdout is not permitted")
	}
	if c.Confirm {
		if values["yes"] != "true" {
			return errors.New("confirmation required: pass --yes")
		}
		delete(values, "yes")
	}
	body := map[string]json.RawMessage{}
	if name, ok := values["body"]; ok {
		if c.Query || (c.Method != "POST" && c.Method != "PATCH" && c.Method != "PUT") || len(values) != 1 {
			return errArguments
		}
		data, private, err := readBody(ctx, name)
		if err != nil {
			return err
		}
		if body, err = object(data); err != nil {
			return err
		}
		delete(values, "body")
		if err := presentNames(append(append([]Field(nil), c.Fields...), c.BodyFields...), body); err != nil {
			return err
		}
		// A file that holds a secret body field is private, as the token file is (security review of PR #460, L3, and of PR
		// #462, L3).
		for _, f := range c.BodyFields {
			if _, ok := body[f.Key]; ok && !private {
				return errors.New("a request body file that holds a secret field must be your own file and must not permit access by other users")
			}
		}
	}
	if err := presentFlags(c.Fields, values); err != nil {
		return err
	}
	now := time.Now()
	for flag, value := range values {
		field, ok := fields[flag]
		if !ok {
			return errArguments
		}
		if field.RelativeFlag != "" && flag == field.RelativeFlag {
			if _, present := values[field.Flag]; present {
				return errArguments
			}
			value, err = relativeTimestamp(value, now)
			if err != nil {
				return err
			}
		}
		raw := []byte(value)
		if field.Type == "string" {
			raw, _ = json.Marshal(value)
		}
		body[field.Key] = raw
	}
	allowed := map[string]Field{}
	for _, f := range append(append([]Field(nil), c.Fields...), c.BodyFields...) {
		allowed[f.Key] = f
		if f.Required {
			if _, ok := body[f.Key]; !ok {
				return missingField(f)
			}
		}
	}
	// A refusal names the member, as printable ASCII text of at most 120 characters in double quotes, as a problem entry
	// of the service is given (ST-SUP-RC04-OC11; walkthrough 19, W19-P4: the CLI said invalid request field and did not
	// name it). The members are taken in sorted order, so the CLI names the same member at each run.
	keys := make([]string, 0, len(body))
	for key := range body {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		field, ok := allowed[key]
		if !ok {
			return fmt.Errorf("invalid request field %s: the command takes no such member", strconv.Quote(printableText(key)))
		}
		if !fieldValue(field, body[key]) {
			return fmt.Errorf("invalid request field %s: the value is not a valid %s", strconv.Quote(printableText(key)), field.Type)
		}
	}
	var payload []byte
	if c.Query {
		query := url.Values{}
		for key, raw := range body {
			field := allowed[key]
			if field.Type == "string" {
				var value string
				_ = json.Unmarshal(raw, &value)
				query.Set(key, value)
			} else {
				query.Set(key, string(raw))
			}
		}
		if len(query) > 0 {
			route += "?" + query.Encode()
		}
	} else if len(body) > 0 || c.Method == "POST" || c.Method == "PUT" || c.Method == "PATCH" {
		payload, err = json.Marshal(body)
		if err != nil {
			return errors.New("cannot encode request")
		}
	}
	if len(payload) > 65536 {
		return errors.New("request body exceeds CLI limit")
	}
	destination, err := reserveOutput(outputFile, output)
	if err != nil {
		return err
	}
	defer destination.close()
	cfg, token, err := requestCredentials(ctx, app)
	if err != nil {
		return err
	}
	transport, err := newClient(ctx, cfg.URL, cfg.CAFile)
	if err != nil {
		return err
	}
	defer transport.Close()
	headers := http.Header{"Authorization": {"Bearer " + token}, "Accept": {"application/json"}}
	if payload != nil {
		headers.Set("Content-Type", "application/json")
	}
	if c.Tenant {
		if err := selectTenant(headers, tenantID, cfg); err != nil {
			return err
		}
	}
	if versionSet {
		headers.Set(rowversion.Header, rowversion.TagOf(must64(version)))
	} else if c.RowRead {
		tag, err := readTag(ctx, transport, route, headers)
		if err != nil {
			return err
		}
		headers.Set(rowversion.Header, tag)
	}
	response, retried, err := send(ctx, c.IdempotentWrites, transport, c.Method, route, headers, payload)
	if err != nil {
		return err
	}
	if c.RowVersion && !retried && response.StatusCode == http.StatusPreconditionFailed {
		return errors.New("nothing changed: the resource has another version now than the one that the command names; read it again and repeat the command (HTTP 412)")
	}
	if c.RowVersion && !versionSet && response.StatusCode == http.StatusPreconditionRequired {
		return errors.New("nothing changed: the resource exists, and a change of it names its version; read it and give the member version with --if-version (HTTP 428)")
	}
	success := false
	for _, code := range c.Success {
		if response.StatusCode == code {
			success = true
		}
	}
	if success && c.Method != "GET" {
		keepRevocation(ctx, app, cfg, response)
	}
	if !success && retried {
		return fmt.Errorf("API request outcome is unknown after a second request with the same key (HTTP %d); retrieve the resource before a retry%s", response.StatusCode, tryAgain(response))
	}
	// A 5xx answer to a write that was not sent again, such as one with no Idempotency-Kept header, can follow a write
	// that the service did (ST-SUP-RC04-OC34).
	if !success && response.StatusCode >= 500 && (c.Method == "POST" || c.Method == "PATCH") {
		return fmt.Errorf("API request failed (HTTP %d); the write was not sent again and can have been done; retrieve the resource before a new write", response.StatusCode)
	}
	if !success {
		return fmt.Errorf("API request failed (HTTP %d)%s%s", response.StatusCode, problemFacts(response), tryAgain(response))
	}
	emptyResponse := response.StatusCode == 204 || response.StatusCode == 205
	for _, code := range c.EmptyResponses {
		if code == response.StatusCode {
			emptyResponse = true
		}
	}
	if emptyResponse {
		if len(response.Body) != 0 {
			return errors.New("unexpected response body")
		}
		return destination.write(nil)
	}
	if !validJSON(response.Body) {
		return errors.New("invalid API JSON response")
	}
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, response.Body, "", "  "); err != nil {
		return errors.New("invalid API JSON response")
	}
	formatted.WriteByte('\n')
	return destination.write(formatted.Bytes())
}

// must64 reads the text of --if-version, which was checked when the arguments were read.
func must64(text string) int64 {
	n, _ := strconv.ParseInt(text, 10, 64)
	return n
}

// readTag reads the row at route and gives the tag of its version for the If-Match of the change that follows. An
// answer other than the row, such as 404 for a row that is not there, is the answer of the command.
func readTag(ctx context.Context, transport *client.Client, route string, headers http.Header) (string, error) {
	read := headers.Clone()
	read.Del("Content-Type")
	response, err := transport.Do(ctx, http.MethodGet, route, read, nil)
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("API request failed: the read of the resource before its change (HTTP %d)%s", response.StatusCode, problemFacts(response))
	}
	tag := response.Header.Get(rowversion.TagHeader)
	if !rowversion.Of([]string{tag}).Stated() || strings.HasPrefix(tag, "W/") {
		return "", errors.New("the service gives no version of the resource; give it with --if-version")
	}
	return tag, nil
}

// problemFacts gives, for an answer of type application/problem+json, the last segment of its problem type and the
// field and the message of at most five of its validation_errors, each one as printable ASCII text of at most 120
// characters. It never gives the detail or another member of the answer, and it gives "" for any other answer
// (ST-SUP-RC04-OC11; walkthrough 18: the CLI said API request failed (HTTP 400) and did not name the field). It gives
// the type and each entry in double quotes, so a text of the answer cannot look like another entry (security review
// of PR #473, I2).
func problemFacts(response client.Response) string {
	media, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(media), "application/problem+json") {
		return ""
	}
	var problem struct {
		Type    string `json:"type"`
		Entries []struct {
			Field   string `json:"field"`
			Message string `json:"message"`
		} `json:"validation_errors"`
	}
	if json.Unmarshal(response.Body, &problem) != nil {
		return ""
	}
	var parts []string
	if slug := printableText(problem.Type[strings.LastIndex(problem.Type, "/")+1:]); slug != "" {
		parts = append(parts, "problem "+strconv.Quote(slug))
	}
	for i, entry := range problem.Entries {
		if i == 5 {
			break
		}
		field, message := printableText(entry.Field), printableText(entry.Message)
		switch {
		case field != "" && message != "":
			parts = append(parts, strconv.Quote(field+": "+message))
		case field != "":
			parts = append(parts, strconv.Quote(field))
		case message != "":
			parts = append(parts, strconv.Quote(message))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + strings.Join(parts, "; ")
}

// printableText gives text as printable ASCII of at most 120 characters: each other character becomes ?, so a
// control character or an escape sequence of the answer cannot change the terminal.
func printableText(text string) string {
	var b strings.Builder
	for _, r := range text {
		if b.Len() == 120 {
			break
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// idempotencyKey gives a new Idempotency-Key: a structured string that holds a random UUID (ST-SUP-RC04-OC31). It
// fails rather than give a key that is not random.
func idempotencyKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("cannot make an idempotency key")
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("\"%x-%x-%x-%x-%x\"", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// writeRetryWait is the wait before the second request of a write when the answer gives no Retry-After; a Retry-After
// of 1 to 5 seconds is followed. Only the tests of this package change it.
var writeRetryWait = time.Second

// warnings is where the CLI writes a warning that changes no answer and no exit code. Only the tests of this package
// change it.
var warnings io.Writer = os.Stderr

// keptHeader is the answer header with which the service tells that it keeps the Idempotency-Key of the request
// (ST-SUP-RC04-OC34).
const keptHeader = "Idempotency-Kept"

// send sends one request. A POST or a PATCH gets a new Idempotency-Key. When keeps states that the service keeps the
// key of this write, a write that fails in transport or expires, or whose 5xx answer carries Idempotency-Kept: 1, is
// sent again one time, after a short wait, with the same key and body, so the service gives the stored answer of a
// write that it did (ST-SUP-RC04-OC31, ST-SUP-RC04-OC34). retried tells that the second request was sent: its answer,
// when it is not a success, leaves the outcome of the write unknown, as the first request can still be in its
// transaction, also when a rate limit refused the second request. Each request, also one that is no write, is sent
// again one time after a refusal of a rate limit (oneWait.do, ST-SUP-RC04-OC39), and no other request is sent again
// (ST-SUP-RC04-OC05).

// presentNames gives each member of a body the present name of its field in place of an old one (ST-SUP-RC20-OC73). A
// body with two names of one field is refused before any request.
func presentNames(fields []Field, body map[string]json.RawMessage) error {
	for _, f := range fields {
		for _, old := range f.Old {
			value, given := body[old.Key]
			if !given {
				continue
			}
			if _, both := body[f.Key]; both {
				return fmt.Errorf("the request fields %s and %s are two names of one field: give %s only", old.Key, f.Key, f.Key)
			}
			delete(body, old.Key)
			body[f.Key] = value
			_, _ = fmt.Fprintf(warnings, "warning: the request field %s has the new name %s; the old name goes with a later major version of the API\n", old.Key, f.Key)
		}
	}
	return nil
}

// presentFlags does for the flags what presentNames does for the members of a body.
func presentFlags(fields []Field, values map[string]string) error {
	for _, f := range fields {
		for _, old := range f.Old {
			value, given := values[old.Flag]
			if !given {
				continue
			}
			for _, flag := range []string{f.Flag, f.RelativeFlag} {
				if _, both := values[flag]; both {
					return fmt.Errorf("the flags --%s and --%s give one field: give --%s only", old.Flag, flag, flag)
				}
			}
			delete(values, old.Flag)
			values[f.Flag] = value
			_, _ = fmt.Fprintf(warnings, "warning: the flag --%s has the new name --%s; the old name goes with a later major version of the API\n", old.Flag, f.Flag)
		}
	}
	return nil
}

// missingField names a required field that the request lacks: the flag that gives it, or, for a secret member with
// no flag, the member that --body FILE gives, and never a value (ST-SUP-RC04-OC11; walkthrough 24: create-sites said
// required request field is missing and did not name the field).
func missingField(f Field) error {
	if f.Flag != "" {
		return fmt.Errorf("the required flag --%s is missing", f.Flag)
	}
	return fmt.Errorf("the required request field %s is missing: give it in --body FILE", strconv.Quote(printableText(f.Key)))
}
func send(ctx context.Context, keeps bool, transport *client.Client, method, route string, headers http.Header, payload []byte) (response client.Response, retried bool, err error) {
	var limit oneWait
	if method != "POST" && method != "PATCH" {
		response, err = limit.do(ctx, transport, method, route, headers, payload)
		return
	}
	key, err := idempotencyKey()
	if err != nil {
		return
	}
	headers = headers.Clone()
	headers.Set("Idempotency-Key", key)
	response, err = limit.do(ctx, transport, method, route, headers, payload)
	if !keeps || !uncertain(response, err) || ctx.Err() != nil {
		warnRelease(keeps, response, err)
		return
	}
	wait := writeRetryWait
	if err == nil {
		if seconds, parseErr := strconv.Atoi(response.Header.Get("Retry-After")); parseErr == nil && seconds >= 1 && seconds <= 5 {
			wait = time.Duration(seconds) * time.Second
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return response, false, err
	case <-timer.C:
	}
	response, err = limit.do(ctx, transport, method, route, headers, payload)
	warnRelease(keeps, response, err)
	return response, true, err
}

// uncertain tells whether a write can have occurred with its answer lost and a second request with the same key is
// safe: a transport failure or a request that expired, which give no answer, or a 5xx answer that carries
// Idempotency-Kept: 1, the word of the service that it keeps the key. A 5xx answer with no such header, such as of a
// proxy or of a service of another release, is not sent again (ST-SUP-RC04-OC34). A local refusal of the client (such
// as a header or a body over its limit), a redirect and an answer body over the limit are not sent again (security
// review of PR 447, I-2).
func uncertain(response client.Response, err error) bool {
	if err != nil {
		return errors.Is(err, client.ErrTransport) || errors.Is(err, client.ErrDeadline)
	}
	return response.StatusCode >= 500 && kept(response)
}

// kept tells whether an answer carries Idempotency-Kept: 1, one time.
func kept(response client.Response) bool {
	values := response.Header.Values(keptHeader)
	return len(values) == 1 && values[0] == "1"
}

// warnRelease writes a warning when the application states that the service keeps the key of a write and a 2xx
// answer has no Idempotency-Kept header: the CLI and the service can then be of different releases. It changes no
// answer (ST-SUP-RC04-OC34).
func warnRelease(keeps bool, response client.Response, err error) {
	if !keeps || err != nil || response.StatusCode < 200 || response.StatusCode > 299 || kept(response) {
		return
	}
	_, _ = fmt.Fprintln(warnings, "warning: the CLI states that the service keeps the Idempotency-Key of this write, but the answer has no Idempotency-Kept header; the CLI and the service can be of different releases, so build the CLI from the release of the service")
}

// IdempotentWritesFrom gives the application with IdempotentWrites set from the OpenAPI document of its service: true
// on each command whose operation, the method on the path, carries the Idempotency-Key header parameter, and on each
// apply resource whose create (POST on its path) carries it and, when the resource has patch fields, whose patch
// (PATCH on its path and /{id}) carries it too; false on each other command and resource. Paths match with any name in
// each {} segment. The rest-api component states the parameter on each create and patch when the service has the
// idempotency component (ST-SUP-RC30-OC01). A parameter given by $ref is not followed, so its write is not sent again.
//
// It also sets Tenant, on each command whose operation carries the header parameter Stego-Tenant, and on each apply
// resource whose create carries it.
func IdempotentWritesFrom(app Application, document []byte) (Application, error) {
	invalid := errors.New("invalid OpenAPI document")
	if len(document) > client.MaxResponseBytes {
		return app, invalid
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(document, &spec) != nil || spec.Paths == nil {
		return app, invalid
	}
	type parameter struct {
		Name string `json:"name"`
		In   string `json:"in"`
	}
	keyed, tenants := map[string]bool{}, map[string]bool{}
	for route, item := range spec.Paths {
		var shared []parameter
		if raw, ok := item["parameters"]; ok && json.Unmarshal(raw, &shared) != nil {
			return app, invalid
		}
		for method, raw := range item {
			switch method {
			case "get", "post", "patch", "put", "delete":
			default:
				continue
			}
			var operation struct {
				Parameters []parameter `json:"parameters"`
			}
			if json.Unmarshal(raw, &operation) != nil {
				return app, invalid
			}
			for _, p := range append(append([]parameter(nil), shared...), operation.Parameters...) {
				if p.In == "header" && strings.EqualFold(p.Name, tenantHeader) {
					tenants[strings.ToUpper(method)+" "+routeShape(route)] = true
				}
				if (method == "post" || method == "patch") && p.In == "header" && strings.EqualFold(p.Name, "Idempotency-Key") {
					keyed[strings.ToUpper(method)+" "+routeShape(route)] = true
				}
			}
		}
	}
	result := app
	result.Commands = append([]Command(nil), app.Commands...)
	for i := range result.Commands {
		c := &result.Commands[i]
		c.IdempotentWrites = keyed[c.Method+" "+routeShape(c.Path)]
		c.Tenant = tenants[c.Method+" "+routeShape(c.Path)]
	}
	result.Resources = append([]ApplyResource(nil), app.Resources...)
	for i := range result.Resources {
		r := &result.Resources[i]
		r.IdempotentWrites = keyed["POST "+routeShape(r.Path)] && (len(r.PatchFields) == 0 || keyed["PATCH "+routeShape(r.Path+"/{id}")])
		r.Tenant = tenants["POST "+routeShape(r.Path)]
	}
	return result, nil
}

// routeShape gives a path with each {} segment as {}, so that two names of one parameter match.
func routeShape(route string) string {
	parts := strings.Split(route, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			parts[i] = "{}"
		}
	}
	return strings.Join(parts, "/")
}

func parse(args []string, confirm bool) (map[string]string, []string, error) {
	values := map[string]string{}
	var positions []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			positions = append(positions, arg)
			continue
		}
		key, value, has := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if key == "" {
			return nil, nil, errArguments
		}
		if _, ok := values[key]; ok {
			return nil, nil, errArguments
		}
		if key == "no-browser" || (key == "yes" && confirm) {
			if !has {
				value = "true"
			}
			if value != "true" && value != "false" {
				return nil, nil, errArguments
			}
		} else if !has {
			if i+1 == len(args) {
				return nil, nil, errArguments
			}
			i++
			value = args[i]
		}
		values[key] = value
	}
	return values, positions, nil
}
func fieldValue(field Field, raw []byte) bool {
	if !validJSON(raw) {
		return false
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return field.Nullable && !field.Required
	}
	valid := func(value string) bool { return len(value) <= 4096 && !strings.ContainsRune(value, 0) }
	switch field.Type {
	case "string":
		var value string
		return json.Unmarshal(raw, &value) == nil && valid(value)
	case "integer":
		var value int64
		return json.Unmarshal(raw, &value) == nil
	case "boolean":
		var value bool
		return json.Unmarshal(raw, &value) == nil
	case "string-list":
		var value []string
		if json.Unmarshal(raw, &value) != nil || len(value) > 100 {
			return false
		}
		for _, s := range value {
			if !valid(s) {
				return false
			}
		}
		return true
	}
	return false
}
func object(data []byte) (map[string]json.RawMessage, error) {
	if !validJSON(data) {
		return nil, errors.New("invalid JSON object")
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(data, &result) != nil || result == nil {
		return nil, errors.New("invalid JSON object")
	}
	return result, nil
}
func validJSON(data []byte) bool {
	if len(data) > client.MaxResponseBytes || !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	nodes := 0
	var visit func(int) bool
	visit = func(depth int) bool {
		nodes++
		if depth > 32 || nodes > 65536 {
			return false
		}
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return false
				}
				name, ok := key.(string)
				if !ok || seen[name] || len(seen) >= 4096 {
					return false
				}
				seen[name] = true
				if !visit(depth + 1) {
					return false
				}
			}
			end, err := decoder.Token()
			return err == nil && end == json.Delim('}')
		case '[':
			for decoder.More() {
				if !visit(depth + 1) {
					return false
				}
			}
			end, err := decoder.Token()
			return err == nil && end == json.Delim(']')
		default:
			return false
		}
	}
	if !visit(1) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

// relativeTimestamp bounds parsing and prevents duration and calendar overflow.
// A day is exactly 24 hours. The API retains its domain lifetime policy.
func relativeTimestamp(value string, now time.Time) (string, error) {
	if len(value) < 1 || len(value) > 64 {
		return "", errArguments
	}
	var duration time.Duration
	var err error
	if strings.HasSuffix(value, "d") {
		digits := strings.TrimSuffix(value, "d")
		if digits == "" {
			return "", errArguments
		}
		for _, c := range digits {
			if c < '0' || c > '9' {
				return "", errArguments
			}
		}
		days, problem := strconv.ParseUint(digits, 10, 64)
		if problem != nil || days == 0 || days > uint64((1<<63-1)/(24*time.Hour)) {
			return "", errArguments
		}
		duration = time.Duration(days) * 24 * time.Hour
	} else {
		duration, err = time.ParseDuration(value)
	}
	if err != nil || duration <= 0 {
		return "", errArguments
	}
	result := now.UTC().Add(duration)
	if result.Year() < 1 || result.Year() > 9999 || !result.After(now) {
		return "", errArguments
	}
	return result.Format(time.RFC3339Nano), nil
}

// encoding/json replaces unmatched UTF-16 surrogates. Reject these sequences
// before decoding so distinct invalid inputs cannot become one stored value.
func validUnicodeEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		value, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xDC00 && value <= 0xDFFF {
			return false
		}
		if value < 0xD800 || value > 0xDBFF {
			continue
		}
		if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xDC00 || low > 0xDFFF {
			return false
		}
		i += 6
	}
	return true
}
