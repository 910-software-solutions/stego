// Package browserbackend generates a separate browser session and API backend.
package browserbackend

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/format"
	htmlparser "golang.org/x/net/html"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/browserapplication"
	"github.com/910-software-solutions/stego/internal/browserassets"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/browserdom"
	"github.com/910-software-solutions/stego/internal/generator/browseridentity"
	"github.com/910-software-solutions/stego/internal/generator/httpclient"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
	"github.com/910-software-solutions/stego/internal/openapicontract"
)

//go:embed *.tmpl
var sources embed.FS

// LocalApplicationPort is set by compiler integration code, not service YAML.
// The application must share the browser backend's network namespace and bind
// only to 127.0.0.1. Deployment integration must enforce that boundary.
type Generator struct{ LocalApplicationPort int }

const mountPattern = "/"

func (*Generator) HTTPRoutes(gen.Context) ([]gen.HTTPRoute, error) {
	return []gen.HTTPRoute{{Pattern: mountPattern}}, nil
}

type asset struct{ Source, Path, Hash string }

// api is one entry of the setting apis: a declared API with its own prefix, whose origin the setting
// STEGO_BROWSER_API_URLS gives for its name at start (ST-SUP-RC02-OC58).
type api struct{ Name, Prefix string }

// MaxAPIs is the most entries of the setting apis (decision ST-SUP-Q213). Each of the 1+MaxAPIs APIs, api_prefix
// included, keeps requests of its own of the pool of the backend (MaxRequests in backend.go.tmpl, 32), two at least. The
// CSP does not grow with apis (connect-src 'self': each API is under the origin of the console), and the table of the
// APIs is read once at start. The cost of more APIs is a smaller share for each: from 10 APIs in apis, each API has two
// requests and one waiting read, so its third request at one time gets 503 with Retry-After: 1.
const MaxAPIs = 15

// The sessions of one person that the session store keeps at one time, of 10,000 for all persons. Each one ends one hour
// after its login, so 50 are more than a person with some browsers needs (ST-SUP-RC02-OC68).
const (
	defaultSessionsPerPerson = 50
	maxSessionsPerPerson     = 500
)

var apiName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

type settings struct {
	DynamicStyles                                                 bool
	RuntimeConfigOffset                                           int
	AccountsAPI                                                   string
	Prefix, RolesClaim, LogoutScope, TelemetryService, OAuthScope string
	Routes                                                        []string
	APIs                                                          []api
	Assets                                                        []asset
	Bundle                                                        string   `json:"-"`
	FileDocuments                                                 []string `json:"-"`
	SessionsPerPerson                                             int      `json:"-"`
	ScriptHashes                                                  []string
}

var publicPath = regexp.MustCompile(`^/[A-Za-z0-9_./{}-]*$`)
var scopeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/-]{0,127}$`)

// fault gives the fault of the browser-backend setting at setting, with the value found there, so that checking
// names the setting and the value (gen.InputFault). A value that is not there is found as nothing.
func fault(setting string, found any, format string, args ...any) error {
	f := &gen.InputFault{Component: "browser-backend", Setting: setting, Message: fmt.Sprintf(format, args...)}
	if found != nil {
		f.Found = fmt.Sprint(found)
	}
	return f
}

func (g *Generator) config(values map[string]any) (settings, error) {
	var s settings
	if g.LocalApplicationPort != 0 && (g.LocalApplicationPort < 1024 || g.LocalApplicationPort > 65535) {
		return s, fmt.Errorf("local application port must be 1024 through 65535")
	}
	for key := range values {
		if key != "dynamic_styles" && key != "additional_scopes" && key != "telemetry_service_name" && key != "asset_bundle" && key != "api_prefix" && key != "routes" && key != "assets" && key != "roles_claim" && key != "logout_scope" && key != "sessions_per_person" && key != "apis" && key != "accounts_api" && key != "file_documents" {
			return s, fault(key, key, "unknown browser-backend setting %q", key)
		}
	}
	if value, present := values["dynamic_styles"]; present {
		var ok bool
		s.DynamicStyles, ok = value.(bool)
		if !ok {
			return s, fault("dynamic_styles", value, "browser dynamic_styles requires a boolean")
		}
	}
	s.OAuthScope = "openid"
	if value, present := values["additional_scopes"]; present {
		entries, ok := value.([]any)
		if !ok || len(entries) > 7 {
			return s, fault("additional_scopes", value, "browser additional_scopes requires zero through seven scopes")
		}
		seen := map[string]bool{"openid": true, "offline_access": true}
		var scopes []string
		for i, raw := range entries {
			scope, ok := raw.(string)
			if !ok || !scopeName.MatchString(scope) || seen[scope] {
				return s, fault(fmt.Sprintf("additional_scopes[%d]", i), raw, "invalid, duplicate, or unsupported browser scope")
			}
			seen[scope] = true
			scopes = append(scopes, scope)
		}
		sort.Strings(scopes)
		if len(scopes) > 0 {
			s.OAuthScope += " " + strings.Join(scopes, " ")
		}
	}
	if value, present := values["telemetry_service_name"]; present {
		var ok bool
		s.TelemetryService, ok = value.(string)
		if !ok || !regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`).MatchString(s.TelemetryService) {
			return s, fault("telemetry_service_name", value, "invalid browser telemetry service name")
		}
	}
	s.Prefix, _ = values["api_prefix"].(string)
	s.LogoutScope = "console"
	if value, present := values["logout_scope"]; present {
		var ok bool
		s.LogoutScope, ok = value.(string)
		if !ok || (s.LogoutScope != "console" && s.LogoutScope != "identity_provider") {
			return s, fault("logout_scope", value, "browser logout_scope must be console or identity_provider")
		}
	}
	s.SessionsPerPerson = defaultSessionsPerPerson
	if value, present := values["sessions_per_person"]; present {
		var ok bool
		s.SessionsPerPerson, ok = value.(int)
		if !ok || s.SessionsPerPerson < 1 || s.SessionsPerPerson > maxSessionsPerPerson {
			return s, fault("sessions_per_person", value, "browser sessions_per_person must be a whole number of 1 through %d", maxSessionsPerPerson)
		}
	}
	s.RolesClaim = "roles"
	if value, present := values["roles_claim"]; present {
		var ok bool
		s.RolesClaim, ok = value.(string)
		if !ok || !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,3}$`).MatchString(s.RolesClaim) || len(s.RolesClaim) > 128 {
			return s, fault("roles_claim", value, "invalid browser roles_claim")
		}
	}
	if !canonicalPath(s.Prefix) || s.Prefix == "/" || strings.ContainsAny(s.Prefix, "{}") || reservedPath(s.Prefix) {
		return s, fault("api_prefix", values["api_prefix"], "browser-backend requires a distinct canonical api_prefix")
	}
	if err := g.apis(values, &s); err != nil {
		return s, err
	}
	if raw, present := values["file_documents"]; present {
		names, ok := raw.([]any)
		if !ok || len(names) == 0 || len(names) > 1+MaxAPIs {
			return s, fault("file_documents", raw, "browser-backend file_documents requires one through %d OpenAPI documents", 1+MaxAPIs)
		}
		if g.LocalApplicationPort != 0 {
			return s, fault("file_documents", raw, "browser-backend file_documents is not available with a local application")
		}
		for i, item := range names {
			name, ok := item.(string)
			if !ok || name == "" || gen.ValidatePath(name) != nil || slices.Contains(s.FileDocuments, name) {
				return s, fault(fmt.Sprintf("file_documents[%d]", i), item, "browser-backend file_documents[%d] requires a project-relative path of its own", i)
			}
			s.FileDocuments = append(s.FileDocuments, name)
		}
	}
	if value, present := values["accounts_api"]; present {
		s.AccountsAPI, _ = value.(string)
		if !slices.ContainsFunc(s.APIs, func(a api) bool { return a.Name == s.AccountsAPI }) {
			return s, fault("accounts_api", value, "browser accounts_api must be the name of an entry of apis; leave it out for the API of api_prefix")
		}
	}
	routes, ok := values["routes"].([]any)
	if !ok || len(routes) == 0 || len(routes) > 64 {
		return s, fault("routes", values["routes"], "browser-backend requires one through 64 routes")
	}
	seen := map[string]bool{}
	for i, raw := range routes {
		route, ok := raw.(string)
		if !ok || !canonicalPath(route) || reservedPath(route) || s.underAPI(route) || strings.HasPrefix(route, "/assets") || seen[route] {
			return s, fault(fmt.Sprintf("routes[%d]", i), raw, "invalid or duplicate browser route")
		}
		for _, segment := range strings.Split(route, "/") {
			if strings.ContainsAny(segment, "{}") && segment != "{id}" {
				return s, fault(fmt.Sprintf("routes[%d]", i), raw, "browser routes permit only the {id} parameter")
			}
		}
		seen[route] = true
		s.Routes = append(s.Routes, route)
	}
	if !seen["/"] {
		return s, fault("routes", values["routes"], "browser routes must include /")
	}
	_, hasAssets := values["assets"]
	_, hasBundle := values["asset_bundle"]
	if g.LocalApplicationPort != 0 && !hasAssets && !hasBundle {
		if s.TelemetryService != "" || s.DynamicStyles {
			return s, fmt.Errorf("browser telemetry and dynamic styles require captured assets")
		}
		sort.Strings(s.Routes)
		return s, nil
	}
	if raw, present := values["asset_bundle"]; present {
		bundle, ok := raw.(string)
		if !ok || gen.ValidatePath(bundle) != nil || bundle == "" || path.Ext(bundle) != ".zip" {
			return s, fault("asset_bundle", raw, "browser asset_bundle requires a relative ZIP path")
		}
		if _, present := values["assets"]; present {
			return s, fmt.Errorf("browser assets and asset_bundle are mutually exclusive")
		}
		s.Bundle = bundle
		sort.Strings(s.Routes)
		return s, nil
	}
	entries, ok := values["assets"].([]any)
	if !ok || len(entries) == 0 || len(entries) > 128 {
		return s, fault("assets", values["assets"], "browser-backend requires one through 128 assets")
	}
	seen = map[string]bool{}
	for i, raw := range entries {
		at := fmt.Sprintf("assets[%d]", i)
		entry, ok := raw.(map[string]any)
		if !ok || len(entry) != 2 {
			return s, fault(at, raw, "browser asset requires source and path")
		}
		source, ok := entry["source"].(string)
		target, targetOK := entry["path"].(string)
		if !ok || !targetOK || len(source) > 256 || source == "" || path.IsAbs(source) || path.Clean(source) != source || source == ".." || strings.HasPrefix(source, "../") || strings.ContainsAny(source, "\\\x00\r\n") || !canonicalPath(target) || strings.ContainsAny(target, "{}") || seen[target] {
			return s, fault(at, raw, "invalid browser asset")
		}
		if target != "/index.html" && !strings.HasPrefix(target, "/assets/") {
			return s, fault(at+".path", target, "browser assets must use /index.html or /assets/")
		}
		switch path.Ext(target) {
		case ".html":
			if target != "/index.html" {
				return s, fault(at+".path", target, "only index.html is supported")
			}
		case ".js", ".css", ".svg", ".png", ".ico", ".woff2", ".ttf":
		default:
			return s, fault(at+".path", target, "unsupported browser asset type")
		}
		seen[target] = true
		s.Assets = append(s.Assets, asset{Source: source, Path: target})
	}
	if !seen["/index.html"] {
		return s, fmt.Errorf("browser assets must include /index.html")
	}
	sort.Strings(s.Routes)
	sort.Slice(s.Assets, func(i, j int) bool { return s.Assets[i].Path < s.Assets[j].Path })
	return s, nil
}

// apis reads the setting apis (ST-SUP-RC02-OC58): 1 to MaxAPIs entries {name, prefix}, each name lower case with
// hyphens, at most 32 characters and unique, and each prefix canonical, with no parameter, not reserved, and not
// equal to or a whole-segment prefix of api_prefix or of another prefix. A local application takes no other API.
func (g *Generator) apis(values map[string]any, s *settings) error {
	raw, present := values["apis"]
	if !present {
		return nil
	}
	entries, ok := raw.([]any)
	if !ok || len(entries) == 0 || len(entries) > MaxAPIs {
		return fault("apis", raw, "browser-backend apis requires one through %d entries", MaxAPIs)
	}
	if g.LocalApplicationPort != 0 {
		return fmt.Errorf("browser-backend apis is not available with a local application")
	}
	names := map[string]bool{}
	prefixes := []string{s.Prefix}
	for i, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok || len(entry) != 2 {
			return fault(fmt.Sprintf("apis[%d]", i), item, "browser-backend apis[%d] requires exactly name and prefix", i)
		}
		name, nameOK := entry["name"].(string)
		prefix, prefixOK := entry["prefix"].(string)
		if !nameOK || len(name) > 32 || !apiName.MatchString(name) || names[name] {
			return fault(fmt.Sprintf("apis[%d].name", i), entry["name"], "browser-backend apis[%d].name must be a unique name in lower case with hyphens, of at most 32 characters", i)
		}
		if !prefixOK || !canonicalPath(prefix) || prefix == "/" || strings.ContainsAny(prefix, "{}") || reservedPath(prefix) {
			return fault(fmt.Sprintf("apis[%d].prefix", i), entry["prefix"], "browser-backend apis[%d].prefix requires a distinct canonical path", i)
		}
		for _, other := range prefixes {
			if segmentPrefix(prefix, other) || segmentPrefix(other, prefix) {
				return fault(fmt.Sprintf("apis[%d].prefix", i), prefix, "browser-backend apis[%d].prefix %s overlaps the API prefix %s", i, prefix, other)
			}
		}
		names[name] = true
		prefixes = append(prefixes, prefix)
		s.APIs = append(s.APIs, api{Name: name, Prefix: prefix})
	}
	return nil
}

// fileRoutes gives the routes with files of the documents of file_documents (ST-SUP-RC02-OC61). Each document must hold
// one, and each route must be under the prefix of an API and be in one document alone.
func (s settings) fileRoutes(inputs map[string][]byte) ([]openapicontract.FileRoute, error) {
	var out []openapicontract.FileRoute
	for i, name := range s.FileDocuments {
		at := fmt.Sprintf("file_documents[%d]", i)
		data, present := inputs[name]
		if !present {
			return nil, fault(at, name, "browser-backend cannot read the OpenAPI document %s", name)
		}
		routes, err := openapicontract.FileRoutes(name, data)
		if err != nil {
			return nil, fault(at, name, "the OpenAPI document %s: %v", name, err)
		}
		if len(routes) == 0 {
			return nil, fault(at, name, "the OpenAPI document %s holds no route with a file; take it off file_documents", name)
		}
		for _, r := range routes {
			if !s.proxied(r.Path) {
				return nil, fault(at, name, "the OpenAPI document %s holds the route %s, which is under no api_prefix and no prefix of apis", name, r.Path)
			}
			if slices.ContainsFunc(out, func(o openapicontract.FileRoute) bool { return o.Method == r.Method && o.Path == r.Path }) {
				return nil, fault(at, name, "the OpenAPI document %s holds the route %s %s, which another document holds too", name, r.Method, r.Path)
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// proxied tells whether the proxy sends a path to an API: it is under api_prefix or a prefix of apis, at a whole segment.
func (s settings) proxied(value string) bool {
	return strings.HasPrefix(value, s.Prefix+"/") || slices.ContainsFunc(s.APIs, func(a api) bool { return strings.HasPrefix(value, a.Prefix+"/") })
}

// segmentPrefix tells whether prefix is value or a prefix of value at a whole path segment.
func segmentPrefix(prefix, value string) bool {
	return value == prefix || strings.HasPrefix(value, prefix+"/")
}

// underAPI tells whether a path is under api_prefix or the prefix of a declared API.
func (s settings) underAPI(value string) bool {
	if strings.HasPrefix(value, s.Prefix) {
		return true
	}
	for _, a := range s.APIs {
		if strings.HasPrefix(value, a.Prefix) {
			return true
		}
	}
	return false
}

func reservedPath(value string) bool {
	for _, prefix := range []string{"/telemetry", "/auth", "/assets", "/index.html", "/livez", "/readyz"} {
		if value == prefix || strings.HasPrefix(value, prefix+"/") {
			return true
		}
	}
	return false
}
func canonicalPath(value string) bool {
	return len(value) > 0 && len(value) <= 256 && publicPath.MatchString(value) && path.Clean(value) == value && !strings.Contains(value, "//")
}
func (*Generator) MinimumGoVersion() string { return "1.26.12" }
func (g *Generator) InputFiles(values map[string]any) ([]gen.InputFile, error) {
	s, err := g.config(values)
	if err != nil {
		return nil, err
	}
	var documents []gen.InputFile
	for _, name := range s.FileDocuments {
		documents = append(documents, gen.InputFile{Path: name, MaxBytes: openapicontract.MaxDocument})
	}
	if s.Bundle != "" {
		return append(documents, gen.InputFile{Path: s.Bundle, MaxBytes: browserassets.MaxBundle}), nil
	}
	seen := map[string]bool{}
	var names []string
	for _, a := range s.Assets {
		if !seen[a.Source] {
			seen[a.Source] = true
			names = append(names, a.Source)
		}
	}
	sort.Strings(names)
	result := gen.SourceInputs(names)
	for i := range result {
		result[i].MaxBytes = browserassets.MaxFile
	}
	return append(result, documents...), nil
}
func (g *Generator) configured(ctx gen.Context) (*Generator, error) {
	application, err := browserapplication.Resolve(ctx, ctx.PeerConfigs["kubernetes-service"])
	if err != nil {
		return nil, err
	}
	if application == nil {
		return g, nil
	}
	if g.LocalApplicationPort != 0 && g.LocalApplicationPort != application.Port {
		return nil, fmt.Errorf("local application port differs from deployment")
	}
	return &Generator{LocalApplicationPort: application.Port}, nil
}
func (g *Generator) ValidateContext(ctx gen.Context) error {
	configured, err := g.configured(ctx)
	if err != nil {
		return err
	}
	return configured.validateContext(ctx)
}
func (g *Generator) validateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	if ctx.ModuleName == "" || ctx.OutDirName == "" || ctx.PeerNamespaces["postgres-adapter"] == "" || ctx.PeerNamespaces["otel-tracing"] == "" || ctx.PeerNamespaces["health-check"] == "" {
		return fmt.Errorf("browser-backend requires a module, PostgreSQL, telemetry, and health checks")
	}
	for _, name := range []string{"jwt-auth", "rest-api", "http-application", "grpc-application"} {
		if ctx.PeerNamespaces[name] != "" {
			return fmt.Errorf("browser-backend must run separately from bearer-token APIs")
		}
	}
	// The README names the logins of the database <service>_owner, <service>_runtime and <service>_migrator, with each
	// - as _. PostgreSQL cuts a name longer than 63 bytes with no error, so such a service name is refused here
	// (sec-415 L3).
	if role := strings.ReplaceAll(ctx.ServiceName, "-", "_") + "_migrator"; len(role) > 63 {
		return fmt.Errorf("the service name %q gives the database login %s, which is longer than the 63 bytes of a PostgreSQL name; give the service a name of at most 54 bytes", ctx.ServiceName, role)
	}
	s, _, err := g.resolveAssets(ctx)
	if err != nil {
		return err
	}
	_, err = s.fileRoutes(ctx.Inputs)
	return err
}
func (g *Generator) resolveAssets(ctx gen.Context) (settings, map[string][]byte, error) {
	s, err := g.config(ctx.ComponentConfig)
	if err != nil {
		return s, nil, err
	}
	client, present := ctx.PeerConfigs["browser-telemetry"]
	if present || ctx.PeerNamespaces["browser-telemetry"] != "" {
		s.TelemetryService, err = browseridentity.Resolve(ctx.ServiceName, client, ctx.ComponentConfig)
		if err != nil {
			return s, nil, err
		}
	}
	content := ctx.Inputs
	sources, err := g.InputFiles(ctx.ComponentConfig)
	if err != nil {
		return s, nil, err
	}
	for _, input := range sources {
		source := input.Path
		if source == ctx.OutDirName || strings.HasPrefix(source, ctx.OutDirName+"/") {
			return s, nil, fmt.Errorf("browser asset sources must be outside generated output")
		}
	}
	if s.Bundle != "" {
		bundle, err := browserassets.Decode(ctx.Inputs[s.Bundle])
		if err != nil {
			return s, nil, err
		}
		content = map[string][]byte{}
		for _, item := range bundle {
			source := "@bundle/" + item.Path
			s.Assets = append(s.Assets, asset{Source: source, Path: "/" + item.Path})
			content[source] = item.Data
		}
	}
	total := 0
	names := map[string]bool{}
	var index []byte
	for _, a := range s.Assets {
		data, ok := content[a.Source]
		total += len(data)
		if !ok || len(data) == 0 || len(data) > browserassets.MaxFile || total > browserassets.MaxTotal {
			return s, nil, fmt.Errorf("browser asset input is missing or exceeds its limit")
		}
		names[strings.TrimPrefix(a.Path, "/")] = true
		if a.Path == "/index.html" {
			index = data
		}
	}
	if s.TelemetryService != "" || s.DynamicStyles {
		s.RuntimeConfigOffset, err = runtimeConfigOffset(index)
		if err != nil {
			return s, nil, err
		}
	}
	if len(s.Assets) != 0 {
		s.ScriptHashes, err = browserassets.ScriptHashes(index, names)
	}
	return s, content, err
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	configured, err := g.configured(ctx)
	if err != nil {
		return nil, nil, err
	}
	return configured.generate(ctx)
}
func (g *Generator) generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.validateContext(ctx); err != nil {
		return nil, nil, err
	}
	s, contentBySource, err := g.resolveAssets(ctx)
	if err != nil {
		return nil, nil, err
	}
	root := path.Join(ctx.ModuleName, ctx.OutDirName, ctx.OutputNamespace)
	var files []gen.File
	sessionFiles, err := typescriptsdk.BrowserSessionFiles(path.Join(ctx.OutputNamespace, "sessionclient"), s.Prefix)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, sessionFiles...)
	if s.DynamicStyles {
		domFiles, err := browserdom.Files(path.Join(ctx.OutputNamespace, "dom"))
		if err != nil {
			return nil, nil, err
		}
		files = append(files, domFiles...)
	}
	for i, a := range s.Assets {
		content := contentBySource[a.Source]
		sum := sha256.Sum256(content)
		s.Assets[i].Hash = hex.EncodeToString(sum[:])
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "public", strings.TrimPrefix(a.Path, "/")), Content: append([]byte(nil), content...)})
	}
	configuration, _ := json.Marshal(s)
	routes, err := s.fileRoutes(ctx.Inputs)
	if err != nil {
		return nil, nil, err
	}
	fileRoutes, _ := json.Marshal(routes)
	data := struct {
		Package, Client, Config, UnicodeValidation, Telemetry, Schema, SchemaSQL, Storage, Runtime, FileRoutes string
		LocalApplication, EmbeddedAssets, Files, Uploads                                                       bool
		SessionsPerPerson                                                                                      int
	}{path.Base(ctx.OutputNamespace), root + "/client", string(configuration), gen.UnicodeEscapeValidation, gen.TracingRuntimePackage, root + "/schema", "", path.Join(ctx.ModuleName, ctx.OutDirName, ctx.PeerNamespaces["postgres-adapter"]), path.Dir(gen.TracingRuntimePackage), string(fileRoutes), g.LocalApplicationPort != 0, len(s.Assets) != 0, len(routes) != 0, slices.ContainsFunc(routes, func(r openapicontract.FileRoute) bool { return r.Uploads != "" }), s.SessionsPerPerson}
	schemaSQL, err := sources.ReadFile("schema.sql.tmpl")
	if err != nil {
		return nil, nil, err
	}
	data.SchemaSQL = string(schemaSQL)
	entries, _ := sources.ReadDir(".")
	for _, entry := range entries {
		if entry.Name() == "socket.go.tmpl" && g.LocalApplicationPort == 0 || entry.Name() == "files.go.tmpl" && len(routes) == 0 {
			continue
		}
		source, err := sources.ReadFile(entry.Name())
		if err != nil {
			return nil, nil, err
		}
		tmpl, err := template.New(entry.Name()).Parse(string(source))
		if err != nil {
			return nil, nil, err
		}
		var out bytes.Buffer
		values := data
		if entry.Name() == "schema_package.go.tmpl" {
			values.Package = "schema"
		}
		if err := tmpl.Execute(&out, values); err != nil {
			return nil, nil, err
		}
		name := strings.TrimSuffix(entry.Name(), ".tmpl")
		if name == "schema_package.go" {
			name = "schema/schema.go"
		}
		content := out.Bytes()
		if strings.HasSuffix(name, ".go") {
			content, err = format.Source(content)
			if err != nil {
				return nil, nil, fmt.Errorf("format browser backend %s: %w", name, err)
			}
		}
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, name), Content: content})
	}
	// The client of the API proxy sends the Idempotency-Key of a command (W8-B3).
	client, err := httpclient.RenderProxy(path.Join(ctx.OutputNamespace, "client"), gen.TracingRuntimePackage, g.LocalApplicationPort, httpclient.FollowLinks)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, client)
	if g.LocalApplicationPort != 0 {
		socket, err := httpclient.RenderWebSocket(path.Join(ctx.OutputNamespace, "client"), gen.TracingRuntimePackage)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, socket)
	}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	wiring := &gen.Wiring{NeedsDB: true, Imports: []string{ctx.OutputNamespace}, Constructors: []string{path.Base(ctx.OutputNamespace) + ".NewBrowserBackendWithTelemetry(tracingRuntime)"}, ConstructorDeps: map[int][]string{0: {"tracingRuntime"}}, ConstructorResources: map[int][]gen.Resource{0: {gen.ServiceContext, gen.SQLDatabase}}, ConstructorReturnsError: map[int]bool{0: true}, ConstructorDeferCalls: map[int]string{0: "Close()"}, BackgroundTasks: []int{0}, Routes: []string{fmt.Sprintf("mux.Handle(%q, browserBackendWithTelemetry)", mountPattern)}, GoModRequires: map[string]string{"github.com/coreos/go-oidc/v3": "v3.21.0"}}
	if g.LocalApplicationPort != 0 {
		wiring.GoModRequires["github.com/coder/websocket"] = httpclient.WebSocketVersion
	}
	wiring.DatabaseAccess = []gen.DatabaseObject{
		{Schema: "public", Name: "stego_browser_sessions", Kind: "table", Privileges: []string{"SELECT", "INSERT", "UPDATE", "DELETE"}},
	}
	wiring.VerifyDatabaseAccess = true
	// The mode migrate runs Bootstrap as the owner and Verify as the runtime login (ST-SUP-RC02-OC56), and the start
	// runs Verify before the access check, so a refused schema names database.schema and its fault class
	// (ST-SUP-RC02-OC57).
	schemaNamespace := path.Join(ctx.OutputNamespace, "schema")
	wiring.Imports = append(wiring.Imports, schemaNamespace)
	wiring.MigrationJob = &gen.MigrationJobSpec{Namespace: schemaNamespace, Function: "Migrate", Stage: "Stage"}
	wiring.SchemaCheck = &gen.SchemaCheckSpec{Namespace: schemaNamespace, Function: "Verify", Stage: "Stage"}
	return files, wiring, nil
}

func runtimeConfigOffset(data []byte) (int, error) {
	tokenizer := htmlparser.NewTokenizer(bytes.NewReader(data))
	offset, head, heads := 0, 0, 0
	for {
		kind := tokenizer.Next()
		offset += len(tokenizer.Raw())
		if kind == htmlparser.ErrorToken {
			if tokenizer.Err() != io.EOF {
				return 0, fmt.Errorf("invalid browser HTML")
			}
			break
		}
		if kind != htmlparser.StartTagToken && kind != htmlparser.SelfClosingTagToken {
			continue
		}
		token := tokenizer.Token()
		if token.Data == "head" {
			heads++
			head = offset
		}
		if token.Data == "meta" {
			for _, attr := range token.Attr {
				if strings.EqualFold(attr.Key, "name") && (strings.EqualFold(attr.Val, "stego-runtime-config") || strings.EqualFold(attr.Val, "stego-style-nonce")) {
					return 0, fmt.Errorf("browser runtime configuration is compiler-owned")
				}
			}
		}
	}
	if heads != 1 {
		return 0, fmt.Errorf("browser runtime metadata requires one explicit HTML head element")
	}
	return head, nil
}
