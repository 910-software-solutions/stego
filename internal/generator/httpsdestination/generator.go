// Package httpsdestination is the generator of the https-destination component (ST-SUP-RC36): a service reaches a
// partner's HTTPS API only through the outbox (decision on ST-SUP-Q41). For each destination of its setting
// destinations it emits one outbox destination handler and, when the destination declares a status path, its status
// lookup, with the credential read from a mounted file on each request; the bounded HTTPS client that it renders
// from the shared template (ST-SUP-RC10-G02); and, in the package partnertest, a fake partner for the tests of the
// service and of its fills. The outbox component registers the handlers on its worker (ST-SUP-RC18-OC31).
package httpsdestination

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/httpclient"
)

// Component is the name of the component in the registry.
const Component = "https-destination"

// The emitted files: the handlers and the client in the output namespace, the fake partner in its package partnertest.
const (
	destinationsFile = "destinations.go"
	partnerPackage   = "partnertest"
	partnerFile      = "partnertest.go"
)

//go:embed destinations.go.tmpl
var destinationsSource string

//go:embed partnertest.go.tmpl
var partnerSource string

// The bounds of a destination's timeout and settle time (ST-SUP-RC36-OC04, ST-SUP-RC36-OC02, ST-SUP-RP01-LC14).
const (
	defaultTimeout = 10 * time.Second
	minTimeout     = time.Second
	maxTimeout     = 30 * time.Second
	maxSettle      = time.Hour
)

// keys are the keys of one destination of the setting destinations. No key holds a credential value: the credential
// is a name, and its value comes from a file (ST-SUP-RC36-OC06).
var keys = []string{"name", "origin", "path", "method", "must_land", "idempotent", "accepts_idempotency_key", "status_path", "settle", "timeout", "credential"}

// reserved are the destination names of the runtime and of the other components of the outbox.
var reserved = []string{"authz", "audit", "audit-sink", "kafka"}

var (
	// namePattern is a destination name: a label of the outbox (ST-SUP-RP01-LC14) that gives an environment name.
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	// pathPattern is a request or status path: absolute, with no query, no fragment and no dot segment.
	pathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~!$&'()*+,;=:@-]+)+/?$`)
)

// Generator is the generator of the https-destination component.
type Generator struct{}

// MinimumGoVersion is the Go version of the outbox wiring, which imports the emitted package.
func (*Generator) MinimumGoVersion() string { return "1.25.0" }

// destination is one checked destination of the setting destinations.
type destination struct {
	Name, Origin, Path, Method, StatusPath, Credential string
	MustLand, Idempotent, AcceptsKey                   bool
	Settle, Timeout                                    time.Duration
}

// Setting is the environment setting that names the destination's credential file (ST-SUP-RC36-OC06).
func (d destination) Setting() string { return Setting(d.Name) }

// SettleNanos and TimeoutNanos give the durations as nanoseconds, for the emitted literals.
func (d destination) SettleNanos() int64  { return int64(d.Settle) }
func (d destination) TimeoutNanos() int64 { return int64(d.Timeout) }

// Setting gives the environment setting of the credential file of the destination name: STEGO_DESTINATION_<NAME>_
// CREDENTIAL_FILE, with the name in upper case and each hyphen as an underscore (ST-SUP-RC36-OC06).
func Setting(name string) string {
	return "STEGO_DESTINATION_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_CREDENTIAL_FILE"
}

// Destinations gives the names of the destinations of the setting destinations of config, in declaration order,
// for the outbox wiring, or an error when the setting does not hold.
func Destinations(config map[string]any) ([]string, error) {
	declared, err := readDestinations(config)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(declared))
	for _, d := range declared {
		names = append(names, d.Name)
	}
	return names, nil
}

// ValidateContext checks the output namespace, the outbox peer and each destination.
func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	if ctx.PeerNamespaces["outbox"] == "" {
		return fmt.Errorf("%s: a partner destination is a destination of the outbox worker, so the service needs the outbox component (ST-SUP-RC36-OC01)", Component)
	}
	_, err := readDestinations(ctx.ComponentConfig)
	return err
}

// Generate emits the handlers, the client and the fake partner. It writes no file for a refused setting.
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	declared, _ := readDestinations(ctx.ComponentConfig)
	data := struct {
		Package, Import string
		Destinations    []destination
	}{path.Base(ctx.OutputNamespace), path.Join(ctx.ModuleName, ctx.OutDirName, ctx.OutputNamespace), declared}
	var files []gen.File
	for _, f := range []struct{ name, source, file string }{
		{"destinations", destinationsSource, path.Join(ctx.OutputNamespace, destinationsFile)},
		{"partnertest", partnerSource, path.Join(ctx.OutputNamespace, partnerPackage, partnerFile)},
	} {
		content, err := render(f.name, f.source, data)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, gen.File{Path: f.file, Content: content})
	}
	client, err := httpclient.RenderPartner(ctx.OutputNamespace)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, client)
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	return files, &gen.Wiring{}, nil
}

// render executes one template and formats its Go source.
func render(name, source string, data any) ([]byte, error) {
	t, err := template.New(name).Parse(source)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := t.Execute(&out, data); err != nil {
		return nil, err
	}
	code, err := format.Source(out.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%s: formatting %s: %w", Component, name, err)
	}
	return code, nil
}

// readDestinations reads and checks the setting destinations. Each fault names the destination and the key.
func readDestinations(config map[string]any) ([]destination, error) {
	items, ok := config["destinations"].([]any)
	if !ok || len(items) == 0 {
		return nil, fmt.Errorf("%s: the setting destinations declares no destination; declare each partner with name, origin, path, must_land, idempotent and credential (ST-SUP-RC36-OC01)", Component)
	}
	var out []destination
	seen := map[string]bool{}
	for i, item := range items {
		raw, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: destinations[%d] is not a map", Component, i)
		}
		name, _ := raw["name"].(string)
		if !namePattern.MatchString(name) {
			return nil, fmt.Errorf("%s: destinations[%d]: the name %q is not a lower-case label of at most 48 characters", Component, i, name)
		}
		if slices.Contains(reserved, name) || seen[name] {
			return nil, fmt.Errorf("%s: the destination %s: the name is taken by the runtime, another component or another destination", Component, name)
		}
		seen[name] = true
		d, err := readDestination(name, raw)
		if err != nil {
			return nil, fmt.Errorf("%s: the destination %s: %w", Component, name, err)
		}
		out = append(out, d)
	}
	return out, nil
}

// numericLabel is a host label that a URL parser or a resolver can read as a number: decimal, octal or hexadecimal.
var numericLabel = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)

// ipLiteral tells whether host is an IP address in any form: IPv6 (with or without a zone), dotted IPv4, or a host
// whose last label is a number, such as 2130706433, 0177.0.0.1 or 0x7f.1, which the WHATWG URL standard and the C
// resolver read as an IPv4 address.
func ipLiteral(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.Contains(h, ":") || strings.Contains(h, "%") {
		return true
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	labels := strings.Split(h, ".")
	return numericLabel.MatchString(labels[len(labels)-1])
}

// readDestination checks one destination.
func readDestination(name string, raw map[string]any) (destination, error) {
	for _, key := range sortedKeys(raw) {
		if !slices.Contains(keys, key) {
			if key == "token" || strings.Contains(key, "secret") || strings.Contains(key, "password") {
				return destination{}, fmt.Errorf("sets %s: a credential is never a value of the declaration; give credential, a name, and mount its file at %s (ST-SUP-RC36-OC06)", key, Setting(name))
			}
			return destination{}, fmt.Errorf("the key %s is not a key of a destination (%s)", key, strings.Join(keys, ", "))
		}
	}
	d := destination{Name: name, Method: "POST", Timeout: defaultTimeout}
	origin, _ := raw["origin"].(string)
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(origin, "#") || u.Opaque != "" {
		return destination{}, fmt.Errorf("the origin %q is not an https URL with a host and no path, query, user information or fragment (ST-SUP-RC36-OC03)", origin)
	}
	if ipLiteral(u.Hostname()) {
		return destination{}, fmt.Errorf("the origin %q names an IP address, not a host name: a partner is a named host with a certificate for that name (ST-SUP-RC36-OC03)", origin)
	}
	d.Origin = "https://" + u.Host
	if d.Path, _ = raw["path"].(string); !pathPattern.MatchString(d.Path) || hasDotSegment(d.Path) {
		return destination{}, fmt.Errorf("the path %q is not an absolute path with no query, fragment or dot segment", d.Path)
	}
	if method, ok := raw["method"]; ok {
		d.Method, _ = method.(string)
		if !slices.Contains([]string{"POST", "PUT", "PATCH"}, d.Method) {
			return destination{}, fmt.Errorf("the method %v is not POST, PUT or PATCH", method)
		}
	}
	for _, field := range []struct {
		key    string
		target *bool
	}{{"must_land", &d.MustLand}, {"idempotent", &d.Idempotent}} {
		v, ok := raw[field.key].(bool)
		if !ok {
			return destination{}, fmt.Errorf("does not declare %s; the setting destinations declares must_land and idempotent for each destination (ST-SUP-RC32-OC12)", field.key)
		}
		*field.target = v
	}
	if v, ok := raw["accepts_idempotency_key"]; ok {
		if d.AcceptsKey, ok = v.(bool); !ok {
			return destination{}, fmt.Errorf("accepts_idempotency_key is not true or false")
		}
	}
	if d.Idempotent && !d.AcceptsKey {
		return destination{}, fmt.Errorf("is declared idempotent, but its partner does not accept an Idempotency-Key (accepts_idempotency_key): the outbox sends a message again after an unknown outcome only to a partner that acts once for one key (ST-SUP-RC36-OC01)")
	}
	if v, ok := raw["status_path"]; ok {
		d.StatusPath, _ = v.(string)
		if !pathPattern.MatchString(d.StatusPath) || hasDotSegment(d.StatusPath) {
			return destination{}, fmt.Errorf("the status path %q is not an absolute path with no query, fragment or dot segment", d.StatusPath)
		}
	}
	settle, hasSettle := raw["settle"]
	switch {
	case d.StatusPath != "" && !hasSettle:
		return destination{}, fmt.Errorf("declares a status path and no settle time; the status lookup waits a positive settle time (ST-SUP-RC36-OC02)")
	case d.StatusPath == "" && hasSettle:
		return destination{}, fmt.Errorf("declares a settle time and no status path")
	case hasSettle:
		text, _ := settle.(string)
		v, err := time.ParseDuration(text)
		if err != nil || v <= 0 || v > maxSettle {
			return destination{}, fmt.Errorf("the settle time %v is not a positive duration of at most 1h (ST-SUP-RC36-OC02)", settle)
		}
		d.Settle = v
	}
	if timeout, ok := raw["timeout"]; ok {
		text, _ := timeout.(string)
		v, err := time.ParseDuration(text)
		if err != nil || v < minTimeout || v > maxTimeout {
			return destination{}, fmt.Errorf("the timeout %v is not a duration from 1s to 30s (ST-SUP-RC36-OC04)", timeout)
		}
		d.Timeout = v
	}
	if d.Credential, _ = raw["credential"].(string); !namePattern.MatchString(d.Credential) {
		return destination{}, fmt.Errorf("the credential %q is not a name: give the name of the credential, whose file %s names (ST-SUP-RC36-OC06)", d.Credential, Setting(name))
	}
	return d, nil
}

// hasDotSegment tells whether p holds a . or .. segment.
func hasDotSegment(p string) bool {
	for _, segment := range strings.Split(p, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
