// Package apiversion serves two or more major versions of one HTTP API in one program (ST-SUP-RP34). The door stands
// before each other handler. It reads the major version from the path, puts it in the context, tells the client of an
// earlier version when that version ends, and gives the request the path of the current version. So behind the door
// there is one route, one permission and one handler for each operation.
package apiversion

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Requests is the counter of the requests, by the major version of the path. It names no caller.
const Requests = "stego.api.version.requests"

// Earlier is a major version before the current one, which the program still serves: the start of the day from which
// it is deprecated, and the first moment after the last day on which a client can count on it.
type Earlier struct {
	Version         int
	Deprecated, End time.Time
}

// Config is what the declaration states. Prefix is the base path without its last segment, such as /api/orders for
// /api/orders/v2, and Current is the version of that segment. Kept are the patterns, as http.ServeMux reads them, of
// the routes that only earlier versions have; each stands at the base path of the last version that has it. Document
// tells that each version serves its OpenAPI document at <base path>/openapi.
type Config struct {
	Prefix   string
	Current  int
	Earlier  []Earlier
	Kept     []string
	Document bool
}

// Door is the handler of a Config.
type Door struct {
	prefix   []string
	current  int
	versions []int // each served version, in order
	headers  map[int][3]string
	kept     *http.ServeMux
	requests metric.Int64Counter
}

// New makes the door of the config. It refuses a config that no declaration gives.
func New(config Config) (*Door, error) {
	d := &Door{current: config.Current, versions: []int{config.Current}, headers: map[int][3]string{}, kept: http.NewServeMux()}
	if config.Current < 1 || config.Prefix != "" && config.Prefix[0] != '/' {
		return nil, fmt.Errorf("apiversion: the prefix %q or the version %d is not valid", config.Prefix, config.Current)
	}
	if config.Prefix != "" {
		d.prefix = strings.Split(config.Prefix[1:], "/")
	}
	for _, earlier := range config.Earlier {
		if earlier.Version < 1 || earlier.Version >= config.Current || !earlier.End.After(earlier.Deprecated) {
			return nil, fmt.Errorf("apiversion: the earlier version %d is not valid", earlier.Version)
		}
		if _, twice := d.headers[earlier.Version]; twice {
			return nil, fmt.Errorf("apiversion: the version %d is there twice", earlier.Version)
		}
		d.versions = append(d.versions, earlier.Version)
		link := ""
		if config.Document {
			// RFC 9745, section 3: the page that tells about the deprecation.
			link = fmt.Sprintf("<%s/v%d/openapi>; rel=\"deprecation\"; type=\"application/json\"", config.Prefix, earlier.Version)
		}
		d.headers[earlier.Version] = [3]string{
			// RFC 9745, section 2: a date of a structured field, which is @ and the seconds since 1970.
			"@" + strconv.FormatInt(earlier.Deprecated.Unix(), 10),
			// RFC 8594, section 3: an HTTP date.
			earlier.End.UTC().Format(http.TimeFormat),
			link,
		}
	}
	slices.Sort(d.versions)
	return d, d.keep(config.Kept)
}

// keep registers the patterns of the routes that only earlier versions have.
func (d *Door) keep(patterns []string) (err error) {
	defer func() {
		if failure := recover(); failure != nil {
			err = fmt.Errorf("apiversion: %v", failure)
		}
	}()
	for _, pattern := range patterns {
		d.kept.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) {})
	}
	return nil
}

// Meter makes the counter of the requests. A service with no metrics has no provider, and then the door counts none.
func (d *Door) Meter(provider metric.MeterProvider) error {
	if provider == nil {
		return nil
	}
	requests, err := provider.Meter("github.com/910-software-solutions/stego/registry/runtime/apiversion").Int64Counter(Requests,
		metric.WithDescription("The requests by the major version of the API that their path names"), metric.WithUnit("{request}"))
	if err != nil {
		return err
	}
	d.requests = requests
	return nil
}

// Handler is next behind the door.
func (d *Door) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version, rest, ok := d.split(r.URL.EscapedPath())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		if headers, earlier := d.headers[version]; earlier {
			w.Header().Set("Deprecation", headers[0])
			w.Header().Set("Sunset", headers[1])
			if headers[2] != "" {
				w.Header().Add("Link", headers[2])
			}
		}
		if d.requests != nil {
			d.requests.Add(r.Context(), 1, metric.WithAttributes(attribute.Int("stego.api.version", version)))
		}
		request := &request{version: version, segment: len(d.prefix) + 1, path: r.URL.Path}
		inner := r.WithContext(context.WithValue(r.Context(), requestKey{}, request))
		if version != d.current && !unclean(rest) {
			inner.URL = d.address(r, version, rest)
		}
		next.ServeHTTP(w, inner)
	})
}

// split reads the version of an escaped path: its first segments are those of the prefix, and the next one is v and
// the number of a served version. It compares each segment without its escapes, as http.ServeMux does, so no other
// spelling of a path reaches a route with no version in its context. rest is the escaped rest of the path.
func (d *Door) split(escaped string) (version int, rest string, ok bool) {
	for _, want := range d.prefix {
		segment, after, there := cutSegment(escaped)
		if !there || segment != want {
			return 0, "", false
		}
		escaped = after
	}
	segment, rest, there := cutSegment(escaped)
	if !there {
		return 0, "", false
	}
	for _, served := range d.versions {
		if segment == "v"+strconv.Itoa(served) {
			return served, rest, true
		}
	}
	return 0, "", false
}

// cutSegment cuts the first segment, without its escapes, from an escaped path that starts with a slash.
func cutSegment(escaped string) (segment, rest string, ok bool) {
	after, found := strings.CutPrefix(escaped, "/")
	if !found {
		return "", "", false
	}
	if end := strings.IndexByte(after, '/'); end >= 0 {
		after, rest = after[:end], after[end:]
	}
	segment, err := url.PathUnescape(after)
	return segment, rest, err == nil
}

// unclean tells whether the rest of a path holds an empty segment or a dot segment, which http.ServeMux answers with a
// redirect to the clean path. The door leaves such a path as it is, so the client is sent to its own version.
func unclean(rest string) bool {
	if rest == "" {
		return false
	}
	segments := strings.Split(rest[1:], "/")
	for i, segment := range segments {
		if segment == "." || segment == ".." || segment == "" && i < len(segments)-1 {
			return true
		}
	}
	return false
}

// address gives the address of the route that serves the request: that of the current version, or that of the last
// version that has the route when the current one does not have it.
func (d *Door) address(r *http.Request, version int, rest string) *url.URL {
	at := func(v int) *url.URL {
		moved := *r.URL
		escaped := "/" + strings.Join(append(slices.Clone(d.prefix), "v"+strconv.Itoa(v)), "/") + rest
		// The rest is a part of an escaped path, and the prefix has no character that a path escapes.
		moved.Path, _ = url.PathUnescape(escaped)
		if moved.RawPath = ""; moved.EscapedPath() != escaped {
			moved.RawPath = escaped
		}
		return &moved
	}
	for _, v := range d.versions {
		if v < version || v == d.current {
			continue
		}
		candidate := at(v)
		if _, pattern := d.kept.Handler(&http.Request{Method: r.Method, Host: r.Host, URL: candidate}); pattern != "" {
			return candidate
		}
	}
	return at(d.current)
}

type requestKey struct{}

// request is what the door keeps of a request: the version of its path, and the path as the client sent it.
type request struct {
	version int
	path    string
	// segment is the number of the segment of the path that names the version.
	segment int
}

func from(ctx context.Context) *request {
	kept, _ := ctx.Value(requestKey{}).(*request)
	return kept
}

// Of gives the major version of the API that the path of the request names, or 0 when no door read it, as in a
// service that serves one version.
func Of(ctx context.Context) int {
	if kept := from(ctx); kept != nil {
		return kept.version
	}
	return 0
}

// With gives a context whose requests are of the major version, for a call that has no path, such as a gRPC method.
func With(ctx context.Context, version int) context.Context {
	return context.WithValue(ctx, requestKey{}, &request{version: version})
}

// Shows tells whether the version of the request has a thing whose last version is last. A request with no version is
// one of the current version, which has none of them.
func Shows(ctx context.Context, last int) bool {
	version := Of(ctx)
	return version != 0 && version <= last
}

// Path gives the path as the client sent it. It is what a fingerprint, a problem document and a link use.
func Path(r *http.Request) string {
	if kept := from(r.Context()); kept != nil && kept.path != "" {
		return kept.path
	}
	return r.URL.Path
}

// InVersion gives an escaped path of the service with the version of the request, for a link that the client follows. A
// path behind the door names the current version, or the last one that has the route.
func InVersion(ctx context.Context, escaped string) string {
	kept := from(ctx)
	if kept == nil || kept.path == "" {
		return escaped
	}
	segments := strings.Split(escaped, "/")
	if kept.segment < len(segments) {
		segments[kept.segment] = "v" + strconv.Itoa(kept.version)
	}
	return strings.Join(segments, "/")
}

// InItsVersion gives the request with the path that its route has in the version of the request, for a check that
// knows the routes of each version.
func InItsVersion(r *http.Request) *http.Request {
	here := r.URL.EscapedPath()
	escaped := InVersion(r.Context(), here)
	if escaped == here {
		return r
	}
	address := *r.URL
	address.Path, _ = url.PathUnescape(escaped)
	if address.RawPath = ""; address.EscapedPath() != escaped {
		address.RawPath = escaped
	}
	moved := *r
	moved.URL = &address
	return &moved
}
