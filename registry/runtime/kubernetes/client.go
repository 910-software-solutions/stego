package kubernetes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	transport "github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Object is one Kubernetes resource as decoded JSON.
type Object map[string]any

// Options configures New: the API server URL, its CA file, the private token file that each request reads, the
// shared stream limit of the watches (WatchLimit, zero for the default of the HTTPS client), and Trace, which, when it
// is not nil, observes each request; the telemetry runtime's TraceClientHTTP (registry/runtime/tracing) is one.
type Options struct {
	ServerURL, CAFile, TokenFile string
	WatchLimit                   int
	Trace                        transport.Tracer
}
type Client struct {
	client    *transport.Client
	tokenFile string
}

func New(o Options) (*Client, error) {
	if _, err := readToken(o.TokenFile); err != nil {
		return nil, err
	}
	c, err := transport.New(transport.Options{BaseURL: o.ServerURL, CAFile: o.CAFile, StreamLimit: o.WatchLimit, Trace: o.Trace})
	if err != nil {
		return nil, err
	}
	return &Client{c, o.TokenFile}, nil
}
func (c *Client) Close() { c.client.Close() }

// WatchLimit is the shared stream limit for this client.
func (c *Client) WatchLimit() int {
	if c == nil {
		return 0
	}
	return c.client.StreamLimit()
}
func readToken(file string) (string, error) {
	value, err := transport.ReadPrivateFile(file)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(value))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("invalid Kubernetes token")
	}
	return token, nil
}
func (k *Client) Request(ctx context.Context, method, path string, input Object) (Object, int, error) {
	// Require schema errors to fail writes instead of pruning unknown fields.
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
		u, err := url.Parse(path)
		if err != nil {
			return nil, 0, errors.New("invalid Kubernetes write path")
		}
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return nil, 0, errors.New("invalid Kubernetes write query")
		}
		query.Set("fieldValidation", "Strict")
		u.RawQuery = query.Encode()
		path = u.String()
	}
	token, err := readToken(k.tokenFile)
	if err != nil {
		return nil, 0, err
	}
	var body []byte
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return nil, 0, err
		}
	}
	headers := http.Header{"Authorization": {"Bearer " + token}, "Content-Type": {"application/json"}, "Accept": {"application/json"}}
	if method == http.MethodPatch {
		headers.Set("Content-Type", "application/merge-patch+json")
	}
	response, err := k.client.Do(ctx, method, path, headers, body)
	if err != nil {
		return nil, 0, err
	}
	if response.StatusCode == 404 && (method == http.MethodGet || method == http.MethodDelete) {
		return nil, 404, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, response.StatusCode, &APIError{Method: method, StatusCode: response.StatusCode, RetryAfter: retryAfter(response.Header.Get("Retry-After"))}
	}
	result, err := decodeObject(response.Body)
	if err != nil {
		return nil, response.StatusCode, errors.New("invalid Kubernetes object")
	}
	return result, response.StatusCode, nil
}
func Nested(o Object, keys ...string) any {
	var value any = map[string]any(o)
	for _, key := range keys {
		m, ok := value.(map[string]any)
		if !ok {
			if typed, yes := value.(Object); yes {
				m = typed
			} else {
				return nil
			}
		}
		value = m[key]
	}
	return value
}

// NestedMap reads either a decoded map or a generated Object at the path.
// Missing values and other types return nil. The returned map is a view, as
// with Nested; callers must not change it during observation or validation.
func NestedMap(o Object, keys ...string) map[string]any {
	value, _ := observationMap(Nested(o, keys...))
	return value
}

func String(o Object, keys ...string) string { v, _ := Nested(o, keys...).(string); return v }

// Owner supplies immutable identity labels selected by the application. The
// client requires every label on desired and existing resources. It never
// adopts resources with missing or different labels.
type Owner map[string]string

func (o Owner) valid() bool {
	if len(o) == 0 || len(o) > 8 {
		return false
	}
	for key, value := range o {
		if key == "" || len(key) > 253 || value == "" || len(value) > 63 {
			return false
		}
	}
	return true
}
func (o Owner) Matches(object Object) bool {
	if !o.valid() {
		return false
	}
	for key, value := range o {
		if String(object, "metadata", "labels", key) != value {
			return false
		}
	}
	return true
}

// JSON numbers retain their exact text. Integer fields must not pass through
// float64, which loses precision for valid Kubernetes int64 values.
func decodeObject(body []byte) (Object, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var result Object
	if err := decoder.Decode(&result); err != nil || result == nil {
		return nil, errors.New("invalid Kubernetes object")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("invalid Kubernetes object")
	}
	return result, nil
}
func snapshot(value Object) (Object, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, errors.New("invalid Kubernetes desired object")
	}
	if len(body) > transport.MaxRequestBytes {
		return nil, errors.New("Kubernetes desired object exceeds its limit")
	}
	return decodeObject(body)
}

// Contains ignores extra API defaults and status. Invalid desired JSON is never
// considered a match. Array order and length remain significant.
func Contains(actual, desired Object) bool {
	normalized, err := snapshot(desired)
	if err != nil {
		return false
	}
	observed, err := snapshot(actual)
	return err == nil && subset(observed, normalized)
}
func subset(actual, desired any) bool {
	if typed, ok := actual.(Object); ok {
		actual = map[string]any(typed)
	}
	if typed, ok := desired.(Object); ok {
		desired = map[string]any(typed)
	}
	switch d := desired.(type) {
	case map[string]any:
		a, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range d {
			if !subset(a[key], value) {
				return false
			}
		}
		return true
	case []any:
		a, ok := actual.([]any)
		if !ok || len(a) != len(d) {
			return false
		}
		for i := range d {
			if !subset(a[i], d[i]) {
				return false
			}
		}
		return true
	default:
		return actual == desired
	}
}
func identity(object Object) bool {
	return String(object, "metadata", "uid") != "" && String(object, "metadata", "resourceVersion") != ""
}

// PatchOwned applies changes computed from a previous read. It never reads a
// newer version or retries a conflict. The caller must recompute after a new
// observation. System fields and ownership cannot be changed through this API.
func (c *Client) PatchOwned(ctx context.Context, path string, observed, changes Object, owner Owner) (Object, error) {
	old, err := snapshot(observed)
	if err != nil {
		return nil, err
	}
	patch, err := snapshot(changes)
	if err != nil {
		return nil, err
	}
	name := String(old, "metadata", "name")
	if name == "" || strings.ContainsAny(name, "/\\?#% \t\r\n") || name == "." || name == ".." || !strings.HasSuffix(path, "/"+name) || strings.ContainsAny(path, "?#") {
		return nil, errors.New("invalid Kubernetes observed resource path")
	}
	if !owner.Matches(old) || !identity(old) || String(old, "metadata", "deletionTimestamp") != "" {
		return nil, errors.New("Kubernetes observed resource is not owned and active")
	}
	if len(patch) == 0 {
		return nil, errors.New("Kubernetes changes are empty")
	}
	for _, key := range []string{"apiVersion", "kind", "metadata", "status"} {
		if _, present := patch[key]; present {
			return nil, errors.New("Kubernetes changes contain a system field")
		}
	}
	patch["metadata"] = Object{"uid": String(old, "metadata", "uid"), "resourceVersion": String(old, "metadata", "resourceVersion")}
	updated, code, err := c.Request(ctx, http.MethodPatch, path, patch)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		return nil, &APIError{Method: http.MethodPatch, StatusCode: code}
	}
	return updated, nil
}

// Ensure creates an absent object or applies a merge patch to an owned object.
// The observed UID and version guard each patch. The caller retains ownership
// of desired; the client never changes it. Conflicts require a new observation.
func (c *Client) Ensure(ctx context.Context, collection string, desired Object, owner Owner) (Object, error) {
	want, err := snapshot(desired)
	if err != nil {
		return nil, err
	}
	name := String(want, "metadata", "name")
	if name == "" || strings.ContainsAny(name, "/\\?#% \t\r\n") || name == "." || name == ".." || !owner.Matches(want) {
		return nil, errors.New("Kubernetes desired object requires a name and owner labels")
	}
	for _, field := range []string{"uid", "resourceVersion", "deletionTimestamp"} {
		if Nested(want, "metadata", field) != nil {
			return nil, errors.New("Kubernetes desired object contains server-owned metadata")
		}
	}
	path := collection + "/" + name
	old, code, err := c.Request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		created, _, err := c.Request(ctx, http.MethodPost, collection, want)
		return created, err
	}
	if String(old, "metadata", "name") != name || (String(want, "metadata", "namespace") != "" && String(old, "metadata", "namespace") != String(want, "metadata", "namespace")) {
		return nil, errors.New("Kubernetes resource has a different name or namespace")
	}
	if !owner.Matches(old) || !identity(old) || String(old, "metadata", "deletionTimestamp") != "" {
		return nil, errors.New("Kubernetes resource has a different owner, has no identity, or is being deleted")
	}
	if subset(old, want) {
		return old, nil
	}
	metadata := want["metadata"].(map[string]any)
	metadata["resourceVersion"] = String(old, "metadata", "resourceVersion")
	metadata["uid"] = String(old, "metadata", "uid")
	updated, _, err := c.Request(ctx, http.MethodPatch, path, want)
	return updated, err
}

// DeleteOwned returns true only when the resource is absent. A submitted or
// pending deletion returns false. The caller must observe it again. No delete
// follows a missing identity or failed ownership check.
func (c *Client) DeleteOwned(ctx context.Context, path string, owner Owner) (bool, error) {
	if !owner.valid() {
		return false, errors.New("Kubernetes deletion requires owner labels")
	}
	old, code, err := c.Request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return false, err
	}
	if code == 404 {
		return true, nil
	}
	if !owner.Matches(old) || !identity(old) {
		return false, errors.New("Kubernetes resource has a different owner or has no identity")
	}
	if String(old, "metadata", "deletionTimestamp") != "" {
		return false, nil
	}
	_, code, err = c.Request(ctx, http.MethodDelete, path, Object{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": Object{"uid": String(old, "metadata", "uid"), "resourceVersion": String(old, "metadata", "resourceVersion")}, "propagationPolicy": "Foreground"})
	return code == 404, err
}

// APIError contains status metadata, never response data or credentials.
type APIError struct {
	Method     string
	StatusCode int
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Kubernetes %s failed with status %d", e.Method, e.StatusCode)
}
func retryAfter(value string) time.Duration {
	var delay time.Duration
	if seconds, err := strconv.ParseInt(value, 10, 32); err == nil && seconds > 0 {
		if seconds > 3600 {
			seconds = 3600
		}
		delay = time.Duration(seconds) * time.Second
	} else if deadline, err := http.ParseTime(value); err == nil {
		delay = time.Until(deadline)
	}
	if delay < 0 {
		return 0
	}
	if delay > time.Hour {
		return time.Hour
	}
	return delay
}

// FailureSummary exposes only a known method and status. It never includes a
// response body, request URL, resource, credential, or wrapped error message.
func FailureSummary(err error) string {
	if err == nil {
		return ""
	}
	var failure *APIError
	if errors.As(err, &failure) && failure != nil && failure.StatusCode >= 100 && failure.StatusCode <= 599 {
		switch failure.Method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
			return fmt.Sprintf("Kubernetes %s failed with status %d", failure.Method, failure.StatusCode)
		}
	}
	return "Kubernetes operation failed"
}
