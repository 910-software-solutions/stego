package httpclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const MaxRequestBytes = 1 << 20
const MaxResponseBytes = 4 << 20
const RequestTimeout = 5 * time.Second
const MaxConcurrentRequests = 16
const DefaultStreamLimit = 16
const MaxStreamLimit = 128
const StreamTimeout = 5 * time.Minute
const MaxStreamBytes = 64 << 20

// Options configures New.
//
// StreamLimit is the maximum number of concurrent streams. Zero selects 16.
// Streams have a separate limit so they cannot use ordinary request slots.
// PeerCertificateSHA256 optionally requires one exact leaf certificate after
// normal chain, hostname, purpose, and expiry checks. New copies its value.
// RefuseLinks makes New refuse a CA file that is a leaf symbolic link: a command
// line program that reads a path its user gives sets it. A service keeps it
// false, because a Kubernetes projected Secret mount is a symbolic link into
// "..data". IdempotencyKey says which requests may send the Idempotency-Key
// header. Trace, when it is not nil, observes each request; the telemetry
// runtime's TraceClientHTTP (registry/runtime/tracing) is one. Partner adds the
// answer rules of a partner destination of the https-destination component
// (ST-SUP-RC36-OC03 to OC05): ErrNotSent for a request that got no connection
// or no permit, ErrRedirect for each 3xx answer, and a body read of at most
// MaxPartnerResponseBytes with no error for a longer one.
type Options struct {
	BaseURL, CAFile       string
	Timeout               time.Duration
	StreamLimit           int
	PeerCertificateSHA256 *[32]byte
	RefuseLinks           bool
	IdempotencyKey        KeyPolicy
	Trace                 Tracer
	Partner               bool
}

// KeyPolicy says which requests of a client may send the Idempotency-Key header.
type KeyPolicy int

const (
	// KeyRefused refuses the header on each request. A client that sends a
	// request again cannot keep the promise of the key, so it is the default.
	KeyRefused KeyPolicy = iota
	// KeyAllowed lets each request send the header: the client of an API proxy,
	// which sends the key that the browser gives and sends no request again.
	KeyAllowed
	// KeyWritesOnly lets only a POST and a PATCH send the header, as the service
	// ignores it on the other methods: the clients of a CLI and of a Go SDK.
	KeyWritesOnly
)

// Tracer observes one request: it gives the context of the request, a function
// that adds the trace headers to the request headers, and a function that ends
// the observation with the response status (0 for none) and the outcome class
// ("" for success).
type Tracer func(ctx context.Context, method string) (context.Context, func(http.Header) http.Header, func(status int, class string))

// ErrTransport is the error of a request whose exchange failed in transport: no answer, or an answer that stopped
// before its end. The service can have done the request.
var ErrTransport = errors.New("HTTP service request failed")

// ErrDeadline is the error of a request whose time limit ended before its answer was read whole. The service can
// have done the request.
var ErrDeadline = errors.New("HTTP service request expired")

// ErrUntrusted is the error of a request whose TLS handshake refused the certificate of the service: a chain that the
// CA does not sign, another host name, an expired certificate, or a leaf that differs from PeerCertificateSHA256.
// It is also the error of a handshake or certificate alert from the service on a new connection, such as for a client
// certificate that the service requires and this client does not give: the service refused the TLS session before
// it read a request on it. In these cases the service did not do the request, and a retry gets the same error, so it
// is not a transport failure (security review of PR 449, INFO-3, and of PR 456, I1). Each other alert, and each alert
// on a reused connection, which can come after the service read the request, is ErrTransport (security review of
// PR 458, L1).
var ErrUntrusted = errors.New("HTTP service certificate is not trusted")
var errPeerDiffers = errors.New("HTTP peer certificate differs")

// ErrNotSent is the error of a request of a partner client (Options.Partner) that reached no connection to the
// partner: a dial, a TLS handshake that did not end or the request permits failed, so no byte of the request was
// written (ST-SUP-RC36-OC04).
var ErrNotSent = errors.New("HTTP partner request not sent")

// ErrRedirect is the error of an answer with a 3xx status to a partner client, which does not follow it
// (ST-SUP-RC36-OC03).
var ErrRedirect = errors.New("HTTP partner redirect is forbidden")

// MaxPartnerResponseBytes is the most of a partner's answer body that a partner client reads; it discards the rest
// (ST-SUP-RC36-OC05).
const MaxPartnerResponseBytes = 64 << 10

// Client sends bounded requests to one configured HTTPS origin and path prefix.
// It does not follow redirects or use proxy settings from the environment.
type Client struct {
	base          *url.URL
	timeout       time.Duration
	http          *http.Client
	transport     *http.Transport
	permits       chan struct{}
	streamPermits chan struct{}
	closed        atomic.Bool
	lifetime      context.Context
	stop          context.CancelFunc
	key           KeyPolicy
	trace         Tracer
	partner       bool
}

// New gives a client of the HTTPS origin and path prefix of options.BaseURL. It
// trusts the system CA certificates, or only those of options.CAFile.
func New(options Options) (*Client, error) {
	streamLimit := options.StreamLimit
	if streamLimit == 0 {
		streamLimit = DefaultStreamLimit
	}
	if streamLimit < 1 || streamLimit > MaxStreamLimit {
		return nil, errors.New("HTTP stream limit must be one through 128")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = RequestTimeout
	}
	if timeout < time.Second || timeout > 30*time.Second {
		return nil, errors.New("HTTP request timeout must be one through thirty seconds")
	}
	if options.IdempotencyKey < KeyRefused || options.IdempotencyKey > KeyWritesOnly {
		return nil, errors.New("HTTP idempotency key policy is unknown")
	}
	base, err := url.Parse(options.BaseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || !safePath(base.EscapedPath()) {
		return nil, errors.New("HTTP client requires a canonical HTTPS base URL")
	}
	var roots *x509.CertPool
	if options.CAFile == "" {
		roots, err = x509.SystemCertPool()
		if err != nil {
			return nil, errors.New("cannot load system CA certificates")
		}
	} else {
		ca, err := readFile(options.CAFile, 65536, false, options.RefuseLinks)
		if err != nil {
			return nil, err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, errors.New("HTTP client requires valid CA certificates")
		}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	if options.PeerCertificateSHA256 != nil {
		expected := *options.PeerCertificateSHA256
		if expected == ([32]byte{}) {
			return nil, errors.New("HTTP peer certificate digest is empty")
		}
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != expected {
				return errPeerDiffers
			}
			return nil
		}
	}
	transport := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: RequestTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: RequestTimeout, ResponseHeaderTimeout: timeout,
		MaxResponseHeaderBytes: 32 << 10, MaxConnsPerHost: MaxConcurrentRequests + streamLimit,
		MaxIdleConns: MaxConcurrentRequests + streamLimit, MaxIdleConnsPerHost: MaxConcurrentRequests + streamLimit,
		IdleConnTimeout: 30 * time.Second, DisableCompression: true,
	}
	lifetime, stop := context.WithCancel(context.Background())
	return &Client{key: options.IdempotencyKey, trace: options.Trace, partner: options.Partner, timeout: timeout, lifetime: lifetime, stop: stop, base: base, transport: transport, permits: make(chan struct{}, MaxConcurrentRequests), streamPermits: make(chan struct{}, streamLimit), http: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// StreamLimit returns the configured limit. A nil client has no capacity.
func (c *Client) StreamLimit() int {
	if c == nil {
		return 0
	}
	return cap(c.streamPermits)
}
func safePath(encoded string) bool {
	for _, segment := range strings.Split(encoded, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\\x00\r\n") {
			return false
		}
	}
	return true
}

// untrusted tells whether err is a refusal of the certificate of the service in the TLS handshake, or, on a
// connection that is not reused, a handshake or certificate alert from the service.
func untrusted(err error, reused bool) bool {
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.Is(err, errPeerDiffers) || errors.As(err, &verification) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid) || (!reused && sessionRefused(err))
}

// sessionAlerts are the texts of the TLS alerts with which a service refuses a TLS session in its handshake: crypto/tls
// gives a remote alert as a net.OpError with the Op "remote error" and an error of an unexported type, whose text is
// one of these.
var sessionAlerts = map[string]bool{"tls: certificate required": true, "tls: bad certificate": true, "tls: unsupported certificate": true,
	"tls: revoked certificate": true, "tls: expired certificate": true, "tls: unknown certificate": true, "tls: unknown certificate authority": true,
	"tls: access denied": true, "tls: handshake failure": true, "tls: protocol version not supported": true, "tls: insufficient security level": true}

// sessionRefused tells whether err is a TLS alert from the service that refuses the TLS session.
func sessionRefused(err error) bool {
	var alert *net.OpError
	return errors.As(err, &alert) && alert.Op == "remote error" && alert.Err != nil && sessionAlerts[alert.Err.Error()]
}
func (c *Client) Close() {
	if c != nil {
		c.closed.Store(true)
		if c.stop != nil {
			c.stop()
		}
		c.transport.CloseIdleConnections()
	}
}

// Response contains a complete, bounded response. The transport closes the body.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// Do accepts a path relative to the configured base URL and an in-memory body.
func (c *Client) Do(ctx context.Context, method, relative string, headers http.Header, body []byte) (Response, error) {
	return c.exchange(ctx, method, relative, headers, body, nil)
}

// Stream reads newline-delimited frames with the same origin and TLS controls
// as Do. The callback must honor its context. Frames are delivered in order.
// A failure can follow delivered frames; the protocol must retain its cursor.
func (c *Client) Stream(ctx context.Context, relative string, headers http.Header, consume func(context.Context, []byte) error) (Response, error) {
	if consume == nil {
		return Response{}, errors.New("HTTP stream callback is required")
	}
	return c.exchange(ctx, http.MethodGet, relative, headers, nil, consume)
}
func (c *Client) exchange(ctx context.Context, method, relative string, headers http.Header, body []byte, consume func(context.Context, []byte) error) (Response, error) {
	failure := Response{}
	if c == nil || c.closed.Load() || ctx == nil {
		return failure, errors.New("HTTP client is unavailable")
	}
	cancel := func() {}
	defer func() { cancel() }()

	trace := c.trace
	if trace == nil {
		trace = untraced
	}
	ctx, inject, finish := trace(ctx, method)
	status := 0
	kind := "aborted"
	defer func() {
		// A normal return sets kind. A panic or Goexit keeps the abort class. A class that the answer of the service
		// decides (a success, a refused response such as a body above MaxResponseBytes, a redirect) stands when the
		// time limit ends after the answer was read; only another failure takes the class of the ended context.
		if kind != "aborted" && kind != "" && kind != "response" && kind != "redirect" {
			if ctx.Err() == context.DeadlineExceeded {
				kind = "deadline"
			} else if ctx.Err() == context.Canceled {
				kind = "canceled"
			}
		}
		finish(status, kind)
	}()
	fail := func(class string, err error) (Response, error) { kind = class; return failure, err }

	u, err := url.Parse(relative)
	if err != nil || !strings.HasPrefix(relative, "/") || strings.HasPrefix(relative, "//") || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || !safePath(u.EscapedPath()) {
		return fail("invalid_request", errors.New("HTTP request requires a canonical relative path"))
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead:
	default:
		return fail("invalid_request", errors.New("unsupported HTTP method"))
	}
	if len(body) > MaxRequestBytes {
		return fail("invalid_request", errors.New("HTTP request body exceeds limit"))
	}
	headerBytes := 0
	for name, values := range headers {
		headerBytes += len(name)
		if strings.EqualFold(name, "idempotency-key") && (c.key == KeyRefused || c.key == KeyWritesOnly && method != http.MethodPost && method != http.MethodPatch) {
			return fail("invalid_request", errors.New("unsupported HTTP request header"))
		}
		switch strings.ToLower(name) {
		case "host", "connection", "transfer-encoding", "content-length", "trailer", "upgrade", "proxy-authorization", "x-idempotency-key":
			return fail("invalid_request", errors.New("unsupported HTTP request header"))
		}
		for _, value := range values {
			headerBytes += len(value)
			if headerBytes > 32768 || len(value) > 16384 {
				return fail("invalid_request", errors.New("HTTP request header exceeds limit"))
			}
		}
	}
	permits := c.permits
	if consume != nil {
		permits = c.streamPermits
	}
	select {
	case permits <- struct{}{}:
		defer func() { <-permits }()
	default:
		if c.partner {
			return fail("capacity", ErrNotSent)
		}
		return fail("capacity", errors.New("HTTP client capacity exceeded"))
	}
	timeout := c.timeout
	if timeout == 0 {
		timeout = RequestTimeout
	}
	if consume != nil {
		timeout = StreamTimeout
	}
	ctx, cancel = context.WithTimeout(ctx, timeout)
	stopClose := context.AfterFunc(c.lifetime, cancel)
	defer stopClose()
	address := strings.TrimRight(c.base.String(), "/") + relative
	// reused records whether the request went on a connection of the pool, on which an alert can come after the request.
	var reused atomic.Bool
	// connected records whether the request got a connection: only then can a byte of it reach a partner.
	var connected atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused); connected.Store(true) }})
	request, err := http.NewRequestWithContext(traced, method, address, bytes.NewReader(body))
	if err != nil {
		return fail("invalid_request", errors.New("invalid HTTP request"))
	}
	request.Header = headers.Clone()
	request.GetBody = nil
	request.Header = inject(request.Header)
	client := *c.http
	client.Timeout = timeout
	response, err := client.Do(request)
	if err != nil {
		if untrusted(err, reused.Load()) {
			return fail("transport", ErrUntrusted)
		}
		if c.partner && !connected.Load() {
			return fail("transport", ErrNotSent)
		}
		return fail("transport", ErrTransport)
	}
	status = response.StatusCode
	defer response.Body.Close()
	// A partner's answer: a 3xx status is refused, and at most MaxPartnerResponseBytes of the body are read; the rest
	// is discarded with the connection (ST-SUP-RC36-OC05). A stream keeps the rules below.
	if c.partner && consume == nil {
		if response.StatusCode >= 300 && response.StatusCode < 400 {
			return fail("redirect", ErrRedirect)
		}
		partnerData, err := io.ReadAll(io.LimitReader(response.Body, MaxPartnerResponseBytes))
		if err != nil {
			if ctx.Err() == nil {
				return fail("response", ErrTransport)
			}
		}
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return fail("deadline", ErrDeadline)
			}
			return fail("canceled", errors.New("HTTP service request canceled"))
		}
		kind = ""
		return Response{StatusCode: response.StatusCode, Header: response.Header.Clone(), Body: partnerData}, nil
	}
	if response.StatusCode == http.StatusNotModified && method != http.MethodGet && method != http.MethodHead {
		return fail("response", errors.New("unexpected HTTP cache response"))
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 && response.StatusCode != http.StatusNotModified {
		return fail("redirect", errors.New("HTTP service redirect is forbidden"))
	}
	if consume != nil && response.StatusCode == http.StatusOK {
		limited := &io.LimitedReader{R: response.Body, N: MaxStreamBytes + 1}
		scanner := bufio.NewScanner(limited)
		scanner.Buffer(make([]byte, 4096), MaxResponseBytes+2)
		for scanner.Scan() {
			frame := scanner.Bytes()
			if len(frame) > MaxResponseBytes || limited.N == 0 {
				return fail("stream", errors.New("HTTP stream exceeds its limit"))
			}
			if err := ctx.Err(); err != nil {
				return fail("canceled", err)
			}
			if len(bytes.TrimSpace(frame)) == 0 {
				continue
			}
			if err := consume(ctx, frame); err != nil {
				return fail("callback", err)
			}
		}
		if limited.N == 0 {
			return fail("stream", errors.New("HTTP stream exceeds its limit"))
		}
		if scanner.Err() != nil {
			return fail("stream", errors.New("invalid HTTP stream frame"))
		}
		if err := ctx.Err(); err != nil {
			return fail("canceled", err)
		}
		kind = ""
		return Response{StatusCode: response.StatusCode, Header: response.Header.Clone()}, nil
	}
	// A declared length above the limit refuses the body before any read, so a slow body cannot turn it into a
	// deadline.
	if response.ContentLength > MaxResponseBytes {
		return fail("response", errors.New("invalid HTTP response body"))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		if ctx.Err() == nil {
			return fail("response", ErrTransport)
		}
	} else if len(data) > MaxResponseBytes {
		return fail("response", errors.New("invalid HTTP response body"))
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fail("deadline", ErrDeadline)
		}
		return fail("canceled", errors.New("HTTP service request canceled"))
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return fail("deadline", ErrDeadline)
	}
	kind = ""
	return Response{StatusCode: response.StatusCode, Header: response.Header.Clone(), Body: data}, nil
}

// ReadPrivateFile reads a bounded regular file with no execute, group-write, or other access.
// It follows a leaf symbolic link, because a Kubernetes projected Secret mount is a
// symbolic link into "..data".
func ReadPrivateFile(name string) ([]byte, error) { return readFile(name, 16384, true, false) }

// ReadPrivateFileNoLinks reads a file as ReadPrivateFile does, and also refuses a
// leaf symbolic link. A command line program that reads a path its user gives
// calls it.
func ReadPrivateFileNoLinks(name string) ([]byte, error) { return readFile(name, 16384, true, true) }

func readFile(name string, limit int64, private, refuseLinks bool) ([]byte, error) {
	// O_NOFOLLOW refuses a leaf symbolic link. The Stat check below refuses a
	// FIFO and a device.
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if refuseLinks {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(name, flags, 0)
	if err != nil {
		return nil, errors.New("cannot read HTTP client credential file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit || (private && info.Mode().Perm()&0137 != 0) {
		return nil, errors.New("invalid HTTP client credential file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("invalid HTTP client credential file")
	}
	return data, nil
}

// untraced is the Tracer of a client with no Trace: it observes nothing.
func untraced(ctx context.Context, _ string) (context.Context, func(http.Header) http.Header, func(int, string)) {
	return ctx, func(h http.Header) http.Header { return h }, func(int, string) {}
}
