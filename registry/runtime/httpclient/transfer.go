package httpclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// MaxTransferTime is the longest time limit of one Transfer: a file of 5 GiB at 64 KiB in a second takes less.
const MaxTransferTime = 24 * time.Hour

// Transfer is one request whose request body or answer body is larger than those of Do, such as an object of an object
// store. It has the origin, TLS, header, redirect and permit rules of Do, takes a permit of the streams, and has a
// time limit of its own for the whole exchange, which the caller derives from the size.
type Transfer struct {
	Method, Path string
	Header       http.Header
	// Body is the request body of exactly Size bytes, or nil for none. A body with fewer bytes ends the exchange with
	// ErrTransport, and one with more sends none of the rest.
	Body io.Reader
	Size int64
	// Limit is the time limit of the exchange, from its start until the answer body is closed.
	Limit time.Duration
}

// Incoming is the answer of a Transfer. The caller reads Body as it needs it and must close it, which gives the
// permit back. A read of Body fails with ErrTransport when the answer stops before its end, with ErrDeadline when the
// time limit ends, and with ErrTransport when the client closes.
type Incoming struct {
	StatusCode int
	Header     http.Header
	// Length is the length that the answer states, or -1.
	Length int64
	Body   io.ReadCloser
}

// Transfer sends one request and gives its answer as soon as its headers are there. It sends nothing a second time.
func (c *Client) Transfer(ctx context.Context, t Transfer) (*Incoming, error) {
	if c == nil || c.closed.Load() || ctx == nil {
		return nil, errors.New("HTTP client is unavailable")
	}
	trace := c.trace
	if trace == nil {
		trace = untraced
	}
	ctx, inject, finish := trace(ctx, t.Method)
	refused := func(class string, status int, err error) (*Incoming, error) { finish(status, class); return nil, err }
	if t.Limit <= 0 || t.Limit > MaxTransferTime || t.Size < 0 || (t.Body == nil) != (t.Size == 0) {
		return refused("invalid_request", 0, errors.New("invalid HTTP transfer"))
	}
	if err := c.checkRequest(t.Method, t.Path, t.Header); err != nil {
		return refused("invalid_request", 0, err)
	}
	select {
	case c.streamPermits <- struct{}{}:
	default:
		return refused("capacity", 0, errors.New("HTTP client capacity exceeded"))
	}
	ctx, cancel := context.WithTimeout(ctx, t.Limit)
	stopClose := context.AfterFunc(c.lifetime, cancel)
	release := func() { stopClose(); cancel(); <-c.streamPermits }

	var reused atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }})
	var body io.Reader
	if t.Body != nil {
		// The transport must not close or type-switch the reader of the caller.
		body = struct{ io.Reader }{io.LimitReader(t.Body, t.Size)}
	}
	request, err := http.NewRequestWithContext(traced, t.Method, strings.TrimRight(c.base.String(), "/")+t.Path, body)
	if err != nil {
		release()
		return refused("invalid_request", 0, errors.New("invalid HTTP request"))
	}
	request.ContentLength = t.Size
	request.Header = inject(t.Header.Clone())
	if request.Header == nil {
		request.Header = http.Header{}
	}
	client := *c.http
	// The context holds the time limit; that of the client would also cut a long body.
	client.Timeout = 0
	response, err := client.Do(request)
	if err != nil {
		class, given := transferFault(ctx, err, reused.Load())
		release()
		return refused(class, 0, given)
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 && response.StatusCode != http.StatusNotModified {
		response.Body.Close()
		release()
		return refused("redirect", response.StatusCode, ErrRedirect)
	}
	return &Incoming{StatusCode: response.StatusCode, Header: response.Header.Clone(), Length: response.ContentLength,
		Body: &transferBody{ctx: ctx, body: response.Body, release: release, finish: finish, status: response.StatusCode}}, nil
}

// checkRequest checks the method, the path below the base URL and the headers of a request with the rules of Do.
func (c *Client) checkRequest(method, relative string, headers http.Header) error {
	u, err := url.Parse(relative)
	if err != nil || !strings.HasPrefix(relative, "/") || strings.HasPrefix(relative, "//") || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || !safePath(u.EscapedPath()) {
		return errors.New("HTTP request requires a canonical relative path")
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead:
	default:
		return errors.New("unsupported HTTP method")
	}
	headerBytes := 0
	for name, values := range headers {
		headerBytes += len(name)
		if strings.EqualFold(name, "idempotency-key") && (c.key == KeyRefused || c.key == KeyWritesOnly && method != http.MethodPost && method != http.MethodPatch) {
			return errors.New("unsupported HTTP request header")
		}
		switch strings.ToLower(name) {
		case "host", "connection", "transfer-encoding", "content-length", "trailer", "upgrade", "proxy-authorization", "x-idempotency-key":
			return errors.New("unsupported HTTP request header")
		}
		for _, value := range values {
			headerBytes += len(value)
			if headerBytes > 32768 || len(value) > 16384 {
				return errors.New("HTTP request header exceeds limit")
			}
		}
	}
	return nil
}

// transferFault gives the class and the error of a failed exchange or read of a Transfer.
func transferFault(ctx context.Context, err error, reused bool) (string, error) {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "deadline", ErrDeadline
	case ctx.Err() != nil:
		return "canceled", errors.Join(ErrTransport, ctx.Err())
	case untrusted(err, reused):
		return "transport", ErrUntrusted
	}
	return "transport", ErrTransport
}

// transferBody is the answer body of a Transfer: its close ends the exchange, gives the permit back and ends the
// observation of the request.
type transferBody struct {
	ctx     context.Context
	body    io.ReadCloser
	release func()
	finish  func(int, string)
	status  int
	class   string
	closed  atomic.Bool
}

func (b *transferBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if err != nil && err != io.EOF {
		b.class, err = transferFault(b.ctx, err, true)
	}
	return n, err
}

func (b *transferBody) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	err := b.body.Close()
	b.release()
	b.finish(b.status, b.class)
	return err
}
