package client

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRequestCause runs in a module that holds the client of RenderProxy.
func TestRequestCause(t *testing.T) {
	t.Run("ST-SUP-RP14-LC26-T17 The client of the browser backend keeps the cause of a failed request, and its text stays fixed", func(t *testing.T) {
		good := tlsOptions(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cut":
				panic(http.ErrAbortHandler)
			case "/short":
				w.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(w, "private-")
			case "/slow":
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}
		})
		silent, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		closed := httptest.NewTLSServer(http.NotFoundHandler())
		closed.Close()
		plain := httptest.NewServer(http.NotFoundHandler())
		defer plain.Close()
		is := func(target error) func(error) bool { return func(err error) bool { return errors.Is(err, target) } }
		// The error that net/http gives around one of this client asks it alone for a time limit.
		limit := func(err error) bool { return (&url.Error{Err: err}).Timeout() }
		for _, c := range []struct {
			name, base, ca, path string
			class                error
			cause                func(error) bool
			limit                bool
		}{
			{"a refused connection", closed.URL, good.CAFile, "/", ErrNotSent, is(syscall.ECONNREFUSED), false},
			{"a service that answers no handshake", "https://" + silent.Addr().String(), good.CAFile, "/", ErrNotSent, limit, true},
			{"a service with no HTTPS", strings.Replace(plain.URL, "http:", "https:", 1), good.CAFile, "/", ErrNotSent, func(err error) bool {
				return !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNREFUSED)
			}, false},
			// No CA file: the authorities of the system did not sign the certificate.
			{"a certificate of another authority", good.BaseURL, "", "/", ErrUntrusted, func(err error) bool {
				var authority x509.UnknownAuthorityError
				return errors.As(err, &authority)
			}, false},
			{"an answer that never comes", good.BaseURL, good.CAFile, "/cut", ErrTransport, is(io.EOF), false},
			{"an answer that stops", good.BaseURL, good.CAFile, "/short", ErrTransport, is(io.ErrUnexpectedEOF), false},
			{"an answer that does not end", good.BaseURL, good.CAFile, "/slow", ErrDeadline, is(context.DeadlineExceeded), true},
		} {
			client, err := New(Options{BaseURL: c.base, CAFile: c.ca, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Do(context.Background(), http.MethodGet, c.path, nil, nil)
			client.Close()
			if !errors.Is(err, c.class) || err.Error() != c.class.Error() {
				t.Errorf("%s gives %v, want the class and the text of %v", c.name, err, c.class)
				continue
			}
			if !c.cause(err) || limit(err) != c.limit {
				t.Errorf("%s lost its cause, or tells another time limit: %#v", c.name, err)
			}
		}
	})
}
