package httpclient

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPartnerAnswerRules proves the answer rules of Options.Partner, which the partner client of https-destination
// takes since the move of its emitted client into the runtime library (01a27760-0b69), and that a client without it
// keeps the rules of the other clients.
func TestPartnerAnswerRules(t *testing.T) {
	t.Run("ST-SUP-RC36-OC04-T02 The partner client gives ErrNotSent for a request that reached no connection or no permit, ErrRedirect for a 3xx answer, and at most MaxPartnerResponseBytes of a body", func(t *testing.T) {
		big := bytes.Repeat([]byte("x"), MaxPartnerResponseBytes+4096)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redirect":
				http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
			case "/big":
				_, _ = w.Write(big)
			default:
				if r.Header.Get("Idempotency-Key") != "k1" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusAccepted)
			}
		}))
		defer server.Close()
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		open := func(t *testing.T, base string, partner bool) *Client {
			t.Helper()
			client, err := New(Options{BaseURL: base, CAFile: ca, IdempotencyKey: KeyAllowed, Partner: partner})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			return client
		}
		partner := open(t, server.URL, true)
		key := http.Header{"Idempotency-Key": {"k1"}}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if response, err := partner.Do(context.Background(), method, "/order", key, nil); err != nil || response.StatusCode != http.StatusAccepted {
				t.Errorf("%s with the key gives %d, %v", method, response.StatusCode, err)
			}
		}
		if _, err := partner.Do(context.Background(), http.MethodGet, "/redirect", nil, nil); !errors.Is(err, ErrRedirect) {
			t.Errorf("a 302 gives %v, want ErrRedirect", err)
		}
		response, err := partner.Do(context.Background(), http.MethodGet, "/big", nil, nil)
		if err != nil || len(response.Body) != MaxPartnerResponseBytes {
			t.Errorf("a long answer gives %d bytes and %v, want %d bytes and no error", len(response.Body), err, MaxPartnerResponseBytes)
		}
		// A closed port: the dial fails, so no byte reached the partner.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closed := "https://" + listener.Addr().String()
		listener.Close()
		if _, err := open(t, closed, true).Do(context.Background(), http.MethodPost, "/order", key, nil); !errors.Is(err, ErrNotSent) {
			t.Errorf("a refused dial gives %v, want ErrNotSent", err)
		}
		full := open(t, server.URL, true)
		for range MaxConcurrentRequests {
			full.permits <- struct{}{}
		}
		if _, err := full.Do(context.Background(), http.MethodPost, "/order", key, nil); !errors.Is(err, ErrNotSent) {
			t.Errorf("a request with no permit gives %v, want ErrNotSent", err)
		}
		// A client without Partner keeps the rules of the other clients.
		plain := open(t, server.URL, false)
		if _, err := plain.Do(context.Background(), http.MethodGet, "/redirect", nil, nil); err == nil || errors.Is(err, ErrRedirect) || !strings.Contains(err.Error(), "redirect is forbidden") {
			t.Errorf("a 302 to a client without Partner gives %v", err)
		}
		if _, err := plain.Do(context.Background(), http.MethodGet, "/big", nil, nil); err != nil {
			t.Errorf("a 68 KiB answer to a client without Partner gives %v", err)
		}
		if _, err := open(t, closed, false).Do(context.Background(), http.MethodPost, "/order", key, nil); !errors.Is(err, ErrTransport) {
			t.Errorf("a refused dial of a client without Partner gives %v, want ErrTransport", err)
		}
	})
}
