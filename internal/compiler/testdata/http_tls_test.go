package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGeneratedHTTPTLS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TLS file input requires Unix")
	}
	t.Setenv("STEGO_HTTP_REQUIRE_TLS", "1")
	t.Setenv("STEGO_HTTP_TLS_CERT", "")
	t.Setenv("STEGO_HTTP_TLS_KEY", "")
	if _, err := stegoHTTPTransport(); err == nil {
		t.Fatal("missing TLS settings accepted")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certificate := filepath.Join(dir, "cert.pem")
	private := filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certificate, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(private, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0440); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEGO_HTTP_TLS_CERT", certificate)
	t.Setenv("STEGO_HTTP_TLS_KEY", private)
	config, err := stegoHTTPTransport()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The server of the test has no deadline: under load, a deadline ends the handshake of the verified client
	// before it completes. Each client below ends with a response or a refused handshake.
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(listener, config)) }()
	defer func() { _ = server.Close(); <-done }()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	t.Run("ST-SUP-RC10-OC28-T01 The emitted HTTP server serves TLS 1.3 with the configured pair", func(t *testing.T) {
		testTLSClients(t, listener.Addr().String(), roots)
	})
	t.Run("ST-SUP-RC10-OC28-T03 The emitted HTTP server accepts only a private key file", func(t *testing.T) {
		testKeyFiles(t, dir, private)
	})
	t.Run("ST-SUP-RC10-OC28-T02 The emitted HTTP server refuses missing TLS settings and an ambiguous switch", func(t *testing.T) {
		t.Setenv("STEGO_HTTP_TLS_CERT", "")
		t.Setenv("STEGO_HTTP_TLS_KEY", "")
		if _, err := stegoHTTPTransport(); err == nil {
			t.Fatal("missing TLS settings accepted")
		}
		t.Setenv("STEGO_HTTP_TLS_CERT", certificate)
		t.Setenv("STEGO_HTTP_TLS_KEY", private)
		t.Setenv("STEGO_HTTP_REQUIRE_TLS", "false")
		if _, err := stegoHTTPTransport(); err == nil {
			t.Fatal("ambiguous switch accepted")
		}
	})
}

// testTLSClients connects to the TLS server at address with a verifying TLS 1.3 client and three clients that must
// fail.
func testTLSClients(t *testing.T, address string, roots *x509.CertPool) {
	for _, test := range []struct {
		name string
		tls  *tls.Config
		want bool
	}{
		{"verified", &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, true},
		// An empty pool and not the roots of the system: the CA is unknown all the same, and the client does not
		// load and parse the roots of the host, which takes seconds on a loaded host.
		{"unknown CA", &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13}, false},
		{"wrong host", &tls.Config{RootCAs: roots, ServerName: "other.invalid", MinVersion: tls.VersionTLS13}, false},
		{"TLS 1.2", &tls.Config{RootCAs: roots, MaxVersion: tls.VersionTLS12}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport := &http.Transport{TLSClientConfig: test.tls}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+address, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := client.Do(req)
			if err == nil {
				res.Body.Close()
			}
			if (err == nil) != test.want {
				t.Fatalf("TLS result: %v", err)
			}
		})
	}
}

// testKeyFiles refuses a key file that the group or others can read or write, takes one through a symbolic link, and
// refuses a relative name, a directory and a missing file.
func testKeyFiles(t *testing.T, dir, private string) {
	for _, mode := range []os.FileMode{0644, 0460, 0540} {
		if err := os.Chmod(private, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := stegoHTTPTransport(); err == nil {
			t.Fatalf("unsafe key mode accepted: %o", mode)
		}
	}
	if err := os.Chmod(private, 0440); err != nil {
		t.Fatal(err)
	}
	projected := filepath.Join(dir, "projected-key")
	if err := os.Symlink(private, projected); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEGO_HTTP_TLS_KEY", projected)
	if _, err := stegoHTTPTransport(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"relative", dir, filepath.Join(dir, "missing")} {
		t.Setenv("STEGO_HTTP_TLS_KEY", name)
		if _, err := stegoHTTPTransport(); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
	t.Setenv("STEGO_HTTP_TLS_KEY", private)
}

// testTLSConfig writes a fresh key pair, points the TLS settings at it, and returns the server configuration of
// stegoHTTPTransport and the roots that verify it.
func testTLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certificate, private := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certificate, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(private, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEGO_HTTP_REQUIRE_TLS", "1")
	t.Setenv("STEGO_HTTP_TLS_CERT", certificate)
	t.Setenv("STEGO_HTTP_TLS_KEY", private)
	config, err := stegoHTTPTransport()
	if err != nil || config == nil {
		t.Fatalf("TLS configuration: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	return config, roots
}

// tlsMode is one way the emitted main serves: plaintext, or the listener wrapped by tls.NewListener with the
// configuration of stegoHTTPTransport (config). The dials have no time bound: the server of the test answers each.
type tlsMode struct {
	name   string
	wrap   func(net.Listener) net.Listener
	dial   func(address string) (net.Conn, error)
	https  bool
	roots  *x509.CertPool
	config *tls.Config
}

func tlsModes(t *testing.T) []tlsMode {
	config, roots := testTLSConfig(t)
	plain := func(address string) (net.Conn, error) { return net.Dial("tcp", address) }
	return []tlsMode{
		{name: "plaintext", wrap: func(l net.Listener) net.Listener { return l }, dial: plain},
		{name: "TLS", wrap: func(l net.Listener) net.Listener { return tls.NewListener(l, config) }, https: true, roots: roots, config: config,
			dial: func(address string) (net.Conn, error) {
				return tls.Dial("tcp", address, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})
			}},
	}
}

// limitOutcome is what a client sees of one request: the status code, or 0 when the server closed the connection
// without a response.
type limitOutcome struct {
	status int
	closed bool
}

func TestGeneratedHTTPTLSLimits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TLS file input requires Unix")
	}
	modes := tlsModes(t)
	t.Run("ST-SUP-RC10-OC29-T01 A TLS connection gets the same request limits as a plaintext one", func(t *testing.T) {
		// The deadlines of the emitted server, which the cases below shorten: a TLS connection gets its handshake
		// deadline from them (net/http takes the shortest of ReadHeaderTimeout, ReadTimeout and WriteTimeout), so a
		// client that never ends its handshake is closed at the read header timeout as a silent plaintext client is
		// (security review sec-39-43, info on PR #43).
		emitted := stegoHTTPServer(http.NotFoundHandler())
		if emitted.ReadHeaderTimeout != 5*time.Second || emitted.ReadTimeout != 30*time.Second || emitted.WriteTimeout != 30*time.Second || emitted.IdleTimeout != 60*time.Second || emitted.MaxHeaderBytes != 32<<10 {
			t.Fatalf("the emitted server has the deadlines %s %s %s %s and %d header bytes, want 5s 30s 30s 1m0s and 32768", emitted.ReadHeaderTimeout, emitted.ReadTimeout, emitted.WriteTimeout, emitted.IdleTimeout, emitted.MaxHeaderBytes)
		}
		want := map[string]limitOutcome{"headers": {status: http.StatusRequestHeaderFieldsTooLarge}, "body": {status: http.StatusRequestEntityTooLarge}, "slow-header": {closed: true}, "slow-body": {status: http.StatusRequestTimeout}, "silent": {closed: true}}
		// The requests run at the same time, each with a server of its own: a run waits for the longest one and not
		// for the sum of their deadlines.
		kinds := []string{"headers", "body", "slow-header", "slow-body", "silent"}
		outcomes := map[string]map[string]limitOutcome{}
		var mu sync.Mutex
		t.Run("requests", func(t *testing.T) {
			for _, mode := range modes {
				for _, kind := range kinds {
					t.Run(mode.name+" "+kind, func(t *testing.T) {
						t.Parallel()
						outcome := limitRequest(t, mode, kind)
						mu.Lock()
						defer mu.Unlock()
						if outcomes[mode.name] == nil {
							outcomes[mode.name] = map[string]limitOutcome{}
						}
						outcomes[mode.name][kind] = outcome
					})
				}
			}
		})
		if t.Failed() {
			return
		}
		for kind, outcome := range want {
			if outcomes["TLS"][kind] != outcomes["plaintext"][kind] {
				t.Fatalf("%s: TLS %+v, plaintext %+v", kind, outcomes["TLS"][kind], outcomes["plaintext"][kind])
			}
			if outcomes["TLS"][kind] != outcome {
				t.Fatalf("%s: got %+v, want %+v", kind, outcomes["TLS"][kind], outcome)
			}
		}
	})
	t.Run("ST-SUP-RC10-OC29-T02 A TLS connection is drained at shutdown as a plaintext one", func(t *testing.T) {
		for _, mode := range modes {
			t.Run(mode.name, func(t *testing.T) { drainRequest(t, mode) })
		}
	})
}

// limitRequest serves the emitted server with shortened deadlines on one mode, sends one request over the limit of
// kind and returns what the client sees. The handler reads the body through http.MaxBytesReader, as a generated
// handler does. The server gets the connection when the client has written its request (requestListener): under
// load, a TLS handshake or a write of the client can take longer than the shortened deadlines, and the server then
// closes the connection of a client that was only slow.
func limitRequest(t *testing.T, mode tlsMode, kind string) limitOutcome {
	t.Helper()
	listener := testListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 16)); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "request body timeout", http.StatusRequestTimeout)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	// Each case shortens only the deadline that decides its outcome: a request over a size limit gets the deadlines of
	// the emitted server, so that a server that is slow under load answers it before a deadline.
	switch kind {
	case "slow-header", "silent":
		server.ReadHeaderTimeout = 300 * time.Millisecond
	case "slow-body":
		server.ReadTimeout = 500 * time.Millisecond
	}
	closed := closedSignal(server)
	written := make(chan struct{})
	served := net.Listener(&requestListener{Listener: listener, config: mode.config, written: written})
	dial := mode.dial
	if kind == "silent" {
		// A client that opens the connection and sends nothing: no TLS handshake on the TLS listener, no request line
		// on the plaintext one. Only the deadline of the server acts here, so the server gets the connection at once.
		served = mode.wrap(listener)
		dial = func(address string) (net.Conn, error) { return net.Dial("tcp", address) }
	}
	result := make(chan error, 1)
	go func() { result <- stegoServeHTTP(ctx, served, server, time.Second) }()
	conn, err := dial(listener.Addr().String())
	if err != nil {
		t.Fatal(mode.name, err)
	}
	defer conn.Close()
	// The client has no deadline: the server must answer or close the connection, and a server that does neither is
	// a run that does not end.
	if kind == "silent" {
		var outcome limitOutcome
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatalf("%s silent: the server sent data to a client that sent nothing", mode.name)
		} else {
			outcome.closed = true
		}
		conn.Close()
		<-closed
		cancel()
		if err := waitResult(t, result); err != nil {
			t.Fatal(mode.name, err)
		}
		return outcome
	}
	request := "GET / HTTP/1.1\r\nHost: test\r\n"
	switch kind {
	case "headers":
		request += "X-Large: " + strings.Repeat("a", 64<<10) + "\r\n\r\n"
	case "body":
		request = "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 64\r\n\r\n" + strings.Repeat("b", 64)
	case "slow-header":
		request += "X-Incomplete: "
	case "slow-body":
		request = "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 100\r\n\r\na"
	}
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(mode.name, kind, err)
	}
	close(written)
	var outcome limitOutcome
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		outcome.status = response.StatusCode
		response.Body.Close()
	} else {
		outcome.closed = true
	}
	conn.Close()
	<-closed
	cancel()
	if err := waitResult(t, result); err != nil {
		t.Fatal(mode.name, err)
	}
	return outcome
}

// closeSignal closes closed when the server closes the listener.
type closeSignal struct {
	net.Listener
	once   sync.Once
	closed chan struct{}
}

func (l *closeSignal) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.closed) })
	return err
}

// drainRequest starts one request on the emitted server, starts the shutdown, checks that a new connection is
// refused, then releases the handler and checks that the request completes and the shutdown returns after it.
func drainRequest(t *testing.T, mode tlsMode) {
	listener := &closeSignal{Listener: testListener(t), closed: make(chan struct{})}
	address := listener.Addr().String()
	entered, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-release:
			w.Write([]byte("complete"))
		case <-r.Context().Done():
			t.Error("shutdown canceled a request before the drain deadline")
		}
	}))
	result := make(chan error, 1)
	go func() { result <- stegoServeHTTP(ctx, mode.wrap(listener), server, untilTestEnd(t)) }()
	scheme := "http://"
	transport := &http.Transport{}
	if mode.https {
		scheme = "https://"
		transport.TLSClientConfig = &tls.Config{RootCAs: mode.roots, MinVersion: tls.VersionTLS13}
	}
	defer transport.CloseIdleConnections()
	type answer struct {
		status int
		body   string
		err    error
	}
	request := make(chan answer, 1)
	go func() {
		response, err := (&http.Client{Transport: transport}).Get(scheme + address)
		if err != nil {
			request <- answer{err: err}
			return
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		request <- answer{status: response.StatusCode, body: string(body), err: err}
	}()
	<-entered
	cancel()
	// The shutdown closes the listener first; then a new connection is refused.
	<-listener.closed
	if conn, err := net.Dial("tcp", address); err == nil {
		conn.Close()
		t.Fatal("a new connection is accepted after the shutdown started")
	}
	select {
	case err := <-result:
		t.Fatalf("shutdown returned before the active request: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	got := <-request
	if got.err != nil || got.status != http.StatusOK || got.body != "complete" {
		t.Fatalf("in-flight request: status %d, body %q, error %v; want 200 complete", got.status, got.body, got.err)
	}
	if err := waitResult(t, result); err != nil {
		t.Fatal(err)
	}
}
