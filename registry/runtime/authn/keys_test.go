package authn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

// modulus makes an odd number of exactly the bits, as the public part of an RSA key that the key set reads. The
// key set reads only the public numbers, so no key of 8192 bits or more needs to be generated.
func modulus(t *testing.T, bits int) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits-1)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetBit(n, bits-1, 1)
	n.SetBit(n, 0, 1)
	return n
}

func fakeJWK(t *testing.T, id string, bits, exponent int) map[string]any {
	t.Helper()
	return authntest.RSAJWK(id, &rsa.PublicKey{N: modulus(t, bits), E: exponent})
}

// remoteVerifier gives a verifier of the key server's key set, with a fake clock.
func remoteVerifier(t *testing.T, server *authntest.Server, c *clock) (*Verifier, *KeySet) {
	t.Helper()
	set, err := newKeySet(context.Background(), KeySource{URL: server.URL()},
		keyOptions{now: c.now, roots: rootsOf(server)})
	if err != nil {
		t.Fatalf("newKeySet: %v", err)
	}
	v, err := newVerifier(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Stop)
	return v, set
}

func tokenOf(t *testing.T, key *authntest.Key, kid string) string {
	t.Helper()
	return authntest.Mint(t, authntest.Header(kid), authntest.Claims(testIssuer, testAudience, "user-1", time.Now()), key)
}

func TestKeysBounds(t *testing.T) {
	t.Run("ST-SUP-RP13-LC04-T01 Key size and exponent are bounded", func(t *testing.T) {
		for _, bits := range []int{MinKeyBits, MaxKeyBits} {
			if _, err := ParseKeys(authntest.Document(fakeJWK(t, "k1", bits, 65537))); err != nil {
				t.Errorf("a key of %d bits was refused: %v", bits, err)
			}
		}
		cases := []struct {
			name string
			key  map[string]any
			want error
		}{
			{"1024 bits", fakeJWK(t, "k1", 1024, 65537), errKeySize},
			{"2047 bits", fakeJWK(t, "k1", MinKeyBits-1, 65537), errKeySize},
			{"8200 bits", fakeJWK(t, "k1", 8200, 65537), errKeySize},
			{"exponent 3", fakeJWK(t, "k1", MinKeyBits, 3), errExponent},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				set, err := ParseKeys(authntest.Document(c.key))
				if set != nil || !errors.Is(err, c.want) || !errors.Is(err, ErrKeys) {
					t.Errorf("ParseKeys gave %v, %v, want %q", set, err, c.want)
				}
			})
		}
	})

	t.Run("ST-SUP-RP13-LC07-T01 The key is chosen by exact key ID only", func(t *testing.T) {
		key := authntest.NewKey(t, "Key-1")
		set, err := ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		v, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set})
		if err != nil {
			t.Fatal(err)
		}
		expectAccepted(t, v, tokenOf(t, key, "Key-1"))
		for _, kid := range []string{"key-1", "KEY-1", "Key-1 ", "Key-"} {
			id, err := v.Verify(context.Background(), tokenOf(t, key, kid))
			expectRefused(t, id, err, errUnknownKey)
		}

		// A document of exactly MaxDocumentBytes is read; one byte more is refused.
		sized := func(size int) []byte {
			document := authntest.Document(key.JWK())
			pad := size - len(document) - len(`,"pad":""`)
			return append(document[:len(document)-1], []byte(`,"pad":"`+strings.Repeat("x", pad)+`"}`)...)
		}
		if _, err := ParseKeys(sized(MaxDocumentBytes)); err != nil {
			t.Errorf("a document of %d bytes was refused: %v", MaxDocumentBytes, err)
		}
		keys := func(n int) []map[string]any {
			out := make([]map[string]any, n)
			for i := range out {
				out[i] = fakeJWK(t, fmt.Sprintf("k%d", i), MinKeyBits, 65537)
			}
			return out
		}
		if _, err := ParseKeys(authntest.Document(keys(MaxKeys)...)); err != nil {
			t.Errorf("a document of %d keys was refused: %v", MaxKeys, err)
		}
		cases := []struct {
			name     string
			document []byte
			want     error
		}{
			{"64 KiB plus one byte", sized(MaxDocumentBytes + 1), errDocumentSize},
			{"a repeated key ID", authntest.Document(fakeJWK(t, "k1", MinKeyBits, 65537), fakeJWK(t, "k1", MinKeyBits, 65537)), errDocumentKID},
			{"33 keys", authntest.Document(keys(MaxKeys + 1)...), errKeyCount},
			{"no RSA signing key", authntest.Document(map[string]any{"kid": "e1", "kty": "EC"}), errNoKey},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				set, err := ParseKeys(c.document)
				if set != nil || !errors.Is(err, c.want) {
					t.Errorf("ParseKeys gave %v, %v, want %q", set, err, c.want)
				}
			})
		}
	})
}

func TestKeysSource(t *testing.T) {
	t.Run("ST-SUP-RP13-LC08-T01 The remote source refuses http, redirects, proxies and unverified TLS", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		server := authntest.NewServer(t)
		server.Publish(key)
		if set, err := NewKeySet(context.Background(), KeySource{URL: server.URL(), CAFile: server.CAFile(t)}); err != nil {
			t.Fatalf("the control load failed: %v", err)
		} else {
			set.Stop()
		}
		other := authntest.NewServer(t)
		other.Publish(key)

		refused := func(t *testing.T, source KeySource, want error) {
			t.Helper()
			set, err := NewKeySet(context.Background(), source)
			if set != nil || !errors.Is(err, want) {
				t.Errorf("NewKeySet gave %v, %v, want %q", set, err, want)
			}
		}
		t.Run("http", func(t *testing.T) {
			refused(t, KeySource{URL: strings.Replace(server.URL(), "https://", "http://", 1), CAFile: server.CAFile(t)}, ErrSettings)
		})
		t.Run("redirect", func(t *testing.T) {
			// The redirect points at a URL of the same trusted server that serves a valid document, so only the
			// refusal of the redirect stops the load.
			if set, err := NewKeySet(context.Background(), KeySource{URL: server.OtherURL(), CAFile: server.CAFile(t)}); err != nil {
				t.Fatalf("the redirect target does not load: %v", err)
			} else {
				set.Stop()
			}
			server.Redirect(server.OtherURL())
			defer server.Publish(key)
			before := server.Requests()
			refused(t, KeySource{URL: server.URL(), CAFile: server.CAFile(t)}, ErrKeys)
			if n := server.Requests() - before; n != 1 {
				t.Errorf("the load made %d requests, want 1 and no redirect", n)
			}
		})
		t.Run("untrusted certificate", func(t *testing.T) {
			refused(t, KeySource{URL: other.URL(), CAFile: server.CAFile(t)}, ErrKeys)
			refused(t, KeySource{URL: other.URL()}, ErrKeys)
		})
		t.Run("proxy", func(t *testing.T) {
			// net/http reads the proxy settings of the process once, so the check runs in a child process that
			// starts with HTTPS_PROXY set to a listener of this process.
			proxy, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			var connections atomic.Int64
			go func() {
				for {
					conn, err := proxy.Accept()
					if err != nil {
						return
					}
					connections.Add(1)
					_ = conn.Close()
				}
			}()
			child := exec.Command(os.Args[0], "-test.run=^TestKeysProxyChild$", "-test.count=1", "-test.v")
			address := "http://" + proxy.Addr().String()
			child.Env = append(os.Environ(), proxyChild+"=1", "HTTPS_PROXY="+address, "https_proxy="+address,
				"NO_PROXY=", "no_proxy=")
			output, err := child.CombinedOutput()
			if err != nil || !strings.Contains(string(output), "--- PASS: TestKeysProxyChild/ST-SUP-RP13-LC08-T01") {
				t.Errorf("the child process failed: %v\n%s", err, output)
			}
			if n := connections.Load(); n != 0 {
				t.Errorf("the proxy got %d connections, want none", n)
			}
		})
	})

	t.Run("ST-SUP-RP13-LC09-T01 A known key ID makes no request, an unknown one refreshes once", func(t *testing.T) {
		server := authntest.NewServer(t)
		k1, k2, k3 := authntest.NewKey(t, "k1"), authntest.NewKey(t, "k2"), authntest.NewKey(t, "k3")
		server.Publish(k1)
		c := newClock()
		v, _ := remoteVerifier(t, server, c)
		requests := server.Requests()
		// Past the cooldown of the first load, so only the cache keeps the ten tokens from a request.
		c.add(Cooldown)
		for range 10 {
			expectAccepted(t, v, tokenOf(t, k1, "k1"))
		}
		if n := server.Requests() - requests; n != 0 {
			t.Errorf("ten tokens of a cached key ID made %d requests, want none", n)
		}
		server.Publish(k1, k2)
		expectAccepted(t, v, tokenOf(t, k2, "k2"))
		if n := server.Requests() - requests; n != 1 {
			t.Errorf("the first unknown key ID made %d requests, want 1", n)
		}
		server.Publish(k1, k2, k3)
		c.add(Cooldown - time.Second)
		id, err := v.Verify(context.Background(), tokenOf(t, k3, "k3"))
		expectRefused(t, id, err, errUnknownKey)
		if n := server.Requests() - requests; n != 1 {
			t.Errorf("an unknown key ID in the cooldown made a request: %d requests, want 1", n)
		}
		// After the cooldown the key set refreshes again; a key ID that is still unknown is denied.
		c.add(time.Second)
		id, err = v.Verify(context.Background(), tokenOf(t, k1, "k4"))
		expectRefused(t, id, err, errUnknownKey)
		if n := server.Requests() - requests; n != 2 {
			t.Errorf("an unknown key ID after the cooldown made %d requests in all, want 2", n)
		}
		expectAccepted(t, v, tokenOf(t, k3, "k3"))
	})

	t.Run("ST-SUP-RP13-LC10-T01 An outage denies after 15 minutes, a removed key at once", func(t *testing.T) {
		server := authntest.NewServer(t)
		k1, k2 := authntest.NewKey(t, "k1"), authntest.NewKey(t, "k2")
		server.Publish(k1)
		c := newClock()
		v, set := remoteVerifier(t, server, c)
		token := tokenOf(t, k1, "k1")
		server.Fail(http.StatusServiceUnavailable)
		c.add(14 * time.Minute)
		requests := server.Requests()
		expectAccepted(t, v, token)
		// The stale cache answers at once; the refresh it starts runs beside the request.
		waitFor(t, func() bool { return server.Requests() > requests && set.idle() }, "the refresh of a cache older than MaxAge")
		c.add(2 * time.Minute)
		id, err := v.Verify(context.Background(), token)
		expectRefused(t, id, err, errOutage)
		c.add(10 * time.Second)
		id, err = v.Verify(context.Background(), token)
		expectRefused(t, id, err, errOutage)
		// The server is back with a document that no longer holds k1.
		server.Publish(k2)
		c.add(Cooldown)
		id, err = v.Verify(context.Background(), token)
		expectRefused(t, id, err, errUnknownKey)
		expectAccepted(t, v, tokenOf(t, k2, "k2"))

		// In a fresh cache, a load for an unknown key ID that drops k1 stops k1 at once.
		server.Publish(k1)
		c2 := newClock()
		v2, _ := remoteVerifier(t, server, c2)
		expectAccepted(t, v2, token)
		server.Publish(k2)
		c2.add(Cooldown)
		expectAccepted(t, v2, tokenOf(t, k2, "k2"))
		id, err = v2.Verify(context.Background(), token)
		expectRefused(t, id, err, errUnknownKey)
	})

	t.Run("ST-SUP-RP13-LC11-T01 Stop and the zero value fail closed", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		token := tokenOf(t, key, "k1")
		var zero Verifier
		id, err := zero.Verify(context.Background(), token)
		expectRefused(t, id, err, errNotReady)
		var none *Verifier
		id, err = none.Verify(context.Background(), token)
		expectRefused(t, id, err, errNotReady)
		none.Stop()
		zero.Stop()
		var zeroSet KeySet
		zeroSet.Stop()
		zeroSet.Stop()
		withZeroSet, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: &KeySet{}})
		if err != nil {
			t.Fatal(err)
		}
		id, err = withZeroSet.Verify(context.Background(), token)
		expectRefused(t, id, err, errNotReady)

		server := authntest.NewServer(t)
		server.Publish(key)
		c := newClock()
		v, _ := remoteVerifier(t, server, c)
		expectAccepted(t, v, token)
		v.Stop()
		v.Stop()
		id, err = v.Verify(context.Background(), token)
		expectRefused(t, id, err, errStopped)

		// Stop while a load waits on a server that does not answer.
		c2 := newClock()
		v2, _ := remoteVerifier(t, server, c2)
		for len(server.Arrived()) > 0 {
			<-server.Arrived()
		}
		server.Hang()
		c2.add(Cooldown)
		done := make(chan error, 1)
		go func() {
			_, err := v2.Verify(context.Background(), tokenOf(t, key, "k2"))
			done <- err
		}()
		select {
		case <-server.Arrived():
		case <-time.After(3 * time.Second):
			t.Fatal("the key load did not reach the server")
		}
		v2.Stop()
		select {
		case err := <-done:
			if !errors.Is(err, errStopped) {
				t.Errorf("the request that started the load gave %v, want %q", err, errStopped)
			}
		case <-time.After(time.Second):
			t.Fatal("Stop did not end the request that started the load")
		}
		deadline := time.Now().Add(time.Second)
		for server.Abandoned() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if server.Abandoned() != 1 {
			t.Errorf("the server saw %d abandoned loads, want the one that Stop cancelled", server.Abandoned())
		}
	})
}

const proxyChild = "STEGO_AUTHN_PROXY_CHILD"

// TestKeysProxyChild is the child process of the proxy case of ST-SUP-RP13-LC08-T01: it runs only when that case
// starts it with HTTPS_PROXY set.
func TestKeysProxyChild(t *testing.T) {
	t.Run("ST-SUP-RP13-LC08-T01 The key load sends no request through the proxy", proxyChildCase)
}

func proxyChildCase(t *testing.T) {
	if os.Getenv(proxyChild) == "" {
		t.Skip("runs only as the child process of ST-SUP-RP13-LC08-T01")
	}
	key := authntest.NewKey(t, "k1")
	server := authntest.NewServer(t)
	server.Publish(key)
	// The key server's name resolves nowhere: the dialer refuses it, so only a proxy could reach the server.
	_, port, _ := net.SplitHostPort(server.Addr())
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, authntest.Host+":") {
			return nil, errors.New("no such host")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	set, err := newKeySet(context.Background(), KeySource{URL: "https://" + authntest.Host + ":" + port + "/keys"},
		keyOptions{now: time.Now, dial: dial, roots: rootsOf(server)})
	if set != nil || !errors.Is(err, ErrKeys) {
		t.Errorf("newKeySet gave %v, %v, want a failed load", set, err)
	}
}

// rootsOf stands in for the system roots with the roots of the key server, through the key set's test seam.
func rootsOf(server *authntest.Server) func() (*x509.CertPool, error) {
	return func() (*x509.CertPool, error) { return server.Roots(), nil }
}

// waitFor waits up to 3 s for the condition.
func waitFor(t *testing.T, done func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// idle reports whether no load of the key set runs.
func (s *KeySet) idle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flight == nil
}

func TestKeysMembers(t *testing.T) {
	t.Run("ST-SUP-RP13-LC07-T02 Key document members are read by their exact names", func(t *testing.T) {
		k0, k1 := authntest.NewKey(t, "k0"), authntest.NewKey(t, "k1")
		cased := k1.JWK()
		cased["Kid"], cased["KTY"], cased["N"] = cased["kid"], cased["kty"], cased["n"]
		delete(cased, "kid")
		delete(cased, "kty")
		delete(cased, "n")
		server := authntest.NewServer(t)
		server.SetDocument(authntest.Document(k0.JWK(), cased))
		c := newClock()
		v, _ := remoteVerifier(t, server, c)
		expectAccepted(t, v, tokenOf(t, k0, "k0"))
		id, err := v.Verify(context.Background(), tokenOf(t, k1, "k1"))
		expectRefused(t, id, err, errUnknownKey)

		exact := authntest.NewServer(t)
		exact.Publish(k0, k1)
		v2, _ := remoteVerifier(t, exact, newClock())
		expectAccepted(t, v2, tokenOf(t, k1, "k1"))

		// A miscased top member is no key list at all.
		if _, err := ParseKeys([]byte(`{"Keys":` + string(authntest.Document(k1.JWK()))[len(`{"keys":`):])); !errors.Is(err, errDocumentJSON) {
			t.Errorf("a document with Keys in place of keys gave %v", err)
		}
	})
}

func TestKeysRoots(t *testing.T) {
	t.Run("ST-SUP-RP13-LC08-T02 A CA file adds to the system roots", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		private, public, neither := authntest.NewServer(t), authntest.NewServer(t), authntest.NewServer(t)
		for _, s := range []*authntest.Server{private, public, neither} {
			s.Publish(key)
		}
		// The test's own root set stands in for the system roots: it trusts the public server only.
		options := keyOptions{now: time.Now, roots: rootsOf(public)}
		caFile := private.CAFile(t)
		for name, server := range map[string]*authntest.Server{"the CA file's server": private, "a server of the system roots": public} {
			set, err := newKeySet(context.Background(), KeySource{URL: server.URL(), CAFile: caFile}, options)
			if err != nil {
				t.Errorf("the load from %s failed: %v", name, err)
				continue
			}
			set.Stop()
		}
		if set, err := newKeySet(context.Background(), KeySource{URL: neither.URL(), CAFile: caFile}, options); set != nil || !errors.Is(err, ErrKeys) {
			t.Errorf("a server signed by neither gave %v, %v", set, err)
		}
		bad := filepath.Join(t.TempDir(), "not-a-ca.pem")
		if err := os.WriteFile(bad, []byte("no certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newKeySet(context.Background(), KeySource{URL: private.URL(), CAFile: bad}, options); !errors.Is(err, ErrSettings) || strings.Contains(err.Error(), bad) {
			t.Errorf("a CA file with no certificate gave %v", err)
		}
	})
}

func TestKeysStale(t *testing.T) {
	t.Run("ST-SUP-RP13-LC09-T02 A known key ID with a stale cache does not wait for the refresh", func(t *testing.T) {
		server := authntest.NewServer(t)
		k1, k2 := authntest.NewKey(t, "k1"), authntest.NewKey(t, "k2")
		server.Publish(k1)
		c := newClock()
		// read receives one value each time the key set reads its clock, so the test knows when a lookup holds the
		// lock and has read the state of the cache.
		read := make(chan struct{}, 64)
		now := func() time.Time {
			at := c.now()
			select {
			case read <- struct{}{}:
			default:
			}
			return at
		}
		set, err := newKeySet(context.Background(), KeySource{URL: server.URL()}, keyOptions{now: now, roots: rootsOf(server)})
		if err != nil {
			t.Fatalf("newKeySet: %v", err)
		}
		v, err := newVerifier(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(v.Stop)
		server.Publish(k1, k2)
		// The server holds the refresh until the test releases it: no answer comes on a time limit.
		release := server.Hold()
		t.Cleanup(release)
		// Half the refresh age of a document with no Cache-Control: from there a known key ID is answered at once
		// while one load runs (ST-SUP-RP13-LC23).
		c.add(MaxAge / 2)
		requests := server.Requests()
		// The first load reached the server already; only the arrival of the refresh may end the context below.
		for len(server.Arrived()) > 0 {
			<-server.Arrived()
		}

		// The request of the known key ID ends when the refresh reaches the server. A lookup that waits for the
		// refresh gets the end of its context and refuses the token, so the test fails and does not hang.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-server.Arrived():
				cancel()
			case <-ctx.Done():
			}
		}()
		if _, err := v.Verify(ctx, tokenOf(t, k1, "k1")); err != nil {
			t.Fatalf("the known key ID was refused while the refresh was held: %v", err)
		}
		if set.idle() {
			t.Fatal("the known key ID of a stale cache started no refresh")
		}
		// The unknown key ID waits for that same refresh: the test releases the refresh only after the lookup of
		// k2 has read the cache, so a lookup that does not wait finds no k2.
		for len(read) > 0 {
			<-read
		}
		result := make(chan error, 1)
		go func() {
			_, err := v.Verify(context.Background(), tokenOf(t, k2, "k2"))
			result <- err
		}()
		<-read
		release()
		if err := <-result; err != nil {
			t.Errorf("the unknown key ID did not get the key of the refresh: %v", err)
		}
		// The lookup of k2 returns after the load ended, so the key set is idle.
		if !set.idle() {
			t.Error("the refresh still runs after the unknown key ID got its answer")
		}
		if n := server.Requests() - requests; n != 1 {
			t.Errorf("the two tokens made %d requests, want the one refresh", n)
		}
	})
}

func TestKeysRefreshAge(t *testing.T) {
	t.Run("ST-SUP-RP13-LC23-T01 The refresh age follows Cache-Control within its bounds, and a removed key stops at it", func(t *testing.T) {
		for _, c := range []struct {
			values []string
			want   time.Duration
		}{
			{nil, MaxAge},
			{[]string{"no-cache"}, MinAge},
			{[]string{"public, no-store"}, MinAge},
			{[]string{"max-age=0"}, MinAge},
			{[]string{"max-age=10"}, MinAge},
			{[]string{"public, max-age=180"}, 3 * time.Minute},
			{[]string{"Max-Age=\"120\""}, 2 * time.Minute},
			{[]string{"max-age=86400"}, MaxAge},
			{[]string{"max-age=abc"}, MaxAge},
			{[]string{"max-age=-5"}, MaxAge},
			{[]string{"max-age=120", "max-age=240"}, 2 * time.Minute},
		} {
			if got := RefreshAge(c.values); got != c.want {
				t.Errorf("RefreshAge(%q) = %s, want %s", c.values, got, c.want)
			}
		}

		server := authntest.NewServer(t)
		k1, k2 := authntest.NewKey(t, "k1"), authntest.NewKey(t, "k2")
		server.Publish(k1, k2)
		server.CacheControl("max-age=120")
		c := newClock()
		v, set := remoteVerifier(t, server, c)
		requests := server.Requests()
		c.add(59 * time.Second)
		expectAccepted(t, v, tokenOf(t, k1, "k1"))
		if n := server.Requests() - requests; n != 0 {
			t.Fatalf("a known key ID before half the refresh age made %d requests, want none", n)
		}
		// From half the refresh age the cache answers at once, and one load runs beside the request.
		c.add(2 * time.Second)
		expectAccepted(t, v, tokenOf(t, k1, "k1"))
		settle(set)
		if n := server.Requests() - requests; n != 1 {
			t.Fatalf("a known key ID at half the refresh age made %d requests, want the one load", n)
		}
		// The issuer removes k1. At the refresh age of that load, a token of k1 waits for a load and is denied.
		server.Publish(k2)
		c.add(119 * time.Second)
		expectAccepted(t, v, tokenOf(t, k1, "k1"))
		settle(set)
		// That soft load already read the document without k1: k1 stops before the refresh age ends.
		id, err := v.Verify(context.Background(), tokenOf(t, k1, "k1"))
		expectRefused(t, id, err, errUnknownKey)

		// With no Cache-Control and a load that fails at the refresh age, the cached key answers within the outage
		// window; when the load succeeds, the key that the document no longer holds is denied.
		server.CacheControl("")
		server.Publish(k1, k2)
		c2 := newClock()
		v2, set2 := remoteVerifier(t, server, c2)
		server.Fail(http.StatusServiceUnavailable)
		c2.add(MaxAge)
		expectAccepted(t, v2, tokenOf(t, k1, "k1"))
		if !set2.idle() {
			t.Fatal("a known key ID at the refresh age did not wait for the load")
		}
		server.Publish(k2)
		c2.add(Cooldown)
		id, err = v2.Verify(context.Background(), tokenOf(t, k1, "k1"))
		expectRefused(t, id, err, errUnknownKey)
		expectAccepted(t, v2, tokenOf(t, k2, "k2"))
	})
}

// settle waits for the load of the key set that runs, if one runs.
func settle(s *KeySet) {
	s.mu.Lock()
	flight := s.flight
	s.mu.Unlock()
	if flight != nil {
		<-flight
	}
}

func TestKeysPEM(t *testing.T) {
	t.Run("ST-SUP-RP13-LC19-T01 A PEM key file verifies tokens whatever their key ID", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		folder := t.TempDir()
		good := filepath.Join(folder, "key-s3cr3t.pem")
		if err := os.WriteFile(good, key.PublicPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		set, err := NewKeySet(context.Background(), KeySource{PEMFile: good})
		if err != nil {
			t.Fatalf("NewKeySet: %v", err)
		}
		v, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set})
		if err != nil {
			t.Fatal(err)
		}
		claims := authntest.Claims(testIssuer, testAudience, "user-1", time.Now())
		noKID := map[string]any{"alg": "RS256", "typ": "JWT"}
		expectAccepted(t, v, authntest.Mint(t, noKID, claims, key))
		// With no declared key ID, the one key verifies a token whatever its kid, as Keycloak and most issuers
		// always send one (security review sec-86 N5).
		for _, kid := range []string{"k1", "rotated-2026"} {
			expectAccepted(t, v, authntest.Mint(t, authntest.Header(kid), claims, key))
		}
		// The signature is still checked against the one key.
		other := authntest.NewKey(t, "k1")
		id, err := v.Verify(context.Background(), authntest.Mint(t, authntest.Header("k1"), claims, other))
		expectRefused(t, id, err, errSignature)
		// A key document needs a kid: a token with none is refused there.
		doc, err := ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		docVerifier, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: doc})
		if err != nil {
			t.Fatal(err)
		}
		id, err = docVerifier.Verify(context.Background(), authntest.Mint(t, noKID, claims, key))
		expectRefused(t, id, err, errKeyID)

		small := filepath.Join(folder, "small-s3cr3t.pem")
		der := x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: modulus(t, 1024), E: 65537})
		if err := os.WriteFile(small, pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, file := range map[string]string{"a 1024-bit key": small, "a missing file": filepath.Join(folder, "missing-s3cr3t.pem")} {
			set, err := NewKeySet(context.Background(), KeySource{PEMFile: file})
			if set != nil || !errors.Is(err, ErrKeys) {
				t.Errorf("%s gave %v, %v, want a refused start", name, set, err)
				continue
			}
			if strings.Contains(err.Error(), folder) || strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("the error of %s holds the file path: %q", name, err)
			}
		}
	})
	t.Run("ST-SUP-RP13-LC19-T02 A declared key ID of a PEM key file must be the kid of the token", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		other := authntest.NewKey(t, "kid-s3cr3t")
		folder := t.TempDir()
		good := filepath.Join(folder, "key.pem")
		if err := os.WriteFile(good, key.PublicPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		set, err := NewKeySet(context.Background(), KeySource{PEMFile: good, KeyID: "kid-s3cr3t"})
		if err != nil {
			t.Fatalf("NewKeySet: %v", err)
		}
		v, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set})
		if err != nil {
			t.Fatal(err)
		}
		claims := authntest.Claims(testIssuer, testAudience, "user-1", time.Now())
		expectAccepted(t, v, authntest.Mint(t, authntest.Header("kid-s3cr3t"), claims, key))
		noKID := map[string]any{"alg": "RS256", "typ": "JWT"}
		none := authntest.Header("kid-s3cr3t")
		none["alg"] = "none"
		wrongIssuer := authntest.Claims("https://other.authn.test/realms/r1", testAudience, "user-1", time.Now())
		wrongAudience := authntest.Claims(testIssuer, "other-audience", "user-1", time.Now())
		for _, c := range []struct {
			name, token string
			want        error
		}{
			{"another kid", authntest.Mint(t, authntest.Header("kid-s3cr3t-2"), claims, key), errDeclaredKeyID},
			{"a kid in another case", authntest.Mint(t, authntest.Header("KID-S3CR3T"), claims, key), errDeclaredKeyID},
			{"no kid", authntest.Mint(t, noKID, claims, key), errDeclaredKeyID},
			// The cause is named only for a token that the one key signed: a token of another key gets the refusal
			// of its signature, whatever its kid, so no caller can find the declared key ID by trial.
			{"another kid and another key", authntest.Mint(t, authntest.Header("guess"), claims, other), errSignature},
			{"the kid and another key", authntest.Mint(t, authntest.Header("kid-s3cr3t"), claims, other), errSignature},
			// alg none and the issuer and audience checks are unchanged by the key ID.
			{"alg none", rs256Under(t, none, claims, key), errAlgorithm},
			{"another issuer", authntest.Mint(t, authntest.Header("kid-s3cr3t"), wrongIssuer, key), errIssuer},
			{"another audience", authntest.Mint(t, authntest.Header("kid-s3cr3t"), wrongAudience, key), errAudience},
		} {
			id, err := v.Verify(context.Background(), c.token)
			expectRefused(t, id, err, c.want)
			if err != nil && strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("%s: the error holds the key ID: %q", c.name, err)
			}
		}
		// The key ID is only for a PEM file, and is bounded text.
		for name, source := range map[string]KeySource{
			"a key document file":               {File: good, KeyID: "k1"},
			"a key ID of 256 bytes":             {PEMFile: good, KeyID: strings.Repeat("k", 256)},
			"a key ID with a control character": {PEMFile: good, KeyID: "k\n1"},
			"a key ID that ends with a space":   {PEMFile: good, KeyID: "k1 "},
		} {
			if set, err := NewKeySet(context.Background(), source); set != nil || !errors.Is(err, ErrSettings) {
				t.Errorf("%s gave %v, %v, want refused settings", name, set, err)
			}
		}
		if _, err := NewKeySet(context.Background(), KeySource{PEMFile: good, KeyID: strings.Repeat("k", 255)}); err != nil {
			t.Errorf("a key ID of 255 bytes was refused: %v", err)
		}
	})
}
