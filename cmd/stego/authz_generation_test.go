package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// bypassDeclarations are the two declarations of ST-SUP-RC29-OC12-T02: documentDeclaration with a bypass key in a
// slot binding, and with a bypass key in the authorization setting. Each case names the key that the refusal must
// name.
var bypassDeclarations = []struct{ name, key, declaration string }{
	{"slot binding", "skip_authorization", documentDeclaration +
		"slots:\n  - {slot: before_update, collection: documents, gate: [lock-fill], skip_authorization: true}\n"},
	{"authorization setting", "bypass", strings.Replace(documentDeclaration,
		"authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}",
		"authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user, bypass: true}", 1)},
}

func TestAuthorizationBypassKey(t *testing.T) {
	t.Run("ST-SUP-RC29-OC12-T02 A declaration that names a bypass flag is refused", func(t *testing.T) {
		for _, c := range bypassDeclarations {
			t.Run(c.name, func(t *testing.T) {
				if !strings.Contains(c.declaration, c.key+": true") {
					t.Fatalf("the declaration of the case holds no %s key:\n%s", c.key, c.declaration)
				}
				generatingProject(t, c.declaration)
				writeProjectFile(t, "authz/schema.zed", documentSchema)
				printed, err := capture(t, runApply)
				if err == nil {
					t.Fatalf("stego apply generated the service with the bypass key %s:\n%s", c.key, printed)
				}
				// The refusal names the key itself (a quoted field path that ends with it), not only the line of the
				// declaration that holds it.
				if !strings.Contains(err.Error(), c.key+`"`) {
					t.Fatalf("the refusal does not name the bypass key %s: %v\n%s", c.key, err, printed)
				}
				t.Logf("refused: %v", err)
				// The refusal comes before generation: no generated file is written.
				if _, statErr := os.Stat("out"); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("stego apply wrote out/ for a declaration that it refused: %v", statErr)
				}
			})
		}
	})
}

// recordingProvider is a TCP listener in place of SpiceDB that counts each connection made to it, so a test can see
// that nothing dials the provider.
type recordingProvider struct {
	listener net.Listener
	calls    atomic.Int64
}

func newRecordingProvider(t *testing.T) *recordingProvider {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &recordingProvider{listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			p.calls.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return p
}

func TestGenerationWritesNoSchema(t *testing.T) {
	t.Run("ST-SUP-RC29-OC13-T02 Generation writes no schema to the provider", func(t *testing.T) {
		provider := newRecordingProvider(t)
		// The settings of the SpiceDB connection of the runtime name the recording provider, as they would name a
		// local SpiceDB, so a dial at generation reaches it.
		key := filepath.Join(t.TempDir(), "spicedb.key")
		if err := os.WriteFile(key, []byte("preshared-key-of-the-test"), 0o600); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{
			"STEGO_SPICEDB_ENDPOINT": provider.listener.Addr().String(), "STEGO_SPICEDB_KEY_FILE": key,
			"STEGO_SPICEDB_INSECURE_LOOPBACK": "1",
		} {
			t.Setenv(name, value)
		}
		out := documentService(t)
		if n := provider.calls.Load(); n != 0 {
			t.Fatalf("stego apply made %d connections to the provider at %s", n, provider.listener.Addr())
		}
		// The generated code holds the schema write, for the migration job alone, so the test checks a generation
		// that could write the schema.
		wiring, err := os.ReadFile(filepath.Join(out, "internal", "authz", "authz.go"))
		if err != nil || !strings.Contains(string(wiring), "func WriteSchema(") {
			t.Fatalf("the emitted wiring internal/authz/authz.go holds no WriteSchema for the migration job: %v", err)
		}
		// The recorder counts a dial, so the check can fail.
		conn, err := net.Dial("tcp", provider.listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		deadline := time.Now().Add(5 * time.Second)
		for provider.calls.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if provider.calls.Load() != 1 {
			t.Fatalf("the recording provider did not count a dial: %d", provider.calls.Load())
		}
	})
}
