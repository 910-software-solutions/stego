package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tracing"
)

func TestSSOStartupTelemetry(t *testing.T) {
	ssoFixture(t)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "OTEL_") || name == "STEGO_OTEL_TOKEN_FILE" {
			t.Setenv(name, "")
		}
	}
	output, err := os.CreateTemp(t.TempDir(), "signals-")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	previous := os.Stdout
	os.Stdout = output
	defer func() { os.Stdout = previous }()
	runtime, err := tracing.NewRuntime("sso-test")
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	ctx := context.Background()
	t.Run("Startup refuses a missing runtime or context, and a repeat Stop is safe", func(t *testing.T) {
		if h, err := NewJWTHandlerWithTelemetry(nil, ctx); err == nil {
			h.Stop()
			t.Fatal("startup accepted a missing runtime")
		}
		if h, err := NewJWTHandlerWithTelemetry(runtime, nil); err == nil {
			h.Stop()
			t.Fatal("startup accepted a missing context")
		}
		h, err := NewJWTHandlerWithTelemetry(runtime, ctx)
		if err != nil {
			t.Fatal(err)
		}
		h.Stop()
		h.Stop()
	})
	// The handler must not close the process-owned runtime.
	_, finish := tracing.TraceAuthKeyRefresh(runtime.Context(ctx), "https")
	finish("success")
	file := os.Getenv("JWK_CERT_FILE")
	document, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("Startup refuses an invalid key document, a canceled context and an expired deadline", func(t *testing.T) {
		if err := os.WriteFile(file, []byte("private-provider-response"), 0600); err != nil {
			t.Fatal(err)
		}
		if h, err := NewJWTHandlerWithTelemetry(runtime, ctx); err == nil {
			h.Stop()
			t.Fatal("startup accepted an invalid key document")
		}
		if err := os.WriteFile(file, document, 0600); err != nil {
			t.Fatal(err)
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if h, err := NewJWTHandlerWithTelemetry(runtime, canceled); err == nil {
			h.Stop()
			t.Fatal("startup ignored cancellation")
		}
		expired, done := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer done()
		if h, err := NewJWTHandlerWithTelemetry(runtime, expired); err == nil {
			h.Stop()
			t.Fatal("startup ignored its deadline")
		}
	})
	runtime.Close()
	if _, err := output.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(output)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC21-OC14-T01 SSO startup telemetry from the emitted handler holds no private data", func(t *testing.T) {
		for _, private := range []string{"private-provider-response", file, "issuer.example/realm"} {
			if bytes.Contains(data, []byte(private)) {
				t.Fatal("startup telemetry contains private data")
			}
		}
	})
	t.Run("ST-SUP-RC21-OC13-T01 The emitted SSO handler leaves the process telemetry runtime open", func(t *testing.T) {
		decoder := json.NewDecoder(bytes.NewReader(data))
		for i, outcome := range []string{"success", "success", "failure", "canceled", "deadline"} {
			var record map[string]any
			if err := decoder.Decode(&record); err != nil {
				t.Fatal("startup telemetry is missing", err)
			}
			source := "file"
			if i == 1 {
				source = "https"
			}
			if record["event.name"] != "auth.keys.refresh.completed" || lineAttr(record, "stego.outcome") != outcome || lineAttr(record, "stego.operation") != source {
				t.Fatal("wrong startup telemetry", record)
			}
		}
		var extra map[string]any
		if err := decoder.Decode(&extra); err != io.EOF {
			t.Fatal("unexpected startup telemetry", err)
		}
	})
}

// lineAttr gives the attribute key of a local line, in the one form of the lines of the runtime: the fields are
// under attributes with the prefix stego. (walkthrough 25, L-1).
func lineAttr(record map[string]any, key string) any {
	attrs, _ := record["attributes"].(map[string]any)
	return attrs[key]
}
