package httpsdestination_test

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/httpsdestination"
	"github.com/910-software-solutions/stego/internal/generator/outbox"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

// The tests of the partner destinations, which run in the outbox package of the generated service.
//
//go:embed testdata/destination_test.go
var destinationTests string

// The service of the RC36 test records: a rest-crud service orders with the entity Order, the outbox, and the
// https-destination component with three destinations. partner-orders is the destination of the records
// (origin https://partner.test, path /v1/orders, POST, idempotent, the partner accepts an Idempotency-Key, status
// path /v1/orders/status, timeout 2s, credential partner-token), with a settle time of 1s so a lookup comes soon;
// partner-plain is the same destination not idempotent, and partner-quiet has no status path.
const (
	moduleName       = "example.com/orders"
	outboxNamespace  = "internal/outbox"
	partnerNamespace = "internal/partners"
)

func partnerOrders() map[string]any {
	return map[string]any{"name": "partner-orders", "origin": "https://partner.test", "path": "/v1/orders", "method": "POST",
		"must_land": true, "idempotent": true, "accepts_idempotency_key": true, "status_path": "/v1/orders/status", "settle": "1s",
		"timeout": "2s", "credential": "partner-token"}
}

func config(changes ...func(map[string]any)) map[string]any {
	orders := partnerOrders()
	for _, change := range changes {
		change(orders)
	}
	plainDestination := partnerOrders()
	plainDestination["name"], plainDestination["idempotent"], plainDestination["must_land"] = "partner-plain", false, false
	quiet := partnerOrders()
	quiet["name"], quiet["must_land"] = "partner-quiet", false
	delete(quiet, "status_path")
	delete(quiet, "settle")
	return map[string]any{"destinations": []any{orders, plainDestination, quiet}}
}

func declaration(namespace string, cfg map[string]any) gen.Context {
	return gen.Context{
		ModuleName:      moduleName,
		ServiceName:     "orders",
		OutputNamespace: namespace,
		ComponentConfig: cfg,
		PeerNamespaces: map[string]string{"outbox": outboxNamespace, httpsdestination.Component: partnerNamespace,
			"postgres-adapter": "internal/storage", "tenancy": "internal/tenancy"},
		PeerConfigs: map[string]map[string]any{httpsdestination.Component: cfg},
		Entities: []types.Entity{{Name: "Order", Fields: []types.Field{
			{Name: "sku", Type: types.FieldTypeString}, {Name: "qty", Type: types.FieldTypeInt32}}}},
		Collections: []types.Collection{{Name: "orders", Entity: "Order", Operations: []types.Operation{types.OpCreate, types.OpRead}}},
	}
}

// refused fails the test unless generation with the changed destination is refused with a fault that names
// partner-orders and every one of names, and writes no file.
func refused(t *testing.T, change func(map[string]any), names ...string) {
	t.Helper()
	files, _, err := new(httpsdestination.Generator).Generate(declaration(partnerNamespace, config(change)))
	if err == nil || len(files) != 0 {
		t.Fatalf("generation was not refused: %d files, %v", len(files), err)
	}
	for _, name := range append([]string{"partner-orders"}, names...) {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("the refusal %q does not name %s", err, name)
		}
	}
	if err := new(httpsdestination.Generator).ValidateContext(declaration(partnerNamespace, config(change))); err == nil {
		t.Fatal("checking did not refuse the destination")
	}
}

// service is a generated service module in a temporary folder, which builds against the runtime module of this
// repository.
type service struct {
	t   *testing.T
	dir string
}

func generateService(t *testing.T) *service {
	t.Helper()
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	s := &service{t: t, dir: t.TempDir()}
	s.write("go.mod", "module "+moduleName+"\n\ngo 1.26.11\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.0.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => "+runtimeDir+"\n")
	sum, err := os.ReadFile(filepath.Join(runtimeDir, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	s.write("go.sum", string(sum))
	for _, c := range []struct {
		namespace string
		generator gen.Generator
	}{{outboxNamespace, new(outbox.Generator)}, {partnerNamespace, new(httpsdestination.Generator)}} {
		files, _, err := c.generator.Generate(declaration(c.namespace, config()))
		if err != nil {
			t.Fatalf("%s: %v", c.namespace, err)
		}
		for _, f := range files {
			s.write(f.Path, string(f.Bytes()))
		}
	}
	s.write(filepath.Join(outboxNamespace, "destination_test.go"), destinationTests)
	return s
}

func (s *service) write(name, content string) {
	s.t.Helper()
	full := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// goTool runs the pinned Go SDK, STEGO_TEST_PINNED_GO, else the SDK of the test, in the module.
func (s *service) goTool(args ...string) ([]byte, error) {
	name := os.Getenv("STEGO_TEST_PINNED_GO")
	if name == "" {
		name = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = s.dir
	cmd.Env = localtest.GoEnv(append([]string{"GOFLAGS=-mod=mod"}, localtest.PostgresEnv(s.t)...)...)
	return cmd.CombinedOutput()
}

// run runs the test of the generated module whose subtest name starts with id, and fails when it fails, or when that
// subtest did not pass: a missing result is not a pass, and a skip is not a pass.
func (s *service) run(t *testing.T, id string) {
	t.Helper()
	pattern := "^TestPartnerDestinations$/^" + id + "(_|$)"
	out, err := s.goTool("test", "-count=1", "-timeout=240s", "-v", "-run", pattern, "./"+outboxNamespace)
	if err != nil {
		t.Fatalf("go test -run %s: %v\n%s", pattern, err, out)
	}
	if !regexp.MustCompile(`(?m)^    --- PASS: TestPartnerDestinations/` + regexp.QuoteMeta(id) + `_`).Match(out) {
		t.Fatalf("the generated test %s did not pass\n%s", id, out)
	}
}

// TestPartnerDestinations builds the generated service module against the runtime module and runs the tests of
// the generated module against the PostgreSQL server that STEGO_TEST_POSTGRES_DSN names, a superuser URL. Each
// subtest first checks what generation refuses, then runs the generated test of its record.
func TestPartnerDestinations(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a generated module")
	}
	s := generateService(t)
	if out, err := s.goTool("vet", "./..."); err != nil {
		t.Fatalf("go vet of the generated module: %v\n%s", err, out)
	}
	t.Run("ST-SUP-RC36-OC01-T01 A destination is registered with the delivery that it declares, and an idempotent one needs a partner that accepts the key", func(t *testing.T) {
		refused(t, func(d map[string]any) { d["accepts_idempotency_key"] = false }, "Idempotency-Key")
		refused(t, func(d map[string]any) { delete(d, "idempotent") }, "idempotent")
		s.run(t, "ST-SUP-RC36-OC01-T01")
	})
	t.Run("ST-SUP-RC36-OC02-T01 Only an answer that echoes the key reconciles an unknown outcome", func(t *testing.T) {
		refused(t, func(d map[string]any) { d["settle"] = "0s" }, "settle")
		refused(t, func(d map[string]any) { delete(d, "settle") }, "settle")
		s.run(t, "ST-SUP-RC36-OC02-T01")
	})
	t.Run("ST-SUP-RC36-OC03-T01 A plain HTTP origin is refused, and an unverified partner gets no request", func(t *testing.T) {
		for _, origin := range []string{"http://partner.test", "https://partner.test/v1", "https://user@partner.test", "https://partner.test?x=1", "https://partner.test#f"} {
			refused(t, func(d map[string]any) { d["origin"] = origin }, origin)
		}
		// An IP address in any form that a parser or a resolver reads is refused: a partner is a named host.
		for _, origin := range []string{"https://169.254.169.254", "https://127.0.0.1:9443", "https://[::1]", "https://[fe80::1%25eth0]:8443",
			"https://[::ffff:127.0.0.1]", "https://2130706433", "https://0177.0.0.1", "https://0x7f.1", "https://0x7f000001", "https://10.1.", "https://127.1"} {
			refused(t, func(d map[string]any) { d["origin"] = origin }, origin)
		}
		for _, origin := range []string{"https://api2.partner.test", "https://1api.partner.test:8443", "https://partner.test."} {
			if _, _, err := new(httpsdestination.Generator).Generate(declaration(partnerNamespace, config(func(d map[string]any) { d["origin"] = origin }))); err != nil {
				t.Fatalf("the named origin %s was refused: %v", origin, err)
			}
		}
		s.run(t, "ST-SUP-RC36-OC03-T01")
	})
	t.Run("ST-SUP-RC36-OC04-T01 A slow partner ends the attempt at the timeout as an unknown outcome", func(t *testing.T) {
		for _, timeout := range []string{"0s", "31s", "500ms"} {
			refused(t, func(d map[string]any) { d["timeout"] = timeout }, "timeout", timeout)
		}
		s.run(t, "ST-SUP-RC36-OC04-T01")
	})
	t.Run("ST-SUP-RC36-OC05-T01 The partner's body and headers reach no record, span or log", func(t *testing.T) {
		s.run(t, "ST-SUP-RC36-OC05-T01")
	})
	t.Run("ST-SUP-RC36-OC06-T01 A credential is read from a private mounted file on each request, and an inline value is refused", func(t *testing.T) {
		refused(t, func(d map[string]any) { d["token"] = "t-1" }, "token")
		refused(t, func(d map[string]any) { d["credential"] = "Bearer t-1" }, "credential")
		s.run(t, "ST-SUP-RC36-OC06-T01")
	})
	t.Run("ST-SUP-RC36-OC07-T01 Each partner answer moves the message to the state that the outbox gives it", func(t *testing.T) {
		s.run(t, "ST-SUP-RC36-OC07-T01")
	})
	t.Run("ST-SUP-RC36-OC08-T01 The emitted fake partner records requests and plays each answer", func(t *testing.T) {
		// The fake partner is in a test package of its own, beside the handlers and the client.
		files, _, err := new(httpsdestination.Generator).Generate(declaration(partnerNamespace, config()))
		if err != nil {
			t.Fatal(err)
		}
		var paths []string
		for _, f := range files {
			paths = append(paths, f.Path)
		}
		if got := strings.Join(paths, ","); got != "internal/partners/destinations.go,internal/partners/partnertest/partnertest.go,internal/partners/client.go" {
			t.Fatalf("the component emits %s", got)
		}
		s.run(t, "ST-SUP-RC36-OC08-T01")
	})
	t.Run("ST-SUP-RC36-OC09-T01 Every attempt and every lookup carry the same derived key", func(t *testing.T) {
		s.run(t, "ST-SUP-RC36-OC09-T01")
	})
	t.Run("ST-SUP-RC36-OC10-T01 A request carries the effect payload as canonical JSON", func(t *testing.T) {
		refused(t, func(d map[string]any) { d["method"] = "GET" }, "method")
		s.run(t, "ST-SUP-RC36-OC10-T01")
	})
}
