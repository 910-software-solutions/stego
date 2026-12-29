package compiler

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
)

// startRecord is the part of the failure record of a service binary that a test of the start check reads.
type startRecord struct {
	Event      string            `json:"event.name"`
	Attributes map[string]string `json:"attributes"`
}

// runStart runs binary with args and with settings that would give it the database of a deployment, and gives its failure
// records, its output and its error.
func runStart(binary string, args ...string) ([]startRecord, string, error) {
	cmd := exec.Command(binary, args...)
	cmd.Env = []string{"DATABASE_URL=postgres://secret-of-the-host@192.0.2.1/x", "PGHOST=192.0.2.1", "PORT=1", "STEGO_MODE=worker"}
	output, err := cmd.CombinedOutput()
	var records []startRecord
	for _, line := range strings.Split(string(output), "\n") {
		var record startRecord
		if json.Unmarshal([]byte(line), &record) == nil && record.Event == "service.failed" {
			records = append(records, record)
		}
	}
	return records, string(output), err
}

// checkGeneratedStart runs the start check of the built service of p, then builds the service again with one planted
// fault at a time, which stego validate does not refuse, and reads the record of each.
func checkGeneratedStart(t *testing.T, p *wiringProject, binary string) {
	t.Helper()
	if records, output, err := runStart(binary, "check"); err != nil || len(records) != 0 {
		t.Fatalf("the start check of a sound service: %v\n%s", err, output)
	}
	for _, c := range []struct {
		name, file, old, new string
		stage, fault, object string
	}{
		{"a tenant claim that the verifier refuses", "out/internal/stegoruntime/runtime.go", "tenantClaim = \"tenant\"", "tenantClaim = \"tenant..id\"",
			"component.stego-runtime.constructor[0]", "declaration.authentication", "tenancy.claim"},
		{"a route pattern that two parts register", "out/main.go", "\tmux := http.NewServeMux()\n", "\tmux := http.NewServeMux()\n\tfor range 2 { mux.HandleFunc(\"GET /planted-secret\", nil2) }\n",
			"http.handler", "panic", "process"},
	} {
		source := p.read(c.file)
		if strings.Count(source, c.old) != 1 {
			t.Fatalf("%s: %s does not hold %q once", c.name, c.file, c.old)
		}
		source = strings.Replace(source, c.old, c.new, 1)
		source = strings.Replace(source, "nil2)", "func(http.ResponseWriter, *http.Request) {})", 1)
		dir := t.TempDir()
		planted, overlay, built := filepath.Join(dir, "planted.go"), filepath.Join(dir, "overlay.json"), filepath.Join(dir, "service")
		if err := os.WriteFile(planted, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		replaced, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(p.dir, c.file): planted}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(overlay, replaced, 0o600); err != nil {
			t.Fatal(err)
		}
		p.goCommand("build", "-trimpath", "-ldflags=-w", "-overlay", overlay, "-o", built, "./out")
		records, output, err := runStart(built, "check")
		if err == nil || len(records) != 1 {
			t.Errorf("%s: the start check gave %v and %d failure records, want one:\n%s", c.name, err, len(records), output)
			continue
		}
		got := records[0].Attributes
		if got["stego.stage"] != c.stage || got["stego.fault"] != c.fault || got["stego.object"] != c.object || got["stego.remedy"] == "" {
			t.Errorf("%s: the record is %v, want the stage %s, the fault %s and the object %s", c.name, got, c.stage, c.fault, c.object)
		}
		for _, leaked := range []string{"goroutine", "planted-secret", "secret-of-the-host"} {
			if strings.Contains(output, leaked) {
				t.Errorf("%s: the output holds %q:\n%s", c.name, leaked, output)
			}
		}
	}
}

func TestStartCheckMain(t *testing.T) {
	route := func(name string, w *gen.Wiring) ComponentWiring {
		w.Routes = []string{"mux.Handle(\"GET /" + name + "\", " + name + ")"}
		return ComponentWiring{Name: name, Wiring: w}
	}
	wired := func() []ComponentWiring {
		return []ComponentWiring{
			route("service", &gen.Wiring{Imports: []string{"internal/svc"}, Constructors: []string{"svc.NewService()"}, StartCheck: &gen.StartCheckSpec{Namespace: "internal/svc", Begin: "BeginCheck", Database: "CheckDatabase"}}),
			route("job", &gen.Wiring{Imports: []string{"internal/jobs"}, Constructors: []string{"jobs.NewJob()"}, NeedsDB: true}),
		}
	}
	main := func(t *testing.T, wirings []ComponentWiring) (string, error) {
		t.Helper()
		files, err := Assemble(AssemblerInput{ModuleName: "example.com/x", GoVersion: "1.26.12", ServiceName: "x", Wirings: wirings})
		if err != nil {
			return "", err
		}
		for _, file := range files {
			if file.Path == "main.go" {
				return string(file.Bytes()), nil
			}
		}
		t.Fatal("no main.go")
		return "", nil
	}
	t.Run("P2-MAIN-T01 main.go takes the argument check before it reads any setting, opens no database in the check and ends before it listens", func(t *testing.T) {
		source, err := main(t, wired())
		if err != nil {
			t.Fatal(err)
		}
		last := -1
		for _, part := range []string{"func main() {", `os.Args[1] == "check" {`, "svc.BeginCheck()", "run(true)", "stegoRefuseEnvironment()", "run(false)", "func run(stegoCheck bool)",
			"db := svc.CheckDatabase()", "if !stegoCheck {", "stegoDatabaseURL()", "PingContext", "stegoStage = \"http.handler\"", "if stegoCheck {\n\t\treturn nil", "net.Listen("} {
			at := strings.Index(source[last+1:], part)
			if at < 0 {
				t.Fatalf("main.go does not hold %q after the parts before it:\n%s", part, source)
			}
			last += 1 + at
		}
		if !HoldsStartCheck([]byte(source)) {
			t.Error("HoldsStartCheck does not take the generated main.go")
		}
	})
	t.Run("P2-MAIN-T02 A service with no start check of its parts ends the argument check after its package initialisation, and a second or an invalid check is refused", func(t *testing.T) {
		plain := wired()
		plain[0].Wiring.StartCheck = nil
		source, err := main(t, plain)
		if err != nil {
			t.Fatal(err)
		}
		if !HoldsStartCheck([]byte(source)) || !strings.Contains(source, "os.Args[1] == \"check\" {\n\t\treturn\n\t}") || strings.Contains(source, "run(true)") {
			t.Errorf("main.go does not end the argument check at once:\n%s", source)
		}
		second := wired()
		second[1].Wiring.StartCheck = &gen.StartCheckSpec{Namespace: "internal/jobs", Begin: "Begin", Database: "Database"}
		invalid := wired()
		invalid[0].Wiring.StartCheck.Begin = "begin"
		for name, wirings := range map[string][]ComponentWiring{"a second check": second, "an unexported function": invalid} {
			if _, err := main(t, wirings); err == nil || !strings.Contains(err.Error(), "check of the start") {
				t.Errorf("%s gave %v", name, err)
			}
		}
	})
}
