package compiler

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
)

// startRecord is the part of the failure record of a service binary that a test of the start check reads.
type startRecord struct {
	Event      string            `json:"event.name"`
	Attributes map[string]string `json:"attributes"`
}

// hostSettings are settings of a machine that the start check must not read: a database that does not answer, variables
// that a start refuses and a memory limit that is too small for the transfers of files.
var hostSettings = []string{"DATABASE_URL=postgres://secret-of-the-host@192.0.2.1/x", "PGHOST=192.0.2.1", "PORT=none", "STEGO_MODE=none", "STEGO_LOG_LEVEL=none",
	"OTEL_EXPORTER_OTLP_ENDPOINT=secret-of-the-host", "GOMEMLIMIT=30MiB"}

// runStart runs binary with args and the variables environment, and gives its failure records, its output and its error.
func runStart(binary string, environment []string, args ...string) ([]startRecord, string, error) {
	cmd := exec.Command(binary, args...)
	cmd.Env = environment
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

// TestStartCheckService runs the start check of the binary of the example user-management, as it is committed, on the
// runtime library of this checkout. Then it builds the binary again with one planted fault at a time, which stego
// validate does not refuse, and reads the record of each.
func TestStartCheckService(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the example service")
	}
	t.Parallel()
	p := &wiringProject{t: t, dir: t.TempDir()}
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join("..", "..", "examples", "user-management"))); err != nil {
		t.Fatal(err)
	}
	p.useLocalRuntime()
	p.tidy()
	binary := filepath.Join(p.dir, "bin", "service")
	p.goCommand("build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
	t.Run("ST-SUP-RP14-LC27-T07 The binary of a generated service passes its start check with an empty environment, and reads no setting of a machine that has one", func(t *testing.T) {
		for name, environment := range map[string][]string{"an empty environment": {}, "the settings of a deployment": hostSettings} {
			began := time.Now()
			if records, output, err := runStart(binary, environment, "check"); err != nil || len(records) != 0 || strings.Contains(output, "secret-of-the-host") {
				t.Errorf("the start check with %s: %v\n%s", name, err, output)
			}
			if took := time.Since(began); took > 10*time.Second {
				t.Errorf("the start check with %s took %s", name, took)
			}
		}
	})
	t.Run("ST-SUP-RP14-LC27-T09 The start check of a binary with a fault that only the runtime finds ends with 1 and one failure record with the stage, the class, the object, the remedy and the reason, and no Go stack", func(t *testing.T) {
		for _, c := range []struct {
			name, file, old, new                 string
			stage, fault, object, reason, remedy string
		}{
			{"a problem type base that the verifier refuses", "out/internal/stegoruntime/runtime.go", `problemType = "https://api.example.com/errors/"`, `problemType = "urn:problem:x/"`,
				"component.stego-runtime.constructor[0]", "declaration.authentication", "error_type_base", "problem type base", "error_type_base"},
			{"a query that the package initialisation refuses", "out/internal/api/organizations_handler.go", `query.NewQuery("read", data.EntityOrganizationView())`, `query.NewQuery("read", data.EntityOrganizationView(), data.EntityOrganizationView())`,
				"process.init", "declaration.query", "read", "query", "stego apply"},
			{"a route pattern that two parts register", "out/main.go", "\tmux := http.NewServeMux()\n", "\tmux := http.NewServeMux()\n\tfor range 2 {\n\t\tmux.HandleFunc(\"GET /planted\", func(http.ResponseWriter, *http.Request) {})\n\t}\n",
				"http.handler", "panic", "process", "GET /planted", "fill"},
			{"a fill that keeps the settings of the process and stops with them", "out/main.go", "\tmux := http.NewServeMux()\n", "\tmux := http.NewServeMux()\n\tpanic(\"kept \" + strings.Join(plantedSettings, \" \"))\n",
				"http.handler", "panic", "process", "kept ", "fill"},
		} {
			source := p.read(c.file)
			if strings.Count(source, c.old) != 1 {
				t.Fatalf("%s: %s does not hold %q once", c.name, c.file, c.old)
			}
			dir := t.TempDir()
			planted, overlay, built := filepath.Join(dir, "planted.go"), filepath.Join(dir, "overlay.json"), filepath.Join(dir, "service")
			more := ""
			if c.file == "out/main.go" {
				more = "\nvar plantedSettings = os.Environ()\n"
			}
			if err := os.WriteFile(planted, []byte(strings.Replace(source, c.old, c.new, 1)+more), 0o600); err != nil {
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
			for _, environment := range [][]string{{}, hostSettings} {
				records, output, err := runStart(built, environment, "check")
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(records) != 1 {
					t.Errorf("%s: the start check gave %v and %d failure records, want the exit code 1 and one record:\n%s", c.name, err, len(records), output)
					continue
				}
				got := records[0].Attributes
				if got["stego.stage"] != c.stage || got["stego.fault"] != c.fault || got["stego.object"] != c.object || !strings.Contains(got["stego.remedy"], c.remedy) {
					t.Errorf("%s: the record is %v, want the stage %s, the fault %s, the object %s and a remedy with %q", c.name, got, c.stage, c.fault, c.object, c.remedy)
				}
				// The package initialisation of a process with settings comes before the check can leave them, so it gives no reason.
				if early := c.stage == "process.init" && len(environment) > 0; early && got["stego.reason"] != "" || !early && !strings.Contains(got["stego.reason"], c.reason) {
					t.Errorf("%s: the reason with %d settings is %q, want one with %q", c.name, len(environment), got["stego.reason"], c.reason)
				}
				for _, leaked := range []string{"goroutine ", "panic: ", "secret-of-the-host"} {
					if strings.Contains(output, leaked) {
						t.Errorf("%s: the output holds %q:\n%s", c.name, leaked, output)
					}
				}
			}
		}
	})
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
	t.Run("ST-GEN-INV48-T main.go takes the argument check before it reads any setting, opens no database in the check and ends before it listens", func(t *testing.T) {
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
	t.Run("ST-SUP-RP14-LC27-T10 A service with no start check of its parts ends the argument check after its package initialisation, and a second or an invalid check is refused", func(t *testing.T) {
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
