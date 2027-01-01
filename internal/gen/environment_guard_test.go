package gen

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnvironmentGuard(t *testing.T) {
	dir := t.TempDir()
	t.Run("ST-SUP-UC01-R10-T04 A process refuses at start a variable that a library would read and that the service does not take, and names it, never its value", func(t *testing.T) {
		program := "package main\n\nimport (\n\t\"os\"\n\t\"time\"\n)\n\nfunc main() {\n\tstegoRefuseEnvironment()\n\t_, _ = os.Stdout.WriteString(\"started\")\n}\n" + EnvironmentGuardSource
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(program), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/guard\ngo 1.26\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		binary := filepath.Join(dir, "guard")
		build := exec.Command("go", "build", "-o", binary, ".")
		build.Dir = dir
		build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, output)
		}
		run := func(extra ...string) (string, error) {
			command := exec.Command(binary)
			for _, entry := range os.Environ() {
				name, _, _ := strings.Cut(entry, "=")
				if !RefusedVariable(name) && name != "GODEBUG" {
					command.Env = append(command.Env, entry)
				}
			}
			command.Env = append(command.Env, extra...)
			output, err := command.CombinedOutput()
			return string(output), err
		}
		for _, refused := range []string{"PGSSLROOTCERT=/CANARY", "PGPASSWORD=CANARY", "SSL_CERT_FILE=/CANARY", "GRPC_ENFORCE_ALPN_ENABLED=CANARY", "GODEBUG=panicnil=1,tlsrsakex=1", "GODEBUG=x509sha1=1", "GODEBUG=http2debug=2", "GODEBUG=panicnil=1, http2debug=1"} {
			output, err := run(refused)
			name, _, _ := strings.Cut(refused, "=")
			if err == nil || !strings.Contains(output, name) || strings.Contains(output, "CANARY") || strings.Contains(output, "started") {
				t.Errorf("%s: the process started, does not name the variable, or shows its value: %v\n%s", name, err, output)
			}
			if strings.HasPrefix(output, "fatal error: removed GODEBUG") {
				// Go 1.27 itself ends a process with a GODEBUG setting that it removed, before main runs.
				continue
			}
			// The refusal is one failure record of the form of each other one, and the exit code stays 2.
			var record struct {
				Timestamp  time.Time
				Event      string `json:"event.name"`
				Attributes map[string]string
			}
			var exit *exec.ExitError
			if json.Unmarshal([]byte(output), &record) != nil || record.Timestamp.IsZero() || record.Event != "service.failed" ||
				record.Attributes["stego.stage"] != "environment" || record.Attributes["stego.fault"] != "setting" ||
				record.Attributes["stego.object"] != strings.ToLower(name) || !strings.Contains(record.Attributes["stego.remedy"], name) {
				t.Errorf("%s: the refusal is no failure record with the fault, the object and the remedy: %s", name, output)
			}
			if !errors.As(err, &exit) || exit.ExitCode() != 2 {
				t.Errorf("%s: the process ended with %v, want the exit code 2", name, err)
			}
		}
		for _, allowed := range []string{"", "GODEBUG=panicnil=1", "GRPC_GO_LOG_SEVERITY_LEVEL=info", "PGHOST=", "TZ=UTC"} {
			if output, err := run(allowed); err != nil || output != "started" {
				t.Errorf("%q: the process did not start: %v\n%s", allowed, err, output)
			}
		}
		if !RefusedVariable("PGHOST") || RefusedVariable("GRPC_GO_LOG_FORMATTER") || RefusedVariable("TZ") {
			t.Error("RefusedVariable does not give the names of the guard")
		}
		guardRun = run
	})
	t.Run("ST-GEN-INV47-T A refused variable of a library gives one failure record with the variable as its object, no value, and the exit code 2", func(t *testing.T) {
		output, err := guardRun("PGHOST=CANARY")
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || strings.Count(output, "\n") != 1 || strings.Contains(output, "CANARY") {
			t.Errorf("the process ended with %v, want the exit code 2 and one line with no value: %s", err, output)
		}
		for _, want := range []string{`"stego.stage":"environment"`, `"stego.fault":"setting"`, `"stego.object":"pghost"`, `"stego.remedy":"`} {
			if !strings.Contains(output, want) {
				t.Errorf("the record does not hold %s: %s", want, output)
			}
		}
	})
	t.Run("ST-SUP-UC01-R10-T05 The guard refuses each name that pgx reads and starts a process with another name that starts with PG, such as PG_IMAGE", func(t *testing.T) {
		if guardRun == nil {
			t.Fatal("the guard binary of ST-SUP-UC01-R10-T04 is not built: a missing result is not a pass")
		}
		for _, name := range PGVariables {
			if output, err := guardRun(name + "=CANARY"); err == nil || !strings.Contains(output, name) || strings.Contains(output, "CANARY") {
				t.Errorf("%s: the process started, or does not name the variable, or shows its value: %v\n%s", name, err, output)
			}
		}
		for _, allowed := range []string{"PG_IMAGE=docker.io/library/postgres:17", "PGX_TEST_DATABASE=x", "PGDATA=/var/lib/postgresql/data", "PG=1"} {
			name, _, _ := strings.Cut(allowed, "=")
			if output, err := guardRun(allowed); err != nil || output != "started" || RefusedVariable(name) {
				t.Errorf("%q: the guard refuses a name that pgx does not read: %v\n%s", allowed, err, output)
			}
		}
	})
}

// guardRun runs the guard binary that ST-SUP-UC01-R10-T04 builds, with extra entries in its environment.
var guardRun func(extra ...string) (string, error)
