package fault

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/internal/logline"
)

// plantedVariable makes the package initialisation of this test binary meet a refused declaration, as the variables of the
// generated code do.
const plantedVariable = "STEGO_TEST_PLANTED_FAULT"

func plantedFault() error {
	// A process with no variable takes the name of its executable in place of the variable.
	planted := os.Getenv(plantedVariable)
	if name := filepath.Base(os.Args[0]); planted == "" && (name == "foreign" || name == "declared") {
		planted = name
	}
	if planted == "" {
		return nil
	}
	if planted == "foreign" {
		return errors.New("the error of another package with a planted-secret")
	}
	return Refused("entity", "AuditEvent", errors.New("command: the entity Value: the statement holds VALUES\nand a second line"))
}

// planted is a variable of the package as the generated code declares one.
var planted = Must(7, plantedFault())

// record gives the attributes of the one failure record in output.
func record(t *testing.T, output []byte) map[string]string {
	t.Helper()
	if err := logline.Check(output); err != nil {
		t.Fatalf("the output is not one line of the form of the runtime: %v\n%s", err, output)
	}
	var line struct {
		Severity   string            `json:"severity"`
		Event      string            `json:"event.name"`
		Attributes map[string]string `json:"attributes"`
	}
	if err := json.Unmarshal(output, &line); err != nil || line.Severity != "ERROR" || line.Event != "service.failed" {
		t.Fatalf("the line is no failure record: %v\n%s", err, output)
	}
	return line.Attributes
}

func TestMust(t *testing.T) {
	t.Run("ST-SUP-RP14-LC27-T04 A declaration that the runtime refuses in the package initialisation writes one failure record and no Go stack, and ends the process with 1", func(t *testing.T) {
		if planted != 7 {
			t.Fatal("Must did not give the value of a sound declaration")
		}
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		run := func(planted string, environment ...string) map[string]string {
			name := filepath.Join(t.TempDir(), planted)
			if err := os.Symlink(self, name); err != nil {
				t.Fatal(err)
			}
			child := exec.Command(name, "-test.run", "^$")
			child.Env = append([]string{}, environment...)
			var stdout, stderr bytes.Buffer
			child.Stdout, child.Stderr = &stdout, &stderr
			err := child.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || stdout.Len() != 0 {
				t.Fatalf("the process ended with %v and wrote %q, want the exit code 1 and nothing", err, stdout.String())
			}
			return record(t, stderr.Bytes())
		}
		if got := run("foreign"); got["stego.fault"] != "declaration.generated_code" || got["stego.reason"] != errForeign.Error() {
			t.Errorf("an error that is no fault of the declaration gives the record %v, want the fixed reason", got)
		}
		got := run("declared")
		want := map[string]string{"stego.stage": "process.init", "stego.fault": "declaration.entity", "stego.object": "audit_event", "stego.remedy": Remedy,
			"stego.reason": "command: the entity Value: the statement holds VALUES?and a second line"}
		if len(got) != len(want) {
			t.Fatalf("the record holds %v, want %v", got, want)
		}
		for name, value := range want {
			if got[name] != value {
				t.Errorf("%s is %q, want %q", name, got[name], value)
			}
		}
		// A process with a variable can have a value of it in the error, so its record gives no reason.
		got = run("declared", plantedVariable+"=declared")
		if _, given := got["stego.reason"]; given || got["stego.fault"] != "declaration.entity" || got["stego.object"] != "audit_event" || !strings.Contains(got["stego.remedy"], "env -i ./service check") {
			t.Errorf("a process with a variable gives the record %v, want no reason and the remedy with the check", got)
		}
	})
	t.Run("ST-SUP-RP14-LC27-T05 After the package initialisation a refused declaration gives its fault, and Must panics and ends no process", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("Must did not panic on an error outside the package initialisation")
			}
		}()
		if err := Refused("entity", "Value", errors.New("refused")); err == nil || err.Error() != "refused" {
			t.Errorf("Refused gave %v outside the package initialisation, want the fault", err)
		}
		Must(0, errors.New("refused"))
	})
}

func TestDeclared(t *testing.T) {
	t.Run("ST-SUP-RP14-LC27-T06 A fault of the declaration keeps the class of a cause that has one, and gives each name in the strict form", func(t *testing.T) {
		if Declared("entity", "x", "", nil) != nil {
			t.Error("no error became a fault")
		}
		first := Declared("destinations", "outbox_worker", "fixed", errors.New("too many"))
		var got *Declaration
		if err := Declared("start", "service", "", first); err != first || !errors.As(err, &got) || got.FaultClass() != "declaration.destinations" || got.FaultRemedy() != "fixed" {
			t.Errorf("a second fault replaced the first: %v", err)
		}
		for declared, want := range map[string]string{"AuditEvent": "audit_event", "place-order": "place_order", "tenancy.claim": "tenancy.claim",
			"Order2Line": "order2_line", "": "declaration", "9lives": "declaration", "ünit": "declaration", "a b\n": "a_b_", strings.Repeat("a", 200): strings.Repeat("a", 128)} {
			if got := Name(declared); got != want {
				t.Errorf("the name of %q is %q, want %q", declared, got, want)
			}
		}
		if got := Text(strings.Repeat("é", 400)); len(got) != 512 || strings.Trim(got, "?") != "" {
			t.Errorf("a long text that is not ASCII gave %d bytes %q", len(got), got[:10])
		}
		if len(Remedy) > 512 {
			t.Errorf("the remedy has %d bytes, more than the failure record takes", len(Remedy))
		}
	})
}
