package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// changed gives text with each of the pairs replaced once, and stops the test when the fixture holds one not once.
func changed(t *testing.T, text string, pairs ...[2]string) string {
	t.Helper()
	for _, r := range pairs {
		if strings.Count(text, r[0]) != 1 {
			t.Fatalf("the declaration of the fixture holds %q %d times", r[0], strings.Count(text, r[0]))
		}
		text = strings.Replace(text, r[0], r[1], 1)
	}
	return text
}

// callerCheck runs the check name of testdata/runtime_wiring/caller on the two releases first and second of p. hidden is
// not empty when the second one hides the old fields.
func callerCheck(t *testing.T, p *wiringProject, postgres, endpoint, key, name, first, second, hidden string) {
	t.Helper()
	for _, file := range []string{"check/wiring_test.go", "check/secret_test.go", "caller/caller_test.go"} {
		check, err := os.ReadFile(filepath.Join(wiringFixture, file))
		if err != nil {
			t.Fatal(err)
		}
		p.write("out/wiringcheck/"+filepath.Base(file), string(check))
	}
	p.goCommand("mod", "tidy")
	output, err := runTLSCheck(t, p.dir, "./out/wiringcheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key,
		"STEGO_WIRING_BINARY="+first, "STEGO_WIRING_NEXT_BINARY="+second, "STEGO_WIRING_HIDDEN="+hidden), "-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^"+name+"$")
	if err != nil || !strings.Contains(string(output), "--- PASS: "+name) {
		t.Errorf("the check %s: %v\n%.9000s\n\n%s", name, err, output, whereStuck(string(output), name))
	}
}

// whereStuck gives, of the output of a check that ran out of time, the running test and where the test name waits. It comes
// last, because the proof run shows only the last lines of a failed test.
func whereStuck(output, name string) string {
	_, dump, found := strings.Cut(output, "panic: test timed out")
	if !found {
		return ""
	}
	parts := strings.Split(dump, "\n\n")
	kept := "the check ran out of time" + parts[0]
	for _, part := range parts[1:] {
		if strings.Contains(part, "."+name+"(") || strings.Contains(part, "."+name+".func") {
			kept += "\n\n" + part
		}
	}
	return kept
}

// orderWrites are the changes that give the orders of the fixture an update and an upsert beside the patch.
var orderWrites = [][2]string{
	{"{create: public, read: view, list: view, patch: edit, delete: edit}", "{create: public, read: view, list: view, update: edit, upsert: edit, patch: edit, delete: edit}"},
	{"      - {name: sku, type: string}\n", "      - {name: sku, type: string, max_length: 100, unique: true}\n"},
	{"operations: [create, read, list, patch, delete]\n", "operations: [create, read, list, update, upsert, patch, delete]\n    upsert_key: [sku]\n"},
}

func TestRuntimeWiringCaller(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	postgres := tlsPostgres(t)
	p := newWiringProject(t, stegoBinary(t), runtimeArchetype)
	p.write("service.yaml", changed(t, p.read("service.yaml"), append(orderWrites, [2]string{"      - {name: qty, type: int32}\n",
		"      - {name: qty, type: int32}\n      - {name: created_by, type: string, value_from: caller_id}\n      - {name: updated_by, type: string, value_from: last_caller_id}\n"})...))
	p.mustQualifyFills()
	binary := filepath.Join(p.dir, "bin", "service")
	if err := p.release(binary); err != nil {
		t.Fatal(err)
	}
	t.Run("ST-STD-TXN-R20-T01 No generated file of the service reads the e-mail address of a caller", func(t *testing.T) {
		for name, text := range generatedFiles(t, p.dir) {
			if strings.HasSuffix(name, ".go") {
				for _, fault := range readsOfAddresses(t, name, text) {
					t.Error(fault)
				}
			}
		}
	})
	endpoint, key := startWiringSpiceDB(t)
	callerCheck(t, p, postgres, endpoint, key, "TestCaller", binary, binary, "")
}

// The release before of TestRuntimeWiringCallerMove fills created_by and updated_by at each write, as a version of STEGO
// that filled them by their name did, and no later release of it knows an ID field. That version stored the verified
// address of the caller, which the check puts into the rows.
func TestRuntimeWiringCallerMove(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the releases of a generated service")
	}
	t.Parallel()
	stego := stegoBinary(t)
	p := newWiringProject(t, stego, runtimeArchetype)
	fixture := p.read("service.yaml")
	const qty = "      - {name: qty, type: int32}\n"
	ids := "      - {name: created_by_id, type: string, optional: true, value_from: caller_id}\n      - {name: updated_by_id, type: string, optional: true, value_from: last_caller_id}\n"
	adds := "  - {id: add-order-created-by-id, kind: add, entity: Order, field: created_by_id}\n  - {id: add-order-updated-by-id, kind: add, entity: Order, field: updated_by_id}\n"
	added := "  - {change: add-order-created-by-id, phase: expand}\n  - {change: add-order-updated-by-id, phase: expand}\n"
	p.write("service.yaml", changed(t, fixture, [2]string{qty, qty + "      - {name: created_by, type: string, value_from: caller_id}\n      - {name: updated_by, type: string, value_from: last_caller_id}\n"}))
	p.mustQualifyFills()
	first := filepath.Join(p.dir, "bin", "first")
	if err := p.release(first); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, fields, changes, history, hidden string }{
		{"kept", `      - {name: created_by, type: string, default: "", writable: never}` + "\n" + `      - {name: updated_by, type: string, default: "", writable: never}` + "\n",
			"  - {id: order-created-by-relax, kind: relax, entity: Order, field: created_by, definition: no default}\n  - {id: order-updated-by-relax, kind: relax, entity: Order, field: updated_by, definition: no default}\n",
			"  - {change: order-created-by-relax, phase: expand}\n  - {change: order-updated-by-relax, phase: expand}\n", ""},
		{"hidden", "",
			"  - {id: order-created-by-drop, kind: drop, entity: Order, field: created_by, definition: \"string, after qty\"}\n  - {id: order-updated-by-drop, kind: drop, entity: Order, field: updated_by, definition: \"string, after qty\"}\n",
			"  - {change: order-created-by-drop, phase: expand}\n  - {change: order-updated-by-drop, phase: expand}\n", "1"},
	} {
		t.Run("ST-DECL-INV119-T The release before runs beside the release with the fields of the IDs, and after a step back: old fields "+c.name, func(t *testing.T) {
			t.Parallel()
			next := &wiringProject{t: t, dir: t.TempDir(), binary: stego}
			if err := os.CopyFS(next.dir, os.DirFS(p.dir)); err != nil {
				t.Fatal(err)
			}
			next.write("service.yaml", changed(t, fixture, [2]string{qty, qty + c.fields + ids})+"schema_changes:\n"+c.changes+adds+"schema_history:\n"+c.history+added)
			next.mustQualifyFills()
			second := filepath.Join(next.dir, "bin", "second")
			if err := next.release(second); err != nil {
				t.Fatal(err)
			}
			endpoint, key := startWiringSpiceDB(t)
			callerCheck(t, next, tlsPostgres(t), endpoint, key, "TestCallerMove", first, second, c.hidden)
		})
	}
}
