package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestGuestsExample generates the example service with guests, which docs/guests.md names, builds it, and runs the steps
// of the guide against two replicas of it, a local PostgreSQL server and a local SpiceDB container.
func TestGuestsExample(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join("testdata", "guests", "project"))); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(p.dir, "bin", "service")
	if err := p.release(binary); err != nil {
		t.Fatal(err)
	}
	postgres := tlsPostgres(t)
	for from, to := range map[string]string{"self_service/check/open_test.go": "open_test.go", "guests/check/guests_test.go": "guests_test.go"} {
		check, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(from)))
		if err != nil {
			t.Fatal(err)
		}
		// The start of a service that the check shares with the other ones names the service notes.
		p.write("out/opencheck/"+to, strings.NewReplacer(`"/api/notes/v1"`, `"/api/advice/v1"`, `unqualified = "notes"`, `unqualified = "advice"`).Replace(string(check)))
	}
	p.goCommand("mod", "tidy")
	endpoint, key := startWiringSpiceDB(t)
	output, runErr := runTLSCheck(t, p.dir, "./out/opencheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_OPEN_BINARY="+binary),
		"-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^TestGuestsExample$")
	const id = "ST-SUP-RC27-OC39-T07 The example of the guide: a firm shares one engagement with a client who has no tenant, the client works in it, and the notes stay with the firm after the end"
	t.Run(id, func(t *testing.T) {
		if runErr != nil || !strings.Contains(string(output), "--- PASS: TestGuestsExample/"+strings.ReplaceAll(id, " ", "_")+" ") {
			t.Fatalf("the check did not run and pass (%v):\n%s", runErr, output)
		}
	})
}
