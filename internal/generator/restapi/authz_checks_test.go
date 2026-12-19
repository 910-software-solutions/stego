package restapi

import (
	_ "embed"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// authzChecks are the checks of the decisions of the generated handlers (ST-SUP-RC29-OC02, ST-SUP-RC29-OC03), which
// run on the service of crudChecks in the same check package.
//
//go:embed testdata/authz_checks_test.go
var authzChecks []byte

// TestCrudAuthorization generates the test service of TestCrudService on the runtime data path, builds it with the
// pinned Go and runs the checks of authzChecks over HTTP against PostgreSQL and a local SpiceDB, with a decision port
// that records each call to the provider.
func TestCrudAuthorization(t *testing.T) {
	ctx := crudContext()
	p := newCrudProject(t, ctx, crudFiles(t, ctx))
	p.write("check/authz_checks_test.go", authzChecks)
	p.mustGo("vet", "-trimpath", localtest.FixtureSymbols, "./...")
	endpoint, key := startCrudSpiceDB(t)
	postgres := "STEGO_TEST_POSTGRES_DSN=" + localtest.PostgresDSN(t)
	output, err := p.goCommand([]string{postgres, "STEGO_TEST_SPICEDB=" + endpoint, "STEGO_TEST_SPICEDB_KEY=" + key},
		"test", "-trimpath", localtest.FixtureSymbols, "-count=1", "-timeout=300s", "-v", "-run", "^TestCrudAuthz$", "./check")
	passed := func(t *testing.T) {
		t.Helper()
		id := strings.SplitN(strings.ReplaceAll(t.Name(), "_", " "), "/", 2)[1]
		if !ownPass(output, "TestCrudAuthz", strings.SplitN(id, " ", 2)[0]) {
			t.Fatalf("the check %s of the generated service did not run and pass (go test: %v):\n%s", id, err, output)
		}
	}
	t.Run("ST-SUP-RC29-OC02-T01 Evaluate runs before each operation and before the slot chain", passed)
	t.Run("ST-SUP-RC29-OC02-T03 A deny is answered 404 and is not an error", passed)
	t.Run("ST-SUP-RC29-OC03-T01 The tenant predicate applies before the authorization filter", passed)
	t.Run("ST-SUP-RC29-OC03-T02 A permission does not widen a tenant on a single read", passed)
}
