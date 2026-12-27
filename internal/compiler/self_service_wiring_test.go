package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// selfServiceArchetype is the components list of the rest-crud archetype for the service of testdata/self_service,
// which has collections only.
const selfServiceArchetype = "components:\n  - rest-api\n  - postgres-adapter\n  - tenancy\n  - domain-probe\n  - command\n  - query\n  - outbox\n  - otel-tracing\n  - health-check\n"

// selfServiceChecks are the checks of the generated service that TestSelfServiceWiring runs, each with the ID of the
// test record it proves.
var selfServiceChecks = []string{
	"ST-SUP-RC27-OC19-T09 With no tuple of the opening relation nobody opens a tenant, and a deleted tuple stops new openings",
	"ST-SUP-RC27-OC19-T07 A person opens a tenant, creates a row in it and reads it, and a second person reads nothing of it",
	"ST-SUP-RC27-OC19-T08 A person who may open a tenant cannot provision, retire or list tenants of the generated service",
	"ST-SUP-RC27-OC19-T10 A body of the opening with a member is refused by the generated service",
	"ST-SUP-RP14-LC15-T05 A service starts with openers and no operator, and the operator that the deployment names then retires a tenant",
}

// The proof of the opening of a tenant through the stego binary (ST-SUP-RC27-OC19): stego apply generates the service
// of testdata/self_service/project, which signs in with jwt-auth and names no issuer in its declaration. The check of
// testdata/self_service/check runs its migration job and two replicas against a local PostgreSQL server and a local
// SpiceDB container without privilege (ST-STD-LOCAL).
func TestSelfServiceWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	postgres := tlsPostgres(t)
	p := newRegistryProject(t, stegoBinary(t), selfServiceArchetype)
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join("testdata", "self_service", "project"))); err != nil {
		t.Fatal(err)
	}
	t.Run("ST-DECL-INV113-T stego validate accepts the self-service of a jwt-auth service that names no issuer, and refuses the claim org_id", func(t *testing.T) {
		if output, err := p.stegoExec(nil, "validate"); err != nil {
			t.Fatalf("stego validate: %v\n%s", err, output)
		}
		declaration := p.read("service.yaml")
		if strings.Contains(declaration, "issuer:") {
			t.Fatal("the declaration of the fixture names an issuer")
		}
		p.write("service.yaml", strings.Replace(declaration, "claim: sub", "claim: org_id", 1))
		output, err := p.stegoExec(nil, "validate")
		if err == nil || !strings.Contains(output, "tenancy.provisioning.self_service") || !strings.Contains(output, "jwt-auth") || !strings.Contains(output, "tenancy.claim: sub") {
			t.Errorf("stego validate with the claim org_id gave %v:\n%s", err, output)
		}
		p.write("service.yaml", declaration)
	})
	binary := filepath.Join(p.dir, "bin", "service")
	if err := p.release(binary); err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC27-OC19-T11 The generated wiring takes the declared limit, and the architecture shows the opening and its permission", func(t *testing.T) {
		if wiring := p.read("out/" + RuntimeWiringNamespace + "/runtime.go"); !strings.Contains(wiring, "p.Open, p.OpenRoute, p.OpenPerHour = o.Permission, o.Route, 4") {
			t.Error("the generated wiring does not state the declared limit of 4 openings in one hour")
		}
		architecture := p.read("architecture/architecture.json")
		for _, want := range []string{`"id": "command:tenant-open"`, `"subject": "command:tenant-open"`} {
			if !strings.Contains(architecture, want) {
				t.Errorf("the architecture holds no %s", want)
			}
		}
	})
	check, err := os.ReadFile(filepath.Join("testdata", "self_service", "check", "open_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	p.write("out/opencheck/open_test.go", string(check))
	p.goCommand("mod", "tidy")
	endpoint, key := startWiringSpiceDB(t)
	output, runErr := runTLSCheck(t, p.dir, "./out/opencheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_OPEN_BINARY="+binary),
		"-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^TestOpen$")
	for _, id := range selfServiceChecks {
		t.Run(id, func(t *testing.T) {
			if !strings.Contains(string(output), "--- PASS: TestOpen/"+strings.ReplaceAll(id, " ", "_")+" ") {
				t.Fatalf("the check did not run and pass (%v):\n%s", runErr, output)
			}
		})
	}
	if runErr != nil && !t.Failed() {
		t.Fatalf("the checks of the generated service: %v\n%s", runErr, output)
	}
}
