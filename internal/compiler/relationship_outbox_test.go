package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// The system tests of ST-DECL-UC06-R04 on a running service: the service generated from the declaration of
// ST-DECL-TD03 with stego apply, built with the pinned Go, on a local PostgreSQL server with the fakes of
// ST-DECL-TD05. The check of testdata/relationship_outbox/check runs in the module of the generated service: it
// starts a fake SpiceDB server and a fake token key set in its own process, runs the migration job and the service
// binary, and drives the service over HTTP.

// relationshipFixture is the folder of the check of the relationship tests.
const relationshipFixture = "testdata/relationship_outbox"

// td03Folder is the folder of the declaration and the schema of ST-DECL-TD03.
const td03Folder = "../declaration/testdata/td03"

// relationshipOverrides are the settings that the runtime data path needs and that ST-DECL-TD03 does not state:
// the audit of each write, the issuer and the audience of the token verifier, and the schema generation of the
// tables, with no writer lease.
const relationshipOverrides = `audit:
  level: change
overrides:
  jwt-auth:
    issuer: https://issuer.todo.test/realms/r1
    audience: todo-svc
  postgres-adapter:
    schema_generation: tables-v1
    writer_lease: "off"
entities:
`

// td03OnRuntimePath is the declaration of ST-DECL-TD03, which is in the runtime data path form already (a public
// create, an owner that the caller is: ST-SUP-RC29-OC01, ST-SUP-Q118), with the settings that a generated service
// needs and that checking does not: the audit-log acceptance and relationshipOverrides.
func td03OnRuntimePath(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(td03Folder, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	service := string(data)
	for _, edit := range [][2]string{
		{"  - {component: tenancy,", "  - {component: audit-log, accepted_until: 2027-04-30, reason: the runtime data path audits each write}\n  - {component: tenancy,"},
		{"entities:\n", relationshipOverrides},
	} {
		if !strings.Contains(service, edit[0]) {
			t.Fatalf("the declaration of ST-DECL-TD03 does not hold %q", edit[0])
		}
		service = strings.Replace(service, edit[0], edit[1], 1)
	}
	return service
}

// TestRelationshipOutbox generates the service of ST-DECL-TD03 with stego apply, builds it with the pinned Go, and
// runs the check of testdata/relationship_outbox/check in its module once, against
// a PostgreSQL container of localtest for this test alone (tlsPostgres). A missing server fails the test: a missing result is not a pass.
func TestRelationshipOutbox(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	// The check turns TLS on in its PostgreSQL server with a certificate of its own and resets it at its end, as the
	// checks of TestRuntimeWiring and TestRuntimeGRPC do, so it runs on a server of its own (tlsPostgres), which no
	// other test sees: the test and its check run in parallel with them.
	t.Parallel()
	postgres := tlsPostgres(t)
	p := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
	schema, err := os.ReadFile(filepath.Join(td03Folder, "authz", "schema.zed"))
	if err != nil {
		t.Fatal(err)
	}
	p.write("authz/schema.zed", string(schema))
	p.write("service.yaml", td03OnRuntimePath(t))
	if err := os.MkdirAll(filepath.Join(p.dir, "fills"), 0o755); err != nil {
		t.Fatal(err)
	}
	p.stego("apply")
	check, err := os.ReadFile(filepath.Join(relationshipFixture, "check", "relationship_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	p.write("out/relationshipcheck/relationship_test.go", string(check))
	p.useLocalRuntime()
	p.goCommand("mod", "tidy")
	binary := filepath.Join(p.dir, "bin", "service")
	p.goCommand("build", "-trimpath", localtest.FixtureSymbols, "-ldflags=-w", "-o", binary, "./out")
	output, runErr := runTLSCheck(t, p.dir, "./out/relationshipcheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_RELATIONSHIP_BINARY="+binary),
		"-test.count=1", "-test.timeout=300s", "-test.v", "-test.run", "^TestRelationshipOutbox$")
	// passed fails the subtest when the check of the same name did not run and pass in the generated module.
	passed := func(t *testing.T) {
		name := strings.TrimPrefix(t.Name(), "TestRelationshipOutbox/")
		if !strings.Contains(string(output), "--- PASS: TestRelationshipOutbox/"+name+" ") {
			t.Fatalf("the check %s of the generated service did not run and pass (go test: %v):\n%s", strings.SplitN(name, "_", 2)[0], runErr, output)
		}
	}
	t.Run("ST-DECL-UC06-R04-T02 A create writes the relationship through the outbox after commit, and the stored instance holds the consistency token", passed)
	t.Run("ST-DECL-UC06-R04-T03 A delete removes the relationship through the outbox", passed)
	t.Run("ST-DECL-UC06-R04-T04 A relationship with the subject source caller takes the subject from the caller", passed)
}
