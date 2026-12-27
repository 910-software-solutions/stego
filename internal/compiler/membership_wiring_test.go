package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// membershipSchema is the schema of the service of the membership test: documents with an owner and viewers, and the
// service-level resource whose relation admin the members of a tenant hold.
const membershipSchema = `definition user {}

definition service_account {}

definition service {
	relation operator: user
	relation opener: user | user:*
	relation admin: user
	permission provision = operator
	permission retire = operator
	permission list_tenants = operator
	permission open_tenant = opener
	permission create_document = admin
}

definition document {
	relation owner: user
	relation viewer: user
	permission view = owner + viewer
	permission edit = owner
}

// The operators who resolve a parked outbox message (ST-SUP-RC29-OC20).
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
`

// membershipService is the declaration of the service, whose tenancy source is membership: the collection documents, a
// command and a query, with the proto file and the fills of testdata/revocation_wiring.
const membershipService = `kind: service
name: notes
archetype: rest-crud
language: go
base_path: /api/notes/v1
error_type_base: https://errors.example.com/notes/
# Several people share one tenant, and one person can belong to several: a request selects one with the header
# Stego-Tenant, and the service proves that the person belongs to it (ST-DECL-INV120).
tenancy:
  kind: pooled
  key: tenant_id
  source: membership
  provisioning:
    resource_type: service
    provision: provision
    retire: retire
    admin: admin
    self_service: {permission: open_tenant, per_hour: 50, per_person: 2}
    operator: operator
    opener: opener
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
audit:
  level: change
idempotency:
  required_on: [create]
experimental_acceptances:
  - {component: tenancy, accepted_until: 2027-04-30, reason: the runtime data path needs pooled tenancy}
  - {component: spicedb-authz, accepted_until: 2027-04-30, reason: the runtime data path decides each permission}
  - {component: audit-log, accepted_until: 2027-04-30, reason: the runtime data path audits each write}
  - {component: idempotency, accepted_until: 2027-04-30, reason: the runtime data path keys each create}
overrides:
  postgres-adapter:
    schema_generation: tables-v1
    writer_lease: "off"
  command:
    proto_files:
      - {path: proto/docs.proto, import_path: docs/v1/docs.proto}
entities:
  - name: Document
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
    resource_type: document
    permissions: {create: create_document, read: view, update: edit, delete: edit, list: view}
    relationships:
      - {relation: owner, subject_source: caller, subject_type: user}
collections:
  documents:
    entity: Document
    operations: [create, read, update, delete, list]
commands:
  - name: share-document
    writes: [Document]
    resource_type: document
    permission: edit
    resource_member: documentId
    route: POST /documents/{documentId}/viewers
    fill: share-document
    relationships_written: [document#viewer]
  - name: unshare-document
    writes: [Document]
    resource_type: document
    permission: edit
    resource_member: documentId
    route: POST /documents/{documentId}/unshare
    fill: unshare-document
    relationships_written: [document#viewer]
queries:
  - name: document-card
    reads: [Document]
    resource_type: document
    permission: view
    resource_member: documentId
    route: GET /documents/{documentId}/card
    fill: document-card
`

// membershipChecks are the checks of the generated service that TestMembershipWiring runs, each with the ID of the test
// record it proves.
var membershipChecks = []string{
	"ST-SUP-RC27-OC20-T02 Two people work in one tenant, and no crossed tenant ID or row ID gives anyone anything on any route",
	"ST-SUP-RC27-OC21-T06 The administrators are exactly those of the last call, with the relay and a real SpiceDB, while who stays is never refused",
}

// The proof of several people in one tenant through the stego binary (ST-DECL-INV120): stego apply generates the service
// of membershipService, and the check of testdata/membership_wiring/check runs its migration job and two replicas against
// a local PostgreSQL server and a local SpiceDB container without privilege (ST-STD-LOCAL), with the helpers of the check
// of testdata/self_service.
func TestMembershipWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	postgres := tlsPostgres(t)
	p := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join(revocationFixture, "project"))); err != nil {
		t.Fatal(err)
	}
	p.write("authz/schema.zed", membershipSchema)
	p.write("service.yaml", membershipService)
	p.mustQualifyFills()
	binary := filepath.Join(p.dir, "bin", "service")
	if err := p.release(binary); err != nil {
		t.Fatal(err)
	}
	wiring := p.read("out/" + RuntimeWiringNamespace + "/runtime.go")
	t.Run("ST-SUP-RC27-OC20-T05 The generated wiring states the membership and no claim, and the architecture shows its two routes", func(t *testing.T) {
		for _, want := range []string{"Membership: &service.Membership{}", "p.OpenPerPerson = 2"} {
			if !strings.Contains(wiring, want) {
				t.Errorf("the generated wiring holds no %s", want)
			}
		}
		if strings.Contains(wiring, "tenantClaim") || strings.Contains(wiring, "ReadMembersIssuer") {
			t.Error("the generated wiring states a tenant claim or fills the list")
		}
		architecture := p.read("architecture/architecture.json")
		for _, want := range []string{`"id": "command:tenant-admins"`, `"subject": "command:tenant-admins"`, `"id": "query:my-tenants"`, `"setting:tenancy.source"`} {
			if !strings.Contains(architecture, want) {
				t.Errorf("the architecture holds no %s", want)
			}
		}
	})
	helpers, err := os.ReadFile(filepath.Join("testdata", "self_service", "check", "open_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	check, err := os.ReadFile(filepath.Join("testdata", "membership_wiring", "check", "member_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	p.write("out/opencheck/open_test.go", string(helpers))
	p.write("out/opencheck/member_test.go", string(check))
	p.goCommand("mod", "tidy")
	endpoint, key := startWiringSpiceDB(t)
	output, runErr := runTLSCheck(t, p.dir, "./out/opencheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_OPEN_BINARY="+binary),
		"-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^TestMembers$")
	for _, id := range membershipChecks {
		t.Run(id, func(t *testing.T) {
			if !strings.Contains(string(output), "--- PASS: TestMembers/"+strings.ReplaceAll(id, " ", "_")+" ") {
				t.Fatalf("the check did not run and pass (%v):\n%s", runErr, output)
			}
		})
	}
	if runErr != nil && !t.Failed() {
		t.Fatalf("the checks of the generated service: %v\n%s", runErr, output)
	}
	t.Run("ST-SUP-RP04-LC12-T14 The migration job of a declaration with members_from fills the list, and it builds", func(t *testing.T) {
		p.write("service.yaml", strings.Replace(membershipService, "  source: membership\n", "  source: membership\n  members_from: subject\n", 1))
		if err := p.release(filepath.Join(p.dir, "bin", "adopting")); err != nil {
			t.Fatal(err)
		}
		if text := p.read("out/" + RuntimeWiringNamespace + "/runtime.go"); !strings.Contains(text, "&service.Membership{FromSubject: true}") || !strings.Contains(text, "service.ReadMembersIssuer(declared)") {
			t.Error("the generated wiring does not fill the list from the subject")
		}
	})
}
