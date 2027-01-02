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

// membershipService is the declaration of the service: the collection documents, a
// command and a query, with the proto file and the fills of testdata/revocation_wiring.
const membershipService = `kind: service
name: notes
archetype: rest-crud
language: go
base_path: /api/notes/v1
error_type_base: https://errors.example.com/notes/
# Several people share one tenant, and one person can belong to several: a request selects one with the header
# Stego-Tenant, and the service proves that the person belongs to it (ST-SUP-RC27-OC11).
tenancy:
  kind: pooled
  key: tenant_id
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
	"ST-SUP-RC27-OC34-T05 A person adds a sign-in and takes the first one off on two replicas of a generated service, and a fill gets the same person",
}

// The proof of several people in one tenant through the stego binary (ST-SUP-RC27-OC20): stego apply generates the service
// of membershipService, and the check of testdata/membership_wiring/check runs its migration job and two replicas against
// a local PostgreSQL server and a local SpiceDB container without privilege (ST-STD-LOCAL), with the helpers of the check
// of testdata/self_service.
func TestMembershipWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, membershipSchema, membershipService)
	wiring := p.read("out/" + RuntimeWiringNamespace + "/runtime.go")
	t.Run("ST-SUP-RC27-OC20-T05 The generated wiring states the limit of one person and no claim, and the architecture shows its two routes", func(t *testing.T) {
		for _, want := range []string{"p.OpenPerPerson = 2"} {
			if !strings.Contains(wiring, want) {
				t.Errorf("the generated wiring holds no %s", want)
			}
		}
		if strings.Contains(strings.ToLower(wiring), "tenantclaim") {
			t.Error("the generated wiring states a tenant claim")
		}
		architecture := p.read("architecture/architecture.json")
		for _, want := range []string{`"id": "command:tenant-admins"`, `"subject": "command:tenant-admins"`, `"id": "query:my-tenants"`,
			`"id": "query:my-account"`, `"id": "command:account-add-sign-in"`, `"id": "command:account-detach-sign-in"`} {
			if !strings.Contains(architecture, want) {
				t.Errorf("the architecture holds no %s", want)
			}
		}
	})
	checkMembership(t, p, binary, "TestMembers", membershipChecks)
}

// membershipProject generates and builds the service of the declaration, with the project files of the folders more, and
// gives its project and binary.
func membershipProject(t *testing.T, schema, service string, more ...string) (*wiringProject, string) {
	t.Helper()
	p := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join(revocationFixture, "project"))); err != nil {
		t.Fatal(err)
	}
	for _, folder := range more {
		if err := os.CopyFS(p.dir, os.DirFS(folder)); err != nil {
			t.Fatal(err)
		}
	}
	p.write("authz/schema.zed", schema)
	p.write("service.yaml", service)
	// The fill of the query gives the caller that it sees, so the check can tell one person from two (ST-SUP-RC27-OC34).
	const card = "fills/document-card/fill.go"
	p.write(card, strings.NewReplacer("Title string `json:\"title\"`", "Title string `json:\"title\"`\n\tCaller string `json:\"caller\"`",
		"Title: d.Value().Title}", "Title: d.Value().Title, Caller: h.Principal().Subject().String()}").Replace(p.read(card)))
	p.mustQualifyFills()
	binary := filepath.Join(p.dir, "bin", "service")
	if err := p.release(binary); err != nil {
		t.Fatal(err)
	}
	return p, binary
}

// checkMembership runs the test function name of testdata/membership_wiring/check against the binary of p, and gives the
// result of each of its subtests ids.
func checkMembership(t *testing.T, p *wiringProject, binary, name string, ids []string) {
	t.Helper()
	postgres := tlsPostgres(t)
	for from, to := range map[string]string{"self_service/check/open_test.go": "open_test.go", "membership_wiring/check/member_test.go": "member_test.go", "membership_wiring/check/roles_test.go": "roles_test.go",
		"membership_wiring/check/guests_test.go": "guests_test.go", "guests_wiring/check/wide_test.go": "wide_test.go", "guests_wiring/check/tree_test.go": "tree_guests_test.go", "guests_wiring/check/caller_test.go": "caller_guests_test.go", "membership_wiring/check/many_rows_test.go": "many_rows_test.go"} {
		data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(from)))
		if err != nil {
			t.Fatal(err)
		}
		p.write("out/opencheck/"+to, string(data))
	}
	p.goCommand("mod", "tidy")
	endpoint, key := startWiringSpiceDB(t)
	output, runErr := runTLSCheck(t, p.dir, "./out/opencheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_OPEN_BINARY="+binary),
		"-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^"+name+"$")
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			if !strings.Contains(string(output), "--- PASS: "+name+"/"+strings.ReplaceAll(id, " ", "_")+" ") {
				t.Fatalf("the check did not run and pass (%v):\n%s", runErr, output)
			}
		})
	}
	if runErr != nil && !t.Failed() {
		t.Fatalf("the checks of the generated service: %v\n%s", runErr, output)
	}
}

// manyRowsChecks are the checks of the generated service that TestManyRowsWiring runs.
var manyRowsChecks = []string{
	"ST-SUP-RP11-LC32-T06 The reads of a person stay fast and none fails, while persons with many rows in another tenant run many lists at one time",
}

// The proof of the places of the long searches through the stego binary: as TestMembershipWiring, with a document of
// small expected cardinality.
func TestManyRowsWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	service := strings.Replace(membershipService, "    resource_type: document\n    permissions", "    resource_type: document\n    expected_cardinality: small\n    permissions", 1)
	p, binary := membershipProject(t, membershipSchema, service)
	checkMembership(t, p, binary, "TestManyRows", manyRowsChecks)
}

// The proof that a service with a tree can declare a query: the query component reads in the authorization schema how the
// rights of a tree go down.
func TestTreeQueryWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a generated service")
	}
	t.Parallel()
	service := strings.NewReplacer("      - {name: title, type: string, min_length: 1, max_length: 255}\n", `      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: parent_id, type: ref, to: Document, optional: true}
    tree: {parent: parent_id, max_depth: 8}
    references:
      parent_id: {relation: parent, permission: edit}
`).Replace(membershipService)
	schema := strings.Replace(membershipSchema, "	relation owner: user\n", "	relation owner: user\n	relation parent: document\n", 1)
	t.Run("ST-SUP-RP14-LC04-T09 A service with a tree and a declared query generates and builds, and the read of the query knows the tree", func(t *testing.T) {
		p, _ := membershipProject(t, schema, service)
		if text := p.read("out/queries/queries.go"); !strings.Contains(text, "query.Tree{") {
			t.Errorf("the reads of the query component name no tree:\n%s", text)
		}
	})
}

// membersService and membersSchema are the service of the membership test with the roles manager and editor, which its
// members give each other (ST-DECL-EN29).
var (
	membersService = strings.Replace(membershipService, "authorization:\n", `  members:
    permission: manage_members
    view: see_members
    admin_given_by: manage_admins
    roles:
      manager: {given_by: manage_admins}
      editor: {label: Can write}
    open_invitations: 3
    join:
      domain: {roles: [editor], admin_claim_wait: 72h}
      directory: {roles: [editor, manager]}
    recovery_wait: 5s
authorization:
`, 1)
	membersSchema = strings.Replace(membershipSchema, "	permission create_document = admin\n", `	relation manager: user
	relation editor: user
	relation support: user
	permission manage_admins = admin
	permission manage_members = admin + manager
	permission see_members = admin + manager + editor
	permission create_document = admin + manager + editor
`, 1)
)

// rolesChecks are the checks of the generated service that TestMemberRolesWiring runs.
var rolesChecks = []string{
	"ST-SUP-RC27-OC23-T03 A person opens a tenant, invites another, who accepts, works in it and is removed, with the relay and a real SpiceDB",
	"ST-SUP-RC27-OC35-T04 An administrator gives a person their account back, and they work with the new sign-in on each replica while the old one ends",
	"ST-SUP-RC27-OC24-T07 Nobody gives or takes more than they have, on any replica, and the grant of a removed person ends",
	"ST-SUP-RC27-OC36-T05 The directory of a company brings a person in with the role of their group, and takes them out at once, with the relay and a real SpiceDB",
	"ST-SUP-RC27-OC31-T02 A person of a company joins by its proved domain, works, and does not come back after a removal, with the relay and a real SpiceDB",
}

// The proof of the invitations and the roles through the stego binary: as TestMembershipWiring, with tenancy.members.
func TestMemberRolesWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, membersSchema, membersService)
	checkRolesWiring(t, p)
	checkMembership(t, p, binary, "TestRoles", rolesChecks)
}

// checkRolesWiring checks what the generated wiring, the server and the architecture of membersService state.
func checkRolesWiring(t *testing.T, p *wiringProject) {
	t.Helper()
	t.Run("ST-SUP-RC27-OC22-T05 The generated wiring states the roles, who gives each and the limits, and the architecture shows the routes", func(t *testing.T) {
		// The spaces that align the fields are not of the text.
		wiring := strings.Join(strings.Fields(p.read("out/"+RuntimeWiringNamespace+"/runtime.go")), " ")
		for _, want := range []string{`"admin": {GivenBy: "manage_admins", Givers: []string{"admin"}},`, `"editor": {GivenBy: "manage_members", Givers: []string{"admin", "manager"}, Label: "Can write"},`,
			`"manager": {GivenBy: "manage_admins", Givers: []string{"admin"}},`, "OpenInvitations: 3, MaxMembers: 1000", `Former: []string{"opener", "operator", "support"},`, "SignInWithin: 900000000000", "Life: 604800000000000", "RecoveryWait: 5000000000", `DomainRoles: []string{"editor"}`, `DirectoryRoles: []string{"editor", "manager"}`, "AdminClaimWait: 259200000000000", `SignInProof: "auth_time"`} {
			if !strings.Contains(wiring, want) {
				t.Errorf("the generated wiring holds no %s", want)
			}
		}
		if main := p.read("out/main.go"); !strings.Contains(main, `topMux.Handle("/api/notes/v1/stego/scim/v2/", service.Directory())`) {
			t.Error("the service does not serve the address of the directories outside the verifier")
		}
		architecture := p.read("architecture/architecture.json")
		for _, want := range []string{"command:invite-member", "query:list-invitations", "command:withdraw-invitation", "command:accept-invitation", "query:list-members", "command:set-member-roles", "command:remove-member", "command:leave-tenant",
			"query:list-domains", "command:add-domain", "command:check-domain", "command:set-domain", "command:end-domain", "query:joinable-tenants", "command:join-tenant",
			"query:get-directory", "command:connect-directory", "command:set-directory", "command:end-directory", "command:make-directory-secret", "command:end-directory-secret", "query:list-directory-users",
			"query:list-directory-groups", "command:map-directory-group", "query:get-backups", "command:name-backups", "query:get-company-sign-in", "command:set-company-sign-in", "command:ask-company-proof",
			"command:use-company-proof", "command:refuse-admin-claim",
			"command:recover-member", "command:recover-account", "command:withdraw-recovery", "command:refuse-recovery"} {
			if !strings.Contains(architecture, `"id": "`+want+`"`) {
				t.Errorf("the architecture holds no %s", want)
			}
		}
	})
}

// guestsService and guestsSchema are the service of the membership test whose documents a person can share with a guest
// (ST-DECL-EN32): a partner writes notes under the document, and a reader only reads. Each member of the tenant may be a
// viewer at once, by the wildcard of the members, which a guest must never pass.
var (
	guestsService = strings.NewReplacer("authorization:\n", "  guests: {permission: see_guests, max_people: 3}\nauthorization:\n",
		"collections:\n", `    shares:
      partner: {given_by: edit}
      reader: {given_by: edit}
  - name: Note
    fields:
      - {name: document_id, type: ref, to: Document}
      - {name: text, type: string, min_length: 1, max_length: 255}
    resource_type: note
    permissions: {create: public, read: view, update: edit, delete: edit, list: view}
    public_reasons: {create: decided on contribute of its document}
    references:
      document_id: {relation: document, permission: contribute}
    relationships:
      - {relation: author, subject_source: caller, subject_type: user}
collections:
  notes:
    entity: Note
    scope: {document_id: Document}
    operations: [create, read, update, delete, list]
`).Replace(membershipService)
	guestsSchema = strings.NewReplacer("definition user {}\n", "definition user {}\n\ndefinition guest {}\n", "	permission create_document = admin\n", "	permission create_document = admin\n	permission see_guests = admin\n",
		"	relation viewer: user\n", "	relation viewer: user | user:*\n	relation partner: user | guest\n	relation reader: user | guest\n	permission contribute = owner + partner\n",
		"	permission view = owner + viewer\n", "	permission view = owner + viewer + partner + reader\n",
		"// The operators who", "definition note {\n	relation document: document\n	relation author: user | guest\n	permission view = document->view\n	permission edit = (author + document->edit) & document->contribute\n}\n\n// The operators who").Replace(membershipSchema)
)

// guestsChecks are the checks of the generated service that TestGuestsWiring runs.
var guestsChecks = []string{
	"ST-SUP-RC27-OC39-T04 A person of another tenant accepts one row, reads it and nothing else on any route, and the end takes it away, with the relay and a real SpiceDB",
	"ST-SUP-RC27-OC40-T02 A delete of the row ends its shares and its open invitations, a caller guesses 10 secrets in a minute, and no row holds a secret",
	"ST-SUP-RP04-LC23-T08 A guest gets nothing of another row by any operation of the document, also after one of two shares ended and with a wildcard of the members, and writes under their own row",
}

// The proof of the shares through the stego binary: as TestMembershipWiring, with tenancy.guests and no members.
func TestGuestsWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, guestsSchema, guestsService)
	wiring := p.read("out/" + RuntimeWiringNamespace + "/runtime.go")
	for _, want := range []string{`Permission: "see_guests",`, `GivenBy: map[string]string{"partner": "edit", "reader": "edit"}`, `FOR KEY SHARE`, "MaxGuests: 1000, MaxPeople: 3,"} {
		if !strings.Contains(wiring, want) {
			t.Errorf("the generated wiring holds no %s", want)
		}
	}
	checkMembership(t, p, binary, "TestGuests", guestsChecks)
	checkMembership(t, p, binary, "TestGuestManyRows", []string{
		"ST-SUP-RP11-LC31-T05 The reads of a person stay fast and none fails, while a guest with 19,000 rows in another tenant runs 20 lists at one time",
	})
}

// treeGuestsService and treeGuestsSchema are the service of guestsService whose documents are a tree, and whose notes go with
// their document (ST-SUP-RP10-LC79). A document and a note can each be shared. No row holds a personal value or a file, and
// no worker consumes a message, so the worker role gets each right for the end of a share from the shares alone.
var (
	treeGuestsService = strings.NewReplacer(
		"      - {name: title, type: string, min_length: 1, max_length: 255}\n", `      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: parent_id, type: ref, to: Document, optional: true}
    tree: {parent: parent_id, max_depth: 8}
    references:
      parent_id: {relation: parent, permission: edit}
`,
		"update: edit, delete: edit, list: view}", "update: edit, delete: remove, list: view}",
		"{relation: document, permission: contribute}", "{relation: document, permission: contribute, follows: true}",
		"    relationships:\n      - {relation: author,", "    shares:\n      reader: {given_by: remove}\n    relationships:\n      - {relation: author,",
	).Replace(guestsService)
	treeGuestsSchema = strings.NewReplacer(
		"	permission view = owner + viewer + partner + reader\n", "	relation parent: document\n	permission view = owner + viewer + partner + reader + parent->view\n	permission remove = owner + parent->remove\n",
		"	permission view = document->view\n", "	relation reader: user | guest\n	permission view = document->view + reader + remove\n	permission remove = document->remove\n",
	).Replace(guestsSchema)
)

// treeGuestsChecks are the checks of the generated service that TestTreeGuestsWiring runs.
var treeGuestsChecks = []string{
	"ST-SUP-RP04-LC23-T17 A delete of a document takes the shared document below it and its shared note with it, and ends their shares, their invitations and the stored answers of their guests",
	"ST-SUP-RP04-LC23-T18 A delete of a document with no document below it takes its shared note with it and ends the share",
}

// The proof of the end of the shares of the rows that go with a deleted row, which the outbox worker deletes as the worker
// role.
func TestTreeGuestsWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, treeGuestsSchema, treeGuestsService)
	checkMembership(t, p, binary, "TestTreeGuests", treeGuestsChecks)
}

// trashGuestsService is the service of treeGuestsService whose documents have a trash with an end, and whose new tenants
// allow no guests until their administrator says so.
var trashGuestsService = strings.NewReplacer(
	"guests: {permission: see_guests, max_people: 3}", "guests: {permission: see_guests, max_people: 3, new_tenants: not_allowed}",
	"    tree: {parent: parent_id, max_depth: 8}\n", "    tree: {parent: parent_id, max_depth: 8}\n    trash: {keep_for: 30d}\n",
	"permissions: {create: create_document, read: view, update: edit, delete: remove, list: view}", "permissions: {create: create_document, read: view, update: edit, delete: remove, list: view, trash: remove, restore: remove}",
	"    entity: Document\n    operations: [create, read, update, delete, list]", "    entity: Document\n    operations: [create, read, update, delete, list, trash, restore]",
).Replace(treeGuestsService)

// trashGuestsChecks are the checks of the generated service that TestTrashGuestsWiring runs.
var trashGuestsChecks = []string{
	"ST-SUP-RP04-LC24-T05 In a service whose new tenants allow no guests and that has no members, a tenant starts with none, and who holds the admin relation allows them",
	"ST-SUP-RP04-LC23-T19 The end of the time in the trash ends the shares, the invitations and the stored answers of the guests of the document, of the document below it and of the note that follows, and a document with time left keeps its share",
}

// The proof of the end of the shares of the rows whose time in the trash has ended: the controller deletes the row in the
// trash as the role of the service, and the outbox worker the rows below it as the worker role.
func TestTrashGuestsWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, treeGuestsSchema, trashGuestsService)
	checkMembership(t, p, binary, "TestTrashGuests", trashGuestsChecks)
}

// callerGuestsService is the service of trashGuestsService whose new tenants allow guests, whose documents also have an
// archive, and whose documents and notes say who made them and who wrote them last.
var callerGuestsService = strings.NewReplacer(
	", new_tenants: not_allowed}", "}",
	"    trash: {keep_for: 30d}\n", "    trash: {keep_for: 30d}\n    archive: true\n",
	"trash: remove, restore: remove}", "trash: remove, restore: remove, archive: remove, unarchive: remove}",
	"delete, list, trash, restore]", "delete, list, trash, restore, archive, unarchive]",
	"      - {name: title, type: string, min_length: 1, max_length: 255}\n", "      - {name: title, type: string, min_length: 1, max_length: 255}\n"+callerFields,
	"      - {name: text, type: string, min_length: 1, max_length: 255}\n", "      - {name: text, type: string, min_length: 1, max_length: 255}\n"+callerFields,
).Replace(trashGuestsService)

const callerFields = "      - {name: created_by, type: string, value_from: caller_id}\n      - {name: updated_by, type: string, value_from: last_caller_id}\n"

// callerGuestsChecks are the checks of the generated service that TestCallerGuestsWiring runs.
var callerGuestsChecks = []string{
	"ST-SUP-RP10-LC70-T19 A guest and a member each leave their own ID in a row, a guest reads the ID of a member, and no answer holds an address",
	"ST-SUP-RP10-LC70-T20 An archive, an unarchive, a trash and a restore name who did them, as the audit does, and a row below that only goes along keeps its last person",
}

func TestCallerGuestsWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, treeGuestsSchema, callerGuestsService)
	checkMembership(t, p, binary, "TestCallerGuests", callerGuestsChecks)
}

// wideGuestsService and wideGuestsSchema are the service of guestsService with the other parts that a request of a guest can
// meet: members, a file on each of two entities, who changed and who viewed a row, an upsert, and a command that leaves a
// message for a worker. A partner may use the command and read who changed the row.
var (
	wideGuestsService = strings.NewReplacer(
		"  guests: {permission: see_guests, max_people: 3}\n", `  guests: {permission: see_guests, max_people: 3}
  members:
    permission: manage_members
    view: see_members
    admin_given_by: manage_admins
    roles:
      editor: {label: Can write}
`,
		"  - {component: idempotency, ", "  - {component: worker, accepted_until: 2027-04-30, reason: the generated service runs its declared workers}\n  - {component: idempotency, ",
		"route: POST /documents/{documentId}/viewers", "route: POST /documents/{documentId}/share",
		"import_path: docs/v1/docs.proto}\n", "import_path: docs/v1/docs.proto}\n      - {path: proto/guests.proto, import_path: guests/v1/guests.proto}\n",
		"      - {name: title, type: string, min_length: 1, max_length: 255}\n", `      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: scan, type: file, max_bytes: 1MiB, media_types: [any], sensitivity: public}
`,
		"permissions: {create: create_document, read: view, update: edit, delete: edit, list: view}", "permissions: {create: create_document, read: view, update: edit, delete: edit, list: view, upload: edit, activity: contribute, viewers: edit}",
		"    operations: [create, read, update, delete, list]\ncommands:\n", `    operations: [create, read, update, delete, list, activity, viewers]
commands:
  - name: sign-document
    writes: [Note, Document]
    resource_type: document
    permission: contribute
    resource_member: documentId
    route: POST /documents/{documentId}/sign
    fill: sign-document
    effects:
      - {destination: signs, name: signed}
`,
		"      - {name: text, type: string, min_length: 1, max_length: 255}\n", `      - {name: text, type: string, min_length: 1, max_length: 255}
      - {name: label, type: string, max_length: 40}
      - {name: proof, type: file, max_bytes: 1MiB, media_types: [any], sensitivity: public}
`,
		"permissions: {create: public, read: view, update: edit, delete: edit, list: view}", "permissions: {create: public, read: view, update: edit, delete: edit, list: view, upsert: edit, upload: edit, viewers: edit}",
		"    operations: [create, read, update, delete, list]\n  documents:", "    operations: [create, read, update, delete, list, upsert, viewers]\n    upsert_key: [document_id, label]\n  documents:",
	).Replace(guestsService) + `workers:
  - name: stamp-documents
    trigger: consumes signs
    writes: [Document]
    resource_type: document
    permission: stamp
    fill: stamp-documents
`
	wideGuestsSchema = strings.NewReplacer("definition service {\n", "definition tenant {\n	relation worker_stamp_documents: service_account\n	permission stamp = worker_stamp_documents\n}\n\ndefinition service {\n",
		"	permission create_document = admin\n", "	relation editor: user\n	permission manage_admins = admin\n	permission manage_members = admin\n	permission see_members = admin + editor\n	permission create_document = admin + editor\n",
		"definition document {\n", "definition document {\n	relation tenant: tenant\n	permission stamp = tenant->worker_stamp_documents\n").Replace(guestsSchema)
)

// wideGuestsChecks are the checks of the generated service that TestWideGuestsWiring runs.
var wideGuestsChecks = []string{
	"ST-SUP-RP04-LC23-T11 A guest reads the file of the shared row, writes one of their own row, and gets no byte of another row or after the end",
	"ST-SUP-RP04-LC23-T12 A guest reads who changed the shared row only when their share opens it, and who viewed it never, and is a viewer of the row",
	"ST-SUP-RP04-LC23-T13 An upsert and a command of a guest write under the shared row only, and a message that they left does nothing after the share ended",
	"ST-SUP-RP04-LC23-T14 A list of a guest is the same with 1,100 hidden rows and with 12,000 rows elsewhere, with a filter, an order and a page size",
	"ST-SUP-RC27-OC43-T03 An administrator switches the sharing with guests off and on: a guest is out on each replica, a message that they left does nothing, no invitation is made or accepted, and each share is back after",
	"ST-SUP-RP04-LC23-T15 In a service with members, files, the history, an upsert and a command, no operation gives a guest anything of another row or tells that it is there",
}

// The proof of the guests in a service with each part that a request of theirs can meet.
func TestWideGuestsWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p, binary := membershipProject(t, wideGuestsSchema, wideGuestsService, filepath.Join("testdata", "guests_wiring", "project"))
	checkMembership(t, p, binary, "TestWideGuests", wideGuestsChecks)
}
