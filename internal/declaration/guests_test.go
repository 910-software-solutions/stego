package declaration

import (
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// guestsDeclaration and guestsSchema are a service in which a member shares one engagement with a person of another
// tenant: a partner writes notes under it, and a reader only reads.
const guestsDeclaration = `kind: service
name: tuner
archetype: rest-crud
language: go
authorization: {provider: spicedb, schema_path: schema.zed, subject_from_identity: user}
tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
  guests: {permission: see_guests}
entities:
  - name: Engagement
    resource_type: engagement
    permissions: {create: public, read: view, list: view, update: manage, delete: manage}
    public_reasons: {create: each member may start an engagement}
    relationships:
      - {relation: owner, subject_source: caller, subject_type: user}
    shares:
      partner: {given_by: manage}
      reader: {given_by: manage}
    fields:
      - {name: title, type: string, unique: true}
      - {name: owner_id, type: string, optional: true}
  - name: Note
    resource_type: note
    permissions: {create: public, read: view, list: view, update: edit, delete: edit}
    public_reasons: {create: decided on contribute of its engagement}
    references:
      engagement_id: {relation: engagement, permission: contribute}
    relationships:
      - {relation: author, subject_source: caller, subject_type: user}
    fields:
      - {name: engagement_id, type: ref, to: Engagement}
      - {name: text, type: string}
      - {name: label, type: string, optional: true, unique_composite: [engagement_id, label]}
  - name: Setting
    fields:
      - {name: value, type: string}
collections:
  engagements: {entity: Engagement, operations: [create, read, list, update, delete]}
  notes: {entity: Note, scope: {engagement_id: Engagement}, operations: [create, read, list, update, delete]}
commands:
  - {name: close, writes: [Engagement], resource_type: engagement, permission: manage, resource_member: id, fill: close}
queries:
  - {name: summary, reads: [Engagement, Note], resource_type: engagement, permission: view, resource_member: id, fill: summary}
`

const guestsSchema = `definition user {}
definition guest {}
definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
	permission see_guests = admin
}
definition engagement {
	relation owner: user
	relation partner: user | guest
	relation reader: user | guest
	permission manage = owner
	permission contribute = owner + partner
	permission view = owner + partner + reader
}
definition note {
	relation engagement: engagement
	relation author: user | guest
	permission view = engagement->view
	permission edit = (author + engagement->manage) & engagement->contribute
}
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
`

// guestsCase is guestsDeclaration and guestsSchema with changes: pairs of a text and its replacement, each found once in
// one of the two.
func guestsCase(t *testing.T, pairs ...string) (*types.ServiceDeclaration, string) {
	t.Helper()
	declaration, schema := guestsDeclaration, guestsSchema
	for i := 0; i < len(pairs); i += 2 {
		switch in, of := strings.Count(declaration, pairs[i]), strings.Count(schema, pairs[i]); {
		case in == 1 && of == 0:
			declaration = strings.Replace(declaration, pairs[i], pairs[i+1], 1)
		case in == 0 && of == 1:
			schema = strings.Replace(schema, pairs[i], pairs[i+1], 1)
		default:
			t.Fatalf("%q is %d times in the declaration and %d times in the schema, want one place", pairs[i], in, of)
		}
	}
	var service types.ServiceDeclaration
	if err := yaml.Unmarshal([]byte(declaration), &service); err != nil {
		t.Fatal(err)
	}
	return &service, schema
}

func guestsFaults(t *testing.T, pairs ...string) []ValidationError {
	t.Helper()
	service, schema := guestsCase(t, pairs...)
	faults := append(validateGuests(service), CheckAuthorization(service, fstest.MapFS{"schema.zed": &fstest.MapFile{Data: []byte(schema)}})...)
	return faults
}

func guestsReach(t *testing.T, pairs ...string) []ShareReach {
	t.Helper()
	service, schema := guestsCase(t, pairs...)
	compiled, err := CompileAuthzSchema("schema.zed", []byte(schema))
	if err != nil {
		t.Fatal(err)
	}
	return GuestReach(service, compiled)
}

func TestGuests(t *testing.T) {
	const (
		person     = "\trelation partner: user | guest\n"
		noteView   = "\tpermission view = engagement->view\n"
		noteEdit   = "permission edit = (author + engagement->manage) & engagement->contribute"
		shares     = "    shares:\n      partner: {given_by: manage}\n      reader: {given_by: manage}\n"
		noteRoutes = "  notes: {entity: Note, scope: {engagement_id: Engagement}, operations: [create, read, list, update, delete]}"
		noteRights = "    permissions: {create: public, read: view, list: view, update: edit, delete: edit}\n"
		noteUpsert = "    permissions: {create: public, read: view, list: view, update: edit, delete: edit, upsert: edit}\n"
		updateNote = "relationships:\n      - {relation: author, subject_source: caller, subject_type: user}\n"
	)
	t.Run("ST-DECL-INV133-T A service in which a guest reaches the shared row and the rows below it is accepted", func(t *testing.T) {
		if faults := guestsFaults(t); len(faults) != 0 {
			t.Errorf("want no fault, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV133-T A tree with two rows above a row is accepted, and so is a giver through an arrow", func(t *testing.T) {
		faults := guestsFaults(t, "relation owner: user\n\trelation partner", "relation above: engagement\n\trelation owner: user\n\trelation partner",
			"permission manage = owner\n", "permission manage = owner + above->manage\n",
			"permission contribute = owner + partner\n", "permission contribute = owner + above->manage + partner\n",
			"permission view = owner + partner + reader\n", "permission view = owner + above->manage + partner + reader + above->view\n",
			"relation author: user | guest\n", "relation author: user | guest\n\trelation parent: note\n", noteView, "\tpermission view = engagement->view + parent->view\n")
		if len(faults) != 0 {
			t.Errorf("want no fault, got %+v", faults)
		}
	})
	for _, c := range []struct {
		name, rule, path, says string
		pairs                  []string
	}{
		{"shares with no guests", ruleGuests, "entities[0].shares.partner", "declares no guests", []string{"  guests: {permission: see_guests}\n", ""}},
		{"guests with no share", ruleGuests, "tenancy.guests", "no entity has shares", []string{shares, ""}},
		{"no permission of the guests", ruleGuests, "tenancy.guests.permission", "name no permission", []string{"{permission: see_guests}", "{max_people: 5}"}},
		{"a public permission of the guests", ruleGuests, "tenancy.guests.permission", "public", []string{"{permission: see_guests}", "{permission: public}"}},
		{"a permission of the guests that the schema lacks", ruleGuests, "tenancy.guests.permission", "lacks", []string{"{permission: see_guests}", "{permission: see_all}"}},
		{"a permission of the whole service", ruleGuests, "tenancy.guests.permission", "whole service", []string{"{permission: see_guests}", "{permission: retire}"}},
		{"too many guests", ruleGuests, "tenancy.guests.max_guests", "from 1 to 10000", []string{"{permission: see_guests}", "{permission: see_guests, max_guests: 10001}"}},
		{"another word for new tenants", ruleGuests, "tenancy.guests.new_tenants", "write allowed, or not_allowed, or leave it out for allowed", []string{"{permission: see_guests}", "{permission: see_guests, new_tenants: off}"}},
		{"nobody on a row", ruleGuests, "tenancy.guests.max_people", "from 1 to 100", []string{"{permission: see_guests}", "{permission: see_guests, max_people: 0}"}},
		{"a share of an entity with no resource type", ruleGuests, "entities[2].shares.reader", "no resource type", []string{"  - name: Setting\n", "  - name: Setting\n    shares: {reader: {given_by: manage}}\n"}},
		{"a share that is the relationship of the caller", ruleGuests, "entities[0].shares.owner", "relation of its own", []string{"      reader: {given_by: manage}\n", "      reader: {given_by: manage}\n      owner: {given_by: manage}\n"}},
		{"a share that is the relation of a worker", ruleGuests, "entities[0].shares.worker_a", "runtime writes itself", []string{"      reader: {given_by: manage}\n", "      reader: {given_by: manage}\n      worker_a: {given_by: manage}\n"}},
		{"a share with no giver", ruleGuests, "entities[0].shares.partner.given_by", "names no permission", []string{"partner: {given_by: manage}", "partner: {}"}},
		{"a public giver", ruleGuests, "entities[0].shares.partner.given_by", "public", []string{"partner: {given_by: manage}", "partner: {given_by: public}"}},
		{"a giver that the schema lacks", ruleGuests, "entities[0].shares.partner.given_by", "no permission of engagement", []string{"partner: {given_by: manage}", "partner: {given_by: owner}"}},
		{"a giver that everyone is", ruleGuests, "entities[0].shares.partner.given_by", "wildcard", []string{"permission manage = owner\n", "relation all: user:*\n\tpermission manage = owner + all\n"}},
		{"a guest who gives the share", ruleGuests, "entities[0].shares.partner.given_by", "a guest reaches it", []string{"partner: {given_by: manage}", "partner: {given_by: contribute}"}},
		{"a giver who may not contribute", ruleGuests, "entities[0].shares.partner.given_by", "holds contribute too", []string{"permission contribute = owner + partner\n", "relation helper: user\n\tpermission contribute = helper + partner\n"}},
		{"a giver through an arrow who may not view", ruleGuests, "entities[0].shares.partner.given_by", "above->manage holds", []string{"permission manage = owner\n", "relation above: engagement\n\tpermission manage = owner + above->manage\n"}},
		{"a giver with an expiration", ruleGuests, "entities[0].shares.partner.given_by", "expiration", []string{"relation owner: user\n\trelation partner", "relation owner: user with expiration\n\trelation partner", "definition user {}", "use expiration\ndefinition user {}"}},
		{"a share that admits no guest", ruleGuests, "entities[0].shares.partner", "does not admit exactly", []string{person, "\trelation partner: user\n"}},
		{"an entity whose rows are the type guest", ruleGuests, "entities[2].resource_type", "another resource type", []string{"  - name: Setting\n", "  - name: Setting\n    resource_type: guest\n"}},
		{"a guest with permissions", ruleGuests, "authorization.schema_path", "only the type of a person", []string{"definition guest {}", "definition guest {\n\trelation friend: user\n}"}},
		{"a share that admits a group", ruleGuests, "entities[0].shares.partner", "does not admit exactly", []string{person, "\trelation partner: user | guest | service#admin\n"}},
		{"a share that admits every guest", ruleGuests, "entities[0].shares.partner", "does not admit exactly", []string{person, "\trelation partner: user | guest:*\n"}},
		{"a relation with a guest that nobody declares", ruleGuests, "authorization.schema_path", "nothing says who puts a guest there", []string{noteView, "\trelation watcher: user | guest\n" + noteView}},
		{"a guest on the whole tenant", ruleGuests, "authorization.schema_path", "whole tenant", []string{"relation admin: user\n", "relation admin: user | guest\n"}},
		{"a relationship that names a guest", ruleGuests, "entities[1].relationships[0].subject_type", "makes a person a guest", []string{updateNote, strings.Replace(updateNote, "subject_type: user", "subject_type: guest", 1)}},
		{"an arrow to a share", ruleGuests, "authorization.schema_path", "engagement->partner", []string{noteView, "\tpermission view = engagement->view + engagement->partner\n"}},
		{"a subject set of a share", ruleGuests, "authorization.schema_path", "engagement#partner", []string{noteView, "\trelation team: engagement#partner\n" + noteView}},
		{"a command that writes a share", "command-relations", "commands[0].relationships_written[0]", "an invitation gives", []string{"permission: manage, resource_member: id, fill: close", "permission: manage, resource_member: id, fill: close, relationships_written: ['engagement#partner']"}},
		{"members of the type guest", ruleGuests, "authorization.subject_from_identity", "type of the guests", []string{"subject_from_identity: user", "subject_from_identity: guest"}},

		{"a note that stays open after the share", ruleGuestReach, "entities[1].permissions.list", "permission view = (author + engagement->view) & engagement->view", []string{noteView, "\tpermission view = author + engagement->view\n"}},
		{"an exclusion on the way of the guest", ruleGuestReach, "authorization.schema_path", "exclusion", []string{noteView, "\trelation blocked: user\n\tpermission view = engagement->view - blocked\n"}},
		{"an arrow .all() on the way of the guest", ruleGuestReach, "authorization.schema_path", ".all()", []string{noteView, "\tpermission view = engagement.all(view)\n"}},
		{"a query that reads an entity with no decision", ruleGuestReach, "queries[0].reads[2]", "could show the guest each row", []string{"reads: [Engagement, Note]", "reads: [Engagement, Note, Setting]"}},
		{"a query that reads an entity whose read is decided on the row above", ruleGuestReach, "queries[0].reads[2]", "could show the guest each row", []string{"reads: [Engagement, Note]", "reads: [Engagement, Note, Setting]", "      - {name: value, type: string}\n", "      - {name: value, type: string}\n      - {name: note_id, type: ref, to: Note}\n"}},
		{"a command of a guest that names a person", ruleGuestReach, "commands[0].relationships_written[0]", "give a person a right", []string{"writes: [Engagement], resource_type: engagement, permission: manage, resource_member: id, fill: close", "writes: [Note], resource_type: engagement, permission: contribute, resource_member: id, fill: close, relationships_written: ['note#watcher']", noteView, "\trelation watcher: user\n" + noteView}},
		{"a command of a guest that links a note to another engagement", ruleGuestReach, "commands[0].relationships_written[0]", "open the row to the people of another row", []string{"writes: [Engagement], resource_type: engagement, permission: manage, resource_member: id, fill: close", "writes: [Note], resource_type: engagement, permission: contribute, resource_member: id, fill: close, relationships_written: ['note#also']", noteView, "\trelation also: engagement\n\tpermission view = engagement->view + also->view\n"}},
		{"a slot of a guest that links a note to another engagement, in the change of it alone", ruleGuestReach, "slots[0].relationships_written[0]", "open the row to the people of another row", []string{"commands:\n", "slots:\n  - {collection: notes, slot: before_create, gate: [link], relationships_written: ['note#also']}\ncommands:\n", noteView, "\trelation also: engagement\n" + noteView, noteEdit, "permission edit = (author + (engagement->manage & also->view)) & engagement->contribute"}},
		{"a field of a guest that names a person", ruleGuestReach, "entities[1].relationships[1]", "a guest can set the field text", []string{updateNote, updateNote + "      - {relation: watcher, subject_source: field, subject_field: text, subject_type: user}\n", noteView, "\trelation watcher: user\n" + noteView}},
		{"a unique field that a guest writes", ruleGuestReach, "entities[1].fields[1].unique", "unique over the whole tenant", []string{"- {name: text, type: string}", "- {name: text, type: string, unique: true}"}},
		{"a unique key that a guest writes", ruleGuestReach, "entities[1].fields[2].unique_composite", "unique over the whole tenant", []string{"[engagement_id, label]", "[text, label]"}},
		{"an upsert key that a guest writes", ruleGuestReach, "collections.notes.upsert_key", "unique over the whole tenant", []string{noteRights, noteUpsert, noteRoutes, "  notes: {entity: Note, operations: [create, read, list, upsert], upsert_key: [text]}"}},
		{"an upsert that leaves a note open, beside a create on the service", ruleGuestReach, "entities[1].permissions.upsert", "keeps the permission edit", []string{noteRights, strings.Replace(noteUpsert, "create: public", "create: add_note", 1), "permission see_guests = admin", "permission see_guests = admin\n\tpermission add_note = admin",
			noteRoutes, "  notes: {entity: Note, operations: [create, read, list, upsert], upsert_key: [engagement_id, label]}", noteEdit, "permission edit = author"}},
		{"a note that only a query reads and that stays open", ruleGuestReach, "queries[0].permission", "keeps the permission view", []string{noteRoutes, "  notes: {entity: Note, scope: {engagement_id: Engagement}, operations: [create]}", noteView, "\tpermission view = author + engagement->view\n"}},
		{"a permission of a command that stays on a note", ruleGuestReach, "commands[0].permission", "keeps the permission contribute", []string{"permission: manage, resource_member: id, fill: close", "permission: contribute, resource_member: id, fill: close", "writes: [Engagement]", "writes: [Engagement, Note]", "name: title, type: string, unique: true", "name: title, type: string", noteView, noteView + "\tpermission contribute = author\n"}},
		{"a field of a guest that names another row", ruleGuestReach, "entities[1].relationships[1]", "a guest can set the field text", []string{updateNote, updateNote + "      - {relation: also, subject_source: field, subject_field: text, subject_type: engagement}\n", noteView, "\trelation also: engagement\n\tpermission view = engagement->view + also->view\n"}},
		{"the address of a member", ruleGuestReach, "entities[0].fields[1]", "e-mail address", []string{"name: owner_id", "name: created_by"}},
	} {
		rule := map[string]string{ruleGuests: "ST-DECL-INV133-T", "command-relations": "ST-DECL-INV133-T", ruleGuestReach: "ST-DECL-INV134-T"}[c.rule]
		t.Run(rule+" Refused: "+c.name, func(t *testing.T) {
			faults := guestsFaults(t, c.pairs...)
			if !slices.ContainsFunc(faults, func(f ValidationError) bool {
				return f.Rule == c.rule && f.Path == c.path && strings.Contains(f.Message, c.says)
			}) {
				t.Errorf("want a fault %s at %s that says %q, got:", c.rule, c.path, c.says)
				for _, f := range faults {
					t.Errorf("  %s %s: %s", f.Rule, f.Path, f.Message)
				}
			}
		})
	}
	t.Run("ST-DECL-INV134-T Each share says what it opens, with the rows that the guest then creates", func(t *testing.T) {
		got := guestsReach(t)
		want := map[string]string{
			"partner": "list of Engagement, read of Engagement, create of Note, delete of Note, list of Note, read of Note, update of Note, the query summary",
			"reader":  "list of Engagement, read of Engagement, list of Note, read of Note, the query summary",
		}
		for _, r := range got {
			if r.Entity != "Engagement" || r.String() != want[r.Relation] {
				t.Errorf("the share %s of %s opens %s, want %s", r.Relation, r.Entity, r, want[r.Relation])
			}
		}
		if len(got) != 2 {
			t.Errorf("want 2 shares, got %d", len(got))
		}
	})
	t.Run("ST-DECL-INV134-T A release that opens more to a share says it, and one that opens less says nothing", func(t *testing.T) {
		less, more := guestsReach(t), guestsReach(t, "update: manage, delete: manage", "update: contribute, delete: manage", ", unique: true", "")
		if got := GuestReachChanges(less, more); len(got) != 1 || !strings.Contains(got[0], "the share partner of Engagement now opens update of Engagement too") {
			t.Errorf("more: %q", got)
		}
		if got := GuestReachChanges(more, less); len(got) != 0 {
			t.Errorf("less: %q", got)
		}
	})
	t.Run("ST-DECL-INV134-T A command of a guest may link a note to a row that gives nobody a right", func(t *testing.T) {
		if faults := guestsFaults(t, "writes: [Engagement], resource_type: engagement, permission: manage, resource_member: id, fill: close", "writes: [Note], resource_type: engagement, permission: contribute, resource_member: id, fill: close, relationships_written: ['note#also']",
			noteView, "\trelation also: engagement\n"+noteView); len(faults) != 0 {
			t.Errorf("want no fault, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV133-T A share that nobody gives any more is accepted", func(t *testing.T) {
		if faults := guestsFaults(t, "partner: {given_by: manage}", "partner: {given_by: none}"); len(faults) != 0 {
			t.Errorf("want no fault, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV133-T The type guest is no person type and no person of a field, also in a service with no guests, and a row can have it", func(t *testing.T) {
		service := func(person, subject, row string) *types.ServiceDeclaration {
			return &types.ServiceDeclaration{Authorization: &types.Authorization{SubjectFromIdentity: person}, Entities: []types.Entity{
				{Name: "Stay", EntityAuthorization: types.EntityAuthorization{ResourceType: "stay",
					Relationships: []types.Relationship{{Relation: "sleeper", SubjectSource: types.SubjectSourceField, SubjectField: "who", SubjectType: subject}}}},
				{Name: "Row", EntityAuthorization: types.EntityAuthorization{ResourceType: row}}}}
		}
		for _, c := range []struct {
			person, subject, row, path string
		}{{"guest", "user", "room", "authorization.subject_from_identity"}, {"user", "guest", "room", "entities[0].relationships[0].subject_type"}, {"user", "guest", "guest", ""}, {"user", "user", "room", ""}} {
			faults := validateGuests(service(c.person, c.subject, c.row))
			if c.path == "" && len(faults) != 0 || c.path != "" && (len(faults) != 1 || faults[0].Path != c.path) {
				t.Errorf("the members %s, the field %s and the rows %s give %+v, want a fault at %q", c.person, c.subject, c.row, faults, c.path)
			}
		}
	})
	t.Run("ST-DECL-EN32 The invitations of the guests have the sign-in, the life and the number of those of the members, and the settings report gives each", func(t *testing.T) {
		const from = "permission: see_guests"
		for _, c := range []struct{ setting, path string }{{"recent_sign_in: {within: 30s}", "recent_sign_in.within"}, {"recent_sign_in: {proof: issued_at}", "recent_sign_in.reason"},
			{"invitation_life: 169h", "invitation_life"}, {"open_invitations: 0", "open_invitations"}, {"open_invitations: 1001", "open_invitations"}} {
			faults := guestsFaults(t, from, from+", "+c.setting)
			if len(faults) != 1 || faults[0].Path != "tenancy.guests."+c.path {
				t.Errorf("%s gives %+v, want one fault at %s", c.setting, faults, c.path)
			}
		}
		if faults := guestsFaults(t, from, from+", recent_sign_in: {within: 1h}, invitation_life: 1h, open_invitations: 5"); len(faults) != 0 {
			t.Errorf("good settings give %+v", faults)
		}
		service, _ := guestsCase(t)
		got := map[string]Setting{}
		for _, s := range tenancySettings(service) {
			got[s.Path] = s
		}
		for path, value := range map[string]string{"recent_sign_in.within": "15m", "recent_sign_in.proof": "auth_time", "invitation_life": "168h", "open_invitations": "100", "max_guests": "1000", "max_people": "20", "new_tenants": "allowed"} {
			if s := got["tenancy.guests."+path]; s.Value != value || !s.Default {
				t.Errorf("tenancy.guests.%s is %+v, want the default %s", path, s, value)
			}
		}
	})
	t.Run("ST-DECL-EN32 The example of the guide passes, with each setting, and its schema compiles", func(t *testing.T) {
		guide, err := os.ReadFile("../../docs/guests.md")
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(string(guide), "```yaml\n")
		declared, rest, _ := strings.Cut(rest, "```")
		_, rest, _ = strings.Cut(rest, "```\n")
		schema, _, _ := strings.Cut(rest, "```")
		service := types.ServiceDeclaration{Authorization: &types.Authorization{Provider: "spicedb", SchemaPath: "schema.zed", SubjectFromIdentity: "user"}}
		if err := yaml.Unmarshal([]byte(declared), &service); err != nil {
			t.Fatal(err)
		}
		if faults := validateGuests(&service); len(faults) != 0 || service.Tenancy.Guests == nil || len(service.Entities[0].Shares) != 2 {
			t.Errorf("the example gives %+v", faults)
		}
		if _, err := CompileAuthzSchema("schema.zed", []byte("definition user {}\n"+schema)); err != nil {
			t.Error(err)
		}
	})
	t.Run("ST-DECL-EN32 Guests are refused where no part of the service serves them, and the numbers have defaults", func(t *testing.T) {
		service, _ := guestsCase(t)
		if faults := validateGuestsServed(service, Facts{GuestsUnserved: true}); len(faults) != 1 || faults[0].Path != "tenancy.guests" {
			t.Errorf("want one fault at tenancy.guests, got %+v", faults)
		}
		if faults := validateGuestsServed(service, Facts{}); len(faults) != 0 {
			t.Errorf("want no fault where they are served, got %+v", faults)
		}
		if g := service.Tenancy.Guests; g.Guests() != 1000 || g.People() != 20 {
			t.Errorf("the defaults are %d guests and %d people, want 1000 and 20", g.Guests(), g.People())
		}
	})
}
