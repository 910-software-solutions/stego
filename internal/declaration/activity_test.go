package declaration

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

// activityFiles gives ST-DECL-TD03 with a collection that serves activity and viewers, a permission for each, the
// permission see_deleted of the service-level resource for the activity of a deleted row, and a scoped collection of
// todos in a project.
func activityFiles(t *testing.T) (service, schema string) {
	t.Helper()
	service, schema = td03Files(t)
	service = change(t, service, "list: view}\n", "list: view, activity: see_history, viewers: see_viewers}\n    activity_after_delete: see_deleted\n    viewers_after_erasure: see_erased\n")
	service = change(t, service, "operations: [create, read, update, delete, list]", "operations: [create, read, update, delete, list, activity, viewers]")
	schema = change(t, schema, "permission edit = owner\n", "permission edit = owner\n\tpermission see_history = owner\n\tpermission see_viewers = owner\n")
	schema = change(t, schema, "permission retire = operator\n", "permission retire = operator\n\trelation auditor: user\n\tpermission see_deleted = auditor\n\tpermission see_erased = auditor & operator\n")
	return service, schema
}

func TestActivityAndViewers(t *testing.T) {
	const inv = "ST-DECL-INV123-T"
	service, schema := activityFiles(t)
	t.Run(inv+" An activity after delete that reaches a wildcard subject is refused, and a feed of a row that reaches one is accepted", func(t *testing.T) {
		everybody := change(t, schema, "relation auditor: user\n", "relation auditor: user | user:*\n")
		expectOneFault(t, checkTD03(t, service, everybody), activityRule, "activity_after_delete", `"Todo"`, `"see_deleted"`, "user:*", "never public")
		expectOneFault(t, checkTD03(t, service, change(t, schema, "permission see_erased = auditor & operator\n", "relation all: user:*\n\tpermission see_erased = all\n")),
			activityRule, "viewers_after_erasure", `"Todo"`, `"see_erased"`, "user:*", "never public")
		// An intersection with a relation that has no wildcard closes it, and an entity that names no such permission has none.
		expectAccepted(t, checkTD03(t, service, change(t, everybody, "permission see_deleted = auditor\n", "permission see_deleted = auditor & operator\n")))
		expectAccepted(t, checkTD03(t, change(t, service, "    activity_after_delete: see_deleted\n", ""), everybody))
		row := change(t, schema, "permission see_history = owner\n", "relation all: user:*\n\tpermission see_history = all\n")
		expectAccepted(t, checkTD03(t, service, row))
	})
	t.Run(inv+" Activity and viewers with a permission each, and the activity of a deleted row with one of the service-level resource, are accepted", func(t *testing.T) {
		expectAccepted(t, checkTD03(t, service, schema))
		// One permission for both, or the permission of read, is a choice of the author, written out.
		shared := change(t, change(t, service, "see_history", "view"), "see_viewers", "view")
		expectAccepted(t, checkTD03(t, shared, schema))
		expectAccepted(t, checkTD03(t, change(t, service, "    activity_after_delete: see_deleted\n", ""), schema))
	})
	audit := func(text string) string { return service + "audit: {" + text + "}\n" }
	project := func(scope string) string {
		s := change(t, service, "      - {name: owner_id, type: string}\n", "      - {name: owner_id, type: string}\n      - "+scope+"\n")
		s = change(t, s, "entities:\n", "entities:\n  - name: Project\n    fields:\n      - {name: title, type: string}\n    resource_type: folder\n    permissions: {read: view}\n")
		return change(t, s, "    entity: Todo\n", "    entity: Todo\n    scope: {project_id: Project}\n    path_prefix: /projects/{project_id}/todos\n")
	}
	for _, c := range []struct {
		name, service, path string
		texts               []string
	}{
		{"activity over an entity of kind ledger", change(t, service, "  - name: Todo\n", "  - name: Todo\n    kind: ledger\n"), "collections.todos.operations[5]", []string{`"Todo"`, "kind ledger"}},
		{"activity over a shared entity", change(t, service, "  - name: Todo\n", "  - name: Todo\n    tenant: shared\n"), "collections.todos.operations[5]", []string{`"Todo"`, "tenant is shared"}},
		{"viewers over a system entity", change(t, service, "  - name: Todo\n", "  - name: Todo\n    tenant: system\n"), "collections.todos.operations[6]", []string{`"Todo"`, "tenant is system"}},
		{"activity public", change(t, change(t, service, "activity: see_history", "activity: public"), "public_reasons: {", "public_reasons: {activity: we trust all, "), "entities[0].permissions.activity", []string{`"Todo"`, "never public"}},
		{"viewers public", change(t, change(t, service, "viewers: see_viewers", "viewers: public"), "public_reasons: {", "public_reasons: {viewers: we trust all, "), "entities[0].permissions.viewers", []string{`"Todo"`, "never public"}},
		{"activity with the audit off", audit("enabled: false, reason: a demo"), "collections.todos.operations[5]", []string{`"todos"`, "audit is off"}},
		{"activity with the audit at the level metadata", audit("level: metadata"), "collections.todos.operations[5]", []string{`"todos"`, "level metadata", "set audit.level to change"}},
		{"viewers of an entity that no collection reads", change(t, service, "[create, read, update, delete, list, activity, viewers]", "[create, update, delete, list, activity, viewers]"), "collections.todos.operations[5]", []string{`"Todo"`, "serves read"}},
		{"activity after delete with no activity", change(t, service, "list, activity, viewers]", "list, viewers]"), "entities[0].activity_after_delete", []string{`"Todo"`, "no collection over it serves activity"}},
		{"activity after delete public", change(t, service, "activity_after_delete: see_deleted", "activity_after_delete: public"), "entities[0].activity_after_delete", []string{`"Todo"`, "never public"}},
		{"activity after delete with the provision permission", change(t, service, "activity_after_delete: see_deleted", "activity_after_delete: provision"), "entities[0].activity_after_delete", []string{`"provision"`, "tenancy.provisioning.provision"}},
		{"activity after delete with the retire permission", change(t, service, "activity_after_delete: see_deleted", "activity_after_delete: retire"), "entities[0].activity_after_delete", []string{`"retire"`, "tenancy.provisioning.retire"}},
		{"activity after delete with a permission that the service-level resource lacks", change(t, service, "activity_after_delete: see_deleted", "activity_after_delete: see_history"), "entities[0].activity_after_delete", []string{`"see_history"`, "resource type service", "lacks"}},
		{"viewers after erasure with no viewers", change(t, service, "list, activity, viewers]", "list, activity]"), "entities[0].viewers_after_erasure", []string{`"Todo"`, "serves viewers"}},
		{"viewers after erasure public", change(t, service, "viewers_after_erasure: see_erased", "viewers_after_erasure: public"), "entities[0].viewers_after_erasure", []string{`"Todo"`, "never public"}},
		{"viewers after erasure with the retire permission", change(t, service, "viewers_after_erasure: see_erased", "viewers_after_erasure: retire"), "entities[0].viewers_after_erasure", []string{`"retire"`, "tenancy.provisioning.retire"}},
		{"viewers after erasure with a permission that the service-level resource lacks", change(t, service, "viewers_after_erasure: see_erased", "viewers_after_erasure: see_history"), "entities[0].viewers_after_erasure", []string{`"see_history"`, "resource type service", "lacks"}},
		{"activity after delete with a pii scope field", project("{name: project_id, type: ref, to: Project, sensitivity: pii}"), "entities[1].activity_after_delete", []string{`"Todo"`, "project_id", "pii"}},
		{"a command with the name read", service + "commands:\n" + command("read", "writes: [Todo]", "fill: f", "route: POST /read"), "commands[0].name", []string{`command "read"`, `"Todo"`}},
		{"a worker with the name read", service + "workers:\n  - {name: read, writes: [Todo], fill: f, trigger: every 1h}\n", "workers[0].name", []string{`worker "read"`, `"Todo"`}},
		{"viewers kept 0 days", audit("viewers_kept: 0 days"), "audit.viewers_kept", []string{"0 days", "1 to 400"}},
		{"viewers kept 401 days", audit("viewers_kept: 401 days"), "audit.viewers_kept", []string{"401 days", "1 to 400"}},
		{"viewers kept in months", audit("viewers_kept: 3 months"), "audit.viewers_kept", []string{"3 months", "1 to 400"}},
	} {
		t.Run(inv+" "+c.name+" is refused", func(t *testing.T) {
			var faults []ValidationError
			all := 0
			for _, fault := range checkTD03(t, c.service, schema) {
				if fault.Rule != activityRule {
					continue
				}
				all++
				if fault.Path == c.path {
					faults = append(faults, fault)
				}
			}
			// An entity that may serve neither operation gets one fault for each.
			if want := 1 + strings.Count(c.name, " over a"); all != want {
				t.Errorf("want %d faults of the rule %s, got %d", want, activityRule, all)
			}
			if fault := expectOneFault(t, faults, activityRule, c.texts...); fault.Path != c.path {
				t.Errorf("want the fault at %s, got %+v", c.path, fault)
			}
		})
	}
	t.Run(inv+" The bounds of viewers kept, and the names that a service with no activity may use, are accepted", func(t *testing.T) {
		for _, kept := range []string{"1 day", "400 days"} {
			expectAccepted(t, checkTD03(t, audit("viewers_kept: "+kept), schema))
		}
		plain, plainSchema := td03Files(t)
		for _, fault := range checkTD03(t, plain+"commands:\n"+command("read", "writes: [Todo]", "fill: f", "route: POST /read"), plainSchema) {
			if fault.Rule == activityRule {
				t.Errorf("a command with the name read of a service with no activity got %+v", fault)
			}
		}
		for _, fault := range checkTD03(t, project("{name: project_id, type: ref, to: Project}"), schema) {
			if fault.Rule == activityRule {
				t.Errorf("a public scope field got %+v", fault)
			}
		}
	})
	t.Run(inv+" An operation with no permission, one that the schema lacks, no resource type and no authorization are refused by name", func(t *testing.T) {
		expectOneFault(t, checkTD03(t, change(t, service, ", activity: see_history", ""), schema), "authorization-coverage", `"activity"`, `"Todo"`)
		expectOneFault(t, checkTD03(t, change(t, service, "viewers: see_viewers", "viewers: see_all"), schema), "schema-names", `"see_all"`, "viewers")
		expectOneFault(t, checkTD03(t, change(t, service, "    resource_type: document\n", ""), schema), "authorization-coverage", `"Todo"`, "no resource type")
		unbound := change(t, service, "authorization:\n  provider: spicedb\n  schema_path: authz/schema.zed\n  subject_from_identity: user\n", "")
		var paths []string
		for _, fault := range Validate(readTD03(t, unbound)).All() {
			if fault.Rule == activityRule {
				paths = append(paths, fault.Path)
			}
		}
		if got := strings.Join(paths, " "); got != "collections.todos.operations[5] collections.todos.operations[6]" {
			t.Errorf("a declaration with no authorization got activity faults at %q, want one at each operation", got)
		}
	})
	t.Run(inv+" A declaration that names neither gives the same settings and the same stored form as before", func(t *testing.T) {
		plain, _ := td03Files(t)
		decl := readTD03(t, plain+"audit: {level: change}\n")
		data, err := json.Marshal(decl)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"ActivityAfterDelete", "ViewersKept", "activity_after_delete", "viewers_kept", "ViewersAfterErasure", "viewers_after_erasure"} {
			if bytes.Contains(data, []byte(name)) {
				t.Errorf("the stored form of a declaration that does not name it holds %s: %s", name, data)
			}
		}
		if settings := auditSettings(decl); settingValue(settings, "audit.viewers_kept") != nil {
			t.Errorf("the settings of a service with no viewers name audit.viewers_kept: %+v", settings)
		}
		served := readTD03(t, service)
		if got := settingValue(auditSettings(served), "audit.viewers_kept"); got != "90 days" {
			t.Errorf("the settings of a service that serves viewers give viewers_kept %v, want 90 days", got)
		}
		if days, ok := (&types.Audit{ViewersKept: "30 days"}).ViewersKeptDays(); !ok || days != 30 {
			t.Errorf("30 days reads as %d, %v", days, ok)
		}
	})
}

// settingValue gives the value of the setting at the path, or nil.
func settingValue(settings []Setting, path string) any {
	for _, s := range settings {
		if s.Path == path {
			return s.Value
		}
	}
	return nil
}
