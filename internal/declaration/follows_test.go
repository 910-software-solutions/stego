package declaration

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// followsService is a declaration in which a task goes with its project, a comment and a check, an entity with no
// resource type, go with their task, and a file goes with its comment.
const followsService = `kind: service
name: follows-svc
archetype: rest-crud
language: go
base_path: /api/work/v1
tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
entities:
  - name: Project
    resource_type: project
    permissions: {read: view, list: view, delete: remove}
    fields:
      - {name: name, type: string}
  - name: Task
    resource_type: task
    permissions: {read: view, list: view, delete: remove}
    references:
      project_id: {relation: project, permission: add, follows: true}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: name, type: string}
  - name: Comment
    resource_type: comment
    permissions: {read: view, list: view, delete: remove}
    references:
      task_id: {relation: task, permission: add, follows: true}
    fields:
      - {name: task_id, type: ref, to: Task}
      - {name: text, type: string}
  - name: Check
    references:
      task_id: {permission: add, follows: true}
    fields:
      - {name: task_id, type: ref, to: Task}
      - {name: text, type: string}
  - name: Picture
    resource_type: picture
    permissions: {read: view, list: view, delete: remove}
    references:
      comment_id: {relation: comment, permission: add, follows: true}
    fields:
      - {name: comment_id, type: ref, to: Comment, optional: true}
      - {name: name, type: string}
collections:
  projects:
    entity: Project
    operations: [read, delete]
  comments:
    entity: Comment
    operations: [read, list, delete]
  tasks:
    entity: Task
    operations: [read, delete]
  pictures:
    entity: Picture
    operations: [read, delete]
commands:
  - name: check-task
    resource_type: task
    permission: add
    writes: [Check]
    resource_member: task_id
    reads: [Task]
    fill: check
`

const followsSchema = `definition user {}
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}
definition project {
	relation owner: user
	permission add = owner
	permission view = owner
	permission remove = owner
}
definition task {
	relation project: project
	relation assignee: user
	permission add = project->add + assignee
	permission view = project->view + assignee
	permission remove = project->remove
}
definition comment {
	relation task: task
	relation author: user
	permission add = author + task->add
	permission view = task->view
	permission remove = author + task->remove
}
definition picture {
	relation comment: comment
	permission view = comment->view
	permission remove = comment->remove
}
`

func TestFollows(t *testing.T) {
	faults := func(t *testing.T, service, schema string) []ValidationError {
		t.Helper()
		return slices.DeleteFunc(checkTD03(t, service, schema), func(f ValidationError) bool { return f.Rule != ruleFollows })
	}
	const task, comment, picture = "entities[1].references.project_id.follows", "entities[2].references.task_id.follows", "entities[4].references.comment_id.follows"

	t.Run("ST-DECL-INV130-T A: rows that follow their parent over three references are accepted, with and without a resource type, also by an optional reference, and a declaration with none keeps its YAML and JSON", func(t *testing.T) {
		if got := checkTD03(t, followsService, followsSchema); len(got) != 0 {
			t.Errorf("the declaration has faults: %+v", got)
		}
		service := readTD03(t, followsService)
		for name, field := range map[string]string{"Task": "project_id", "Comment": "task_id", "Check": "task_id", "Picture": "comment_id"} {
			if _, e := entityIndex(service.Entities, name); !e.References[field].Follows {
				t.Errorf("%s does not follow by %s", name, field)
			}
		}
		for _, encode := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
			data, err := encode(types.Reference{Relation: "task", Permission: "add"})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(string(data)), "follows") {
				t.Errorf("a reference with no follows is %s", data)
			}
		}
	})

	t.Run("ST-DECL-INV130-T B: a reference that the declaration does not let follow is refused, naming the entities, the cause and the fix", func(t *testing.T) {
		for _, c := range []struct {
			name, from, to string
			// path is the reference of the one fault, and texts are in its message.
			path  string
			texts []string
		}{
			{"a ledger", "  - name: Picture\n", "  - name: Picture\n    kind: ledger\n", picture, []string{"Picture is a ledger"}},
			{"a shared entity", "  - name: Project\n", "  - name: Project\n    tenant: shared\n", task, []string{"not owned by a tenant"}},
			{"a parent with a resource type that does not follow", "      - {name: text, type: string}\n  - name: Check", "      - {name: text, type: string}\n      - {name: customer_id, type: ref, to: Project}\n  - name: Check", comment,
				[]string{`refers to Project by "customer_id"`, "no decision there", "add follows: true"}},
			{"a row that keeps a follower", "collections:\n", "  - name: Note\n    fields:\n      - {name: picture_id, type: ref, to: Picture, optional: true}\ncollections:\n", picture,
				[]string{`Note refers to Picture by "picture_id"`, "would keep a row of Picture"}},
			{"a row that another row of its entity keeps", "      - {name: comment_id, type: ref, to: Comment, optional: true}\n", "      - {name: comment_id, type: ref, to: Comment, optional: true}\n      - {name: same_as, type: ref, to: Picture, optional: true}\n", picture,
				[]string{`Picture refers to itself by "same_as"`, "an entity of its own that follows both rows"}},
			{"a row that no part of the service writes", "  pictures:\n    entity: Picture\n    operations: [read, delete]\n", "", picture, []string{"no collection, command or worker of the service writes Picture", "add a collection over Picture"}},
			{"a slot of the delete", "collections:\n", "slots:\n  - {collection: comments, slot: before_delete, gate: [x]}\ncollections:\n", comment, []string{"before_delete of comments", "deleted event"}},
		} {
			got := faults(t, change(t, followsService, c.from, c.to), followsSchema)
			if len(got) != 1 || got[0].Path != c.path {
				t.Errorf("%s: want one fault at %s, got %+v", c.name, c.path, got)
				continue
			}
			for _, text := range append(c.texts, "ST-DECL-INV130") {
				if !strings.Contains(got[0].Message, text) {
					t.Errorf("%s: the fault does not name %q: %s", c.name, text, got[0].Message)
				}
			}
		}
	})

	t.Run("ST-DECL-INV130-T H: a link between two rows that follow another one is an entity of its own that follows both, and a tree that follows keeps the reference to the row above", func(t *testing.T) {
		linked := change(t, followsService, "collections:\n", `  - name: Link
    resource_type: link
    permissions: {read: view, list: view, delete: remove}
    references:
      task_id: {relation: task, permission: add, follows: true}
      same_as: {relation: same, permission: view, follows: true}
    fields:
      - {name: task_id, type: ref, to: Task}
      - {name: same_as, type: ref, to: Task}
collections:
  links:
    entity: Link
    operations: [read, delete]
`)
		schema := followsSchema + "definition link {\n	relation task: task\n	relation same: task\n	permission view = task->view\n	permission remove = task->remove + same->remove\n}\n"
		if got := checkTD03(t, linked, schema); len(got) != 0 {
			t.Errorf("a link of two tasks gives %+v", got)
		}
		// A link that says nothing of the second task would keep it.
		if got := faults(t, change(t, linked, "same_as: {relation: same, permission: view, follows: true}", "same_as: {relation: same, permission: view}"), schema); len(got) == 0 {
			t.Error("a link that follows one of its tasks alone is accepted")
		}
	})

	t.Run("ST-DECL-INV130-T K: a row with no resource type follows no row when it is decided on a second one too, with and without a trash, and each of its references names the fix", func(t *testing.T) {
		const check, text = "  - name: Check\n    references:\n      task_id: {permission: add, follows: true}\n    fields:\n      - {name: task_id, type: ref, to: Task}\n", "entities[3].references."
		const remove = "delete: remove}\n    fields:\n      - {name: name, type: string}\n  - name: Task"
		for _, c := range []struct {
			name, reference, field string
			also                   []string
		}{
			{"two rows of one entity", "      other_id: {permission: view, follows: true}\n", "      - {name: other_id, type: ref, to: Task}\n", []string{"task_id", "other_id"}},
			{"rows of two entities", "      other_id: {permission: view, follows: true}\n", "      - {name: other_id, type: ref, to: Comment}\n", []string{"task_id", "other_id"}},
			{"an optional second row", "      other_id: {permission: view, follows: true}\n", "      - {name: other_id, type: ref, to: Comment, optional: true}\n", []string{"task_id", "other_id"}},
			{"a second row that it does not follow", "      other_id: {permission: view}\n", "      - {name: other_id, type: ref, to: Comment}\n", []string{"task_id"}},
		} {
			service := change(t, followsService, check, strings.NewReplacer("    fields:\n", c.reference+"    fields:\n").Replace(check)+c.field)
			for _, service := range []string{service, change(t, service, remove, strings.Replace(remove, "}\n", ", trash: remove, restore: remove}\n    trash: {}\n", 1))} {
				got := slices.DeleteFunc(faults(t, service, followsSchema), func(f ValidationError) bool { return !strings.Contains(f.Message, "Check has no resource type") })
				var paths []string
				for _, f := range got {
					paths = append(paths, strings.TrimSuffix(strings.TrimPrefix(f.Path, text), ".follows"))
					for _, want := range []string{"a right on one proves nothing for the other", "give Check a resource type whose delete permission is a union", "or remove follows", "ST-DECL-INV130"} {
						if !strings.Contains(f.Message, want) {
							t.Errorf("%s: the fault does not say %q: %s", c.name, want, f.Message)
						}
					}
				}
				if !slices.Equal(paths, c.also) {
					t.Errorf("%s: the faults are at %v, want %v", c.name, paths, c.also)
				}
			}
		}
	})

	t.Run("ST-DECL-INV130-T E: the drop of an entity whose rows follow another one is refused, and the drop of one that only refers to it is not", func(t *testing.T) {
		dropped := func(name string) string {
			service := change(t, followsService, "collections:\n", "  - name: Note\n    fields:\n      - {name: project_id, type: ref, to: Project, optional: true}\ncollections:\n  notes:\n    entity: Note\n    operations: [read]\n")
			service = change(t, service, "  - name: "+name+"\n", "  - name: "+name+"\n    dropped_by: gone\n")
			return service + "schema_changes:\n  - {id: gone, kind: drop, entity: " + name + "}\nschema_history:\n  - {change: gone, phase: expand}\n"
		}
		if got := faults(t, dropped("Note"), followsSchema); len(got) != 0 {
			t.Errorf("the drop of Note gives %+v", got)
		}
		got := faults(t, dropped("Picture"), followsSchema)
		if len(got) != 1 || got[0].Path != "entities.Picture.references.comment_id.follows" || !strings.Contains(got[0].Message, "take follows off the reference with a schema change of kind unfollows") {
			t.Errorf("the drop of Picture gives %+v", got)
		}
	})

	t.Run("ST-DECL-INV130-T F: a follows change names a reference that follows and that no add step brings, and has one expand step", func(t *testing.T) {
		const contract = "  - {change: task-follows, phase: contract}\n"
		for _, c := range []struct{ name, changes, before, steps, want string }{
			{"a step for the reference of an existing entity", "  - {id: task-follows, kind: follows, entity: Task, field: project_id}\n", "", "", ""},
			{"a field that is no reference", "  - {id: task-follows, kind: follows, entity: Task, field: name}\n", "", "", "declares no reference of this name"},
			{"no field", "  - {id: task-follows, kind: follows, entity: Task}\n", "", "", "has no field; a follows needs it"},
			{"a contract step", "  - {id: task-follows, kind: follows, entity: Task, field: project_id}\n", "", contract, "has an expand step only"},
			{"the same reference twice", "  - {id: task-follows, kind: follows, entity: Task, field: project_id}\n  - {id: again, kind: follows, entity: Task, field: project_id}\n", "", "  - {change: again, phase: expand}\n", "names the same reference; keep the first one"},
			{"a reference that a later add step brings", "  - {id: task-follows, kind: follows, entity: Task, field: project_id}\n  - {id: task-add, kind: add, entity: Task, field: project_id}\n", "", "  - {change: task-add, phase: expand}\n", "adds the reference in a later step"},
			{"an entity that an add step of a release before brought", "  - {id: task-follows, kind: follows, entity: Task, field: project_id}\n  - {id: task-add, kind: add, entity: Task}\n", "  - {change: task-add, phase: expand}\n", "", ""},
		} {
			got := schemaFaults(t, followsService+"schema_changes:\n"+c.changes+"schema_history:\n"+c.before+"  - {change: task-follows, phase: expand}\n"+c.steps, "schema-change-kind", "schema-change-entity", "schema-step")
			if c.want == "" {
				if len(got) != 0 {
					t.Errorf("%s gives %+v", c.name, got)
				}
			} else if !slices.ContainsFunc(got, func(f ValidationError) bool { return strings.Contains(f.Message, c.want) }) {
				t.Errorf("%s gives %+v, want %q", c.name, got, c.want)
			}
		}
	})

	t.Run("ST-DECL-INV130-T I: an unfollows keeps follows: true at its expand step and has none after its contract step, an upper reference ends with or before the one below it, and the reference can follow again after it", func(t *testing.T) {
		const expand, contract = "  - {change: %, phase: expand}\n", "  - {change: %, phase: contract}\n"
		step := func(form, id string) string { return strings.ReplaceAll(form, "%", id) }
		end := func(id, entity, field string) string {
			return "  - {id: " + id + ", kind: unfollows, entity: " + entity + ", field: " + field + "}\n"
		}
		plain := func(service string, fields ...string) string {
			for _, field := range fields {
				service = change(t, service, field+", follows: true}", field+"}")
			}
			return service
		}
		const project, task, check, picture = "{relation: project, permission: add", "{relation: task, permission: add", "task_id: {permission: add", "{relation: comment, permission: add"
		tasks, pictures := end("task-ends", "Task", "project_id"), end("picture-ends", "Picture", "comment_id")
		comments := end("comment-ends", "Comment", "task_id") + end("check-ends", "Check", "task_id")
		both := step(expand, "comment-ends") + step(expand, "check-ends")
		for _, c := range []struct{ name, service, changes, steps, want string }{
			{"the upper reference at expand", followsService, tasks, step(expand, "task-ends"), ""},
			{"the upper reference at contract", plain(followsService, project), tasks, step(expand, "task-ends") + step(contract, "task-ends"), ""},
			{"follows gone at expand", plain(followsService, project), tasks, step(expand, "task-ends"), "which it keeps until the release with the contract step"},
			{"follows kept at contract", followsService, tasks, step(expand, "task-ends") + step(contract, "task-ends"), "still declares follows: true; remove follows from it"},
			{"a lower reference alone", followsService, pictures, step(expand, "picture-ends"), "Give that reference an unfollows step too"},
			{"each reference on the way", followsService, tasks + comments + pictures, step(expand, "task-ends") + both + step(expand, "picture-ends"), ""},
			{"each reference on the way at contract", plain(followsService, project, task, check, picture), tasks + comments + pictures,
				step(expand, "task-ends") + both + step(expand, "picture-ends") + step(contract, "task-ends") + step(contract, "comment-ends") + step(contract, "check-ends") + step(contract, "picture-ends"), ""},
			{"a field that is no reference", followsService, end("task-ends", "Task", "name"), step(expand, "task-ends"), "a change of kind unfollows names a reference"},
			{"two changes", followsService, tasks + end("again", "Task", "project_id"), step(expand, "task-ends") + step(expand, "again"), "names the same reference; keep the first one"},
			{"a reference that follows again", followsService, tasks + "  - {id: again, kind: follows, entity: Task, field: project_id}\n", step(expand, "task-ends") + step(contract, "task-ends") + step(expand, "again"), ""},
			{"a reference that follows again too early", followsService, tasks + "  - {id: again, kind: follows, entity: Task, field: project_id}\n", step(expand, "task-ends") + step(expand, "again"), "put its contract step before this one"},
			{"the drop of an entity whose rows followed", change(t, change(t, plain(followsService, project, task, check, picture), "  pictures:\n    entity: Picture\n    operations: [read, delete]\n", ""), "  - name: Picture\n", "  - name: Picture\n    dropped_by: gone\n"),
				tasks + comments + pictures + "  - {id: gone, kind: drop, entity: Picture}\n", step(expand, "task-ends") + both + step(expand, "picture-ends") + step(contract, "task-ends") + step(contract, "comment-ends") + step(contract, "check-ends") + step(contract, "picture-ends") + step(expand, "gone"), ""},
		} {
			service := c.service + "schema_changes:\n" + c.changes + "schema_history:\n" + c.steps
			got := faults(t, service, followsSchema)
			if len(got) == 0 {
				got = schemaFaults(t, service, "schema-change-kind", "schema-change-entity", "schema-step")
			}
			if c.want == "" {
				if len(got) != 0 {
					t.Errorf("%s gives %+v", c.name, got)
				}
			} else if !slices.ContainsFunc(got, func(f ValidationError) bool { return strings.Contains(f.Message, c.want) }) {
				t.Errorf("%s gives %+v, want %q", c.name, got, c.want)
			}
		}
	})

	t.Run("ST-DECL-INV130-T C: a way of four references, a circle and a reference of an entity to itself are refused with the way", func(t *testing.T) {
		four := change(t, followsService, "collections:\n", `  - name: Mark
    resource_type: mark
    permissions: {read: view, list: view, delete: remove}
    references:
      picture_id: {relation: picture, permission: view, follows: true}
    fields:
      - {name: picture_id, type: ref, to: Picture}
collections:
  marks:
    entity: Mark
    operations: [read, delete]
`)
		got := faults(t, four, followsSchema+"definition mark {\n	relation picture: picture\n	permission view = picture->view\n	permission remove = picture->remove\n}\n")
		if len(got) != 1 || !strings.Contains(got[0].Message, "Mark to Picture to Comment to Task to Project has 4 such references, and at most 3") {
			t.Errorf("a way of four gives %+v", got)
		}
		circle := change(t, followsService, "      - {name: name, type: string}\n  - name: Task", "      - {name: name, type: string}\n      - {name: main_id, type: ref, to: Task, optional: true}\n  - name: Task")
		circle = change(t, circle, "    permissions: {read: view, list: view, delete: remove}\n    fields:\n      - {name: name", "    permissions: {read: view, list: view, delete: remove}\n    references:\n      main_id: {relation: main, permission: view, follows: true}\n    fields:\n      - {name: name")
		got = faults(t, circle, change(t, followsSchema, "	relation owner: user\n	permission add = owner", "	relation owner: user\n	relation main: task\n	permission add = owner"))
		if !slices.ContainsFunc(got, func(f ValidationError) bool {
			return strings.Contains(f.Message, "Project to Task to Project comes back")
		}) {
			t.Errorf("a circle gives %+v", got)
		}
		self := change(t, change(t, followsService, "      - {name: text, type: string}\n  - name: Check", "      - {name: text, type: string}\n      - {name: answer_to, type: ref, to: Comment, optional: true}\n  - name: Check"),
			"      task_id: {relation: task, permission: add, follows: true}\n", "      task_id: {relation: task, permission: add, follows: true}\n      answer_to: {relation: above, permission: add, within: task_id, follows: true}\n")
		schema := change(t, followsSchema, "	relation author: user\n", "	relation author: user\n	relation above: comment\n")
		if got := faults(t, self, schema); len(got) != 1 || !strings.Contains(got[0].Message, "declare a tree with this reference") {
			t.Errorf("a reference to itself gives %+v", got)
		}
		tree := change(t, self, "  - name: Comment\n", "  - name: Comment\n    tree: {parent: answer_to}\n")
		if got := faults(t, tree, schema); len(got) != 1 || !strings.Contains(got[0].Message, "the parent of a tree") {
			t.Errorf("the parent of a tree gives %+v", got)
		}
		// A tree whose rows follow another entity by another reference is accepted.
		tree = change(t, tree, "answer_to: {relation: above, permission: add, within: task_id, follows: true}", "answer_to: {relation: above, permission: add, within: task_id}")
		if got := faults(t, tree, schema); len(got) != 0 {
			t.Errorf("a tree that follows its task gives %+v", got)
		}
		// A row of a tree with another task than the row above it would go with that row, and not be hidden with it.
		if got := faults(t, change(t, tree, ", within: task_id", ""), schema); len(got) != 1 || !strings.Contains(got[0].Message, `the reference "answer_to" within: task_id`) {
			t.Errorf("a tree whose rows may name another task than the row above them gives %+v", got)
		}
	})

	t.Run("ST-DECL-INV130-T D: a delete that the schema does not prove for each row that follows is refused, naming the permission and the fix", func(t *testing.T) {
		for _, c := range []struct {
			name, service, serviceTo, schema, schemaTo, path string
			texts                                            []string
		}{
			{name: "a delete of the author alone", schema: "remove = author + task->remove", schemaTo: "remove = author", path: comment, texts: []string{"does not prove", "make remove of comment a union with the term task->remove"}},
			{name: "a delete of who also adds", schema: "remove = author + task->remove", schemaTo: "remove = (author + task->remove) & add", path: comment, texts: []string{"does not prove"}},
			{name: "another permission above", schema: "remove = author + task->remove", schemaTo: "remove = author + task->add", path: comment, texts: []string{"does not prove"}},
			{name: "a relation that admits a person", schema: "relation task: task\n", schemaTo: "relation task: task | user\n", path: comment, texts: []string{"does not admit only task"}},
			{name: "no permission of the row", service: "    resource_type: comment\n    permissions: {read: view, list: view, delete: remove}", serviceTo: "    resource_type: comment\n    permissions: {read: view, list: view}", path: comment, texts: []string{"Comment names no permission for delete"}},
			{name: "no permission above", service: "    resource_type: project\n    permissions: {read: view, list: view, delete: remove}", serviceTo: "    resource_type: project\n    permissions: {read: view, list: view}", path: task, texts: []string{"Project names no permission for delete"}},
			{name: "a public delete above", service: "    resource_type: project\n    permissions: {read: view, list: view, delete: remove}", serviceTo: "    resource_type: project\n    permissions: {read: view, list: view, delete: public}\n    public_reasons: {delete: x}", path: task, texts: []string{"is public"}},
		} {
			service, schema := followsService, followsSchema
			if c.service != "" {
				service = change(t, service, c.service, c.serviceTo)
			}
			if c.schema != "" {
				schema = change(t, schema, c.schema, c.schemaTo)
			}
			got := slices.DeleteFunc(faults(t, service, schema), func(f ValidationError) bool { return f.Path != c.path })
			if len(got) != 1 {
				t.Errorf("%s: want one fault at %s, got %+v", c.name, c.path, got)
				continue
			}
			for _, text := range append(c.texts, "ST-DECL-INV130") {
				if !strings.Contains(got[0].Message, text) {
					t.Errorf("%s: the fault does not name %q: %s", c.name, text, got[0].Message)
				}
			}
		}
	})
	t.Run("ST-DECL-INV130-T J: a row goes to the trash with the row that it follows when the schema proves the trash for it, and no rule holds a value of a row that is away", func(t *testing.T) {
		const project, taskEntity = "    resource_type: project\n    permissions: {read: view, list: view, delete: remove}", "    resource_type: task\n    permissions: {read: view, list: view, delete: remove}"
		// trashed gives an entity a trash whose permission is the named one.
		trashed := func(entity, permission string) string {
			return strings.Replace(entity, "}", ", trash: "+permission+", restore: "+permission+"}\n    trash: {keep_for: 30d}", 1)
		}
		const taskName, text = "to: Project}\n      - {name: name, type: string}", "to: Task}\n      - {name: text, type: string}"
		base := change(t, followsService, project, trashed(project, "remove"))
		for _, c := range []struct {
			name, from, to, path string
			texts                []string
		}{
			{name: "a trash of who may delete"},
			{name: "a trash of who may only add", from: trashed(project, "remove"), to: trashed(project, "add"), path: task, texts: []string{"who may trash a row of Project may delete each row of Task that follows it", "the term project->add"}},
			{name: "a row below with a trash of its own", from: taskEntity, to: trashed(taskEntity, "add"), path: task, texts: []string{"who may trash a row of Project may trash each row of Task"}},
			{name: "a unique field of a row below", from: taskName, to: strings.Replace(taskName, "string}", "string, unique: true}", 1), path: task, texts: []string{"the unique field name is wider than the rows of one Project", `put "project_id" in the key`}},
			{name: "a field that is unique in the row above", from: taskName, to: strings.Replace(taskName, "string}", "string, unique_composite: [project_id, name]}", 1)},
			{name: "a unique field of a row below that one", from: text, to: strings.Replace(text, "string}", "string, unique: true}", 1), path: comment, texts: []string{"wider than the rows of one Task"}},
		} {
			service := base
			if c.from != "" {
				service = strings.Replace(base, c.from, c.to, 1)
				if service == base {
					t.Fatalf("%s: the declaration does not hold %q", c.name, c.from)
				}
			}
			got := slices.DeleteFunc(checkTD03(t, service, followsSchema), func(f ValidationError) bool { return f.Rule != ruleFollows && f.Rule != ruleEntityMarks })
			if c.path == "" {
				if len(got) != 0 {
					t.Errorf("%s gives %+v", c.name, got)
				}
				continue
			}
			i := slices.IndexFunc(got, func(f ValidationError) bool { return f.Path == c.path })
			if i < 0 {
				t.Errorf("%s: want a fault at %s, got %+v", c.name, c.path, got)
				continue
			}
			for _, text := range c.texts {
				if !strings.Contains(got[i].Message, text) {
					t.Errorf("%s: the fault does not name %q: %s", c.name, text, got[i].Message)
				}
			}
		}
	})
}
