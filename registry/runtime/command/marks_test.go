package command

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/rowversion"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// The entities of the tests of the marks: a node of a tree, whose number is unique in the tenant, a note, which is a child
// entity of a node, a link, which has permissions of its own and refers to a node, a project, which is no tree, and a
// task, which refers to a project.
type (
	markNode    struct{ ID, ParentID, Name, Number, Contact string }
	markNote    struct{ ID, NodeID, Text string }
	markLink    struct{ ID, NodeID, Label string }
	markProject struct{ ID, Name, Contact string }
)

const markDDL = `
CREATE TABLE mark_nodes (tenant_id text NOT NULL, id text NOT NULL, parent_id text, name text NOT NULL, number text, contact text NOT NULL DEFAULT '',
  tree_removed_at timestamptz, version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '',
  trashed_at timestamptz, trashed_by text, archived_at timestamptz, archived_by text, trashed_under text, PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, parent_id) REFERENCES mark_nodes (tenant_id, id));
CREATE INDEX mark_nodes_parent ON mark_nodes (tenant_id, parent_id, id);
CREATE UNIQUE INDEX mark_nodes_number_key ON mark_nodes (tenant_id, number) WHERE trashed_at IS NULL AND trashed_under IS NULL;
CREATE INDEX mark_nodes_under ON mark_nodes (tenant_id, trashed_under) WHERE trashed_under IS NOT NULL;
CREATE TABLE mark_notes (tenant_id text NOT NULL, id text NOT NULL, node_id text NOT NULL, text text NOT NULL,
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, node_id) REFERENCES mark_nodes (tenant_id, id));
CREATE TABLE mark_links (tenant_id text NOT NULL, id text NOT NULL, node_id text NOT NULL, label text NOT NULL,
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id));
CREATE TABLE mark_projects (tenant_id text NOT NULL, id text NOT NULL, name text NOT NULL, contact text NOT NULL DEFAULT '',
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '',
  trashed_at timestamptz, trashed_by text, archived_at timestamptz, archived_by text, PRIMARY KEY (tenant_id, id));
CREATE UNIQUE INDEX mark_projects_name_key ON mark_projects (tenant_id, name) WHERE trashed_at IS NULL;
CREATE TABLE mark_tasks (tenant_id text NOT NULL, id text NOT NULL, project_id text NOT NULL, PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, project_id) REFERENCES mark_projects (tenant_id, id));
CREATE TABLE stego.stego_tenants (tenant_id text PRIMARY KEY, retired_at timestamptz);
INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1'), ('t2');
`

var markTables = []string{"mark_nodes", "mark_notes", "mark_links", "mark_projects", "mark_tasks"}

// notTrashed and notArchived are the conditions of a list on the marks. A row below a row in the trash is left out with
// the first one of an entity that frees the values of such rows.
const (
	notTrashed      = ` AND trashed_at IS NULL`
	notTrashedBelow = ` AND trashed_at IS NULL AND trashed_under IS NULL`
	notArchived     = ` AND archived_at IS NULL`
)

// markStatements gives the statements of both marks of a table, as the generator emits them.
func markStatements(table string, tree bool) *Marks {
	change := func(set, where string) string {
		return "UPDATE " + table + " SET " + set + ", version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND " + where +
			" RETURNING version, trashed_at, archived_at"
	}
	m := &Marks{
		Trash: &Trash{Mark: Mark{Set: change("trashed_at = now(), trashed_by = $4", "trashed_at IS NULL"),
			Clear: change("trashed_at = NULL, trashed_by = NULL", "trashed_at IS NOT NULL"), Not: notTrashed, Proved: true},
			KeepFor: 30 * 24 * time.Hour,
			Due: "SELECT id, trashed_at, trashed_by FROM " + table + " WHERE tenant_id = $1 AND trashed_at <= $2 AND ($4::timestamptz IS NULL OR (trashed_at, id) > ($4, $5::text))" +
				" ORDER BY trashed_at, id LIMIT $3"},
		Archive: &Archive{Mark{Set: change("archived_at = now(), archived_by = $4", "archived_at IS NULL"),
			Clear: change("archived_at = NULL, archived_by = NULL", "archived_at IS NOT NULL"), Not: notArchived, Proved: true}},
		Of: "SELECT id, NULL::text, false, trashed_at, archived_at FROM " + table + " WHERE tenant_id = $1 AND id = ANY($2::text[])",
	}
	if tree {
		m.Of = `WITH RECURSIVE up AS (
  SELECT id, parent_id, tree_removed_at, trashed_at, archived_at FROM ` + table + ` WHERE tenant_id = $1 AND id = ANY($2::text[])
  UNION
  SELECT u.* FROM up CROSS JOIN LATERAL (SELECT n.id, n.parent_id, n.tree_removed_at, n.trashed_at, n.archived_at FROM ` + table + ` n
    WHERE n.tenant_id = $1 AND n.id = up.parent_id OFFSET 0) u WHERE up.tree_removed_at IS NULL
) SELECT id, parent_id, tree_removed_at IS NOT NULL, trashed_at, archived_at FROM up`
		m.Trash.Not = notTrashedBelow
		m.Trash.Below = &TrashBelow{
			Set: `WITH RECURSIVE down AS (
  SELECT id FROM ` + table + ` WHERE tenant_id = $1 AND parent_id = $2 AND trashed_at IS NULL
  UNION ALL
  SELECT n.id FROM down JOIN ` + table + ` n ON n.tenant_id = $1 AND n.parent_id = down.id AND n.trashed_at IS NULL
), found AS MATERIALIZED (SELECT id FROM down LIMIT $3), total AS (SELECT count(*) AS n FROM found), freed AS (
  UPDATE ` + table + ` n SET trashed_under = $2 WHERE n.tenant_id = $1 AND n.id = ANY (ARRAY(SELECT id FROM found)) AND (SELECT n FROM total) < $3
) SELECT n FROM total`,
			Taken: `WITH freed AS MATERIALIZED (
  SELECT id, number, count(*) OVER (PARTITION BY number) AS same FROM ` + table + ` WHERE tenant_id = $1 AND trashed_under = $2 AND number IS NOT NULL
) SELECT f.id, 'number' FROM freed f WHERE f.same > 1 OR EXISTS (SELECT 1 FROM ` + table + ` o WHERE o.tenant_id = $1 AND o.number = f.number AND o.trashed_at IS NULL AND o.trashed_under IS NULL)
 ORDER BY f.id LIMIT $3`,
			Clear: `UPDATE ` + table + ` SET trashed_under = NULL WHERE tenant_id = $1 AND trashed_under = $2`,
		}
	}
	return m
}

// withMarks gives the statements of s the columns of the marks.
func withMarks[T any](s EntitySpec[T], m *Marks) EntitySpec[T] {
	for _, text := range []*string{&s.Select, &s.SelectForUpdate, &s.SelectForDelete, &s.Insert, &s.Update} {
		*text = strings.ReplaceAll(*text, "version, authz_token", "version, authz_token, trashed_at, archived_at")
	}
	s.Marks = m
	return s
}

func nullable(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// markNodeSpec is the declaration of the node.
func markNodeSpec() EntitySpec[markNode] {
	s := withMarks(spec("Node", "node", "mark_nodes", []string{"parent_id", "name", "number", "contact"},
		func(s Scanner) (markNode, Meta, error) {
			var v markNode
			var m Meta
			var parent, number sql.NullString
			var trashed, archived sql.NullTime
			err := s.Scan(&v.ID, &parent, &v.Name, &number, &v.Contact, &m.Version, &m.Token, &trashed, &archived)
			v.ParentID, v.Number, m.ID = parent.String, number.String, v.ID
			m.Marks.Trashed, m.Marks.Archived = trashed.Time, archived.Time
			return v, m, err
		},
		func(v markNode) []any {
			return []any{v.ID, nullable(v.ParentID), v.Name, nullable(v.Number), v.Contact}
		},
		func(v markNode) map[string]any {
			return map[string]any{"id": v.ID, "parent_id": v.ParentID, "name": v.Name, "number": v.Number, "contact": v.Contact}
		}), markStatements("mark_nodes", true))
	tree := treeStatements()
	for _, statement := range []*string{&tree.Above, &tree.AboveAll, &tree.Height, &tree.HasBelow, &tree.Mark, &tree.Below, &tree.SelectMarked} {
		*statement = strings.ReplaceAll(*statement, "tree_nodes", "mark_nodes")
	}
	for _, statement := range []*string{&tree.Above, &tree.AboveAll} {
		*statement = strings.NewReplacer("n.tree_removed_at", "n.tree_removed_at, n.trashed_at, n.archived_at", "u.tree_removed_at", "u.tree_removed_at, u.trashed_at, u.archived_at",
			"parent_id, tree_removed_at IS NOT NULL", "parent_id, tree_removed_at IS NOT NULL, trashed_at, archived_at", "parent_id, tree_removed_at", "parent_id, tree_removed_at, trashed_at, archived_at").Replace(*statement)
	}
	s.Tree = &tree
	for _, text := range []*string{&s.Select, &s.SelectForUpdate, &s.SelectForDelete} {
		*text = strings.Replace(*text, "id = $2", "id = $2 AND tree_removed_at IS NULL", 1)
	}
	s.Parent = []Reference[markNode]{{Entity: "Node", ResourceType: "node", ID: func(v markNode) string { return v.ParentID }, Permission: "add",
		Relation: "parent", Field: "parent_id"}}
	s.Relations = []string{"parent", "viewer"}
	s.PII, s.Fields = true, audit.Fields{"contact": audit.PII}
	s.Unique = map[string]string{"mark_nodes_number_key": "number"}
	s.KeyChanged = func(a, b markNode) bool { return a.Number != b.Number }
	s.WithUnique = func(a, b markNode) markNode { a.Number = b.Number; return a }
	s.LockAtMost, s.DeleteRows = 1000, "DELETE FROM mark_nodes WHERE tenant_id = $1 AND id = ANY($2)"
	return s
}

// markEnv is an environment with the tables of the marks and a command that writes each entity.
type markEnv struct {
	*env
	nodes    *Entity[markNode]
	notes    *Entity[markNote]
	links    *Entity[markLink]
	projects *Entity[markProject]
	all      *List[markNode]
	ofNode   *List[markNote]
	cmd      *Command[testProbe]
	keys     atomic.Int64
	races    *treeEnv
}

// markEvents are the change events of the entities, those of the marks for the marked ones.
func markEvents() []ChangeEvents {
	all := changeEventsOf("Node", "Note", "Link", "Project")
	for i := range all {
		if name := "orders." + strings.ToLower(all[i].Entity); all[i].Entity == "Node" || all[i].Entity == "Project" {
			all[i].Trashed, all[i].Restored, all[i].Archived, all[i].Unarchived = name+".trashed", name+".restored", name+".archived", name+".unarchived"
		}
	}
	return all
}

func newMarkEnv(t *testing.T, change func(*EntitySpec[markNode])) *markEnv {
	t.Helper()
	e := &markEnv{env: newEnv(t)}
	e.exec(markDDL)
	for _, table := range markTables {
		e.exec("ALTER TABLE "+table+" ENABLE ROW LEVEL SECURITY", "ALTER TABLE "+table+" FORCE ROW LEVEL SECURITY",
			"CREATE POLICY "+table+"_tenant ON "+table+" USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON "+table+" TO "+e.roles[0])
	}
	e.exec("GRANT SELECT ON stego.stego_tenants TO " + e.roles[0])
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	nodeSpec := markNodeSpec()
	if change != nil {
		change(&nodeSpec)
	}
	var err error
	e.nodes, err = NewEntity(nodeSpec)
	must(err)
	// The mark of a node holds for its notes, and a link may not name a marked node.
	of := markStatements("mark_nodes", true).Of
	noteSpec := spec("Note", "", "mark_notes", []string{"node_id", "text"},
		func(s Scanner) (markNote, Meta, error) {
			var v markNote
			var m Meta
			err := s.Scan(&v.ID, &v.NodeID, &v.Text, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v markNote) []any { return []any{v.ID, v.NodeID, v.Text} },
		func(v markNote) map[string]any {
			return map[string]any{"id": v.ID, "node_id": v.NodeID, "text": v.Text}
		})
	noteSpec.Parent = []Reference[markNote]{{Entity: "Node", ResourceType: "node", ID: func(v markNote) string { return v.NodeID }, Permission: "add",
		ReadPermission: "view", Field: "node_id", Marks: of, Rows: "SELECT id FROM mark_notes WHERE tenant_id = $1 AND node_id = $2 ORDER BY id LIMIT $3"}}
	noteSpec.PII, noteSpec.Fields = true, audit.Fields{"text": audit.PII}
	noteSpec.LockAtMost, noteSpec.DeleteRows = 1000, "DELETE FROM mark_notes WHERE tenant_id = $1 AND id = ANY($2)"
	e.notes, err = NewEntity(noteSpec)
	must(err)
	linkSpec := spec("Link", "link", "mark_links", []string{"node_id", "label"},
		func(s Scanner) (markLink, Meta, error) {
			var v markLink
			var m Meta
			err := s.Scan(&v.ID, &v.NodeID, &v.Label, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v markLink) []any { return []any{v.ID, v.NodeID, v.Label} },
		func(v markLink) map[string]any {
			return map[string]any{"id": v.ID, "node_id": v.NodeID, "label": v.Label}
		})
	linkSpec.Parent = []Reference[markLink]{{Entity: "Node", ResourceType: "node", ID: func(v markLink) string { return v.NodeID }, Permission: "add",
		Field: "node_id", Marks: of}}
	e.links, err = NewEntity(linkSpec)
	must(err)
	projectSpec := withMarks(spec("Project", "project", "mark_projects", []string{"name", "contact"},
		func(s Scanner) (markProject, Meta, error) {
			var v markProject
			var m Meta
			var trashed, archived sql.NullTime
			err := s.Scan(&v.ID, &v.Name, &v.Contact, &m.Version, &m.Token, &trashed, &archived)
			m.ID, m.Marks.Trashed, m.Marks.Archived = v.ID, trashed.Time, archived.Time
			return v, m, err
		},
		func(v markProject) []any { return []any{v.ID, v.Name, v.Contact} },
		func(v markProject) map[string]any {
			return map[string]any{"id": v.ID, "name": v.Name, "contact": v.Contact}
		}), markStatements("mark_projects", false))
	projectSpec.PII, projectSpec.Fields = true, audit.Fields{"contact": audit.PII}
	projectSpec.Relations = []string{"viewer"}
	projectSpec.WithUnique = func(a, b markProject) markProject { a.Name = b.Name; return a }
	projectSpec.Unique = map[string]string{"mark_projects_name_key": "name"}
	e.projects, err = NewEntity(projectSpec)
	must(err)
	const nodeCols, noteCols = "id, parent_id, name, number, contact, version, authz_token, trashed_at, archived_at", "id, node_id, text, version, authz_token"
	if nodeSpec.Marks != nil {
		e.all, err = NewList(e.nodes, ListSpec{Name: "all",
			Read: "SELECT " + nodeCols + " FROM mark_nodes WHERE tenant_id = $1 AND tree_removed_at IS NULL" + notTrashedBelow + notArchived + ` ORDER BY "id" LIMIT $2`,
			Lock: "SELECT " + nodeCols + " FROM mark_nodes WHERE tenant_id = $1 AND id = ANY($2) AND tree_removed_at IS NULL" + notTrashedBelow + notArchived + " ORDER BY id FOR NO KEY UPDATE"})
		must(err)
	}
	e.ofNode, err = NewList(e.notes, ListSpec{Name: "of-node",
		Read:   "SELECT " + noteCols + " FROM mark_notes WHERE tenant_id = $1 AND node_id = $3 ORDER BY id LIMIT $2",
		Lock:   "SELECT " + noteCols + " FROM mark_notes WHERE tenant_id = $1 AND id = ANY($2) AND node_id = $3 ORDER BY id FOR NO KEY UPDATE",
		Values: DeclaredValues(ListValue{Parent: "Node"})})
	must(err)
	// The notes of a node go with it, when it is deleted from the trash.
	e.rt.cfg.Children = []Child{{Entity: e.notes, Deleted: "marks.note.deleted"}}
	e.cmd = e.decided("edit")
	return e
}

func (e *markEnv) specOf(s *CommandSpec[testProbe]) {
	s.RetryOnConflict, s.ChangeEvents, s.LockTimeout = 5, markEvents(), 5*time.Second
	if s.Lists = []AnyList{e.ofNode}; e.all != nil {
		s.Lists = append(s.Lists, e.all)
	}
	s.Relations = []authz.Relation{{ResourceType: "node", Name: "viewer"}, {ResourceType: "project", Name: "viewer"}}
}

// decided is the command with a permission of its own, which each write and locked read decides.
func (e *markEnv) decided(permission string) *Command[testProbe] {
	return e.command("change-marks", func(s *CommandSpec[testProbe]) {
		e.specOf(s)
		s.Permission, s.Resource = permission, &Resource{Type: "service", Service: "marks"}
	}, e.nodes, e.notes, e.links, e.projects)
}

// seed inserts nodes as the superuser, each as id, id<parent, with #number at the end when it has one.
func (e *markEnv) seed(nodes ...string) {
	e.t.Helper()
	for _, n := range nodes {
		n, number, _ := strings.Cut(n, "#")
		id, parent, _ := strings.Cut(n, "<")
		if _, err := e.admin.ExecContext(e.ctx, `INSERT INTO mark_nodes (tenant_id, id, parent_id, name, number, contact) VALUES ('t1', $1, nullif($2, ''), $1, nullif($3, ''), $1 || '@example.com')`,
			id, parent, number); err != nil {
			e.t.Fatalf("seed %s: %v", n, err)
		}
	}
}

// state gives the rows of the tenant t1 in the order of their IDs, each as id<parent#number, with - for the trash, = for
// the archive, ~ for a row whose values the trash above it freed, and ! for one that left the tree.
func (e *markEnv) state() string {
	e.t.Helper()
	var all sql.NullString
	if err := e.admin.QueryRowContext(e.ctx, `SELECT string_agg(id || coalesce('<' || parent_id, '') || coalesce('#' || number, '') || CASE WHEN trashed_at IS NULL THEN '' ELSE '-' END ||
 CASE WHEN archived_at IS NULL THEN '' ELSE '=' END || CASE WHEN trashed_under IS NULL THEN '' ELSE '~' END || CASE WHEN tree_removed_at IS NULL THEN '' ELSE '!' END, ' ' ORDER BY id)
 FROM mark_nodes WHERE tenant_id = 't1'`).Scan(&all); err != nil {
		e.t.Fatal(err)
	}
	return all.String
}

func (e *markEnv) wantState(want string) {
	e.t.Helper()
	if got := e.state(); got != want {
		e.t.Fatalf("the rows are\n%s\nwant\n%s", got, want)
	}
}

type markFill = func(ctx context.Context, h *Handle[testProbe]) error

// do runs the command with the fill, as the person u-7.
func (e *markEnv) do(fill markFill) error { return e.doWith(e.cmd, fill) }

func (e *markEnv) doWith(cmd *Command[testProbe], fill markFill) error {
	_, err := e.run(cmd, e.request("t1", u7(e.t), fmt.Sprintf("k-mark-%d", e.keys.Add(1)), `{}`), fillOf(fill))
	return err
}

func (e *markEnv) must(fill markFill) {
	e.t.Helper()
	if err := e.do(fill); err != nil {
		e.t.Fatal(err)
	}
}

// repo gives the repository of the nodes with the view v.
func (e *markEnv) repo(h *Handle[testProbe], v View) *Repository[markNode] {
	return repo(e.t, h, e.nodes).With(v)
}

// The fills of the four changes, as the generated commands do them.
func (e *markEnv) trash(id string) markFill {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		n, err := e.repo(h, 0).GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		_, err = e.repo(h, 0).Trash(ctx, n)
		return err
	}
}

func (e *markEnv) archive(id string) markFill {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		n, err := e.repo(h, 0).GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		_, err = e.repo(h, 0).Archive(ctx, n)
		return err
	}
}

func (e *markEnv) unarchive(id string) markFill {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		n, err := e.repo(h, 0).GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		_, err = e.repo(h, 0).Unarchive(ctx, n)
		return err
	}
}

// restore restores the node id with the number, when it is not empty, and new numbers for rows below, each as id#number.
func (e *markEnv) restore(id, number string, below ...string) markFill {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		r := e.repo(h, Trashed)
		n, err := r.GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		v := n.Value()
		if number != "" {
			v.Number = number
		}
		var renamed []Renamed[markNode]
		for _, b := range below {
			id, number, _ := strings.Cut(b, "#")
			renamed = append(renamed, Renamed[markNode]{ID: id, Change: func(v markNode) markNode { v.Number = number; return v }})
		}
		_, err = r.Restore(ctx, n, v, renamed...)
		return err
	}
}

// remove deletes the node id through the view v.
func (e *markEnv) remove(id string, v View) markFill {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		n, err := e.repo(h, v).GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		return e.repo(h, v).Delete(ctx, n)
	}
}

// update changes the node id, read through the view v.
func (e *markEnv) update(id string, v View, change func(*markNode)) markFill {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		r := e.repo(h, v)
		n, err := r.GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		value := n.Value()
		change(&value)
		var refs []Ref
		if parent := value.ParentID; parent != "" && parent != n.Value().ParentID {
			p, err := r.With(Trashed).Get(ctx, parent)
			if err != nil {
				return err
			}
			refs = append(refs, p)
		}
		_, err = r.Update(ctx, n, value, refs...)
		return err
	}
}

// refused checks that err is want with the answer, over HTTP and over gRPC, and that the rows are still state.
func (e *markEnv) refused(what string, err, want error, httpStatus int, code, state string) {
	e.t.Helper()
	o := OutcomeOf(err)
	if !errors.Is(err, want) || o.Status != httpStatus || o.Code != code {
		e.t.Fatalf("%s gave %v (%+v), want %v answered %d %s", what, err, o, want, httpStatus, code)
	}
	grpcCode := codes.FailedPrecondition
	switch httpStatus {
	case http.StatusNotFound:
		grpcCode = codes.NotFound
	case http.StatusPreconditionRequired:
		grpcCode = codes.InvalidArgument
	case http.StatusPreconditionFailed:
		grpcCode = codes.Aborted
	}
	if got := status.Convert(o.RPCStatus()); got.Code() != grpcCode || got.Message() != code {
		e.t.Fatalf("%s is over gRPC %v, want %v %s", what, got, grpcCode, code)
	}
	e.wantState(state)
}

func (e *markEnv) archived(what string, err error, state string) {
	e.t.Helper()
	e.refused(what, err, ErrArchived, http.StatusConflict, "row.archived", state)
}

func (e *markEnv) missing(what string, err error, state string) {
	e.t.Helper()
	e.refused(what, err, ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, state)
}

// text reads one text as the superuser.
func (e *markEnv) text(query string, args ...any) string {
	e.t.Helper()
	var out sql.NullString
	if err := e.admin.QueryRowContext(e.ctx, query, args...).Scan(&out); err != nil {
		e.t.Fatal(err)
	}
	return out.String
}

// events gives the actions of the change events of the row, in the order that they were staged.
func (e *markEnv) events(id string) string {
	return e.text(`SELECT string_agg(split_part(kind, '.', 3), ' ' ORDER BY id) FROM stego_outbox.messages WHERE destination = 'kafka' AND convert_from(payload, 'UTF8')::jsonb ->> 'id' = $1`, id)
}

func (e *markEnv) overtake(first, second markFill) (errFirst, errSecond error) {
	e.t.Helper()
	if e.races == nil {
		// One environment for all the races, so each call has a key of its own.
		e.races = &treeEnv{env: e.env, cmd: e.cmd}
	}
	return e.races.overtake(first, second)
}

func TestMarks(t *testing.T) {
	t.Run("ST-SUP-RP10-LC71-T01 Trash and Restore, Archive and Unarchive set and clear the time and the subject ID of the caller for the version that was read, with an audit row and an event, and change no relationship", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1#7")
		marks := func() string {
			return e.text(`SELECT concat_ws(' ', version, trashed_at IS NOT NULL, trashed_by, archived_at IS NOT NULL, archived_by) FROM mark_nodes WHERE id = 'n1'`)
		}
		for _, step := range []struct {
			name, want string
			fill       markFill
		}{
			{"archive", "2 f t u-7", e.archive("n1")},
			{"trash", "3 t u-7 t u-7", e.trash("n1")},
			{"restore", "4 f t u-7", e.restore("n1", "")},
			{"unarchive", "5 f f", e.unarchive("n1")},
		} {
			e.must(step.fill)
			if got := marks(); got != step.want {
				t.Fatalf("after %s the row has %q, want %q", step.name, got, step.want)
			}
		}
		if got := e.events("n1"); got != "archived trashed restored unarchived" {
			t.Errorf("the events are %q", got)
		}
		if n := e.outboxRows("t1", authz.DestinationName); n != 0 {
			t.Errorf("the marks staged %d relationships, want none", n)
		}
		// The audit rows name the caller and, in the state, the mark and who set it.
		audited := e.text(`SELECT string_agg(concat_ws(' ', actor_id, before ? 'trashed_at', before ? 'archived_at', '>', after ->> 'trashed_by', after ->> 'archived_by', after ? 'trashed_at', after ? 'archived_at'), ', ' ORDER BY recorded_at)
 FROM stego.audit_event WHERE action = 'change-marks' AND resource_id = 'n1' AND before IS NOT NULL`)
		if audited != "user:u-7 f f > u-7 f t, user:u-7 f t > u-7 t t, user:u-7 t t > f t, user:u-7 f t > f f" {
			t.Errorf("the audit rows of the marks are %q", audited)
		}
		// The loaded value tells the marks and the version, and a second write of the call goes on from it.
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			r := e.repo(h, 0)
			n, err := r.GetForDelete(ctx, "n1")
			if err != nil {
				return err
			}
			a, err := r.Archive(ctx, n)
			if err != nil {
				return err
			}
			if at, inherited := a.Marks().ArchiveTime(); at.IsZero() || inherited || a.Version() != 6 || a.Value() != n.Value() {
				return fmt.Errorf("the archived value has %+v at version %d", a.Marks(), a.Version())
			}
			tr, err := r.Trash(ctx, a)
			if err != nil {
				return err
			}
			if !tr.Marks().InTrash() || !tr.Marks().InArchive() {
				return fmt.Errorf("the value in the trash has %+v", tr.Marks())
			}
			b, err := r.With(Trashed).Restore(ctx, tr, tr.Value())
			if err != nil {
				return err
			}
			if b.Marks().InTrash() || !b.Marks().InArchive() {
				return fmt.Errorf("the restored value has %+v", b.Marks())
			}
			_, err = r.Unarchive(ctx, b)
			return err
		})
	})

	t.Run("ST-SUP-RP10-LC71-T02 A change of a mark names the version of the row: none is 428, another one 412, and the state that the row has already is refused", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2")
		check := func(names ...string) markFill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				r := e.repo(h, 0)
				n, err := r.GetForDelete(ctx, "n1")
				if err != nil {
					return err
				}
				if err := rowversion.Of(names).Check(n.Version()); err != nil {
					return err
				}
				_, err = r.Trash(ctx, n)
				return err
			}
		}
		e.refused("no version", e.do(check()), rowversion.ErrRequired, http.StatusPreconditionRequired, rowversion.CodeRequired, "n1 n2")
		e.refused("another version", e.do(check(`"2"`)), rowversion.ErrChanged, http.StatusPreconditionFailed, rowversion.CodeChanged, "n1 n2")
		e.refused("a restore of a live row", e.do(e.restore("n1", "")), ErrNotInTrash, http.StatusConflict, "row.not_in_trash", "n1 n2")
		e.refused("an unarchive of a live row", e.do(e.unarchive("n1")), ErrNotArchived, http.StatusConflict, "row.not_archived", "n1 n2")
		e.must(check(`"1"`))
		e.must(e.archive("n2"))
		e.archived("a second archive", e.do(e.archive("n2")), "n1- n2=")
		e.missing("a second trash", e.do(e.trash("n1")), "n1- n2=")
		// Of a caller who may not do it, each of them is the answer of a missing row.
		cmd := e.decided("mark")
		e.decision.setAllow(func(_, action, resource string) bool {
			return action != "mark" || strings.HasPrefix(resource, "service")
		})
		for what, fill := range map[string]markFill{"unarchive": e.unarchive("n2"), "archive": e.archive("n2"), "restore": e.restore("n1", "")} {
			e.missing(what+" with no permission", e.doWith(cmd, fill), "n1- n2=")
		}
	})

	t.Run("ST-SUP-RP10-LC71-T03 Of two changes of one row at one time one is made, and the other one does not write over it", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2", "n3")
		// The second trash waits for the row and then finds it gone.
		first, second := e.overtake(e.trash("n1"), e.trash("n1"))
		if first != nil {
			t.Fatal(first)
		}
		e.missing("the second trash", second, "n1- n2 n3")
		// A locked read that began before the trash waits, and then gives no row, also when nothing is written with it.
		e.must(e.restore("n1", ""))
		first, second = e.overtake(e.trash("n1"), func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := e.repo(h, 0).GetForUpdate(ctx, "n1")
			return err
		})
		if first != nil {
			t.Fatal(first)
		}
		e.missing("the locked read after the trash", second, "n1- n2 n3")
		// An update that began before the trash waits, and then finds the row gone.
		first, second = e.overtake(e.trash("n2"), e.update("n2", 0, func(v *markNode) { v.Name = "late" }))
		if first != nil {
			t.Fatal(first)
		}
		e.missing("the update after the trash", second, "n1- n2- n3")
		// A trash that waits for an update reads the row again, at its new version, and takes it with the new value.
		first, second = e.overtake(e.update("n3", 0, func(v *markNode) { v.Name = "early" }), e.trash("n3"))
		if first != nil || second != nil {
			t.Fatalf("the update gave %v and the trash %v", first, second)
		}
		e.wantState("n1- n2- n3-")
		if got := e.text(`SELECT string_agg(name, ' ' ORDER BY id) FROM mark_nodes`); got != "n1 n2 early" {
			t.Errorf("the names are %q", got)
		}
		// A value that was read with no lock and then changed is a conflict.
		if err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := e.repo(h, 0).Get(ctx, "n1")
			if n != nil || !errors.Is(err, ErrNotFound) {
				return fmt.Errorf("the read gave %v and %v", n, err)
			}
			n, err = e.repo(h, Trashed).Get(ctx, "n1")
			if err != nil {
				return err
			}
			_, err = e.repo(h, Trashed).Restore(ctx, n, n.Value())
			return err
		}); !errors.Is(err, ErrInternal) {
			t.Errorf("a restore of a value with no lock gave %v, want an internal error", err)
		}
	})

	t.Run("ST-SUP-RP10-LC71-T04 A declaration of marks that is not complete is refused", func(t *testing.T) {
		for name, change := range map[string]func(*EntitySpec[markNode]){
			"no resource type": func(s *EntitySpec[markNode]) { s.ResourceType, s.Relations, s.Tree, s.Parent = "", nil, nil, nil },
			"no mark":          func(s *EntitySpec[markNode]) { s.Marks.Trash, s.Marks.Archive, s.WithUnique = nil, nil, nil },
			"no Of":            func(s *EntitySpec[markNode]) { s.Marks.Of = "" },
			"no Set":           func(s *EntitySpec[markNode]) { s.Marks.Trash.Set = "" },
			"a Set with no subject": func(s *EntitySpec[markNode]) {
				s.Marks.Archive.Set = strings.ReplaceAll(s.Marks.Archive.Set, "$4", "''")
			},
			"no Clear":              func(s *EntitySpec[markNode]) { s.Marks.Archive.Clear = "" },
			"no Not":                func(s *EntitySpec[markNode]) { s.Marks.Archive.Not = " " },
			"one Not for both":      func(s *EntitySpec[markNode]) { s.Marks.Archive.Not = s.Marks.Trash.Not },
			"a condition in Select": func(s *EntitySpec[markNode]) { s.Select += notArchived },
			"a condition in the lock": func(s *EntitySpec[markNode]) {
				s.SelectForDelete = strings.Replace(s.SelectForDelete, " FOR", notArchived+" FOR", 1)
			},
			"no WithUnique":                 func(s *EntitySpec[markNode]) { s.WithUnique = nil },
			"WithUnique with no trash":      func(s *EntitySpec[markNode]) { s.Marks.Trash = nil },
			"a time with no Due":            func(s *EntitySpec[markNode]) { s.Marks.Trash.Due = "" },
			"a Due with no time":            func(s *EntitySpec[markNode]) { s.Marks.Trash.KeepFor = 0 },
			"a negative time":               func(s *EntitySpec[markNode]) { s.Marks.Trash.KeepFor = -1 },
			"rows below with no tree":       func(s *EntitySpec[markNode]) { s.Tree = nil },
			"rows below with no Taken":      func(s *EntitySpec[markNode]) { s.Marks.Trash.Below.Taken = "" },
			"a reference with no parameter": func(s *EntitySpec[markNode]) { s.Parent[0].Marks = "SELECT 1" },
		} {
			s := markNodeSpec()
			change(&s)
			if _, err := NewEntity(s); err == nil {
				t.Errorf("%s: the entity is taken", name)
			}
		}
		whole, err := NewEntity(markNodeSpec())
		if err != nil {
			t.Fatal(err)
		}
		for _, not := range []string{notTrashedBelow, notArchived, ""} {
			if _, err := NewList(whole, ListSpec{Name: "all", Read: "SELECT 1 FROM mark_nodes WHERE tenant_id = $1" + not}); err == nil {
				t.Errorf("a list with the condition %q alone is taken", not)
			}
		}
		readOnly := EntitySpec[markNode]{Name: "Node", ResourceType: "node", ReadPermission: "view", ReadOnly: true, Select: "SELECT $1", Scan: markNodeSpec().Scan, Clone: markNodeSpec().Clone,
			ValidID: ValidUUID, Marks: &Marks{Trash: &Trash{Mark: Mark{Not: notTrashed}}, Archive: &Archive{Mark{Not: notArchived}}}}
		if _, err := NewEntity(readOnly); err != nil {
			t.Errorf("a read-only entity with its conditions gave %v", err)
		}
		readOnly.Marks.Trash.Set = "x"
		if _, err := NewEntity(readOnly); err == nil {
			t.Error("a read-only entity that sets a mark is taken")
		}
		// A reference to a marked entity, and a command on a marked row, read the marks.
		note := spec("Note", "", "mark_notes", []string{"node_id"}, func(Scanner) (markNote, Meta, error) { return markNote{}, Meta{}, nil },
			func(markNote) []any { return nil }, func(markNote) map[string]any { return nil })
		note.Parent = []Reference[markNote]{{Entity: "Node", ResourceType: "node", ReadPermission: "view", ID: func(v markNote) string { return v.NodeID }}}
		bare, err := NewEntity(note)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkMarked([]Declared{bare, whole}); err == nil {
			t.Error("a reference to a marked entity that does not read its marks is taken")
		}
		resource := &Resource{Type: "node", Token: "SELECT authz_token FROM mark_nodes WHERE tenant_id = $1 AND id = $2 FOR SHARE", ValidID: ValidUUID}
		cmd := CommandSpec[testProbe]{Name: "x", Writes: []Declared{whole}, Probe: newTestProbe, Permission: "edit", Resource: resource}
		if _, err := NewCommand(cmd); err == nil {
			t.Error("a command on a marked row that does not read its marks is taken")
		}
		resource.Marks = markNodeSpec().Marks.Of
		if _, err := NewCommand(cmd); err != nil {
			t.Errorf("a command on a marked row gave %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC71-T05 An entity with no marks sends the statements that it sent before the marks, and no other one", func(t *testing.T) {
		e := newEnv(t)
		e.exec(`INSERT INTO organizations (tenant_id, id, member_count) VALUES ('t1', 'g1', 1), ('t1', 'g2', 1)`,
			`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o1', 'open')`,
			`INSERT INTO users (tenant_id, id, org_id, email, admin) VALUES ('t1', 'a1', 'g1', 'a1@x', true)`,
			`INSERT INTO reservations (tenant_id, id, order_id, sku) VALUES ('t1', 'r1', 'o1', 's')`)
		cmd := e.command("plain", nil, e.organizations, e.users, e.orders, e.underOrder)
		names := map[string]string{setLockTimeout: "", "SAVEPOINT stego_command_lock": "", "RELEASE SAVEPOINT stego_command_lock": "",
			`SELECT pg_catalog.current_setting('transaction_isolation')`: "",
			e.users.spec.Select: "select", e.users.spec.SelectForUpdate: "for-update", e.users.spec.SelectForDelete: "for-delete", e.users.spec.Insert: "insert",
			e.users.spec.Update: "update", e.users.spec.Delete: "delete", e.admins.spec.Read: "list", e.admins.spec.Lock: "lock",
			e.organizations.spec.Select: "select-org", e.orders.spec.Select: "select-order", e.underOrder.spec.Select: "select-child", e.underOrder.spec.Insert: "insert-child"}
		e.statements.reset()
		if _, err := e.run(cmd, e.request("t1", u7(t), "", `{}`), fillOf(func(ctx context.Context, h *Handle[testProbe]) error {
			users, orgs := repo(t, h, e.users), repo(t, h, e.organizations)
			org, err := orgs.Get(ctx, "g1")
			if err != nil {
				return err
			}
			if _, err := users.Get(ctx, "a1"); err != nil {
				return err
			}
			if _, err := users.With(Trashed|Archived).List(ctx, e.admins.With("g1"), 5); err != nil {
				return err
			}
			if _, err := users.ListForUpdate(ctx, e.admins.With("g1"), nil); err != nil {
				return err
			}
			a, err := users.GetForUpdate(ctx, "a1")
			if err != nil {
				return err
			}
			v := a.Value()
			v.Rank = 9
			if _, err := users.Update(ctx, a, v); err != nil {
				return err
			}
			if _, err := users.Create(ctx, user{ID: "a2", OrgID: org.ID(), Email: "a2@x"}); err != nil {
				return err
			}
			o, err := repo(t, h, e.orders).Get(ctx, "o1")
			if err != nil {
				return err
			}
			child := repo(t, h, e.underOrder)
			if _, err := child.Get(ctx, "r1"); err != nil {
				return err
			}
			if _, err := child.Create(ctx, reservation{ID: "r2", OrderID: "o1", SKU: "s"}, o); err != nil {
				return err
			}
			d, err := users.GetForDelete(ctx, "a2")
			if err != nil {
				return err
			}
			return users.Delete(ctx, d)
		})); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, statement := range e.statements.all() {
			name, known := names[statement]
			switch {
			case strings.Contains(statement, "trashed") || strings.Contains(statement, "archived"):
				t.Errorf("a service with no mark sent %s", statement)
			case !known:
				got = append(got, "other: "+statement)
			case name != "":
				got = append(got, name)
			}
		}
		want := []string{"select-org", "select", "list", "list", "lock", "select", "for-update", "update", "insert", "select-order", "select-child", "insert-child", "select", "for-delete", "delete"}
		if !slices.Equal(got, want) {
			t.Fatalf("the statements are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

// marker is one path to a row of a mark: a fill that reads or writes the row, with what the row must be.
type marker struct {
	name string
	fill markFill
}

// paths gives each path that reads or writes the node id, or a row that names it, with no view.
func (e *markEnv) paths(id string) (reads, writes []marker) {
	refs := func(ctx context.Context, h *Handle[testProbe]) (Loaded[markNode], error) {
		return e.repo(h, Trashed).Get(ctx, id)
	}
	reads = []marker{
		{"Get", func(ctx context.Context, h *Handle[testProbe]) error { _, err := e.repo(h, 0).Get(ctx, id); return err }},
		{"GetForUpdate", func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := e.repo(h, 0).GetForUpdate(ctx, id)
			return err
		}},
		{"GetForDelete", func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := e.repo(h, 0).GetForDelete(ctx, id)
			return err
		}},
		{"Get of a note of it", func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := repo(e.t, h, e.notes).Get(ctx, "note-"+id)
			return err
		}},
		{"GetForUpdate of a note of it", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			_, err = repo(e.t, h, e.notes).GetForUpdate(ctx, "note-"+id, n)
			return err
		}},
	}
	note := func(change func(ctx context.Context, r *Repository[markNote], l Loaded[markNote], n Loaded[markNode]) error) markFill {
		return func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			r := repo(e.t, h, e.notes)
			l, err := r.GetForDelete(ctx, "note-"+id, n)
			if err != nil {
				return err
			}
			return change(ctx, r, l, n)
		}
	}
	writes = []marker{
		{"an update", e.update(id, 0, func(v *markNode) { v.Name = "new" })},
		{"an update that empties a pii field and changes another one", e.update(id, 0, func(v *markNode) { v.Contact, v.Name = "", "new" })},
		{"an update that changes a pii field", e.update(id, 0, func(v *markNode) { v.Contact = "other@example.com" })},
		{"an update that changes nothing", e.update(id, 0, func(*markNode) {})},
		{"a create below it", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			_, err = e.repo(h, 0).Create(ctx, markNode{ID: "new", ParentID: id, Name: "new"}, n)
			return err
		}},
		{"a move below it", e.update("free", 0, func(v *markNode) { v.ParentID = id })},
		{"a link to it", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			_, err = repo(e.t, h, e.links).Create(ctx, markLink{ID: "l-new", NodeID: id}, n)
			return err
		}},
		{"links to it in one call", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			_, err = repo(e.t, h, e.links).CreateAll(ctx, []markLink{{ID: "l-1", NodeID: id}, {ID: "l-2", NodeID: id}}, n)
			return err
		}},
		{"a move of a link to it", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			r := repo(e.t, h, e.links)
			l, err := r.GetForUpdate(ctx, "l-free")
			if err != nil {
				return err
			}
			_, err = r.Update(ctx, l, markLink{ID: "l-free", NodeID: id}, n)
			return err
		}},
		{"a note in it", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			_, err = repo(e.t, h, e.notes).Create(ctx, markNote{ID: "note-new", NodeID: id}, n)
			return err
		}},
		{"an update of a note of it", note(func(ctx context.Context, r *Repository[markNote], l Loaded[markNote], n Loaded[markNode]) error {
			v := l.Value()
			v.Text = "new"
			_, err := r.Update(ctx, l, v, n)
			return err
		})},
		{"a delete of a note of it", note(func(ctx context.Context, r *Repository[markNote], l Loaded[markNote], n Loaded[markNode]) error {
			return r.Delete(ctx, l, n)
		})},
		{"a move of a note out of it", note(func(ctx context.Context, r *Repository[markNote], l Loaded[markNote], n Loaded[markNode]) error {
			free, err := (&Repository[markNode]{st: r.st, entity: e.nodes}).Get(ctx, "free")
			if err != nil {
				return err
			}
			v := l.Value()
			v.NodeID = "free"
			_, err = r.Update(ctx, l, v, n, free)
			return err
		})},
		{"a delete of its notes", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			deleted, err := repo(e.t, h, e.notes).DeleteAll(ctx, e.ofNode.With(n), n)
			if err == nil && deleted == 0 {
				return ErrNotFound
			}
			return err
		}},
		{"a new share", func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := refs(ctx, h)
			if err != nil {
				return err
			}
			_, err = h.Authz().Relate(ctx, n, e.viewer(id))
			return err
		}},
	}
	return reads, writes
}

// viewer is the tuple of a share of the node id with user:u-9.
func (e *markEnv) viewer(id string) authz.Tuple {
	resource, err := authz.NewResource(mustTenant(e.t, "t1"), "node", id)
	if err != nil {
		e.t.Fatal(err)
	}
	return authz.Tuple{Resource: resource, Relation: "viewer", Subject: authz.Subject{Type: "user", ID: "u-9"}}
}

// seedPaths gives the node ids each a note and a link, and a live node and link that a test moves.
func (e *markEnv) seedPaths(ids ...string) {
	e.t.Helper()
	e.seed("free")
	e.exec(`INSERT INTO mark_links (tenant_id, id, node_id, label) VALUES ('t1', 'l-free', 'free', 'x')`)
	for _, id := range ids {
		e.exec(`INSERT INTO mark_notes (tenant_id, id, node_id, text) VALUES ('t1', 'note-`+id+`', '`+id+`', 'secret')`,
			`INSERT INTO mark_links (tenant_id, id, node_id, label) VALUES ('t1', 'l-`+id+`', '`+id+`', 'x')`)
	}
}

// listed gives the IDs of the list of the nodes with the view v.
func (e *markEnv) listed(v View) (ids string) {
	e.t.Helper()
	e.must(func(ctx context.Context, h *Handle[testProbe]) error {
		rows, err := e.repo(h, v).List(ctx, e.all, 100)
		if err != nil {
			return err
		}
		locked, err := e.repo(h, v).ListForUpdate(ctx, e.all, nil)
		if err != nil {
			return err
		}
		names := func(all []Loaded[markNode]) string {
			var out []string
			for _, r := range all {
				m, name := r.Marks(), r.ID()
				if m.InTrash() {
					name += "-"
				}
				if m.InArchive() {
					name += "="
				}
				out = append(out, name)
			}
			return strings.Join(out, " ")
		}
		if ids = names(rows); ids != names(locked) {
			return fmt.Errorf("the list gives %q and the locked list %q", ids, names(locked))
		}
		return nil
	})
	return ids
}

func TestTrashed(t *testing.T) {
	t.Run("ST-SUP-RP10-LC72-T01 Each read and each write of a row in the trash, of a row below it and of its notes is as for a missing row, with the same decisions", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1#1", "n2<n1#2", "n3<n2#3", "none", "n4#4")
		e.seedPaths("n1", "n2", "n3", "none")
		e.must(e.trash("n1"))
		state := e.state()
		// The row that is not there at all has each path too: its ID names nothing.
		decisions := func(fill markFill) string {
			var all []string
			e.decision.setAfter(func(d evaluation) { all = append(all, d.Action+" "+d.Resource) })
			defer e.decision.setAfter(nil)
			_ = e.do(fill)
			return strings.Join(all, ",")
		}
		for _, id := range []string{"n1", "n2", "n3"} {
			reads, writes := e.paths(id)
			for _, p := range slices.Concat(reads, writes) {
				e.missing(id+": "+p.name, e.do(p.fill), state)
			}
			gone, _ := e.paths("gone")
			for i, p := range reads[:4] {
				got, want := decisions(p.fill), strings.ReplaceAll(decisions(gone[i].fill), "gone", id)
				if i == 3 {
					// A missing note is decided on the ID of the note, and one of a hidden node on the node.
					want = strings.ReplaceAll(want, "note-"+id, id)
				}
				if got != want {
					t.Errorf("%s: %s decided %q, and a missing row %q", id, p.name, got, want)
				}
			}
		}
		if n := e.count(`SELECT count(*) FROM mark_links WHERE node_id IN ('n1', 'n2', 'n3') AND id NOT IN ('l-n1', 'l-n2', 'l-n3')`) + e.outboxRows("t1", authz.DestinationName); n != 0 {
			t.Errorf("the refused writes left %d links and relationships", n)
		}
		if got := e.listed(0); got != "free n4 none" {
			t.Errorf("the list gives %q", got)
		}
		// A row of another kind with permissions of its own stays, and can still change its other fields.
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			r := repo(t, h, e.links)
			l, err := r.GetForUpdate(ctx, "l-n1")
			if err != nil {
				return err
			}
			_, err = r.Update(ctx, l, markLink{ID: "l-n1", NodeID: "n1", Label: "new"})
			return err
		})
	})

	t.Run("ST-SUP-RP10-LC72-T02 A worker finds no row in the trash either, and its create that gives no parent is refused", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1")
		e.seedPaths("n1", "n2")
		e.must(e.trash("n1"))
		state := e.state()
		w := e.worker("nightly", "work", nil, e.nodes, e.notes)
		run := func(fill markFill) error {
			return RunWorker(e.ctx, e.rt, w, time.Unix(0, 0).Add(time.Minute), mustTenant(t, "t1"), nil, func(ctx context.Context, _ time.Time, h *Handle[testProbe]) error { return fill(ctx, h) })
		}
		for _, id := range []string{"n1", "n2"} {
			reads, _ := e.paths(id)
			for _, p := range reads {
				if p.name == "GetForUpdate of a note of it" {
					continue
				}
				e.missing(id+": "+p.name, run(p.fill), state)
			}
			// A child with no loaded parent: only the marks as they are now tell.
			e.missing(id+": a note of a worker", run(func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, e.notes).Create(ctx, markNote{ID: "w", NodeID: id})
				return err
			}), state)
		}
	})

	t.Run("ST-SUP-RP10-LC72-T03 A command whose resource is in the trash gets the answer of a missing one whatever its fill does, but for a fill that reads the trash, and a retry gets the first answer", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1", "n9")
		cmd := e.command("on-node", func(s *CommandSpec[testProbe]) {
			e.specOf(s)
			s.Permission, s.Resource = "edit", &Resource{Type: "node", Token: "SELECT authz_token FROM mark_nodes WHERE tenant_id = $1 AND id = $2 FOR SHARE",
				ValidID: func(id string) bool { return id != "" }, Marks: e.nodes.spec.Marks.Of}
		}, e.nodes, e.notes, e.links, e.projects)
		call := func(key, id string, fill markFill) (Result, error) {
			req := e.request("t1", u7(t), key, `{}`)
			req.Resource = id
			return e.run(cmd, req, fillOf(fill))
		}
		if _, err := call("k-trash", "n1", e.trash("n1")); err != nil {
			t.Fatal(err)
		}
		// The retry of the trash finds its answer, although the row is not there any more.
		again, err := call("k-trash", "n1", e.trash("n1"))
		if err != nil || !again.Replayed || string(again.Response.Body) != string(ok.Body) {
			t.Fatalf("the retry gave %+v and %v", again, err)
		}
		state := e.state()
		blind := func(context.Context, *Handle[testProbe]) error { return nil }
		for _, id := range []string{"n1", "n2"} {
			for name, fill := range map[string]markFill{"a fill that reads nothing": blind,
				"a fill that refuses a value": func(ctx context.Context, h *Handle[testProbe]) error {
					_, err := e.repo(h, 0).Create(ctx, markNode{ID: "x"}, nil)
					return errors.Join(err, &invalidError{field: "name"})
				},
				"a fill that writes another row": e.update("n9", 0, func(v *markNode) { v.Name = "side" })} {
				_, err := call("", id, fill)
				if o := OutcomeOf(err); !errors.Is(err, ErrDenied) || o.Status != http.StatusNotFound || o.Code != ErrorCodeDenied {
					t.Errorf("%s on %s gave %v", name, id, err)
				}
			}
		}
		req := e.request("t1", u7(t), "", `{}`)
		req.Resource = "n1"
		if _, err := Run(e.ctx, e.rt, cmd, req, func([]byte) (struct{}, error) { return struct{}{}, ErrBadRequest },
			func(context.Context, struct{}, *Handle[testProbe]) (idempotency.Response, error) { return ok, nil }); !errors.Is(err, ErrDenied) {
			t.Errorf("a body that does not decode gave %v", err)
		}
		e.wantState(state)
		if got := e.text(`SELECT name FROM mark_nodes WHERE id = 'n9'`); got != "n9" {
			t.Errorf("a call on a row in the trash wrote %q", got)
		}
		if _, err := call("", "n1", e.restore("n1", "")); err != nil {
			t.Fatal(err)
		}
		if _, err := call("", "n1", blind); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ST-SUP-RP10-LC72-T04 The unique value of a row in the trash is free, and a restore that meets it taken names the field and changes nothing, until it gives a new value", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1#7", "n2")
		e.must(e.trash("n1"))
		e.must(e.update("n2", 0, func(v *markNode) { v.Number = "7" }))
		err := e.do(e.restore("n1", ""))
		if o := OutcomeOf(err); !errors.Is(err, ErrConflict) || o.Status != http.StatusConflict || o.Field != "number" || o.Reason != ReasonUnique {
			t.Fatalf("the restore gave %v (%+v)", err, o)
		}
		e.wantState("n1#7- n2#7")
		// Only the fields of a unique rule, and no other place.
		change := func(change func(*markNode)) markFill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				n, err := e.repo(h, Trashed).GetForDelete(ctx, "n1")
				if err != nil {
					return err
				}
				v := n.Value()
				change(&v)
				_, err = e.repo(h, Trashed).Restore(ctx, n, v)
				return err
			}
		}
		if err := e.do(change(func(v *markNode) { v.Name = "other" })); !errors.Is(err, ErrInternal) {
			t.Errorf("a restore that changes the name gave %v", err)
		}
		if err := e.do(change(func(v *markNode) { v.ParentID = "n2" })); !errors.Is(err, ErrInvalid) || OutcomeOf(err).Field != "parent_id" {
			t.Errorf("a restore to another place gave %v", err)
		}
		e.wantState("n1#7- n2#7")
		e.must(e.restore("n1", "8"))
		e.wantState("n1#8 n2#7")
		if got := e.events("n1"); got != "trashed restored" {
			t.Errorf("the events are %q", got)
		}
		var payload struct {
			Action string
			Data   map[string]any
		}
		if err := json.Unmarshal([]byte(e.text(`SELECT convert_from(payload, 'UTF8') FROM stego_outbox.messages WHERE kind = 'orders.node.restored'`)), &payload); err != nil || payload.Action != "restored" {
			t.Errorf("the event is %+v (%v)", payload, err)
		}
	})

	t.Run("ST-SUP-RP10-LC72-T05 Of a restore and a create of the same value at one time one gets it, and the other one is told", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1#7", "n2#8")
		create := func(id, number string) markFill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := e.repo(h, 0).Create(ctx, markNode{ID: id, Name: id, Number: number})
				return err
			}
		}
		e.must(e.trash("n1"))
		e.must(e.trash("n2"))
		created, restored := e.overtake(create("c1", "7"), e.restore("n1", ""))
		if created != nil || !errors.Is(restored, ErrConflict) || UniqueKey(restored) != "number" {
			t.Errorf("the create gave %v, and the restore %v", created, restored)
		}
		restored, created = e.overtake(e.restore("n2", ""), create("c2", "8"))
		if restored != nil || !errors.Is(created, ErrConflict) || UniqueKey(created) != "number" {
			t.Errorf("the restore gave %v, and the create %v", restored, created)
		}
		e.wantState("c1#7 n1#7- n2#8")
	})
}

func TestArchived(t *testing.T) {
	t.Run("ST-SUP-RP10-LC73-T01 An archived row, a row below it and its notes are read by their IDs with the time, are in no list, and refuse each write after the decision, also of a worker", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1#1", "n2<n1#2", "n4#4")
		e.seedPaths("n1", "n2")
		e.must(e.archive("n1"))
		state := e.state()
		for _, id := range []string{"n1", "n2"} {
			reads, writes := e.paths(id)
			for _, p := range reads {
				e.must(p.fill)
			}
			for _, p := range writes {
				e.archived(id+": "+p.name, e.do(p.fill), state)
			}
			// A fill that drops the error commits nothing.
			e.archived(id+": a dropped error", e.do(func(ctx context.Context, h *Handle[testProbe]) error {
				if err := e.update("n4", 0, func(v *markNode) { v.Name = "side" })(ctx, h); err != nil {
					return err
				}
				_ = writes[0].fill(ctx, h)
				return nil
			}), state)
		}
		for what, fill := range map[string]markFill{"a delete": e.remove("n2", 0), "a trash": e.trash("n2"), "an archive": e.archive("n2"), "an unarchive": e.unarchive("n2"),
			"a move out": e.update("n2", 0, func(v *markNode) { v.ParentID = "" })} {
			e.archived(what+" of a row below", e.do(fill), state)
		}
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			n1, err := e.repo(h, 0).Get(ctx, "n1")
			if err != nil {
				return err
			}
			n2, err := e.repo(h, 0).Get(ctx, "n2")
			if err != nil {
				return err
			}
			note, err := repo(t, h, e.notes).Get(ctx, "note-n2")
			if err != nil {
				return err
			}
			own, inherited := n1.Marks().ArchiveTime()
			at2, inherited2 := n2.Marks().ArchiveTime()
			at3, inherited3 := note.Marks().ArchiveTime()
			if own.IsZero() || inherited || !inherited2 || !inherited3 || !at2.Equal(own) || !at3.Equal(own) {
				return fmt.Errorf("the marks are %+v, %+v and %+v", n1.Marks(), n2.Marks(), note.Marks())
			}
			// The call names the parent of the notes, so it lists them.
			notes, err := repo(t, h, e.notes).List(ctx, e.ofNode.With(n1), 10)
			if err != nil || len(notes) != 1 || !notes[0].Marks().InArchive() {
				return fmt.Errorf("the notes are %v (%v)", notes, err)
			}
			return nil
		})
		if got := e.listed(0); got != "free n4" {
			t.Errorf("the list gives %q", got)
		}
		// A caller with no permission for the write does not learn that the row is archived.
		e.decision.setAllow(func(_, action, resource string) bool {
			return action != "mark" || strings.HasPrefix(resource, "service")
		})
		e.missing("an update with no permission", e.doWith(e.decided("mark"), e.update("n1", 0, func(v *markNode) { v.Name = "new" })), state)
		e.decision.setAllow(nil)
		w := e.worker("nightly", "work", nil, e.nodes, e.notes)
		for _, id := range []string{"n1", "n2"} {
			e.archived("an update of a worker", RunWorker(e.ctx, e.rt, w, time.Unix(0, 0).Add(time.Minute), mustTenant(t, "t1"), nil,
				func(ctx context.Context, _ time.Time, h *Handle[testProbe]) error {
					return e.update(id, 0, func(v *markNode) { v.Name = "new" })(ctx, h)
				}), state)
		}
	})

	t.Run("ST-SUP-RP10-LC73-T02 An archived row takes a delete, a trash, an unarchive, the removal of a relationship and an update that only empties pii fields", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1", "n3")
		e.must(e.archive("n1"))
		e.must(e.archive("n3"))
		for _, id := range []string{"n1", "n2"} {
			e.must(func(ctx context.Context, h *Handle[testProbe]) error {
				n, err := e.repo(h, 0).Get(ctx, id)
				if err != nil {
					return err
				}
				_, err = h.Authz().Unrelate(ctx, n, e.viewer(id))
				return err
			})
			e.must(e.update(id, 0, func(v *markNode) { v.Contact = "" }))
		}
		if n := e.outboxRows("t1", authz.DestinationName); n != 2 {
			t.Errorf("%d removals of a relationship were staged, want 2", n)
		}
		if got := e.text(`SELECT string_agg(contact, ',' ORDER BY id) FROM mark_nodes`); got != ",,n3@example.com" {
			t.Errorf("the contacts are %q", got)
		}
		e.must(e.trash("n1"))
		e.must(e.restore("n1", ""))
		e.wantState("n1= n2<n1 n3=")
		e.must(e.remove("n3", 0))
		e.must(e.unarchive("n1"))
		e.wantState("n1 n2<n1")
		e.must(e.update("n2", 0, func(v *markNode) { v.Name = "new" }))
	})

	t.Run("ST-SUP-RP10-LC73-T06 An update of an archived row that empties a pii field and changes a field that the state of the row does not show is refused", func(t *testing.T) {
		e := newMarkEnv(t, func(s *EntitySpec[markNode]) {
			state := s.State
			s.State = func(v markNode) map[string]any { all := state(v); delete(all, "name"); return all }
		})
		e.seed("n1")
		e.must(e.archive("n1"))
		e.archived("the update", e.do(e.update("n1", 0, func(v *markNode) { v.Contact, v.Name = "", "new" })), "n1=")
		e.must(e.update("n1", 0, func(v *markNode) { v.Contact = "" }))
	})
}

func TestMarksBelow(t *testing.T) {
	t.Run("ST-SUP-RP10-LC74-T01 The mark that a row has itself stays when the one above it goes, and a restore and an unarchive below a marked row are refused", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n1", "n4<n1")
		e.must(e.trash("n2"))
		e.must(e.archive("n3"))
		e.must(e.trash("n1"))
		e.missing("a restore below the trash", e.do(e.restore("n2", "")), "n1- n2<n1- n3<n1=~ n4<n1~")
		e.must(e.restore("n1", ""))
		e.wantState("n1 n2<n1- n3<n1= n4<n1")
		e.must(e.archive("n1"))
		e.archived("a restore below the archive", e.do(e.restore("n2", "")), "n1= n2<n1- n3<n1= n4<n1")
		e.archived("an unarchive below the archive", e.do(e.unarchive("n3")), "n1= n2<n1- n3<n1= n4<n1")
		e.must(e.unarchive("n1"))
		e.archived("an update of the row with a mark of its own", e.do(e.update("n3", 0, func(v *markNode) { v.Name = "new" })), "n1 n2<n1- n3<n1= n4<n1")
		e.must(e.restore("n2", ""))
		e.must(e.unarchive("n3"))
		e.wantState("n1 n2<n1 n3<n1 n4<n1")
	})

	t.Run("ST-SUP-RP10-LC74-T02 A read by ID walks up in one statement, and a list takes one more statement for all its rows, for a tree and for a child entity", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "n4<n3")
		e.seedPaths("n4")
		e.exec(`INSERT INTO mark_notes (tenant_id, id, node_id, text) SELECT 't1', 'm' || i, 'n4', 'x' FROM generate_series(1, 20) i`)
		sent := func(fill markFill) int {
			before := 0
			e.must(func(ctx context.Context, h *Handle[testProbe]) error {
				if _, err := e.repo(h, 0).Get(ctx, "n4"); err != nil {
					return err
				}
				before = len(e.statements.all())
				err := fill(ctx, h)
				before = len(e.statements.all()) - before
				return err
			})
			return before
		}
		for _, c := range []struct {
			name string
			want int
			fill markFill
		}{
			{"a read by ID", 2, func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := e.repo(h, 0).Get(ctx, "n4")
				return err
			}},
			{"a read of a note", 2, func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, e.notes).Get(ctx, "m1")
				return err
			}},
			{"a list", 2, func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := e.repo(h, 0).List(ctx, e.all, 100)
				return err
			}},
		} {
			if got := sent(c.fill); got != c.want {
				t.Errorf("%s sent %d statements, want %d", c.name, got, c.want)
			}
		}
		if got := sent(func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := e.repo(h, 0).Get(ctx, "n4")
			if err != nil {
				return err
			}
			notes, err := repo(t, h, e.notes).List(ctx, e.ofNode.With(n), 100)
			if err == nil && len(notes) != 21 {
				return fmt.Errorf("the list gives %d notes", len(notes))
			}
			return err
		}); got != 4 {
			t.Errorf("a read of a node and a list of its 21 notes sent %d statements, want 4", got)
		}
	})

	t.Run("ST-SUP-RP10-LC74-T03 A trash and an archive of a row with rows below it are refused while the schema does not prove their permission", func(t *testing.T) {
		e := newMarkEnv(t, func(s *EntitySpec[markNode]) { s.Marks.Trash.Proved, s.Marks.Archive.Proved = false, false })
		e.seed("n1", "n2<n1")
		for what, fill := range map[string]markFill{"trash": e.trash("n1"), "archive": e.archive("n1")} {
			e.refused(what, e.do(fill), ErrTreeNotEmpty, http.StatusConflict, "tree.not_empty", "n1 n2<n1")
		}
		e.must(e.trash("n2"))
		e.refused("a trash above a row in the trash", e.do(e.trash("n1")), ErrTreeNotEmpty, http.StatusConflict, "tree.not_empty", "n1 n2<n1-")
		e.must(e.remove("n2", Trashed))
		e.must(e.archive("n1"))
		e.must(e.trash("n1"))
		e.wantState("n1-=")
	})

	t.Run("ST-SUP-RP10-LC74-T04 A trash of a folder frees the values below it, and its restore brings all of them back or none, and names each row whose value is taken", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1#1", "n2<n1#2", "n3<n2#3", "n4<n2#4", "n5<n4#5", "x")
		e.must(e.trash("n4"))
		e.must(e.trash("n1"))
		e.wantState("n1#1- n2<n1#2~ n3<n2#3~ n4<n2#4- n5<n4#5~ x")
		for i, number := range []string{"2", "3", "5"} {
			e.must(func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := e.repo(h, 0).Create(ctx, markNode{ID: fmt.Sprintf("y%d", i), Name: "y", Number: number})
				return err
			})
		}
		state := e.state()
		err := e.do(e.restore("n1", ""))
		var taken *TakenError
		if !errors.As(err, &taken) || !slices.Equal(taken.Rows, []TakenRow{{"n2", "number"}, {"n3", "number"}}) {
			t.Fatalf("the restore gave %v", err)
		}
		e.refused("the restore", err, taken, http.StatusConflict, "row.taken", state)
		w := httptest.NewRecorder()
		e.rt.writeOutcome(w, OutcomeOf(err))
		var problem struct {
			Code string     `json:"code"`
			Rows []TakenRow `json:"rows"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil || problem.Code != "row.taken" || !slices.Equal(problem.Rows, taken.Rows) {
			t.Errorf("the problem is %s", w.Body)
		}
		// One new value is not enough, two equal ones neither, and a value of a row that is not below is not taken.
		if err := e.do(e.restore("n1", "", "n2#22")); !errors.As(err, &taken) || len(taken.Rows) != 1 || taken.Rows[0].ID != "n3" {
			t.Errorf("a restore with one new value gave %v", err)
		}
		if err := e.do(e.restore("n1", "", "n2#9", "n3#9")); !errors.As(err, &taken) || len(taken.Rows) != 2 {
			t.Errorf("a restore with two equal values gave %v", err)
		}
		for _, id := range []string{"x", "n1", "n4", "n5", "gone"} {
			e.missing("a new value for "+id, e.do(e.restore("n1", "", "n2#22", "n3#33", id+"#44")), state)
		}
		// A fill that drops the error commits nothing, although the folder has changed already.
		if err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			_ = e.restore("n1", "", "gone#1")(ctx, h)
			return nil
		}); !errors.Is(err, ErrNotFound) {
			t.Errorf("a dropped error gave %v", err)
		}
		if err := e.do(e.restore("n1", "", "n2#22", "n2#23")); !errors.Is(err, ErrInvalid) || OutcomeOf(err).Field != "rows" {
			t.Errorf("one row two times gave %v", err)
		}
		e.wantState(state)
		// Each row with a new value needs the permission of the restore.
		cmd := e.decided("mark")
		e.decision.setAllow(func(_, action, resource string) bool { return action != "mark" || resource != "node:n3" })
		e.missing("a new value for a row that the caller may not restore", e.doWith(cmd, e.restore("n1", "", "n2#22", "n3#33")), state)
		e.decision.setAllow(nil)
		e.must(e.restore("n1", "", "n2#22", "n3#33"))
		e.wantState("n1#1 n2<n1#22 n3<n2#33 n4<n2#4- n5<n4#5~ x y0#2 y1#3 y2#5")
		if a, b := e.events("n2"), e.events("n1"); a != "updated" || b != "trashed restored" {
			t.Errorf("the events of n2 are %q and those of n1 %q", a, b)
		}
		// A folder of an entity with no wide rule has no row to rename.
		if err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			r := repo(t, h, e.projects).With(Trashed)
			p, err := r.Create(ctx, markProject{ID: "p1", Name: "p"})
			if err != nil {
				return err
			}
			if p, err = r.Trash(ctx, p); err != nil {
				return err
			}
			_, err = r.Restore(ctx, p, p.Value(), Renamed[markProject]{ID: "p2", Change: func(v markProject) markProject { return v }})
			return err
		}); !errors.Is(err, ErrInvalid) {
			t.Errorf("a new value below a row of no tree gave %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC74-T05 A restore of a folder at the time of a create that takes a value below it is a conflict or names the row, and never gives two rows one value", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1#2")
		e.must(e.trash("n1"))
		create := func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := e.repo(h, 0).Create(ctx, markNode{ID: "c", Name: "c", Number: "2"})
			return err
		}
		created, restored := e.overtake(create, e.restore("n1", ""))
		// The restore waits for the value, meets the conflict, runs again and then finds the row whose value is taken.
		var taken *TakenError
		if created != nil || !errors.As(restored, &taken) || len(taken.Rows) != 1 {
			t.Errorf("the create gave %v, and the restore %v", created, restored)
		}
		e.wantState("c#2 n1- n2<n1#2~")
	})

	t.Run("ST-SUP-RP10-LC74-T06 A trash that would free the values of more than 100,000 rows is refused and changes nothing", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1")
		e.exec(`INSERT INTO mark_nodes (tenant_id, id, parent_id, name) SELECT 't1', 'b' || i, 'n2', 'b' FROM generate_series(1, 99999) i`)
		e.must(e.trash("n1"))
		if n := e.count(`SELECT count(*) FROM mark_nodes WHERE trashed_under = 'n1'`); n != MaxTrashBelow {
			t.Fatalf("the trash freed %d rows, want %d", n, MaxTrashBelow)
		}
		e.must(e.restore("n1", ""))
		e.seed("one<n1")
		err := e.do(e.trash("n1"))
		if o := OutcomeOf(err); !errors.Is(err, ErrTreeTooLarge) || o.Status != http.StatusConflict || o.Code != "tree.too_large" {
			t.Fatalf("the trash gave %v (%+v)", err, o)
		}
		if n := e.count(`SELECT count(*) FROM mark_nodes WHERE trashed_under IS NOT NULL OR trashed_at IS NOT NULL`); n != 0 {
			t.Errorf("the refused trash changed %d rows", n)
		}
	})

	t.Run("ST-SUP-RP10-LC74-T07 The depth and the circle of a tree count the marked rows, and the marks that a call changes hold for its next writes", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "n4<n3", "m1", "m2<m1")
		e.must(e.trash("n4"))
		// n1 has 4 levels with the row in the trash, and the tree takes 5.
		if err := e.do(e.update("n1", 0, func(v *markNode) { v.ParentID = "m2" })); !errors.Is(err, ErrTreeDepth) {
			t.Errorf("a move that puts a row in the trash too deep gave %v", err)
		}
		state := e.state()
		e.archived("an update below a folder that the call archived", e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			m2, err := e.repo(h, 0).GetForDelete(ctx, "m2")
			if err != nil {
				return err
			}
			if err := e.archive("m1")(ctx, h); err != nil {
				return err
			}
			v := m2.Value()
			v.Name = "new"
			_, err = e.repo(h, 0).Update(ctx, m2, v)
			return err
		}), state)
		e.archived("a share of a row that the call archived", e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			m1, err := e.repo(h, 0).GetForDelete(ctx, "m1")
			if err != nil {
				return err
			}
			if _, err := e.repo(h, 0).Archive(ctx, m1); err != nil {
				return err
			}
			_, err = h.Authz().Relate(ctx, m1, e.viewer("m1"))
			return err
		}), state)
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			if err := e.archive("m1")(ctx, h); err != nil {
				return err
			}
			m2, err := e.repo(h, 0).GetForUpdate(ctx, "m2")
			if err != nil {
				return err
			}
			if err := e.unarchive("m1")(ctx, h); err != nil {
				return err
			}
			v := m2.Value()
			v.Name = "new"
			_, err = e.repo(h, 0).Update(ctx, m2, v)
			return err
		})
	})

	t.Run("ST-SUP-RP10-LC74-T08 A trash of a folder and a create or a move below it at one time leave no live row below it", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2", "n3")
		create := func(id, parent string) markFill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				p, err := e.repo(h, 0).Get(ctx, parent)
				if err != nil {
					return err
				}
				_, err = e.repo(h, 0).Create(ctx, markNode{ID: id, ParentID: parent, Name: id, Number: id}, p)
				return err
			}
		}
		trashed, created := e.overtake(e.trash("n1"), create("c1", "n1"))
		if trashed != nil {
			t.Fatal(trashed)
		}
		e.missing("the create after the trash", created, "n1- n2 n3")
		archived, moved := e.overtake(e.archive("n2"), e.update("n3", 0, func(v *markNode) { v.ParentID = "n2" }))
		if archived != nil {
			t.Fatal(archived)
		}
		e.archived("the move after the archive", moved, "n1- n2= n3")
		// A create that comes first is in the folder, and its value is free with it.
		created, trashed = e.overtake(create("c3", "n3"), e.trash("n3"))
		if created != nil || trashed != nil {
			t.Fatalf("the create gave %v and the trash %v", created, trashed)
		}
		e.wantState("c3<n3#c3~ n1- n2= n3-")
	})
}

func TestMarksOfReferences(t *testing.T) {
	t.Run("ST-SUP-RP10-LC74-T09 A create of a child row, and a create and a move of a reference, that wait for a running trash or archive of the row that they name are refused after it", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("n1", "n2", "n3")
		note := func(id, node string) markFill {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				n, err := e.repo(h, 0).Get(ctx, node)
				if err != nil {
					return err
				}
				_, err = repo(e.t, h, e.notes).Create(ctx, markNote{ID: id, NodeID: node, Text: "late"}, n)
				return err
			}
		}
		trashed, created := e.overtake(e.trash("n1"), note("late-1", "n1"))
		if trashed != nil {
			t.Fatal(trashed)
		}
		e.missing("the create of a note after the trash", created, "n1- n2 n3")
		archived, created := e.overtake(e.archive("n2"), note("late-2", "n2"))
		if archived != nil {
			t.Fatal(archived)
		}
		e.archived("the create of a note after the archive", created, "n1- n2= n3")
		if got := e.text(`SELECT count(*)::text FROM mark_notes`); got != "0" {
			t.Errorf("%s notes are stored", got)
		}
		// One that comes first is in the row that goes.
		created, trashed = e.overtake(note("first", "n3"), e.trash("n3"))
		if created != nil || trashed != nil {
			t.Fatalf("the create gave %v and the trash %v", created, trashed)
		}
	})
	t.Run("ST-SUP-RP10-LC74-T10 A list with a limit and a part of a locked list read past the rows below an archived and a trashed row, and count none of them", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		nodes := []string{"a", "b"}
		for i := range 7 {
			nodes = append(nodes, fmt.Sprintf("a%d<a", i), fmt.Sprintf("b%d<b", i))
		}
		e.seed(append(nodes, "c1", "c2", "c3")...)
		e.must(e.archive("a"))
		e.must(e.trash("b"))
		for limit, want := range map[int]string{1: "c1", 2: "c1 c2", 3: "c1 c2 c3", 100: "c1 c2 c3"} {
			e.must(func(ctx context.Context, h *Handle[testProbe]) error {
				rows, err := e.repo(h, 0).List(ctx, e.all, limit)
				var got []string
				for _, row := range rows {
					got = append(got, row.ID())
				}
				if text := strings.Join(got, " "); err != nil || text != want {
					return fmt.Errorf("a list of %d gives %q (%v), want %q", limit, text, err, want)
				}
				return nil
			})
		}
		for _, want := range []struct {
			deleted int
			more    bool
		}{{2, true}, {1, false}, {0, false}} {
			e.must(func(ctx context.Context, h *Handle[testProbe]) error {
				deleted, more, err := e.repo(h, 0).DeleteSome(ctx, e.all, 2, nil)
				if err != nil || deleted != want.deleted || more != want.more {
					return fmt.Errorf("a part of the list deleted %d, %t (%v), want %d, %t", deleted, more, err, want.deleted, want.more)
				}
				return nil
			})
		}
		if got := e.state(); strings.Contains(got, "c") || strings.Count(got, "<a") != 7 || strings.Count(got, "<b") != 7 {
			t.Errorf("the rows are %s, want each row but c1, c2 and c3", got)
		}
	})
}

func TestMarkedView(t *testing.T) {
	t.Run("ST-SUP-RP10-LC75-T01 A view reads the rows in the trash, in the archive or both with their marks, each decided on its permission", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("a", "a1<a", "b", "b1<b", "c", "d", "e")
		for _, fill := range []markFill{e.archive("a"), e.trash("b"), e.archive("d"), e.trash("d")} {
			e.must(fill)
		}
		for v, want := range map[View]string{0: "c e", Trashed: "b- b1- c e", Archived: "a= a1= c e", Trashed | Archived: "a= a1= b- b1- c d-= e"} {
			if got := e.listed(v); got != want {
				t.Errorf("the view %d lists %q, want %q", v, got, want)
			}
		}
		e.decision.setAllow(func(_, _, resource string) bool { return resource != "node:b1" })
		if got := e.listed(Trashed); got != "b- c e" {
			t.Errorf("a list of the trash with no permission for b1 gives %q", got)
		}
		e.missing("a read with no permission", e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			_, err := e.repo(h, Trashed|Archived).Get(ctx, "b1")
			return err
		}), e.state())
		e.decision.setAllow(nil)
		// The read-only repository has the view too.
		s := markNodeSpec()
		readOnly := EntitySpec[markNode]{Name: s.Name, ResourceType: s.ResourceType, ReadPermission: "view", ListPermission: "view", ReadOnly: true, Select: s.Select, Scan: s.Scan, Clone: s.Clone,
			ValidID: s.ValidID, Parent: s.Parent, Tree: &Tree{Field: "parent_id", Above: s.Tree.Above, AboveAll: s.Tree.AboveAll}, PII: true, Fields: s.Fields, Unchanged: s.Unchanged,
			Marks: &Marks{Trash: &Trash{Mark: Mark{Not: notTrashedBelow}}, Archive: &Archive{Mark{Not: notArchived}}}}
		nodes, err := NewEntity(readOnly)
		if err != nil {
			t.Fatal(err)
		}
		all, err := NewList(nodes, ListSpec{Name: "all", Read: e.all.spec.Read})
		if err != nil {
			t.Fatal(err)
		}
		cmd := e.command("look", func(s *CommandSpec[testProbe]) { s.Reads, s.Lists = []Declared{nodes}, []AnyList{all} }, e.projects)
		if err := e.doWith(cmd, func(ctx context.Context, h *Handle[testProbe]) error {
			r, err := ReadRepo(h, nodes)
			if err != nil {
				return err
			}
			for _, id := range []string{"b", "b1", "d"} {
				if _, err := r.Get(ctx, id); !errors.Is(err, ErrNotFound) {
					return fmt.Errorf("the reader gave %s: %v", id, err)
				}
				if n, err := r.With(Trashed).Get(ctx, id); err != nil || !n.Marks().InTrash() {
					return fmt.Errorf("the view gave %v for %s: %v", n, id, err)
				}
			}
			live, err := r.List(ctx, all, 10)
			if err != nil {
				return err
			}
			whole, err := r.With(Trashed|Archived).List(ctx, all, 10)
			if err != nil || len(live) != 2 || len(whole) != 7 {
				return fmt.Errorf("the lists give %d and %d rows (%v)", len(live), len(whole), err)
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	})

	t.Run("ST-SUP-RP10-LC75-T02 Through a view a marked row takes a delete and an update that only empties pii fields, with all that they do, and no other write", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.seed("t", "t1<t", "a", "a1<a")
		e.seedPaths("t1", "a1")
		e.must(e.trash("t"))
		e.must(e.archive("a"))
		both := Trashed | Archived
		state := e.state()
		for _, id := range []string{"t", "t1"} {
			e.missing("an update of "+id, e.do(e.update(id, both, func(v *markNode) { v.Name = "new" })), state)
			e.missing("an archive of "+id, e.do(func(ctx context.Context, h *Handle[testProbe]) error {
				n, err := e.repo(h, both).GetForDelete(ctx, id)
				if err != nil {
					return err
				}
				_, err = e.repo(h, both).Archive(ctx, n)
				return err
			}), state)
		}
		e.archived("an update of a1", e.do(e.update("a1", both, func(v *markNode) { v.Name = "new" })), state)
		// The view of the trash is no view of the archive.
		e.archived("a delete below the archive", e.do(e.remove("a1", Trashed)), state)
		for _, id := range []string{"t", "t1", "a", "a1"} {
			e.must(e.update(id, both, func(v *markNode) { v.Contact = "" }))
			// An erasure that runs again finds nothing to do and does not fail.
			e.must(e.update(id, both, func(v *markNode) { v.Contact = "" }))
		}
		// A note of a marked node, whose text is personal, and all notes of one.
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			for _, id := range []string{"t1", "a1"} {
				node, err := e.repo(h, both).Get(ctx, id)
				if err != nil {
					return err
				}
				r := repo(t, h, e.notes).With(both)
				n, err := r.GetForUpdate(ctx, "note-"+id, node)
				if err != nil {
					return err
				}
				v := n.Value()
				v.Text = ""
				if _, err := r.Update(ctx, n, v, node); err != nil {
					return err
				}
				if deleted, err := r.DeleteAll(ctx, e.ofNode.With(node), node); err != nil || deleted != 1 {
					return fmt.Errorf("the notes of %s: %d deleted (%v)", id, deleted, err)
				}
			}
			return nil
		})
		if got := e.text(`SELECT string_agg(contact, '' ORDER BY id) FROM mark_nodes WHERE id <> 'free'`); got != "" {
			t.Errorf("the contacts are %q", got)
		}
		e.must(e.remove("a1", both))
		e.must(e.remove("t1", both))
		e.wantState("a= free t-")
		if got := e.events("t1"); got != "updated updated deleted" {
			t.Errorf("the events of t1 are %q", got)
		}
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			n, err := e.repo(h, both).DeleteAll(ctx, e.all, nil)
			if err == nil && n != 3 {
				return fmt.Errorf("%d rows were deleted", n)
			}
			return err
		})
		e.wantState("")
	})
}

func TestSameValue(t *testing.T) {
	t.Run("ST-SUP-RP10-LC75-T03 Two statement values are the same only when they write the same, and two that cannot be compared are not", func(t *testing.T) {
		text := func(s string) *string { return &s }
		at := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
		hash := HashOf(sealed.ComparedOf("one"))
		for _, c := range []struct {
			name string
			a, b any
			same bool
		}{
			{"two pointers to one text", text("a"), text("a"), true},
			{"two texts", text("a"), text("b"), false},
			{"no text and an empty one", (*string)(nil), text(""), false},
			{"two JSON texts", json.RawMessage(`{"a":1}`), json.RawMessage(`{"a":1}`), true},
			{"no JSON and an empty one", json.RawMessage(nil), json.RawMessage{}, false},
			{"a text and its bytes", "a", []byte("a"), false},
			{"one time in two zones", at, at.In(time.FixedZone("east", 3600)), true},
			{"two times", at, at.Add(time.Microsecond), false},
			{"a number of two types", int32(1), int64(1), true},
			{"one secret", SealAt("t", "c", "r", sealed.SecretOf("s")), SealAt("t", "c", "r", sealed.SecretOf("s")), true},
			{"two secrets", SealAt("t", "c", "r", sealed.SecretOf("s")), SealAt("t", "c", "r", sealed.SecretOf("")), false},
			{"a stored hash that stays", hash, hash, true},
			{"a new text for a hash", hash, HashOf(sealed.ComparedOf("one")), false},
			{"two values of no known type", map[string]any{}, map[string]any{}, false},
		} {
			if got := sameValue(c.a, c.b); got != c.same {
				t.Errorf("%s: the same is %t", c.name, got)
			}
		}
	})
}

// TestMarksGuest proves that a guest changes no mark by a command that decides nothing. A member does each change.
func TestMarksGuest(t *testing.T) {
	t.Run("ST-SUP-RP10-LC78-T20 A command that declares no permission changes the mark of no row for a guest, and gives no new value to a row below one that it restores", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		open := e.command("change-marks-openly", e.specOf, e.nodes, e.notes, e.links, e.projects)
		e.seed("n1", "n2", "n3#7", "n4", "n5<n3#8")
		e.must(e.trash("n3"))
		e.must(e.archive("n4"))
		e.decision.setAllow(func(string, string, string) bool { return true })
		guest, member := person(t, "guest:g-1"), person(t, "user:g-1")
		for name, fill := range map[string]markFill{"trash": e.trash("n1"), "archive": e.archive("n2"), "restore": e.restore("n3", "9", "n5#10"), "unarchive": e.unarchive("n4")} {
			before := e.state()
			if _, err := e.run(open, e.request("t1", guest, name+"-guest", `{}`), fillOf(fill)); !errors.Is(err, ErrNotFound) || e.state() != before {
				t.Errorf("the %s by the guest gives %v and the rows %s, want not found and %s", name, err, e.state(), before)
			}
			if _, err := e.run(open, e.request("t1", member, name+"-member", `{}`), fillOf(fill)); err != nil || e.state() == before {
				t.Errorf("the %s by a member gives %v and the rows %s", name, err, e.state())
			}
		}
	})
}

func TestMarksLastCaller(t *testing.T) {
	t.Run("ST-SUP-RP10-LC70-T16 Each change of a mark is a write of its row, so the field of the latest write names who did it, in the row, the value and the audit row, and a row that only goes along keeps its own", func(t *testing.T) {
		// The name of a node is the field that holds who wrote it last.
		e := newMarkEnv(t, func(s *EntitySpec[markNode]) {
			s.Caller = []CallerField[markNode]{{Field: "name", Last: true, Of: func(v *markNode) *string { return &v.Name }}}
			for _, statement := range []*string{&s.Marks.Trash.Set, &s.Marks.Trash.Clear, &s.Marks.Archive.Set, &s.Marks.Archive.Clear} {
				*statement = strings.Replace(*statement, ", version = version + 1", ", name = $4, version = version + 1", 1)
			}
		})
		e.seed("n1#7", "n2<n1#8", "n3<n1#9")
		names := func() string { return e.text(`SELECT string_agg(name, ' ' ORDER BY id) FROM mark_nodes`) }
		const before = "ann bob cy"
		for _, step := range []struct {
			name, want string
			version    int
			fill       markFill
		}{
			{"archive", "u-7 bob cy", 2, e.archive("n1")},
			{"unarchive", "u-7 bob cy", 3, e.unarchive("n1")},
			{"trash", "u-7 bob cy", 4, e.trash("n1")},
			{"restore", "u-7 bob cy", 5, e.restore("n1", "")},
			{"trash again", "u-7 bob cy", 6, e.trash("n1")},
			// The row gets a new number in one write and loses the mark in the next one. A row below gets a new number too.
			{"restore with new values", "u-7 u-7 cy", 8, e.restore("n1", "17", "n2#18")},
		} {
			for i, name := range strings.Fields(before) {
				e.exec(fmt.Sprintf(`UPDATE mark_nodes SET name = '%s' WHERE id = 'n%d'`, name, i+1))
			}
			e.must(step.fill)
			if got := names(); got != step.want {
				t.Errorf("after %s the rows name %q, want %q", step.name, got, step.want)
			}
			if got := e.text(`SELECT version::text FROM mark_nodes WHERE id = 'n1'`); got != fmt.Sprint(step.version) {
				t.Errorf("after %s the row has the version %s, want %d", step.name, got, step.version)
			}
			if got := e.text(`SELECT concat_ws(' ', before ->> 'name', after ->> 'name') FROM stego.audit_event WHERE resource_id = 'n1' AND before IS NOT NULL ORDER BY recorded_at DESC, seq DESC LIMIT 1`); got != "ann u-7" {
				t.Errorf("the audit row of %s names %q before and after, want ann and u-7", step.name, got)
			}
		}
		e.exec(`UPDATE mark_nodes SET name = 'ann' WHERE id = 'n1'`)
		e.must(func(ctx context.Context, h *Handle[testProbe]) error {
			r := e.repo(h, 0)
			n, err := r.GetForDelete(ctx, "n1")
			if err != nil {
				return err
			}
			a, err := r.Archive(ctx, n)
			if err == nil && (n.Value().Name != "ann" || a.Value().Name != "u-7") {
				t.Errorf("the values of the archive name %q before and %q after", n.Value().Name, a.Value().Name)
			}
			return err
		})
	})
	t.Run("ST-SUP-RP10-LC70-T17 An entity with a field of the latest write is refused when a statement that clears a mark takes no caller", func(t *testing.T) {
		s := markNodeSpec()
		s.Caller = []CallerField[markNode]{{Field: "name", Last: true, Of: func(v *markNode) *string { return &v.Name }}}
		if _, err := NewEntity(s); err == nil || !strings.Contains(err.Error(), "Clear") {
			t.Errorf("NewEntity gave %v", err)
		}
	})
}
