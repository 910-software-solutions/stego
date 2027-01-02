package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// treeNote is a row that goes with its node, and whose comments go with it: the entity Comment is a treeNote too.
type treeNote struct{ ID, Above, Name string }

const removalDDL = `
ALTER TABLE tree_spaces ADD COLUMN removed_at timestamptz;
CREATE TABLE tree_notes (tenant_id text NOT NULL, id text NOT NULL, node_id text NOT NULL, name text NOT NULL, removed_at timestamptz,
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, node_id) REFERENCES tree_nodes (tenant_id, id));
CREATE TABLE tree_comments (tenant_id text NOT NULL, id text NOT NULL, note_id text NOT NULL, name text NOT NULL,
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, note_id) REFERENCES tree_notes (tenant_id, id));
CREATE TABLE tree_bills (tenant_id text NOT NULL, id text NOT NULL, space_id text NOT NULL, PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, space_id) REFERENCES tree_spaces (tenant_id, id));
`

// removalEnv is the environment of the tree with its nodes going with their space, notes with their node and comments
// with their note, as the generator declares them. A bill keeps its space.
type removalEnv struct {
	*treeEnv
	notes, comments *Entity[treeNote]
}

// follower gives the statements of a Follower of the entity over the table and the column, more being the condition on
// the top rows of a tree.
func follower(entity, table, column, more string) Follower {
	rows := " FROM " + table + " WHERE tenant_id = $1 AND " + column + " = $2"
	return Follower{Entity: entity, Has: "SELECT EXISTS (SELECT 1" + rows + ")", IDs: "SELECT id" + rows + more + " ORDER BY id LIMIT $3"}
}

func removalMark(table string) (mark, marked string) {
	return "UPDATE " + table + " SET removed_at = now(), version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND removed_at IS NULL",
		"SELECT version FROM " + table + " WHERE tenant_id = $1 AND id = $2 AND removed_at IS NOT NULL"
}

func belowSpec(name, table, column string) EntitySpec[treeNote] {
	return spec(name, strings.ToLower(name), table, []string{column, "name"},
		func(s Scanner) (treeNote, Meta, error) {
			var v treeNote
			var m Meta
			err := s.Scan(&v.ID, &v.Above, &v.Name, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v treeNote) []any { return []any{v.ID, v.Above, v.Name} },
		func(v treeNote) map[string]any { return map[string]any{"id": v.ID, column: v.Above, "name": v.Name} })
}

// spaceRemoval is the declaration of the space with its removal.
func spaceRemoval() EntitySpec[treeSpace] {
	s := treeSpaceSpec()
	mark, marked := removalMark("tree_spaces")
	s.Removal = &Removal{SelectRemoved: s.Select, Event: "orders.space.deleted", Mark: mark, SelectMarked: marked,
		Below: []Follower{follower("Node", "tree_nodes", "space_id", " AND parent_id IS NULL")},
		InUse: []Use{{Has: "SELECT EXISTS (SELECT 1 FROM tree_gone WHERE tenant_id = $1 AND space_id = $2)", Table: "tree_gone"},
			{Has: "SELECT EXISTS (SELECT 1 FROM tree_bills WHERE tenant_id = $1 AND space_id = $2)"}}}
	s.Select += " AND removed_at IS NULL"
	s.SelectForUpdate, s.SelectForDelete = s.Select+" FOR NO KEY UPDATE", s.Select+" FOR UPDATE"
	return s
}

func newRemovalEnv(t *testing.T) *removalEnv {
	t.Helper()
	tree := treeStatements()
	node := treeNodeSpec(&tree)
	node.Removal = &Removal{SelectRemoved: strings.TrimSuffix(node.Select, " AND tree_removed_at IS NULL"), Event: "orders.node.deleted",
		Below: []Follower{follower("Note", "tree_notes", "node_id", "")}}
	node.Follows = []Follow[treeNode]{{Entity: "Space", ID: func(v treeNode) string { return v.SpaceID },
		Held: "SELECT count(*) FROM tree_spaces WHERE tenant_id = $1 AND id = ANY($2::text[]) AND removed_at IS NULL"}}
	e := &removalEnv{treeEnv: newTreeEnvOf(t, node)}
	e.exec(removalDDL)
	for _, table := range []string{"tree_notes", "tree_comments", "tree_bills"} {
		e.exec("ALTER TABLE "+table+" ENABLE ROW LEVEL SECURITY", "ALTER TABLE "+table+" FORCE ROW LEVEL SECURITY",
			"CREATE POLICY "+table+"_tenant ON "+table+" USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON "+table+" TO "+e.roles[0])
	}
	note, comment := belowSpec("Note", "tree_notes", "node_id"), belowSpec("Comment", "tree_comments", "note_id")
	mark, marked := removalMark("tree_notes")
	note.Removal = &Removal{SelectRemoved: note.Select, Event: "orders.note.deleted", Mark: mark, SelectMarked: marked, Below: []Follower{follower("Comment", "tree_comments", "note_id", "")}}
	comment.Removal = &Removal{SelectRemoved: comment.Select, Event: "orders.comment.deleted"}
	var err error
	if e.spaces, err = NewEntity(spaceRemoval()); err != nil {
		t.Fatal(err)
	}
	if e.notes, err = NewEntity(note); err != nil {
		t.Fatal(err)
	}
	if e.comments, err = NewEntity(comment); err != nil {
		t.Fatal(err)
	}
	e.cmd = e.command("change-tree", func(s *CommandSpec[testProbe]) {
		s.RetryOnConflict, s.ChangeEvents, s.LockTimeout = 5, changeEventsOf("Space", "Node", "Note"), 5*time.Second
	}, e.spaces, e.nodes, e.notes)
	e.removes = map[string]TreeEntity{"Space": e.spaces, "Node": e.nodes, "Note": e.notes, "Comment": e.comments}
	return e
}

// plant gives the space s1 a folder f with a folder g in it, notes notes in each of them, and two comments for each note.
func (e *removalEnv) plant(notes int) {
	e.t.Helper()
	e.seed("f", "g<f")
	e.exec(fmt.Sprintf(`INSERT INTO tree_notes (tenant_id, id, node_id, name) SELECT 't1', n || '-' || i, n, 'note' FROM unnest(ARRAY['f', 'g']) n, generate_series(1, %d) i`, notes),
		`INSERT INTO tree_comments (tenant_id, id, note_id, name) SELECT 't1', id || '-' || j, id, 'comment' FROM tree_notes, generate_series(1, 2) j`)
}

// stored counts the rows of the space s1 and below it.
func (e *removalEnv) stored() int {
	e.t.Helper()
	return e.count(`SELECT (SELECT count(*) FROM tree_spaces WHERE id = 's1') + (SELECT count(*) FROM tree_nodes) + (SELECT count(*) FROM tree_notes) + (SELECT count(*) FROM tree_comments)`)
}

func (e *removalEnv) removeSpace(ctx context.Context, h *Handle[testProbe]) error {
	spaces, err := Repo(h, e.spaces)
	if err != nil {
		return err
	}
	s, err := spaces.GetForDelete(ctx, "s1")
	if err != nil {
		return err
	}
	return spaces.Delete(ctx, s)
}

// onceEach checks that each of the rows has one audit row of its delete and one change event, n rows in all.
func (e *removalEnv) onceEach(t *testing.T, n int) {
	t.Helper()
	const deletes = ` FROM stego.audit_event WHERE tenant_id = 't1' AND actor_id = 'user:u-7' AND action = 'change-tree' AND outcome = 'ok' AND before IS NOT NULL AND after IS NULL`
	const events = ` FROM stego_outbox.messages WHERE tenant_id = 't1' AND destination = 'kafka' AND kind LIKE 'orders.%.deleted'`
	for what, query := range map[string]string{"audit rows": "SELECT count(*)" + deletes, "rows with an audit row": "SELECT count(DISTINCT (resource_type, resource_id))" + deletes,
		"change events": "SELECT count(*)" + events, "rows with a change event": "SELECT count(DISTINCT (kind, convert_from(payload, 'UTF8')::jsonb ->> 'id'))" + events} {
		if got := e.count(query); got != n {
			t.Errorf("%d %s, want %d", got, what, n)
		}
	}
}

func TestRemoval(t *testing.T) {
	t.Run("ST-SUP-RP10-LC79-T08 The delete of a row with rows that follow it marks that row alone, and the worker removes the rest in steps of at most 200 rows, each row once and after the rows below it", func(t *testing.T) {
		e := newRemovalEnv(t)
		e.plant(120)
		all := 1 + 2 + 240 + 480
		if got := e.stored(); got != all {
			t.Fatalf("%d rows are stored, want %d", got, all)
		}
		if err := e.do(e.removeSpace); err != nil {
			t.Fatal(err)
		}
		if got, marked := e.stored(), e.count(`SELECT (SELECT count(*) FROM tree_spaces WHERE removed_at IS NOT NULL) + (SELECT count(*) FROM tree_nodes WHERE tree_removed_at IS NOT NULL) + (SELECT count(*) FROM tree_notes WHERE removed_at IS NOT NULL)`); got != all || marked != 1 {
			t.Fatalf("the delete left %d rows with %d marks, want %d with one", got, marked, all)
		}
		if err := e.do(e.removeSpace); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a second delete gave %v, want not found", err)
		}
		left, steps := all, 0
		for len(e.removals()) > 0 {
			if err := e.step(e.ctx, e.removal()); err != nil {
				t.Fatal(err)
			}
			steps++
			now := e.stored()
			if now >= left || left-now > treeStepRows+1 {
				t.Fatalf("step %d left %d rows of %d", steps, now, left)
			}
			left = now
		}
		if left != 0 || steps != 4 {
			t.Errorf("%d rows are left after %d steps, want none after 4", left, steps)
		}
		e.onceEach(t, all)
		e.exec(`DELETE FROM stego_outbox.messages WHERE destination = 'kafka'`)
	})

	t.Run("ST-SUP-RP10-LC79-T09 A worker that stops in a step and a message that runs two times remove each row once", func(t *testing.T) {
		e := newRemovalEnv(t)
		e.plant(2)
		if err := e.do(e.removeSpace); err != nil {
			t.Fatal(err)
		}
		d := e.removal()
		ctx, cancel := context.WithCancel(e.ctx)
		defer cancel()
		deletes := 0
		e.rt.recorder = func(query string, args []any) {
			if e.statements.add(query, args); query == e.notes.spec.Delete {
				if deletes++; deletes == 2 {
					cancel()
				}
			}
		}
		if err := e.step(ctx, d); !outbox.IsConflict(err) {
			t.Fatalf("a step that stopped gave %v, want a conflict, which is no attempt", err)
		}
		e.rt.recorder = e.statements.add
		if got := e.stored(); got != 15 {
			t.Fatalf("the stopped step left %d rows, want all 15", got)
		}
		for range 2 {
			if err := e.step(e.ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		if got := e.stored(); got != 0 || len(e.removals()) != 0 {
			t.Fatalf("%d rows and %d messages are left", got, len(e.removals()))
		}
		e.onceEach(t, 15)
	})

	t.Run("ST-SUP-RP10-LC79-T10 A row that was deleted with its own rows before the row above it gets no second audit row and no second event", func(t *testing.T) {
		e := newRemovalEnv(t)
		e.plant(2)
		removeNote := func(ctx context.Context, h *Handle[testProbe]) error {
			notes, err := Repo(h, e.notes)
			if err != nil {
				return err
			}
			n, err := notes.GetForDelete(ctx, "g-1")
			if err != nil {
				return err
			}
			return notes.Delete(ctx, n)
		}
		// The note, its folder and the space are deleted before the worker runs for any of them, and the worker then runs
		// for the last one first.
		for _, fill := range []func(context.Context, *Handle[testProbe]) error{removeNote, e.remove("g"), e.removeSpace} {
			if err := e.do(fill); err != nil {
				t.Fatal(err)
			}
		}
		messages := e.removals()
		if len(messages) != 3 {
			t.Fatalf("%d messages wait, want 3", len(messages))
		}
		for i := range messages {
			if err := e.step(e.ctx, messages[len(messages)-1-i]); err != nil {
				t.Fatal(err)
			}
		}
		if got := e.stored(); got != 0 {
			t.Fatalf("%d rows are left", got)
		}
		e.onceEach(t, 15)
	})

	t.Run("ST-SUP-RP10-LC79-T11 A row with rows that follow it is not deleted while another row refers to it, and a table that is gone keeps nothing", func(t *testing.T) {
		e := newRemovalEnv(t)
		e.plant(1)
		refused := func(table string) {
			t.Helper()
			err := e.do(e.removeSpace)
			if o := OutcomeOf(err); !errors.Is(err, ErrInUse) || o.Status != http.StatusConflict || o.Code != ErrorCodeInUse {
				t.Fatalf("the delete with a row of %s gave %v (%+v)", table, err, o)
			}
			if marked := e.count(`SELECT count(*) FROM tree_spaces WHERE removed_at IS NOT NULL`); marked != 0 || len(e.removals()) != 0 {
				t.Fatalf("the refused delete left %d marks and %d messages", marked, len(e.removals()))
			}
		}
		e.exec(`INSERT INTO tree_bills (tenant_id, id, space_id) VALUES ('t1', 'b1', 's1')`)
		refused("tree_bills")
		// The same for the table of a dropped entity, while it is there.
		e.exec(`DELETE FROM tree_bills`, `CREATE TABLE tree_gone (tenant_id text, space_id text)`, `INSERT INTO tree_gone VALUES ('t1', 's1')`, `GRANT SELECT ON tree_gone TO `+e.roles[0])
		refused("tree_gone")
		e.exec(`DROP TABLE tree_gone`)
		if err := e.do(e.removeSpace); err != nil {
			t.Fatal(err)
		}
		e.finish()
		if got := e.stored(); got != 0 {
			t.Fatalf("%d rows are left", got)
		}
	})

	t.Run("ST-SUP-RP10-LC81-T01 A reference that stops to follow keeps the row that it names, and the removal that a release before began still deletes its rows", func(t *testing.T) {
		e := newRemovalEnv(t)
		e.plant(120)
		if err := e.do(e.removeSpace); err != nil {
			t.Fatal(err)
		}
		if err := e.step(e.ctx, e.removal()); err != nil {
			t.Fatal(err)
		}
		if left := e.stored(); left == 0 || len(e.removals()) != 1 {
			t.Fatalf("%d rows and %d messages are left after one step, and the check needs a removal that is not over", left, len(e.removals()))
		}
		// The release with the expand step starts here.
		s := spaceRemoval()
		s.Removal.Below[0].Ending = true
		var err error
		if e.spaces, err = NewEntity(s); err != nil {
			t.Fatal(err)
		}
		e.cmd = e.command("change-tree", func(s *CommandSpec[testProbe]) {
			s.RetryOnConflict, s.ChangeEvents, s.LockTimeout = 5, changeEventsOf("Space", "Node", "Note"), 5*time.Second
		}, e.spaces, e.nodes, e.notes)
		e.removes["Space"] = e.spaces
		e.finish()
		if got := e.stored(); got != 0 {
			t.Fatalf("%d rows of the removal of the release before are left", got)
		}
		e.onceEach(t, 1+2+240+480)

		e.exec(`INSERT INTO tree_spaces (tenant_id, id, name) VALUES ('t1', 's1', 'space')`)
		e.plant(1)
		err = e.do(e.removeSpace)
		if o := OutcomeOf(err); !errors.Is(err, ErrInUse) || o.Status != http.StatusConflict || o.Code != ErrorCodeInUse {
			t.Fatalf("the delete of a space with a node gave %v (%+v)", err, o)
		}
		if marked := e.count(`SELECT count(*) FROM tree_spaces WHERE removed_at IS NOT NULL`); marked != 0 || len(e.removals()) != 0 || e.stored() != 9 {
			t.Fatalf("the refused delete left %d marks, %d messages and %d rows", marked, len(e.removals()), e.stored())
		}
		e.exec(`DELETE FROM tree_comments`, `DELETE FROM tree_notes`, `DELETE FROM tree_nodes`)
		if err := e.do(e.removeSpace); err != nil {
			t.Fatalf("the delete of a space with no node left: %v", err)
		}
		if got := e.stored(); got != 0 || len(e.removals()) != 0 {
			t.Fatalf("%d rows and %d messages are left", got, len(e.removals()))
		}
	})

	t.Run("ST-SUP-RP10-LC79-T12 A row with no row below it is deleted at once with no message", func(t *testing.T) {
		e := newRemovalEnv(t)
		if err := e.do(e.removeSpace); err != nil {
			t.Fatal(err)
		}
		if got := e.stored(); got != 0 || len(e.removals()) != 0 {
			t.Fatalf("%d rows and %d messages are left", got, len(e.removals()))
		}
		e.onceEach(t, 1)
	})

	t.Run("ST-SUP-RP10-LC79-T13 A new row below and the delete at one time leave no row out of the delete, whichever comes first", func(t *testing.T) {
		for _, first := range []string{"create", "delete"} {
			e := newRemovalEnv(t)
			e.plant(1)
			hold, err := e.admin.BeginTx(e.ctx, &sql.TxOptions{})
			if err != nil {
				t.Fatal(err)
			}
			// What a create of a row below holds from its insert on, and what a delete holds from its read on.
			held := `INSERT INTO tree_nodes (tenant_id, id, space_id, name) VALUES ('t1', 'late', 's1', 'late')`
			then := e.removeSpace
			if first == "delete" {
				held, then = `UPDATE tree_spaces SET removed_at = now() WHERE id = 's1'`, e.create("late", "s1", "")
				if _, err := hold.ExecContext(e.ctx, `SELECT 1 FROM tree_spaces WHERE id = 's1' FOR UPDATE`); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := hold.ExecContext(e.ctx, held); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- e.do(then) }()
			for deadline := time.Now().Add(20 * time.Second); e.count(`SELECT count(*) FROM pg_catalog.pg_locks WHERE NOT granted`) == 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the second write does not wait for the %s", first)
				}
			}
			if err := hold.Commit(); err != nil {
				t.Fatal(err)
			}
			err = <-done
			if first == "create" {
				if err != nil {
					t.Fatal(err)
				}
				e.finish()
				if got := e.stored(); got != 0 {
					t.Fatalf("%d rows are left", got)
				}
			} else if !errors.Is(err, ErrNotFound) || e.count(`SELECT count(*) FROM tree_nodes WHERE id = 'late'`) != 0 {
				t.Fatalf("the create after the delete gave %v, want not found and no row", err)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC79-T14 NewEntity refuses a removal whose statements or followers do not hold", func(t *testing.T) {
		for what, change := range map[string]func(s *EntitySpec[treeSpace]){
			"no statement of a removed row":    func(s *EntitySpec[treeSpace]) { s.Removal.SelectRemoved = "" },
			"no mark":                          func(s *EntitySpec[treeSpace]) { s.Removal.Mark = "" },
			"no read of a marked row":          func(s *EntitySpec[treeSpace]) { s.Removal.SelectMarked = "" },
			"a mark that nothing needs":        func(s *EntitySpec[treeSpace]) { s.Removal.Below = nil },
			"a follower with no name":          func(s *EntitySpec[treeSpace]) { s.Removal.Below[0].Entity = "" },
			"a follower that is the entity":    func(s *EntitySpec[treeSpace]) { s.Removal.Below[0].Entity = "Space" },
			"a follower with no IDs":           func(s *EntitySpec[treeSpace]) { s.Removal.Below[0].IDs = "" },
			"a use that does not take the row": func(s *EntitySpec[treeSpace]) { s.Removal.InUse[0].Has = "SELECT true" },
		} {
			s := spaceRemoval()
			change(&s)
			if _, err := NewEntity(s); err == nil {
				t.Errorf("NewEntity accepts a removal with %s", what)
			}
		}
	})
}
