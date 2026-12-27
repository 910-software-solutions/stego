package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The entities of the tree tests: a space, and a node of a space whose optional parent is a node of the same space.
type (
	treeSpace struct{ ID, Name string }
	treeNode  struct{ ID, SpaceID, ParentID, Name string }
)

// treeKey is the composite key that holds a node and its parent in one space (ST-SUP-RC01-OC46).
const treeKey = "tree_nodes_parent_id_within_fkey"

const treeDDL = `
CREATE TABLE tree_spaces (tenant_id text NOT NULL, id text NOT NULL, name text NOT NULL,
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id));
CREATE TABLE tree_nodes (tenant_id text NOT NULL, id text NOT NULL, space_id text NOT NULL, parent_id text, name text NOT NULL,
  tree_removed_at timestamptz, version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, space_id) REFERENCES tree_spaces (tenant_id, id));
CREATE UNIQUE INDEX tree_nodes_space_id_id_key ON tree_nodes (tenant_id, space_id, id);
CREATE INDEX tree_nodes_parent ON tree_nodes (tenant_id, parent_id, id);
ALTER TABLE tree_nodes ADD CONSTRAINT ` + treeKey + ` FOREIGN KEY (tenant_id, space_id, parent_id) REFERENCES tree_nodes (tenant_id, space_id, id);
`

// treeStatements are the statements of a tree over the table tree_nodes, as the generator emits them.
func treeStatements() Tree {
	return Tree{Field: "parent_id", MaxDepth: 5, Removable: true,
		Above: `WITH RECURSIVE up AS (
  SELECT id, parent_id, tree_removed_at, 1 AS level FROM tree_nodes WHERE tenant_id = $1 AND id = $2
  UNION ALL
  SELECT n.id, n.parent_id, n.tree_removed_at, up.level + 1 FROM up JOIN tree_nodes n ON n.tenant_id = $1 AND n.id = up.parent_id WHERE up.level < $3
) SELECT id, parent_id, tree_removed_at IS NOT NULL FROM up ORDER BY level`,
		Height: `WITH RECURSIVE down AS (
  SELECT id, 1 AS level FROM tree_nodes WHERE tenant_id = $1 AND parent_id = $2
  UNION ALL
  SELECT n.id, down.level + 1 FROM down JOIN tree_nodes n ON n.tenant_id = $1 AND n.parent_id = down.id WHERE down.level < $3
) SELECT coalesce(max(level), 0) FROM down`,
		HasBelow: `SELECT EXISTS (SELECT 1 FROM tree_nodes WHERE tenant_id = $1 AND parent_id = $2)`,
		Mark: `UPDATE tree_nodes SET parent_id = NULL, tree_removed_at = now(), version = version + 1
 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND tree_removed_at IS NULL`,
		Below: `SELECT n.id, EXISTS (SELECT 1 FROM tree_nodes c WHERE c.tenant_id = $1 AND c.parent_id = n.id)
 FROM tree_nodes n WHERE n.tenant_id = $1 AND n.parent_id = $2 ORDER BY n.id LIMIT $3`,
		SelectMarked: `SELECT version FROM tree_nodes WHERE tenant_id = $1 AND id = $2 AND tree_removed_at IS NOT NULL`,
	}
}

// treeNodeSpec is the declaration of the node, with the tree given or as an entity that is no tree.
func treeNodeSpec(tree *Tree) EntitySpec[treeNode] {
	s := spec("Node", "node", "tree_nodes", []string{"space_id", "parent_id", "name"},
		func(s Scanner) (treeNode, Meta, error) {
			var v treeNode
			var m Meta
			var parent sql.NullString
			err := s.Scan(&v.ID, &v.SpaceID, &parent, &v.Name, &m.Version, &m.Token)
			v.ParentID, m.ID = parent.String, v.ID
			return v, m, err
		},
		func(v treeNode) []any {
			var parent any
			if v.ParentID != "" {
				parent = v.ParentID
			}
			return []any{v.ID, v.SpaceID, parent, v.Name}
		},
		func(v treeNode) map[string]any {
			return map[string]any{"id": v.ID, "space_id": v.SpaceID, "parent_id": v.ParentID, "name": v.Name}
		})
	s.Parent = []Reference[treeNode]{
		{Entity: "Space", ResourceType: "space", ID: func(v treeNode) string { return v.SpaceID }, Permission: "add", Relation: "space",
			Field: "space_id", Required: true},
		{Entity: "Node", ResourceType: "node", ID: func(v treeNode) string { return v.ParentID }, Permission: "add", Relation: "parent",
			Field: "parent_id", Within: "space_id", Key: treeKey},
	}
	s.Within = map[string]func(treeNode) string{"space_id": func(v treeNode) string { return v.SpaceID }}
	s.Relations = []string{"parent", "space", "viewer"}
	if tree != nil {
		s.Tree = tree
		row := `SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2 AND tree_removed_at IS NULL`
		s.Select, s.SelectForUpdate, s.SelectForDelete = row, row+" FOR NO KEY UPDATE", row+" FOR UPDATE"
	}
	return s
}

// treeEnv is an environment with the tables of the tree, the spaces s1 and s2 of the tenant t1, and a command that
// writes both entities.
type treeEnv struct {
	*env
	spaces *Entity[treeSpace]
	nodes  *Entity[treeNode]
	cmd    *Command[testProbe]
	keys   atomic.Int64
}

// newTreeEnv makes the environment; change, when given, changes the tree first, and nil with none true declares no tree.
func newTreeEnv(t *testing.T, change func(*Tree)) *treeEnv {
	t.Helper()
	tree := treeStatements()
	if change != nil {
		change(&tree)
	}
	return newTreeEnvOf(t, treeNodeSpec(&tree))
}

func newTreeEnvOf(t *testing.T, nodeSpec EntitySpec[treeNode]) *treeEnv {
	t.Helper()
	e := &treeEnv{env: newEnv(t)}
	e.exec(treeDDL)
	for _, table := range []string{"tree_spaces", "tree_nodes"} {
		e.exec("ALTER TABLE "+table+" ENABLE ROW LEVEL SECURITY", "ALTER TABLE "+table+" FORCE ROW LEVEL SECURITY",
			"CREATE POLICY "+table+"_tenant ON "+table+" USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON "+table+" TO "+e.roles[0])
	}
	e.exec(`INSERT INTO tree_spaces (tenant_id, id, name) VALUES ('t1', 's1', 'S1'), ('t1', 's2', 'S2')`)
	spaceSpec := spec("Space", "space", "tree_spaces", []string{"name"},
		func(s Scanner) (treeSpace, Meta, error) {
			var v treeSpace
			var m Meta
			err := s.Scan(&v.ID, &v.Name, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v treeSpace) []any { return []any{v.ID, v.Name} },
		func(v treeSpace) map[string]any { return map[string]any{"id": v.ID, "name": v.Name} })
	spaceSpec.Within = map[string]func(treeSpace) string{"space_id": func(v treeSpace) string { return v.ID }}
	var err error
	if e.spaces, err = NewEntity(spaceSpec); err != nil {
		t.Fatal(err)
	}
	if e.nodes, err = NewEntity(nodeSpec); err != nil {
		t.Fatal(err)
	}
	e.cmd = e.command("change-tree", func(s *CommandSpec[testProbe]) {
		s.RetryOnConflict, s.ChangeEvents = 5, changeEventsOf("Space", "Node")
		s.LockTimeout = 5 * time.Second
	}, e.spaces, e.nodes)
	return e
}

// seed inserts nodes of s1 as the superuser, each as id or id<parent, in the order given.
func (e *treeEnv) seed(nodes ...string) {
	e.t.Helper()
	for _, n := range nodes {
		id, parent, _ := strings.Cut(n, "<")
		if _, err := e.admin.ExecContext(e.ctx, `INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) VALUES ('t1', $1, 's1', nullif($2, ''), $1)`, id, parent); err != nil {
			e.t.Fatalf("seed %s: %v", n, err)
		}
	}
}

// tree gives the rows of the tenant t1 as id<parent, in the order of the IDs, with a ! after the ID of a marked row.
func (e *treeEnv) tree() string {
	e.t.Helper()
	var all sql.NullString
	if err := e.admin.QueryRowContext(e.ctx, `SELECT string_agg(id || CASE WHEN tree_removed_at IS NULL THEN '' ELSE '!' END || coalesce('<' || parent_id, ''), ' ' ORDER BY id)
 FROM tree_nodes WHERE tenant_id = 't1'`).Scan(&all); err != nil {
		e.t.Fatal(err)
	}
	return all.String
}

// do runs the command with the fill, as the person u-7.
func (e *treeEnv) do(fill func(ctx context.Context, h *Handle[testProbe]) error) error {
	return e.doWith(e.cmd, fill)
}

func (e *treeEnv) doWith(cmd *Command[testProbe], fill func(ctx context.Context, h *Handle[testProbe]) error) error {
	_, err := e.run(cmd, e.request("t1", u7(e.t), fmt.Sprintf("k-tree-%d", e.keys.Add(1)), `{}`), fillOf(fill))
	return err
}

// create gives a fill that creates the node id of the space below parent, as a generated create does.
func (e *treeEnv) create(id, space, parent string) func(ctx context.Context, h *Handle[testProbe]) error {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		nodes, err := Repo(h, e.nodes)
		if err != nil {
			return err
		}
		refs, err := e.refs(ctx, h, space, parent)
		if err != nil {
			return err
		}
		_, err = nodes.Create(ctx, treeNode{ID: id, SpaceID: space, ParentID: parent, Name: id}, refs...)
		return err
	}
}

// refs loads the space, when it is given, and the parent, when it is given.
func (e *treeEnv) refs(ctx context.Context, h *Handle[testProbe], space, parent string) ([]Ref, error) {
	var refs []Ref
	if space != "" {
		spaces, err := Repo(h, e.spaces)
		if err != nil {
			return nil, err
		}
		s, err := spaces.Get(ctx, space)
		if err != nil {
			return nil, err
		}
		refs = append(refs, s)
	}
	if parent != "" {
		nodes, err := Repo(h, e.nodes)
		if err != nil {
			return nil, err
		}
		p, err := nodes.Get(ctx, parent)
		if err != nil {
			return nil, err
		}
		refs = append(refs, p)
	}
	return refs, nil
}

// move gives a fill that sets the parent of the node id. It locks the row first and the tree with the update, so the
// lock of Update itself is under test.
func (e *treeEnv) move(id, parent string) func(ctx context.Context, h *Handle[testProbe]) error {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		nodes, err := Repo(h, e.nodes)
		if err != nil {
			return err
		}
		n, err := nodes.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		refs, err := e.refs(ctx, h, "", parent)
		if err != nil {
			return err
		}
		v := n.Value()
		v.ParentID = parent
		_, err = nodes.Update(ctx, n, v, refs...)
		return err
	}
}

// remove gives a fill that deletes the node id.
func (e *treeEnv) remove(id string) func(ctx context.Context, h *Handle[testProbe]) error {
	return func(ctx context.Context, h *Handle[testProbe]) error {
		nodes, err := Repo(h, e.nodes)
		if err != nil {
			return err
		}
		n, err := nodes.GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		return nodes.Delete(ctx, n)
	}
}

// refused checks that err is want, that OutcomeOf answers it with the status and the code, and that the tree is still tree.
func (e *treeEnv) refused(t *testing.T, err, want error, httpStatus int, code, tree string) {
	t.Helper()
	o := OutcomeOf(err)
	if !errors.Is(err, want) || o.Status != httpStatus || o.Code != code {
		t.Fatalf("the write gave %v (%+v), want %v answered %d %s", err, o, want, httpStatus, code)
	}
	if got := e.tree(); got != tree {
		t.Fatalf("the refused write left the tree %q, want %q", got, tree)
	}
}

// names tells the statements that ran, each by a short name; a decision that the port made shows as decide:<permission>
// <resource> when decided recorded it.
func (e *treeEnv) names() []string {
	tree := treeStatements()
	short := map[string]string{setLockTimeout: "", tree.Above: "above", tree.Height: "height", tree.HasBelow: "has-below", tree.Mark: "mark",
		tree.Below: "below", tree.SelectMarked: "select-marked", treeLock: "lock-tree", treeLockShared: "lock-tree-shared",
		e.nodes.spec.Select: "select", e.nodes.spec.SelectForUpdate: "select-for-update", e.nodes.spec.SelectForDelete: "select-for-delete",
		e.nodes.spec.Insert: "insert", e.nodes.spec.Update: "update", e.nodes.spec.Delete: "delete", e.spaces.spec.Select: "select-space"}
	var out []string
	for _, statement := range e.statements.all() {
		name, ok := short[statement]
		switch {
		case strings.HasPrefix(statement, "decide:"):
			name = statement
		case !ok:
			continue
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// watch records each decision among the statements, in their order, until the test ends.
func (e *treeEnv) watch() {
	e.decision.setAfter(func(d evaluation) { e.statements.add("decide:"+d.Action+" "+d.Resource, nil) })
}

// wantNames checks the statements since the last reset.
func (e *treeEnv) wantNames(t *testing.T, want ...string) {
	t.Helper()
	if got := e.names(); !slices.Equal(got, want) {
		t.Fatalf("the statements are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// both runs two fills at one time and gives their errors.
func (e *treeEnv) both(a, b func(ctx context.Context, h *Handle[testProbe]) error) (errA, errB error) {
	var wg sync.WaitGroup
	wg.Go(func() { errA = e.do(a) })
	wg.Go(func() { errB = e.do(b) })
	wg.Wait()
	return errA, errB
}

// held gives the fill with a stop after it, before its transaction commits: done is closed when the fill has run, and
// the transaction goes on when release is closed.
func held(fill func(ctx context.Context, h *Handle[testProbe]) error) (paused func(ctx context.Context, h *Handle[testProbe]) error, done, release chan struct{}) {
	done, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	return func(ctx context.Context, h *Handle[testProbe]) error {
		err := fill(ctx, h)
		once.Do(func() { close(done) })
		<-release
		return err
	}, done, release
}

// overtake runs first up to its COMMIT, starts second, waits until second waits for a lock, and lets first commit. It
// gives both errors.
func (e *treeEnv) overtake(first, second func(ctx context.Context, h *Handle[testProbe]) error) (errFirst, errSecond error) {
	e.t.Helper()
	paused, done, release := held(first)
	var wg sync.WaitGroup
	// The calls end also when the second one never waits, which fails the test.
	let := sync.OnceFunc(func() { close(release); wg.Wait() })
	defer let()
	wg.Go(func() { errFirst = e.do(paused) })
	<-done
	wg.Go(func() { errSecond = e.do(second) })
	e.waitLockWaits(1)
	let()
	return errFirst, errSecond
}

func TestTree(t *testing.T) {
	t.Run("ST-SUP-RP10-LC66-T01 A create takes the shared lock of the tree before each decision and is refused on a level past the limit", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "n4<n3")
		e.watch()
		e.statements.reset()
		if err := e.do(e.create("n5", "s1", "n4")); err != nil {
			t.Fatal(err)
		}
		e.wantNames(t, "select-space", "decide:view space:s1", "select", "decide:view node:n4", "above",
			"lock-tree-shared", "decide:add space:s1", "decide:add node:n4", "above", "insert")
		before := "n1 n2<n1 n3<n2 n4<n3 n5<n4"
		e.refused(t, e.do(e.create("n6", "s1", "n5")), ErrTreeDepth, http.StatusConflict, "tree.depth", before)
		// A row on the top level has no place to check, so it takes no lock.
		e.statements.reset()
		if err := e.do(e.create("m1", "s1", "")); err != nil {
			t.Fatal(err)
		}
		e.wantNames(t, "select-space", "decide:view space:s1", "decide:add space:s1", "insert")
	})

	t.Run("ST-SUP-RP10-LC66-T02 A move of a row to itself or below itself is refused and changes nothing, in a command and in a worker", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "m1")
		before := e.tree()
		for _, to := range []string{"n1", "n2", "n3"} {
			e.refused(t, e.do(e.move("n1", to)), ErrTreeCircle, http.StatusConflict, "tree.circle", before)
		}
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages`) + e.auditRows("t1", ""); n != 0 {
			t.Fatalf("the refused moves left %d messages and audit rows, want none", n)
		}
		// A fill that drops the error commits nothing.
		err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			_ = e.move("n1", "n3")(ctx, h)
			return e.move("m1", "n3")(ctx, h)
		})
		e.refused(t, err, ErrTreeCircle, http.StatusConflict, "tree.circle", before)
		w := e.worker("sort-tree", "sort", nil, e.spaces, e.nodes)
		err = RunWorker(e.ctx, e.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(e.move("n1", "n3")))
		e.refused(t, err, ErrTreeCircle, http.StatusConflict, "tree.circle", before)
	})

	t.Run("ST-SUP-RP10-LC66-T03 A move is refused when a row below would pass the limit, and reads the height only of a row that gets deeper", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "m1", "m2<m1", "m3<m2", "k1<m1")
		e.watch()
		before := e.tree()
		// m1 has two levels below it: on level 4 its last row would be on level 6 of 5.
		e.refused(t, e.do(e.move("m1", "n3")), ErrTreeDepth, http.StatusConflict, "tree.depth", before)
		// On level 3 the last row is on level 5, the limit.
		e.statements.reset()
		if err := e.do(e.move("m1", "n2")); err != nil {
			t.Fatal(err)
		}
		e.wantNames(t, "select", "decide:view node:m1", "select-for-update", "select", "decide:view node:n2", "above", "lock-tree",
			"decide:add node:n2", "above", "height", "update")
		// To the same level, up, and to the top level: no height.
		e.statements.reset()
		if err := e.do(e.move("m1", "n1")); err != nil {
			t.Fatal(err)
		}
		if err := e.do(e.move("m1", "")); err != nil {
			t.Fatal(err)
		}
		if got := e.names(); slices.Contains(got, "height") {
			t.Fatalf("a move that makes no row deeper read the height: %v", got)
		}
		if got := e.tree(); got != "k1<m1 m1 m2<m1 m3<m2 n1 n2<n1 n3<n2" {
			t.Fatalf("the tree is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T04 An update that keeps the parent takes no lock of the tree", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1")
		// Another session holds the tree; the update does not wait for it.
		c := e.session()
		c.exec(treeLock, treeLockName("t1", "Node"))
		e.statements.reset()
		if err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			nodes := repo(t, h, e.nodes)
			n, err := nodes.GetForUpdate(ctx, "n2")
			if err != nil {
				return err
			}
			v := n.Value()
			v.Name = "renamed"
			_, err = nodes.Update(ctx, n, v)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.wantNames(t, "select", "above", "select-for-update", "update")
	})

	t.Run("ST-SUP-RP10-LC66-T05 Of two moves at one time that make a circle together, one commits and one is refused", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("a", "b", "c")
		errA, errB := e.overtake(e.move("a", "b"), e.move("b", "a"))
		if errA != nil {
			t.Fatalf("the first move: %v", errA)
		}
		e.refused(t, errB, ErrTreeCircle, http.StatusConflict, "tree.circle", "a<b b c")
		// A lock of another tenant or another entity is another lock.
		if treeLockName("t1", "Node") == treeLockName("t", "1Node") || treeLockName("t1", "Node") == treeLockName("t2", "Node") {
			t.Fatal("two trees share the name of a lock")
		}
		for i := range 5 {
			e.exec(`UPDATE tree_nodes SET parent_id = NULL`)
			errA, errB := e.both(e.move("a", "b"), e.move("b", "a"))
			if (errA == nil) == (errB == nil) || !errors.Is(errors.Join(errA, errB), ErrTreeCircle) {
				t.Fatalf("round %d: the moves gave %v and %v, want one commit and one circle", i, errA, errB)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC66-T06 A create on the last level and a move of an ancestor deeper at one time never pass the limit together", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "m1", "m2<m1", "m3<m2")
		errMove, errCreate := e.overtake(e.move("n1", "m2"), func(ctx context.Context, h *Handle[testProbe]) error {
			// Level 3 before the move and level 5 after it; the row below it is on level 6.
			if err := e.create("n3", "s1", "n2")(ctx, h); err != nil {
				return err
			}
			return e.create("n4", "s1", "n3")(ctx, h)
		})
		if errMove != nil {
			t.Fatalf("the move: %v", errMove)
		}
		e.refused(t, errCreate, ErrTreeDepth, http.StatusConflict, "tree.depth", "m1 m2<m1 m3<m2 n1<m2 n2<n1")

		e.exec(`UPDATE tree_nodes SET parent_id = NULL WHERE id = 'n1'`)
		errCreate, errMove = e.overtake(e.create("n3", "s1", "n2"), e.move("n1", "m3"))
		if errCreate != nil {
			t.Fatalf("the create: %v", errCreate)
		}
		e.refused(t, errMove, ErrTreeDepth, http.StatusConflict, "tree.depth", "m1 m2<m1 m3<m2 n1 n2<n1 n3<n2")
		// Two creates do not wait for each other.
		paused, done, release := held(e.create("k1", "s1", "n1"))
		first := make(chan error, 1)
		go func() { first <- e.do(paused) }()
		<-done
		var once sync.Once
		errSecond := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			defer once.Do(func() { close(release) })
			return e.create("k2", "s1", "n1")(ctx, h)
		})
		if err := errors.Join(<-first, errSecond); err != nil {
			t.Fatalf("two creates at one time: %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T07 Two calls that each create and then move end the deadlock of their locks as a conflict and run again", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "a", "b")
		var meet sync.WaitGroup
		meet.Add(2)
		var deadlocks atomic.Int64
		call := func(id, moved string) func(ctx context.Context, h *Handle[testProbe]) error {
			var once sync.Once
			return func(ctx context.Context, h *Handle[testProbe]) error {
				if err := e.create(id, "s1", "n1")(ctx, h); err != nil {
					return err
				}
				// Both hold the shared lock in their first attempt, so neither can take it alone.
				once.Do(func() { meet.Done(); meet.Wait() })
				err := e.move(moved, "n1")(ctx, h)
				if errors.Is(err, ErrConflict) && strings.Contains(err.Error(), "40P01") {
					deadlocks.Add(1)
				}
				return err
			}
		}
		errA, errB := e.both(call("x", "a"), call("y", "b"))
		if errA != nil || errB != nil {
			t.Fatalf("the calls gave %v and %v, want both to commit", errA, errB)
		}
		if got := e.tree(); got != "a<n1 b<n1 n1 x<n1 y<n1" {
			t.Fatalf("the tree is %q", got)
		}
		if deadlocks.Load() != 1 {
			t.Fatalf("the calls met %d deadlocks, want one", deadlocks.Load())
		}
	})

	t.Run("ST-SUP-RP10-LC66-T08 A row gets no parent of another container, at a create, a move or a change of the container", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "k1")
		e.exec(`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) VALUES ('t1', 'w1', 's2', NULL, 'w1')`)
		before := e.tree()
		container := func(id, space, parent string, more ...string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				nodes := repo(t, h, e.nodes)
				n, err := nodes.GetForDelete(ctx, id)
				if err != nil {
					return err
				}
				refs, err := e.refs(ctx, h, space, parent)
				if err != nil {
					return err
				}
				v := n.Value()
				v.SpaceID, v.ParentID = space, parent
				_, err = nodes.Update(ctx, n, v, refs...)
				return err
			}
		}
		check := func(t *testing.T) {
			t.Helper()
			for name, fill := range map[string]func(ctx context.Context, h *Handle[testProbe]) error{
				"a create":                            e.create("x", "s1", "w1"),
				"a move":                              e.move("k1", "w1"),
				"a new container with the old parent": container("n2", "s2", "n1"),
				"a new container of a row with one below": container("n1", "s2", ""),
				"the same below a row of it":              container("n1", "s2", "w1"),
			} {
				err := e.do(fill)
				if o := OutcomeOf(err); !errors.Is(err, ErrInvalid) || o.Status != http.StatusBadRequest || o.Field != "parent_id" {
					t.Fatalf("%s gave %v (%+v), want 400 invalid naming parent_id", name, err, o)
				}
				if got := e.tree(); got != before {
					t.Fatalf("%s left %q, want %q", name, got, before)
				}
			}
		}
		check(t)
		// A row with none below it goes to the other container, below a row of it.
		if err := e.do(container("k1", "s2", "w1")); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM tree_nodes n JOIN tree_nodes p ON p.tenant_id = n.tenant_id AND p.id = n.parent_id WHERE p.space_id <> n.space_id`); n != 0 {
			t.Fatalf("%d rows have a parent of another container", n)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T09 No read by ID, no create, no move and no delete finds a row below a marked root", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f", "k1", "k2<k1")
		// The row under test was loaded before the mark came, as in a race, or not: both are not found.
		mark := func() { e.exec(`UPDATE tree_nodes SET parent_id = NULL, tree_removed_at = now() WHERE id = 'r'`) }
		unmark := func() { e.exec(`UPDATE tree_nodes SET tree_removed_at = NULL WHERE id = 'r'`) }
		mark()
		before := e.tree()
		get := func(id string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, e.nodes).Get(ctx, id)
				return err
			}
		}
		for name, fill := range map[string]func(ctx context.Context, h *Handle[testProbe]) error{
			"a read of the root": get("r"), "a read of a row below": get("g"), "a create below the root": e.create("x", "s1", "r"),
			"a create": e.create("x", "s1", "g"), "a move into the tree": e.move("k1", "g"), "a move out of it": e.move("g", "k1"),
			"a move to the top level": e.move("g", ""), "a delete of a leaf": e.remove("g"), "a delete of a row with one below": e.remove("f"),
			"a delete of the root": e.remove("r"),
		} {
			t.Log(name)
			e.refused(t, e.do(fill), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
		}
		// The mark that comes after the fill has loaded its rows, and before the write takes the lock.
		for name, write := range map[string]func(ctx context.Context, r *Repository[treeNode], g, k, space Loaded[treeNode], s Ref) error{
			"a create": func(ctx context.Context, r *Repository[treeNode], g, _, _ Loaded[treeNode], s Ref) error {
				_, err := r.Create(ctx, treeNode{ID: "x", SpaceID: "s1", ParentID: "g", Name: "x"}, s, g)
				return err
			},
			"a move into the tree": func(ctx context.Context, r *Repository[treeNode], g, k, _ Loaded[treeNode], _ Ref) error {
				v := k.Value()
				v.ParentID = "g"
				_, err := r.Update(ctx, k, v, g)
				return err
			},
			"a move out of it": func(ctx context.Context, r *Repository[treeNode], g, k, _ Loaded[treeNode], _ Ref) error {
				v := g.Value()
				v.ParentID = "k1"
				_, err := r.Update(ctx, g, v, k)
				return err
			},
			"a move to the top level": func(ctx context.Context, r *Repository[treeNode], g, _, _ Loaded[treeNode], _ Ref) error {
				v := g.Value()
				v.ParentID = ""
				_, err := r.Update(ctx, g, v)
				return err
			},
		} {
			t.Log(name, "after the mark")
			unmark()
			err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
				nodes := repo(t, h, e.nodes)
				g, err := nodes.Get(ctx, "g")
				if err != nil {
					return err
				}
				k, err := nodes.Get(ctx, "k1")
				if err != nil {
					return err
				}
				s, err := repo(t, h, e.spaces).Get(ctx, "s1")
				if err != nil {
					return err
				}
				mark()
				return write(ctx, nodes, g, k, nil, s)
			})
			e.refused(t, err, ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T10 A circle and a depth that old data holds end each walk, and a row leaves them", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("a", "b<a", "c<b", "k1")
		e.exec(`UPDATE tree_nodes SET parent_id = 'c' WHERE id = 'a'`)
		before := "a<c b<a c<b k1"
		e.refused(t, e.do(e.create("x", "s1", "b")), ErrTreeCircle, http.StatusConflict, "tree.circle", before)
		e.refused(t, e.do(e.move("k1", "b")), ErrTreeCircle, http.StatusConflict, "tree.circle", before)
		// The rows below a are a itself again and again, so its height is past each limit below another row.
		e.refused(t, e.do(e.move("a", "k1")), ErrTreeDepth, http.StatusConflict, "tree.depth", before)
		if err := e.do(e.move("a", "")); err != nil {
			t.Fatalf("a row of a circle does not go to the top level: %v", err)
		}
		if err := e.do(e.move("a", "k1")); err != nil {
			t.Fatal(err)
		}
		if got := e.tree(); got != "a<k1 b<a c<b k1" {
			t.Fatalf("the tree is %q", got)
		}
		// Rows from a release with a larger limit: 10 levels, and the limit is 5.
		e.seed("d1", "d2<d1", "d3<d2", "d4<d3", "d5<d4", "d6<d5", "d7<d6", "d8<d7", "d9<d8", "e1<d9")
		deep := e.tree()
		e.refused(t, e.do(e.move("d7", "d5")), ErrTreeDepth, http.StatusConflict, "tree.depth", deep)
		if err := e.do(e.move("d7", "d4")); err != nil {
			t.Fatalf("a row past the limit does not go up: %v", err)
		}
		// The mark on the root is found from a row past the limit too.
		e.exec(`UPDATE tree_nodes SET tree_removed_at = now() WHERE id = 'd1'`)
		e.refused(t, e.do(e.move("e1", "")), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, e.tree())
	})

	t.Run("ST-SUP-RP10-LC66-T11 A row goes below a row that the same call created, up to the limit", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		chain := func(n int) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				nodes := repo(t, h, e.nodes)
				s, err := repo(t, h, e.spaces).Get(ctx, "s1")
				if err != nil {
					return err
				}
				refs, parent := []Ref{s}, ""
				for i := range n {
					id := fmt.Sprintf("n%d", i+1)
					created, err := nodes.Create(ctx, treeNode{ID: id, SpaceID: "s1", ParentID: parent, Name: id}, refs...)
					if err != nil {
						return err
					}
					refs, parent = []Ref{s, created}, id
				}
				return nil
			}
		}
		e.refused(t, e.do(chain(6)), ErrTreeDepth, http.StatusConflict, "tree.depth", "")
		e.statements.reset()
		if err := e.do(chain(5)); err != nil {
			t.Fatal(err)
		}
		if got := e.tree(); got != "n1 n2<n1 n3<n2 n4<n3 n5<n4" {
			t.Fatalf("the tree is %q", got)
		}
		locks := 0
		for _, name := range e.names() {
			if name == "lock-tree-shared" {
				locks++
			}
		}
		if locks != 1 {
			t.Fatalf("the call took the lock of the tree %d times, want once", locks)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T12 A caller with no right on the new parent gets not found and learns nothing of the tree", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "n4<n3", "n5<n4", "m1")
		before := e.tree()
		e.decision.setAllow(func(_, action, resource string) bool {
			return action != "add" || (resource != "node:n5" && resource != "node:n2")
		})
		e.refused(t, e.do(e.create("x", "s1", "n5")), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
		e.refused(t, e.do(e.move("m1", "n5")), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
		e.refused(t, e.do(e.move("n1", "n2")), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
	})

	t.Run("ST-SUP-RP10-LC66-T13 The refusals of a tree are FailedPrecondition over gRPC with their fixed codes", func(t *testing.T) {
		for err, code := range map[error]string{ErrTreeCircle: "tree.circle", ErrTreeDepth: "tree.depth", ErrTreeNotEmpty: "tree.not_empty"} {
			o := OutcomeOf(fmt.Errorf("a fill: %w", err))
			st := status.Convert(o.RPCStatus())
			if o.Status != http.StatusConflict || o.Code != code || st.Code() != codes.FailedPrecondition || st.Message() != code {
				t.Fatalf("%v gave %+v and %v %q, want 409 and FailedPrecondition with %s", err, o, st.Code(), st.Message(), code)
			}
		}
		if got := status.Code(OutcomeOf(&conflictError{}).RPCStatus()); got != codes.Aborted {
			t.Fatalf("a conflict is %v over gRPC, want Aborted as before", got)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T14 An entity that is no tree sends the statements that it sent before", func(t *testing.T) {
		e := newTreeEnvOf(t, treeNodeSpec(nil))
		e.seed("n1", "n2<n1", "n3<n2")
		steps := []struct {
			fill func(ctx context.Context, h *Handle[testProbe]) error
			want string
		}{
			{e.create("n4", "s1", "n3"), noTreeCreate},
			{e.move("n4", "n1"), noTreeMove},
			{e.remove("n4"), noTreeDelete},
		}
		for _, step := range steps {
			e.statements.reset()
			if err := e.doWith(e.cmd, step.fill); err != nil {
				t.Fatal(err)
			}
			if got := firstLines(e.statements.all()); got != step.want {
				t.Fatalf("the statements are\n%s\nwant\n%s", got, step.want)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC66-T15 NewEntity refuses a tree that its statements or its reference do not hold", func(t *testing.T) {
		for name, change := range map[string]func(*EntitySpec[treeNode]){
			"no field":            func(s *EntitySpec[treeNode]) { s.Tree.Field = "" },
			"another entity":      func(s *EntitySpec[treeNode]) { s.Tree.Field = "space_id" },
			"a required parent":   func(s *EntitySpec[treeNode]) { s.Parent[1].Required = true },
			"a depth of 1":        func(s *EntitySpec[treeNode]) { s.Tree.MaxDepth = 1 },
			"a depth of 41":       func(s *EntitySpec[treeNode]) { s.Tree.MaxDepth = 41 },
			"no walk up":          func(s *EntitySpec[treeNode]) { s.Tree.Above = "" },
			"no mark":             func(s *EntitySpec[treeNode]) { s.Tree.Mark = "" },
			"a tenant not given":  func(s *EntitySpec[treeNode]) { s.Tree.Below = "SELECT id FROM tree_nodes" },
			"a read-only entity":  func(s *EntitySpec[treeNode]) { *s = readNodeSpec(); s.Tree.Mark = "UPDATE tree_nodes $1" },
			"a read with no walk": func(s *EntitySpec[treeNode]) { *s = readNodeSpec(); s.Tree.Above = "" },
		} {
			tree := treeStatements()
			s := treeNodeSpec(&tree)
			change(&s)
			if _, err := NewEntity(s); err == nil {
				t.Errorf("NewEntity took a tree with %s", name)
			}
		}
		// The entity keeps its own copy of the declaration.
		tree := treeStatements()
		nodes, err := NewEntity(treeNodeSpec(&tree))
		if err != nil {
			t.Fatal(err)
		}
		if tree.MaxDepth = 40; nodes.spec.Tree.MaxDepth != 5 {
			t.Fatal("a change of the declaration after NewEntity changed the entity")
		}
	})

	t.Run("ST-SUP-RP10-LC66-T16 A read of an entity that a command only reads does not find a row below a marked root", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f")
		readNodes, err := NewEntity(readNodeSpec())
		if err != nil {
			t.Fatal(err)
		}
		cmd := e.command("read-tree", func(s *CommandSpec[testProbe]) { s.Reads = []Declared{readNodes} }, e.spaces)
		get := func(ctx context.Context, h *Handle[testProbe]) error {
			r, err := ReadRepo(h, readNodes)
			if err != nil {
				return err
			}
			_, err = r.Get(ctx, "g")
			return err
		}
		if err := e.doWith(cmd, get); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE tree_nodes SET tree_removed_at = now() WHERE id = 'r'`)
		if err := e.doWith(cmd, get); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the read gave %v, want not found", err)
		}
	})
}

// readNodeSpec is the read-only declaration of the node.
func readNodeSpec() EntitySpec[treeNode] {
	tree := treeStatements()
	full := treeNodeSpec(&tree)
	return EntitySpec[treeNode]{Name: "Node", ResourceType: "node", ReadPermission: "view", ListPermission: "view", ReadOnly: true,
		Select: full.Select, Scan: full.Scan, Clone: full.Clone, ValidID: full.ValidID, Parent: full.Parent,
		Tree: &Tree{Field: "parent_id", Above: tree.Above}}
}

// firstLines gives the statements by their first lines, with each run of set_config of the lock timeout as one line and
// its length.
func firstLines(statements []string) string {
	var out []string
	timeouts := 0
	flush := func() {
		if timeouts > 0 {
			out = append(out, fmt.Sprintf("lock_timeout x%d", timeouts))
			timeouts = 0
		}
	}
	for _, statement := range statements {
		if statement == setLockTimeout {
			timeouts++
			continue
		}
		flush()
		first, _, _ := strings.Cut(statement, "\n")
		out = append(out, first)
	}
	flush()
	return strings.Join(out, "\n")
}

// The statements of a create, a move and a delete of an entity that is no tree, as firstLines gives them: recorded with
// this fixture on the runtime v0.266.1, which knows no tree.
const (
	noTreeCreate = `lock_timeout x1
SELECT pg_catalog.current_setting('transaction_isolation')
lock_timeout x1
SELECT pg_try_advisory_xact_lock($1::bigint # 'public.idempotency_keys'::pg_catalog.regclass::oid::bigint)
lock_timeout x1
INSERT INTO public.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
SELECT id, name, version, authz_token FROM tree_spaces WHERE tenant_id = $1 AND id = $2
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) VALUES ($1, $2, $3, $4, $5) RETURNING id, space_id, parent_id, name, version, authz_token
lock_timeout x5
UPDATE public.idempotency_keys
lock_timeout x1`
	noTreeMove = `lock_timeout x1
SELECT pg_catalog.current_setting('transaction_isolation')
lock_timeout x1
SELECT pg_try_advisory_xact_lock($1::bigint # 'public.idempotency_keys'::pg_catalog.regclass::oid::bigint)
lock_timeout x1
INSERT INTO public.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
SAVEPOINT stego_command_lock
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE
RELEASE SAVEPOINT stego_command_lock
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
UPDATE tree_nodes SET space_id = $5, parent_id = $6, name = $7, version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND $4::text = id RETURNING id, space_id, parent_id, name, version, authz_token
lock_timeout x5
UPDATE public.idempotency_keys
lock_timeout x1`
	noTreeDelete = `lock_timeout x1
SELECT pg_catalog.current_setting('transaction_isolation')
lock_timeout x1
SELECT pg_try_advisory_xact_lock($1::bigint # 'public.idempotency_keys'::pg_catalog.regclass::oid::bigint)
lock_timeout x1
INSERT INTO public.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
SAVEPOINT stego_command_lock
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2 FOR UPDATE
RELEASE SAVEPOINT stego_command_lock
lock_timeout x1
DELETE FROM tree_nodes WHERE tenant_id = $1 AND id = $2 AND version = $3
lock_timeout x6
UPDATE public.idempotency_keys
lock_timeout x1`
)
