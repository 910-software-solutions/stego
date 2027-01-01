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

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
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
		AboveAll: `WITH RECURSIVE up AS (
  SELECT id, parent_id, tree_removed_at FROM tree_nodes WHERE tenant_id = $1 AND id = ANY($2::text[])
  UNION
  SELECT u.id, u.parent_id, u.tree_removed_at FROM up CROSS JOIN LATERAL (SELECT n.id, n.parent_id, n.tree_removed_at FROM tree_nodes n
    WHERE n.tenant_id = $1 AND n.id = up.parent_id OFFSET 0) u WHERE up.tree_removed_at IS NULL
) SELECT id, parent_id, tree_removed_at IS NOT NULL FROM up`,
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
	// removes are the entities that step gives the worker: the node alone, or what a test gives.
	removes map[string]TreeEntity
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
	var err error
	if e.spaces, err = NewEntity(treeSpaceSpec()); err != nil {
		t.Fatal(err)
	}
	if e.nodes, err = NewEntity(nodeSpec); err != nil {
		t.Fatal(err)
	}
	e.removes = map[string]TreeEntity{"Node": e.nodes}
	e.cmd = e.command("change-tree", func(s *CommandSpec[testProbe]) {
		s.RetryOnConflict, s.ChangeEvents = 5, changeEventsOf("Space", "Node")
		s.LockTimeout = 5 * time.Second
	}, e.spaces, e.nodes)
	return e
}

// treeSpaceSpec is the declaration of the space.
func treeSpaceSpec() EntitySpec[treeSpace] {
	s := spec("Space", "space", "tree_spaces", []string{"name"},
		func(s Scanner) (treeSpace, Meta, error) {
			var v treeSpace
			var m Meta
			err := s.Scan(&v.ID, &v.Name, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v treeSpace) []any { return []any{v.ID, v.Name} },
		func(v treeSpace) map[string]any { return map[string]any{"id": v.ID, "name": v.Name} })
	s.Within = map[string]func(treeSpace) string{"space_id": func(v treeSpace) string { return v.ID }}
	return s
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
	short := map[string]string{setLockTimeout: "", tree.Above: "above", tree.AboveAll: "above-all", tree.Height: "height", tree.HasBelow: "has-below", tree.Mark: "mark",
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
			"decide:add node:n2", "decide:add space:s1", "above", "height", "update")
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

	t.Run("ST-SUP-RP10-LC66-T22 A move out of a row, to the top level or from it needs the right on the row or the container that the row leaves and gets", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "m1", "m2<m1")
		before := e.tree()
		for _, c := range []struct{ denied, id, parent string }{
			{"node:n1", "n2", "m1"},  // out of a row
			{"node:n1", "n2", ""},    // out of a row to the top level
			{"space:s1", "n2", ""},   // to the top level of the space
			{"space:s1", "m1", "n1"}, // from the top level of the space
		} {
			e.decision.setAllow(func(_, action, resource string) bool { return action != "add" || resource != c.denied })
			e.refused(t, e.do(e.move(c.id, c.parent)), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
		}
		// A move from a row to a row needs no right on the space.
		e.decision.setAllow(func(_, action, resource string) bool { return action != "add" || resource != "space:s1" })
		if err := e.do(e.move("n2", "m1")); err != nil {
			t.Fatal(err)
		}
		e.decision.setAllow(func(string, string, string) bool { return true })
		for _, parent := range []string{"", "n1"} {
			if err := e.do(e.move("n2", parent)); err != nil {
				t.Fatalf("the move to %q by a caller with each right: %v", parent, err)
			}
		}
		// A tree that no field holds has no container, so its top level needs the right on the row alone.
		loose := treeStatements()
		spec := treeNodeSpec(&loose)
		spec.Parent[1].Within, spec.Parent[1].Key = "", ""
		e = newTreeEnvOf(t, spec)
		e.seed("n1", "n2<n1")
		e.decision.setAllow(func(_, action, resource string) bool { return action != "add" || resource != "space:s1" })
		if err := e.do(e.move("n2", "")); err != nil {
			t.Fatal(err)
		}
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
			"no walk of a list":   func(s *EntitySpec[treeNode]) { s.Tree.AboveAll = "" },
			"no mark":             func(s *EntitySpec[treeNode]) { s.Tree.Mark = "" },
			"a tenant not given":  func(s *EntitySpec[treeNode]) { s.Tree.Below = "SELECT id FROM tree_nodes" },
			"a read-only entity":  func(s *EntitySpec[treeNode]) { *s = readNodeSpec(); s.Tree.Mark = "UPDATE tree_nodes $1" },
			"a read with no walk": func(s *EntitySpec[treeNode]) { *s = readNodeSpec(); s.Tree.Above = "" },
			"a list with no walk": func(s *EntitySpec[treeNode]) { *s = readNodeSpec(); s.Tree.AboveAll = "" },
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

	t.Run("ST-SUP-RP10-LC66-T19 A handler that asks for the lock of a move gets it only when the parent changes, and two moves of one row by such a handler take turns and make no circle", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f", "k1")
		ask := func(id, parent string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				return repo(t, h, e.nodes).LockTreeForMove(ctx, id, parent)
			}
		}
		for _, c := range []struct {
			id, parent string
			want       []string
		}{{"g", "f", []string{"above"}}, {"r", "", []string{"above"}}, {"none", "r", []string{"above"}}, {"g", "r", []string{"above", "lock-tree"}},
			{"g", "", []string{"above", "lock-tree"}}, {"r", "k1", []string{"above", "lock-tree"}}} {
			e.statements.reset()
			if err := e.do(ask(c.id, c.parent)); err != nil {
				t.Fatal(err)
			}
			e.wantNames(t, c.want...)
		}
		move := func(id, parent string) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				if err := ask(id, parent)(ctx, h); err != nil {
					return err
				}
				return e.move(id, parent)(ctx, h)
			}
		}
		errFirst, errSecond := e.overtake(move("r", "k1"), move("k1", "g"))
		if errFirst != nil {
			t.Fatal(errFirst)
		}
		e.refused(t, errSecond, ErrTreeCircle, http.StatusConflict, "tree.circle", "f<r g<f k1 r<k1")
		if err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
			return repo(t, h, e.spaces).LockTreeForMove(ctx, "s1", "")
		}); !errors.Is(err, ErrInternal) {
			t.Fatalf("the lock of an entity that is no tree gave %v, want an internal error", err)
		}
	})

	t.Run("ST-SUP-RP10-LC66-T18 No list, no locked list and no list of an entity that a command only reads holds a row below a marked root, with one statement for each list, also with a circle in old data", func(t *testing.T) {
		tree := treeStatements()
		full := treeNodeSpec(&tree)
		full.LockAtMost = 20
		e := newTreeEnvOf(t, full)
		e.seed("r", "f<r", "g<f", "h<f", "k1", "k2<k1", "k3<k2")
		// c1 and c2 are a circle of old data, with c3 below.
		e.exec(`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) VALUES ('t1', 'c1', 's1', NULL, 'c1'), ('t1', 'c2', 's1', 'c1', 'c2'), ('t1', 'c3', 's1', 'c2', 'c3')`,
			`UPDATE tree_nodes SET parent_id = 'c2' WHERE id = 'c1'`)
		readNodes, err := NewEntity(readNodeSpec())
		if err != nil {
			t.Fatal(err)
		}
		const rows = `SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND tree_removed_at IS NULL`
		of := func(nodes *Entity[treeNode], lock string) *List[treeNode] {
			l, err := NewList(nodes, ListSpec{Name: "all", Read: rows + ` ORDER BY id LIMIT $2`, Lock: lock})
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		all, seen := of(e.nodes, rows+` AND id = ANY($2::text[]) ORDER BY id FOR NO KEY UPDATE`), of(readNodes, "")
		cmd := e.command("list-tree", func(s *CommandSpec[testProbe]) { s.Lists = []AnyList{all} }, e.spaces, e.nodes)
		readCmd := e.command("read-list", func(s *CommandSpec[testProbe]) { s.Reads, s.Lists = []Declared{readNodes}, []AnyList{seen} }, e.spaces)
		names := func(cmd *Command[testProbe], list func(ctx context.Context, h *Handle[testProbe]) ([]Loaded[treeNode], error)) string {
			e.statements.reset()
			var got []string
			if err := e.doWith(cmd, func(ctx context.Context, h *Handle[testProbe]) error {
				got = nil
				rows, err := list(ctx, h)
				for _, row := range rows {
					got = append(got, row.ID())
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			for _, name := range e.names() {
				if name == "above" || name == "above-all" {
					got = append(got, name)
				}
			}
			return strings.Join(got, " ")
		}
		lists := func() []string {
			return []string{
				names(cmd, func(ctx context.Context, h *Handle[testProbe]) ([]Loaded[treeNode], error) {
					return repo(t, h, e.nodes).List(ctx, all, 50)
				}),
				names(cmd, func(ctx context.Context, h *Handle[testProbe]) ([]Loaded[treeNode], error) {
					return repo(t, h, e.nodes).ListForUpdate(ctx, all, nil)
				}),
				names(readCmd, func(ctx context.Context, h *Handle[testProbe]) ([]Loaded[treeNode], error) {
					r, err := ReadRepo(h, readNodes)
					if err != nil {
						return nil, err
					}
					return r.List(ctx, seen, 50)
				})}
		}
		check := func(want string) {
			t.Helper()
			for i, got := range lists() {
				if got != want {
					t.Errorf("list %d holds %q, want %q", i, got, want)
				}
			}
		}
		check("c1 c2 c3 f g h k1 k2 k3 r above-all")
		e.exec(`UPDATE tree_nodes SET tree_removed_at = now() WHERE id = 'r'`)
		check("c1 c2 c3 k1 k2 k3 above-all")
		// A mark below the top level hides what is below it alone.
		e.exec(`UPDATE tree_nodes SET tree_removed_at = now() WHERE id = 'k2'`)
		check("c1 c2 c3 k1 above-all")
	})

	t.Run("ST-SUP-RP10-LC66-T17 A handler that takes the lock of the tree first reads each row as the write before it left it", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f")
		first := func(fill func(ctx context.Context, h *Handle[testProbe]) error) func(ctx context.Context, h *Handle[testProbe]) error {
			return func(ctx context.Context, h *Handle[testProbe]) error {
				nodes, err := Repo(h, e.nodes)
				if err != nil {
					return err
				}
				if err := nodes.LockTree(ctx); err != nil {
					return err
				}
				return fill(ctx, h)
			}
		}
		e.statements.reset()
		if err := e.do(first(e.move("g", "r"))); err != nil {
			t.Fatal(err)
		}
		e.wantNames(t, "lock-tree", "select", "above", "select-for-update", "select", "above", "above", "update")
		errRoot, errRow := e.overtake(first(e.remove("r")), first(e.remove("f")))
		if errRoot != nil {
			t.Fatal(errRoot)
		}
		e.refused(t, errRow, ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, "f<r g<r r!")
		if err := e.do(func(ctx context.Context, h *Handle[testProbe]) error { return repo(t, h, e.spaces).LockTree(ctx) }); !errors.Is(err, ErrInternal) {
			t.Fatalf("the lock of an entity that is no tree gave %v, want an internal error", err)
		}
	})
}

// removals are the messages of TreeRemovalDestination that are not done, as the outbox worker claims them.
func (e *treeEnv) removals() []outbox.Delivery {
	e.t.Helper()
	rows, err := e.admin.QueryContext(e.ctx, `SELECT id, tenant_id, destination, resource_key, kind, payload, principal, origin FROM stego_outbox.messages
 WHERE destination = $1 AND state = 'pending' ORDER BY sequence`, TreeRemovalDestination)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []outbox.Delivery
	for rows.Next() {
		var d outbox.Delivery
		var tenantID string
		var payload []byte
		if err := rows.Scan(&d.ID, &tenantID, &d.Destination, &d.ResourceKey, &d.Kind, &payload, &d.Principal, &d.Origin); err != nil {
			e.t.Fatal(err)
		}
		d.Payload, d.Tenant = payload, mustTenant(e.t, tenantID)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// removal is the one message of TreeRemovalDestination that is not done.
func (e *treeEnv) removal() outbox.Delivery {
	e.t.Helper()
	all := e.removals()
	if len(all) != 1 {
		e.t.Fatalf("%d messages of %s wait, want one", len(all), TreeRemovalDestination)
	}
	return all[0]
}

// step runs RemoveBelow for d in a transaction of the worker role, as the outbox worker does: it commits with the message
// done, or rolls back.
func (e *treeEnv) step(ctx context.Context, d outbox.Delivery) error {
	e.t.Helper()
	tx, err := tenant.Begin(e.ctx, e.workerDB, d.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := RemoveBelow(ctx, e.rt, e.removes, tx, d); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tenant.Commit(e.ctx, tx, d.Tenant); err != nil {
		e.t.Fatal(err)
	}
	e.exec(fmt.Sprintf(`UPDATE stego_outbox.messages SET state = 'done', done_at = now() WHERE id = '%s'`, d.ID))
	return nil
}

// finish runs steps until no message waits, and gives their number.
func (e *treeEnv) finish() int {
	e.t.Helper()
	for n := 0; ; n++ {
		all := e.removals()
		if len(all) == 0 {
			return n
		}
		if n > 100 {
			e.t.Fatal("the removal does not end")
		}
		if err := e.step(e.ctx, all[0]); err != nil {
			e.t.Fatal(err)
		}
	}
}

// once checks that each row of ids has exactly one audit row of its delete, by actor with the action, one change event of
// its delete, and one delete of each of its relations.
func (e *treeEnv) once(t *testing.T, actor, action string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = 't1' AND resource_type = 'node' AND resource_id = $1 AND actor_id = $2 AND action = $3
 AND outcome = 'ok' AND before ->> 'name' = $1 AND after IS NULL`, id, actor, action); n != 1 {
			t.Fatalf("the row %s has %d audit rows of its delete by %s with %s, want one", id, n, actor, action)
		}
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages WHERE tenant_id = 't1' AND destination = 'kafka' AND kind = 'orders.node.deleted'
 AND convert_from(payload, 'UTF8')::jsonb ->> 'id' = $1`, id); n != 1 {
			t.Fatalf("the row %s has %d events of its delete, want one", id, n)
		}
		resource, err := authz.NewResource(mustTenant(t, "t1"), "node", id)
		if err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(DISTINCT convert_from(payload, 'UTF8')::jsonb #>> '{tuple,relation}') FROM stego_outbox.messages WHERE tenant_id = 't1' AND destination = 'authz'
 AND kind = 'authz.delete_relation' AND convert_from(payload, 'UTF8')::jsonb #>> '{tuple,resource_id}' = $1`, resource.ID); n != 3 {
			t.Fatalf("the delete of the row %s clears %d relations, want parent, space and viewer", id, n)
		}
	}
	if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = 't1' AND resource_type = 'node' AND after IS NULL`); n != len(ids) {
		t.Fatalf("%d audit rows tell of a delete, want %d", n, len(ids))
	}
}

func TestTreeRemoval(t *testing.T) {
	const actor, action = "user:u-7", "change-tree"

	t.Run("ST-SUP-RP10-LC67-T01 The delete of a row with none below it is a delete as before, with the lock of the tree and one read more", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1")
		e.watch()
		e.statements.reset()
		if err := e.do(e.remove("n2")); err != nil {
			t.Fatal(err)
		}
		e.wantNames(t, "select", "decide:view node:n2", "above", "select-for-delete", "lock-tree", "has-below", "delete")
		if got := e.tree(); got != "n1" {
			t.Fatalf("the tree is %q", got)
		}
		if all := e.removals(); len(all) != 0 {
			t.Fatalf("the delete staged %d messages for the worker, want none", len(all))
		}
		e.once(t, actor, action, "n2")
	})

	t.Run("ST-SUP-RP10-LC67-T02 The delete of a row with rows below it marks it, deletes what goes with it and stages one message, and every row of the tree is not found from the commit", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "n4<n3", "k1<n1")
		if err := e.do(e.remove("n2")); err != nil {
			t.Fatal(err)
		}
		if got := e.tree(); got != "k1<n1 n1 n2! n3<n2 n4<n3" {
			t.Fatalf("the tree is %q", got)
		}
		e.once(t, actor, action, "n2")
		d := e.removal()
		if d.ResourceKey != "Node:n2" || d.Principal != actor || d.Origin != action || d.Kind != "tree.remove" {
			t.Fatalf("the message is %+v", d.Message)
		}
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages WHERE id = $1 AND must_land AND idempotent`, d.ID); n != 1 {
			t.Fatal("the message need not land, or is not idempotent")
		}
		before := e.tree()
		for _, id := range []string{"n2", "n3", "n4"} {
			err := e.do(func(ctx context.Context, h *Handle[testProbe]) error {
				_, err := repo(t, h, e.nodes).Get(ctx, id)
				return err
			})
			e.refused(t, err, ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
			e.refused(t, e.do(e.remove(id)), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, before)
		}
		if all := e.removals(); len(all) != 1 {
			t.Fatalf("a second delete staged a second message: %d", len(all))
		}
	})

	t.Run("ST-SUP-RP06-LC30-T03 The removals of a row that only gets the mark of its tree do not yield, and those of each row that the worker deletes do", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("n1", "n2<n1", "n3<n2", "n4<n3")
		if err := e.do(e.remove("n2")); err != nil {
			t.Fatal(err)
		}
		const removals = `SELECT count(*) FROM stego_outbox.messages WHERE kind = 'authz.delete_relation' AND yields = $1`
		if marked, gone := e.count(removals, false), e.count(removals, true); marked != 3 || gone != 0 {
			t.Fatalf("of the removals of the marked row %d yield and %d do not, want none and one for each of its 3 relations", gone, marked)
		}
		if err := e.step(e.ctx, e.removal()); err != nil {
			t.Fatal(err)
		}
		if marked, gone := e.count(removals, false), e.count(removals, true); marked != 3 || gone != 6 || e.tree() != "n1" {
			t.Fatalf("after the worker the tree is %q, %d removals yield and %d do not, want 6 and 3", e.tree(), gone, marked)
		}
		e.exec(`DELETE FROM stego_outbox.messages WHERE destination = 'kafka'`)
	})

	t.Run("ST-SUP-RP10-LC67-T03 The delete of a row with rows below it in a tree that is not removable is refused and changes nothing", func(t *testing.T) {
		e := newTreeEnv(t, func(tree *Tree) { tree.Removable = false })
		e.seed("n1", "n2<n1")
		e.refused(t, e.do(e.remove("n1")), ErrTreeNotEmpty, http.StatusConflict, "tree.not_empty", "n1 n2<n1")
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages`) + e.auditRows("t1", ""); n != 0 {
			t.Fatalf("the refused delete left %d messages and audit rows, want none", n)
		}
		// A caller that may not delete the row does not learn that it has rows below it.
		cmd := e.command("remove-node", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "remove", &Resource{Type: "service", Service: "tree"}
		}, e.spaces, e.nodes)
		e.decision.setAllow(func(_, action, resource string) bool { return action != "remove" || resource != "node:n1" })
		e.refused(t, e.doWith(cmd, e.remove("n1")), ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, "n1 n2<n1")
		e.decision.setAllow(nil)
		for _, id := range []string{"n2", "n1"} {
			if err := e.do(e.remove(id)); err != nil {
				t.Fatal(err)
			}
		}
		if got := e.tree(); got != "" {
			t.Fatalf("the tree is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T04 The worker deletes 1,050 rows in steps of at most 200, from the bottom, and the marked root last", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		// A root with 3 rows, each with 9 rows, of which the first of each has 113 leaves: 1 + 3 + 27 + 339 = 370 rows, and
		// 680 leaves directly below the root.
		e.exec(`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) VALUES ('t1', 'r', 's1', NULL, 'r'), ('t1', 'other', 's1', NULL, 'other'), ('t1', 'other-1', 's1', 'other', 'other-1')`,
			`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) SELECT 't1', 'a' || i, 's1', 'r', 'a' || i FROM generate_series(1, 3) i`,
			`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) SELECT 't1', 'b' || i || '-' || j, 's1', 'a' || i, 'b' || i || '-' || j FROM generate_series(1, 3) i, generate_series(1, 9) j`,
			`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) SELECT 't1', 'c' || i || '-' || k, 's1', 'b' || i || '-1', 'c' || i || '-' || k FROM generate_series(1, 3) i, generate_series(1, 113) k`,
			`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) SELECT 't1', 'z' || i, 's1', 'r', 'z' || i FROM generate_series(1, 680) i`)
		var ids []string
		rows, err := e.admin.Query(`SELECT id FROM tree_nodes WHERE id NOT LIKE 'other%'`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil || len(ids) != 1050 {
			t.Fatalf("the tree has %d rows (%v), want 1050", len(ids), err)
		}
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		left, steps := 1050, 0
		for len(e.removals()) > 0 {
			d := e.removal()
			if d.Principal != actor || d.Origin != action {
				t.Fatalf("the message of step %d is by %s with %s", steps+1, d.Principal, d.Origin)
			}
			if err := e.step(e.ctx, d); err != nil {
				t.Fatal(err)
			}
			steps++
			now := e.count(`SELECT count(*) FROM tree_nodes WHERE id NOT LIKE 'other%'`)
			if now >= left || left-now > treeStepRows+1 {
				t.Fatalf("step %d left %d rows of %d", steps, now, left)
			}
			if now > 0 && e.count(`SELECT count(*) FROM tree_nodes WHERE id = 'r' AND tree_removed_at IS NOT NULL`) != 1 {
				t.Fatalf("step %d deleted the root with %d rows left", steps, now)
			}
			left = now
		}
		if left != 0 || steps != 6 {
			t.Fatalf("%d rows are left after %d steps, want none after 6", left, steps)
		}
		if got := e.tree(); got != "other other-1<other" {
			t.Fatalf("the tree is %q", got)
		}
		if n := e.count(`SELECT count(DISTINCT resource_id) FROM stego.audit_event WHERE tenant_id = 't1' AND actor_id = $1 AND action = $2 AND after IS NULL`, actor, action); n != 1050 || e.auditRows("t1", "") != 1050 {
			t.Fatalf("%d rows have an audit row of %d, want 1050 of 1050", n, e.auditRows("t1", ""))
		}
		if n := e.outboxRows("t1", "kafka"); n != 1050 {
			t.Fatalf("%d change events, want 1050", n)
		}
		e.exec(`DELETE FROM stego_outbox.messages WHERE destination = 'kafka'`)
	})

	t.Run("ST-SUP-RP10-LC67-T05 A message that runs two times and a worker that stops between or in two steps delete each row once", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f", "h<f")
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		d := e.removal()
		// The worker stops in the step, at the second row that it reads.
		ctx, cancel := context.WithCancel(e.ctx)
		reads := 0
		e.rt.recorder = func(query string, args []any) {
			e.statements.add(query, args)
			if query == e.nodes.spec.Select {
				if reads++; reads == 2 {
					cancel()
				}
			}
		}
		if err := e.step(ctx, d); !outbox.IsConflict(err) {
			t.Fatalf("a step that stopped gave %v, want a conflict, which is no attempt", err)
		}
		e.rt.recorder = e.statements.add
		if got := e.tree(); got != "f<r g<f h<f r!" {
			t.Fatalf("the stopped step left %q", got)
		}
		if err := e.step(e.ctx, d); err != nil {
			t.Fatal(err)
		}
		if got := e.tree(); got != "" {
			t.Fatalf("the tree is %q", got)
		}
		// The message runs again, for a root that is gone.
		if err := e.step(e.ctx, d); err != nil {
			t.Fatal(err)
		}
		if n := len(e.removals()); n != 0 {
			t.Fatalf("%d messages wait, want none", n)
		}
		e.once(t, actor, action, "r", "f", "g", "h")
	})

	t.Run("ST-SUP-RP10-LC67-T06 Of two deletes of one root at one time one marks it, and the other is not found", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f")
		errA, errB := e.overtake(e.remove("r"), e.remove("r"))
		if errA != nil || !errors.Is(errB, ErrNotFound) {
			t.Fatalf("the deletes gave %v and %v, want one delete and one not found", errA, errB)
		}
		e.finish()
		e.once(t, actor, action, "r", "f", "g")

		// A delete of a row in the tree that read the row before the root got the mark is the same as one that came first:
		// its row leaves the tree of the root, and each row is still deleted once.
		e.seed("r2", "f2<r2", "g2<f2", "h2<f2")
		errA, errB = e.overtake(e.remove("r2"), e.remove("f2"))
		if errA != nil || errB != nil {
			t.Fatalf("the deletes gave %v and %v, want both to commit", errA, errB)
		}
		if got := e.tree(); got != "f2! g2<f2 h2<f2 r2!" {
			t.Fatalf("the tree is %q", got)
		}
		e.finish()
		if got := e.tree(); got != "" {
			t.Fatalf("the tree is %q", got)
		}
		e.once(t, actor, action, "r", "f", "g", "r2", "f2", "g2", "h2")
	})

	t.Run("ST-SUP-RP10-LC67-T07 A create below a row and the delete of the row at one time leave no row out of the delete", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r")
		errDelete, errCreate := e.overtake(e.remove("r"), e.create("x", "s1", "f"))
		if errDelete != nil {
			t.Fatal(errDelete)
		}
		e.refused(t, errCreate, ErrNotFound, http.StatusNotFound, ErrorCodeNotFound, "f<r r!")
		e.finish()

		// A leaf that gets a row before the delete holds the lock is no leaf any more: the delete marks it.
		e.seed("l")
		errCreate, errDelete = e.overtake(e.create("y", "s1", "l"), e.remove("l"))
		if errCreate != nil || errDelete != nil {
			t.Fatalf("the create gave %v and the delete %v", errCreate, errDelete)
		}
		if got := e.tree(); got != "l! y<l" {
			t.Fatalf("the tree is %q", got)
		}
		e.finish()
		if got := e.tree(); got != "" {
			t.Fatalf("the tree is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T08 A step that meets a caller who still changes a row is a conflict and deletes the changed row in its next run", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f")
		loaded, marked := make(chan struct{}), make(chan struct{})
		written, release := make(chan struct{}), make(chan struct{})
		first := make(chan error, 1)
		go func() {
			first <- e.do(func(ctx context.Context, h *Handle[testProbe]) error {
				nodes := repo(nopTB{}, h, e.nodes)
				g, err := nodes.GetForUpdate(ctx, "g")
				if err != nil {
					return err
				}
				close(loaded)
				<-marked
				v := g.Value()
				v.Name = "g"
				_, err = nodes.Update(ctx, g, v)
				close(written)
				<-release
				return err
			})
		}()
		<-loaded
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		close(marked)
		<-written
		d := e.removal()
		second := make(chan error, 1)
		go func() { second <- e.step(e.ctx, d) }()
		waits := 0
		for end := time.Now().Add(5 * time.Second); waits == 0 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			waits = e.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND usename = $1 AND wait_event_type = 'Lock'`, e.roles[1])
		}
		close(release)
		if waits == 0 {
			t.Fatal("the step does not wait for the caller who changes a row")
		}
		if err := <-first; err != nil {
			t.Fatalf("the update that began before the delete: %v", err)
		}
		if err := <-second; !outbox.IsConflict(err) {
			t.Fatalf("the step gave %v, want a conflict", err)
		}
		if got := e.tree(); got != "f<r g<f r!" {
			t.Fatalf("the step that met the change left %q", got)
		}
		e.finish()
		e.once(t, actor, action, "r", "f", "g")
	})

	t.Run("ST-SUP-RP10-LC67-T09 A message that names a live row, no row or no tree deletes nothing", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "k", "l<k")
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		d := e.removal()
		before := e.tree()
		with := func(change func(*outbox.Delivery)) error {
			m := d
			change(&m)
			return e.step(e.ctx, m)
		}
		payload := func(text string) func(*outbox.Delivery) {
			return func(m *outbox.Delivery) { m.Payload = []byte(text) }
		}
		for _, text := range []string{`{"version":1,"entity":"Node","root":"k"}`, `{"version":1,"entity":"Node","root":"f"}`, `{"version":1,"entity":"Node","root":"none"}`} {
			if err := with(payload(text)); err != nil {
				t.Fatalf("%s gave %v, want done with no write", text, err)
			}
		}
		for _, text := range []string{`{"version":1,"entity":"Later","root":"r"}`, `{"version":2,"entity":"Node","root":"r"}`} {
			if err := with(payload(text)); !outbox.IsNotUnderstood(err) {
				t.Fatalf("%s gave %v, want a message that a newer release reads", text, err)
			}
		}
		for name, change := range map[string]func(*outbox.Delivery){"no root": payload(`{"version":1,"entity":"Node"}`), "no version": payload(`{"entity":"Node","root":"r"}`),
			"no JSON": payload(`x`), "no principal": func(m *outbox.Delivery) { m.Principal = "" }, "every user": func(m *outbox.Delivery) { m.Principal = "user:*" },
			"no action": func(m *outbox.Delivery) { m.Origin = "" }} {
			if err := with(change); !outbox.IsPermanent(err) {
				t.Fatalf("a message with %s gave %v, want a permanent refusal", name, err)
			}
		}
		// The message of another tenant finds no row of this one.
		if err := with(func(m *outbox.Delivery) { m.Tenant = mustTenant(t, "t2") }); err != nil {
			t.Fatal(err)
		}
		if got := e.tree(); got != before {
			t.Fatalf("the tree is %q, want %q", got, before)
		}
		e.once(t, actor, action, "r")
	})

	t.Run("ST-SUP-RP10-LC67-T10 A step for a retired tenant is refused and deletes nothing", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r")
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		d := e.removal()
		retired := &retiredTenants{}
		retired.retired.Store("t1", true)
		e.rt.cfg.Tenants = retired
		if err := e.step(e.ctx, d); !outbox.IsPermanent(err) || !errors.Is(err, errTenantNotActive) {
			t.Fatalf("the step gave %v, want a permanent refusal for the tenant", err)
		}
		if got := e.tree(); got != "f<r r!" {
			t.Fatalf("the tree is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T11 A step deletes no more rows after half of the time to its deadline, at least one row, and stages the rest", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r")
		e.exec(`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) SELECT 't1', 'c' || i, 's1', 'r', 'c' || i FROM generate_series(1, 60) i`)
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		clock := &stepClock{at: at, by: time.Second}
		e.rt.runClock = clock
		ctx, cancel := context.WithDeadline(e.ctx, at.Add(100*time.Second))
		defer cancel()
		if err := e.step(ctx, e.removal()); err != nil {
			t.Fatal(err)
		}
		if left := e.count(`SELECT count(*) FROM tree_nodes`); left < 11 || left > 60 {
			// Each row reads the clock once or more, and half of the time is 50 reads.
			t.Fatalf("%d rows are left, want a part of 61", left)
		}
		// With no time at all, one row for each message.
		before := e.count(`SELECT count(*) FROM tree_nodes`)
		late, cancelLate := context.WithDeadline(e.ctx, time.Now().Add(time.Minute))
		defer cancelLate()
		clock.at = time.Now().Add(time.Hour)
		if err := e.step(late, e.removal()); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM tree_nodes`); n != before-1 {
			t.Fatalf("a step with no time left %d rows of %d, want one less", n, before)
		}
		e.rt.runClock = nil
		e.finish()
		if got := e.tree(); got != "" {
			t.Fatalf("the tree is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T12 A step needs only SELECT and DELETE on the table of the tree, and is parked without them", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r", "g<f")
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		// The worker role acts with the grants of the runtime role alone.
		e.exec("REVOKE ALL ON tree_nodes, tree_spaces, stego.idempotency_keys FROM "+e.roles[0], "GRANT SELECT ON tree_nodes TO "+e.roles[0])
		if err := e.step(e.ctx, e.removal()); !outbox.IsPermanent(err) || !errors.Is(err, ErrNotGranted) {
			t.Fatalf("a step with no DELETE gave %v, want a permanent refusal for the privilege", err)
		}
		e.exec("GRANT DELETE ON tree_nodes TO " + e.roles[0])
		e.finish()
		if got := e.tree(); got != "" {
			t.Fatalf("the tree is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T19 A step takes who viewed each row with it, with no more rights on the viewers than its statement needs", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.rt.cfg.Viewers = true
		text, err := query.ViewersMigration(e.roles[0])
		if err != nil {
			t.Fatal(err)
		}
		grants, err := query.ViewersRemoverGrants(e.roles[0], true)
		if err != nil {
			t.Fatal(err)
		}
		none, err := query.ViewersRemoverGrants(e.roles[0], false)
		if err != nil {
			t.Fatal(err)
		}
		e.exec(text)
		t.Cleanup(func() { _, _ = e.admin.Exec("DROP SCHEMA IF EXISTS stego_viewers CASCADE") })
		e.seed("r", "f<r", "g<f", "k")
		e.exec(`INSERT INTO stego_viewers.entries SELECT tenant_id, 'node', id, 'user:a', now(), now() FROM unnest(ARRAY['t1', 't2']) tenant_id, unnest(ARRAY['r', 'f', 'g', 'k']) id`)
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		// From here the role has the grants of a worker role alone: first none on the viewers, as before this rule.
		e.exec(none)
		if err := e.step(e.ctx, e.removal()); !outbox.IsPermanent(err) || !errors.Is(err, ErrNotGranted) {
			t.Fatalf("a step with no grant on the viewers gave %v, want a permanent refusal for the privilege", err)
		}
		e.exec(grants)
		e.finish()
		if got := e.tree(); got != "k" {
			t.Fatalf("the tree is %q, want k alone", got)
		}
		if n := e.count(`SELECT count(*) FROM stego_viewers.entries`); n != 5 || e.count(`SELECT count(*) FROM stego_viewers.entries WHERE tenant_id = 't1'`) != 1 {
			t.Errorf("%d entries are left, want the one of k and the 4 of the other tenant", n)
		}
		if _, err := query.ViewersRemoverGrants("Bad-Role", true); err == nil {
			t.Error("the grants take a role that is not a lower-case name")
		}
	})

	t.Run("ST-SUP-RP10-LC67-T13 The outbox worker removes a tree through the registration of TreeRemoval, which no declaration may take", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		seen := &observed{}
		d := TreeRemoval(e.rt, map[string]TreeEntity{"Node": e.nodes}, seen)
		if d.Name != TreeRemovalDestination || !d.Idempotent || !d.MustLand || !d.ActiveTenants {
			t.Fatalf("the registration is %+v", d)
		}
		if _, err := checkDestinations("fill", []Destination{{Name: TreeRemovalDestination, MustLand: true, Idempotent: true}}); err == nil {
			t.Fatal("a command may declare the destination of the removals")
		}
		e.seed("r", "f<r")
		e.exec(`INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) SELECT 't1', 'c' || i, 's1', 'f', 'c' || i FROM generate_series(1, 250) i`)
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		config := outbox.DefaultWorkerConfig()
		config.PollInterval, config.RetryMin, config.RetryMax = 10*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond
		worker, err := outbox.NewWorker(e.wqueue, config)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.Register(d); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(e.ctx)
		done := make(chan struct{})
		go func() { defer close(done); _ = worker.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		deadline := time.Now().Add(30 * time.Second)
		for e.count(`SELECT count(*) FROM tree_nodes`) > 0 || e.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = $1 AND state <> 'done'`, TreeRemovalDestination) > 0 {
			if time.Now().After(deadline) {
				t.Fatalf("the worker left %d rows", e.count(`SELECT count(*) FROM tree_nodes`))
			}
			time.Sleep(20 * time.Millisecond)
		}
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = $1`, TreeRemovalDestination); n != 2 {
			t.Fatalf("the removal took %d messages, want 2", n)
		}
		if failed, _, _ := seen.snapshot(); len(failed) != 0 {
			t.Fatalf("the runs gave the outcomes %v, want none that failed", failed)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T14 The audit rows of a removal that a consumer began name its worker as the actor and the stager of its message, and the revocations are not those of the person", func(t *testing.T) {
		e := newTreeEnv(t, nil)
		e.seed("r", "f<r")
		if err := e.do(e.remove("r")); err != nil {
			t.Fatal(err)
		}
		e.finish()
		if n := e.count(`SELECT count(*) FROM authz.authz_revocations WHERE principal = 'user:u-7'`); n != 1 {
			t.Fatalf("the person has %d revocations, want the one of its own delete", n)
		}

		e.seed("r2", "f2<r2")
		w := e.worker("sort-tree", "sort", func(s *WorkerSpec[testProbe]) {
			s.Interval, s.Stagers = 0, map[string]string{"ask-sort": "sort"}
		}, e.nodes)
		tn := mustTenant(t, "t1")
		tx, err := tenant.Begin(e.ctx, e.workerDB, tn, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		d := outbox.Delivery{Tenant: tn, Message: outbox.Message{ID: uuid.New(), Destination: "sorts", ResourceKey: "node:r2", Kind: "sort",
			Payload: []byte(`{}`), Principal: "user:u-9", Origin: "ask-sort"}}
		if err := RunConsumer(e.ctx, e.rt, w, tx, d, noBody, func(ctx context.Context, _ struct{}, _ string, h *Handle[testProbe]) error {
			return e.remove("r2")(ctx, h)
		}); err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(e.ctx, tx, tn); err != nil {
			t.Fatal(err)
		}
		e.finish()
		for _, id := range []string{"r2", "f2"} {
			if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE resource_id = $1 AND actor_id = 'service_account:sort-tree' AND actor_kind = 'service'
 AND action = 'sort-tree' AND on_behalf_of = 'user:u-9' AND after IS NULL`, id); n != 1 {
				t.Fatalf("the row %s has %d audit rows that name the worker and its stager, want one", id, n)
			}
		}
	})
}

// stepClock is a clock that goes on by a fixed time with each reading.
type stepClock struct {
	realRunClock
	at time.Time
	by time.Duration
}

func (c *stepClock) Now() time.Time {
	c.at = c.at.Add(c.by)
	return c.at
}

// readNodeSpec is the read-only declaration of the node.
func readNodeSpec() EntitySpec[treeNode] {
	tree := treeStatements()
	full := treeNodeSpec(&tree)
	return EntitySpec[treeNode]{Name: "Node", ResourceType: "node", ReadPermission: "view", ListPermission: "view", ReadOnly: true,
		Select: full.Select, Scan: full.Scan, Clone: full.Clone, ValidID: full.ValidID, Parent: full.Parent,
		Tree: &Tree{Field: "parent_id", Above: tree.Above, AboveAll: tree.AboveAll}}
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
SELECT pg_try_advisory_xact_lock($1::bigint # 'stego.idempotency_keys'::pg_catalog.regclass::oid::bigint)
lock_timeout x1
INSERT INTO stego.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
SELECT id, name, version, authz_token FROM tree_spaces WHERE tenant_id = $1 AND id = $2
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
INSERT INTO tree_nodes (tenant_id, id, space_id, parent_id, name) VALUES ($1, $2, $3, $4, $5) RETURNING id, space_id, parent_id, name, version, authz_token
lock_timeout x5
UPDATE stego.idempotency_keys
lock_timeout x1`
	noTreeMove = `lock_timeout x1
SELECT pg_catalog.current_setting('transaction_isolation')
lock_timeout x1
SELECT pg_try_advisory_xact_lock($1::bigint # 'stego.idempotency_keys'::pg_catalog.regclass::oid::bigint)
lock_timeout x1
INSERT INTO stego.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
SAVEPOINT stego_command_lock
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE
RELEASE SAVEPOINT stego_command_lock
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
UPDATE tree_nodes SET space_id = $5, parent_id = $6, name = $7, version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND $4::text = id RETURNING id, space_id, parent_id, name, version, authz_token
lock_timeout x5
UPDATE stego.idempotency_keys
lock_timeout x1`
	noTreeDelete = `lock_timeout x1
SELECT pg_catalog.current_setting('transaction_isolation')
lock_timeout x1
SELECT pg_try_advisory_xact_lock($1::bigint # 'stego.idempotency_keys'::pg_catalog.regclass::oid::bigint)
lock_timeout x1
INSERT INTO stego.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, locked_at, expires_at)
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2
lock_timeout x1
SAVEPOINT stego_command_lock
SELECT id, space_id, parent_id, name, version, authz_token FROM tree_nodes WHERE tenant_id = $1 AND id = $2 FOR UPDATE
RELEASE SAVEPOINT stego_command_lock
lock_timeout x1
DELETE FROM tree_nodes WHERE tenant_id = $1 AND id = $2 AND version = $3
lock_timeout x6
UPDATE stego.idempotency_keys
lock_timeout x1`
)
