package command

import (
	"context"
	"testing"
)

func TestCallerField(t *testing.T) {
	// The name of a node is the field that holds its caller.
	callerSpec := func() EntitySpec[treeNode] {
		tree := treeStatements()
		s := treeNodeSpec(&tree)
		s.Caller = []CallerField[treeNode]{{Field: "name", Of: func(v *treeNode) *string { return &v.Name }}}
		return s
	}
	name := func(e *treeEnv, id string) string {
		var got string
		if err := e.admin.QueryRowContext(e.ctx, `SELECT name FROM tree_nodes WHERE id = $1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	t.Run("ST-SUP-RP10-LC70-T01 A create of a command stores the subject ID of its caller, whatever the fill gives, also in the audit row", func(t *testing.T) {
		e := newTreeEnvOf(t, callerSpec())
		if err := e.do(e.create("n1", "s1", "")); err != nil {
			t.Fatal(err)
		}
		if got, want := name(e, "n1"), u7(t).Subject().ID; got != want {
			t.Errorf("the row holds %q, want the caller %q", got, want)
		}
		if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE after::text LIKE '%"name": "u-7"%' OR after::text LIKE '%"name":"u-7"%'`); n != 1 {
			t.Errorf("%d audit rows hold the caller as the name, want 1", n)
		}
	})

	t.Run("ST-SUP-RP10-LC70-T02 No update changes the field, in a command and in a worker, and the other fields change", func(t *testing.T) {
		e := newTreeEnvOf(t, callerSpec())
		e.seed("n1", "n2")
		change := func(ctx context.Context, h *Handle[testProbe]) error {
			nodes := repo(t, h, e.nodes)
			n, err := nodes.GetForUpdate(ctx, "n1")
			if err != nil {
				return err
			}
			above, err := nodes.Get(ctx, "n2")
			if err != nil {
				return err
			}
			v := n.Value()
			v.Name, v.ParentID = "mallory", "n2"
			updated, err := nodes.Update(ctx, n, v, above)
			if err == nil && updated.Value().Name != "n1" {
				t.Errorf("the update gave the name %q", updated.Value().Name)
			}
			return err
		}
		if err := e.do(change); err != nil {
			t.Fatal(err)
		}
		if got := name(e, "n1") + " " + e.tree(); got != "n1 n1<n2 n2" {
			t.Errorf("after the update the rows are %q", got)
		}
		e.exec(`UPDATE tree_nodes SET parent_id = NULL`)
		w := e.worker("sort-tree", "sort", nil, e.spaces, e.nodes)
		if err := RunWorker(e.ctx, e.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(change)); err != nil {
			t.Fatal(err)
		}
		if got := name(e, "n1") + " " + e.tree(); got != "n1 n1<n2 n2" {
			t.Errorf("after the update of the worker the rows are %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC70-T03 A create of a worker keeps the subject that its fill gives, and stores the worker when it gives none", func(t *testing.T) {
		e := newTreeEnvOf(t, callerSpec())
		w := e.worker("sort-tree", "sort", nil, e.spaces, e.nodes)
		var worker string
		if err := RunWorker(e.ctx, e.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(func(ctx context.Context, h *Handle[testProbe]) error {
			worker = h.st.principal.Subject().ID
			space, err := repo(t, h, e.spaces).Get(ctx, "s1")
			if err != nil {
				return err
			}
			for id, by := range map[string]string{"n1": "u-9", "n2": ""} {
				if _, err := repo(t, h, e.nodes).Create(ctx, treeNode{ID: id, SpaceID: "s1", Name: by}, space); err != nil {
					return err
				}
			}
			return nil
		})); err != nil {
			t.Fatal(err)
		}
		if name(e, "n1") != "u-9" || worker == "" || name(e, "n2") != worker {
			t.Errorf("the rows hold %q and %q, want u-9 and the worker %q", name(e, "n1"), name(e, "n2"), worker)
		}
	})

	t.Run("ST-SUP-RP10-LC70-T04 A caller field with no name or no place, and one of an entity that a command only reads, is refused", func(t *testing.T) {
		for what, change := range map[string]func(*EntitySpec[treeNode]){
			"no name":   func(s *EntitySpec[treeNode]) { s.Caller[0].Field = "" },
			"no place":  func(s *EntitySpec[treeNode]) { s.Caller[0].Of = nil },
			"read-only": func(s *EntitySpec[treeNode]) { c := s.Caller; *s = readNodeSpec(); s.Caller = c },
		} {
			s := callerSpec()
			change(&s)
			if _, err := NewEntity(s); err == nil {
				t.Errorf("NewEntity took a caller field with %s", what)
			}
		}
	})
}
