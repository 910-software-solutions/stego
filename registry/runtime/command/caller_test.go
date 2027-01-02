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

	t.Run("ST-SUP-RP10-LC70-T09 A field of the latest write holds the caller of each create and each update, in a command and in a worker, whatever the fill gives", func(t *testing.T) {
		s := callerSpec()
		s.Caller[0].Last = true
		e := newTreeEnvOf(t, s)
		person := u7(t).Subject().ID
		if err := e.do(e.create("n1", "s1", "")); err != nil {
			t.Fatal(err)
		}
		if got := name(e, "n1"); got != person {
			t.Errorf("after the create of a person the row holds %q, want %q", got, person)
		}
		var worker string
		write := func(ctx context.Context, h *Handle[testProbe]) error {
			worker = h.st.principal.Subject().ID
			nodes := repo(t, h, e.nodes)
			n, err := nodes.GetForUpdate(ctx, "n1")
			if err != nil {
				return err
			}
			v := n.Value()
			v.Name = "mallory"
			updated, err := nodes.Update(ctx, n, v)
			if err == nil && updated.Value().Name != worker {
				t.Errorf("the update gave the name %q, want %q", updated.Value().Name, worker)
			}
			return err
		}
		w := e.worker("sort-tree", "sort", nil, e.spaces, e.nodes)
		if err := RunWorker(e.ctx, e.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(func(ctx context.Context, h *Handle[testProbe]) error {
			if err := write(ctx, h); err != nil {
				return err
			}
			space, err := repo(t, h, e.spaces).Get(ctx, "s1")
			if err != nil {
				return err
			}
			_, err = repo(t, h, e.nodes).Create(ctx, treeNode{ID: "n2", SpaceID: "s1", Name: "u-9"}, space)
			return err
		})); err != nil {
			t.Fatal(err)
		}
		if worker == "" || worker == person || name(e, "n1") != worker || name(e, "n2") != worker {
			t.Errorf("after the worker the rows hold %q and %q, want the worker %q", name(e, "n1"), name(e, "n2"), worker)
		}
		if err := e.do(write); err != nil {
			t.Fatal(err)
		}
		if got := name(e, "n1"); got != person {
			t.Errorf("after the update of a person the row holds %q, want %q", got, person)
		}
	})

	t.Run("ST-SUP-RP10-LC70-T10 An optional field keeps no value on a row that is older than it, and the field of the latest write gets one at the next write", func(t *testing.T) {
		type note struct{ By, Last *string }
		e := &Entity[note]{spec: EntitySpec[note]{Name: "Note", Caller: []CallerField[note]{
			{Field: "by", OfOptional: func(v *note) **string { return &v.By }},
			{Field: "last", Last: true, OfOptional: func(v *note) **string { return &v.Last }},
		}}}
		s := &state{mode: modeCommand, principal: u7(t)}
		person, mallory := u7(t).Subject().ID, "mallory"
		if got := e.lastCaller(s, e.keepCaller(note{}, note{By: &mallory, Last: &mallory})); got.By != nil || got.Last == nil || *got.Last != person {
			t.Errorf("the update of an old row gave %v and %v, want none and the caller", got.By, got.Last)
		}
		if got := (&Repository[note]{st: s, entity: e}).byCaller(note{By: &mallory}); got.By == nil || *got.By != person || got.Last == nil || *got.Last != person {
			t.Errorf("the create gave %v and %v, want the caller in both", got.By, got.Last)
		}
	})

	t.Run("ST-SUP-RP10-LC70-T04 A caller field with no name, no place or two places, and one of an entity that a command only reads, is refused", func(t *testing.T) {
		for what, change := range map[string]func(*EntitySpec[treeNode]){
			"no name":  func(s *EntitySpec[treeNode]) { s.Caller[0].Field = "" },
			"no place": func(s *EntitySpec[treeNode]) { s.Caller[0].Of = nil },
			"two places": func(s *EntitySpec[treeNode]) {
				s.Caller[0].OfOptional = func(v *treeNode) **string { name := &v.Name; return &name }
			},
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
