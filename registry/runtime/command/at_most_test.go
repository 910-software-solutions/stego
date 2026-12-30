package command

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

// snap is a row of the tests of AtMost: an order has at most a few of them.
type snap struct{ ID, OrderID string }

const snapDDL = `CREATE TABLE snaps (tenant_id text NOT NULL, id text NOT NULL, order_id text NOT NULL, version bigint NOT NULL DEFAULT 1,
	updated_at timestamptz NOT NULL DEFAULT now(), authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id))`

const countSnaps = `SELECT pg_catalog.count(*) FROM (SELECT 1 FROM snaps WHERE tenant_id = $1 AND order_id = $2 LIMIT $3) AS t`

func snapSpec(atMost int, count string) EntitySpec[snap] {
	s := spec("Snap", "snap", "snaps", []string{"order_id"},
		func(s Scanner) (snap, Meta, error) {
			var v snap
			var m Meta
			err := s.Scan(&v.ID, &v.OrderID, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v snap) []any { return []any{v.ID, v.OrderID} },
		func(v snap) map[string]any { return map[string]any{"id": v.ID, "order_id": v.OrderID} })
	s.Parent = []Reference[snap]{{Entity: "Order", ResourceType: "order", ID: func(v snap) string { return v.OrderID }, Permission: "add", Relation: "order",
		Field: "order_id", AtMost: atMost, Count: count}}
	s.Relations = []string{"order", "viewer"}
	return s
}

// snapper is an env whose order has at most atMost rows of Snap.
type snapper struct {
	*env
	snaps *Entity[snap]
	cmd   *Command[testProbe]
}

func newSnapper(t *testing.T, atMost int) *snapper {
	t.Helper()
	s := &snapper{env: newEnv(t)}
	s.exec(snapDDL, "GRANT SELECT, INSERT, UPDATE, DELETE ON snaps TO "+s.roles[0], "ALTER TABLE snaps ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE snaps FORCE ROW LEVEL SECURITY", "CREATE POLICY snaps_tenant ON snaps USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
		`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o1', 'new'), ('t1', 'o2', 'new'), ('t2', 'o1', 'new')`)
	var err error
	if s.snaps, err = NewEntity(snapSpec(atMost, countSnaps)); err != nil {
		t.Fatal(err)
	}
	s.rt = s.runtime(func(c *Config) { c.Entities = append(c.Entities, s.snaps) })
	s.cmd = s.command("edit-snaps", nil, s.snaps, s.orders)
	return s
}

// edit runs the command with the repository of the snaps and the loaded orders o1 and o2.
func (s *snapper) edit(fill func(ctx context.Context, r *Repository[snap], o1, o2 Loaded[order]) error) error {
	_, err := s.runOn(s.rt, s.cmd, s.request("t1", u7(s.t), "", `{}`), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
		orders := repo(s.t, h, s.orders)
		o1, err := orders.Get(ctx, "o1")
		if err != nil {
			return idempotency.Response{}, err
		}
		o2, err := orders.Get(ctx, "o2")
		if err != nil {
			return idempotency.Response{}, err
		}
		return ok, fill(ctx, repo(s.t, h, s.snaps), o1, o2)
	})
	return err
}

func (s *snapper) of(order string) int {
	return s.count(`SELECT count(*) FROM snaps WHERE tenant_id = 't1' AND order_id = $1`, order)
}

// full tells whether err is the refusal of a full reference, with its answer.
func full(err error, limit int) bool {
	var refused *FullError
	o := OutcomeOf(err)
	return errors.As(err, &refused) && refused.Limit == limit && o.Status == http.StatusConflict && o.Code == CodeReferenceFull && o.Field == "order_id" &&
		strings.Contains(o.Reason, fmt.Sprint(limit))
}

func TestAtMost(t *testing.T) {
	t.Run("ST-SUP-RP10-LC65-T01 Of 20 creates at one time as many commit as the referenced row has room for, and each other one is refused at once", func(t *testing.T) {
		s := newSnapper(t, 5)
		s.exec(`INSERT INTO snaps (tenant_id, id, order_id) VALUES ('t1', 'there', 'o1'), ('t2', 'a', 'o1'), ('t2', 'b', 'o1'), ('t1', 'other', 'o2')`)
		var made, refused, fills atomic.Int64
		var wg sync.WaitGroup
		for k := range 20 {
			wg.Go(func() {
				err := s.edit(func(ctx context.Context, r *Repository[snap], o1, _ Loaded[order]) error {
					fills.Add(1)
					_, err := r.Create(ctx, snap{ID: fmt.Sprint("s", k), OrderID: "o1"}, o1)
					return err
				})
				switch {
				case err == nil:
					made.Add(1)
				case full(err, 5):
					refused.Add(1)
				default:
					t.Errorf("create %d: %v", k, err)
				}
			})
		}
		wg.Wait()
		if made.Load() != 4 || refused.Load() != 16 || s.of("o1") != 5 || fills.Load() != 20 {
			t.Fatalf("%d creates committed, %d were refused, %d rows are there after %d fills; want 4, 16, 5 and 20", made.Load(), refused.Load(), s.of("o1"), fills.Load())
		}
	})

	t.Run("ST-SUP-RP10-LC65-T02 A row that moves counts at its new place, a deleted one gives its place back in the same call, and a bulk create over the limit writes nothing", func(t *testing.T) {
		s := newSnapper(t, 3)
		s.exec(`INSERT INTO snaps (tenant_id, id, order_id) VALUES ('t1', 'a', 'o1'), ('t1', 'b', 'o1'), ('t1', 'c', 'o1'), ('t1', 'd', 'o2')`)
		move := func(id, to string) error {
			return s.edit(func(ctx context.Context, r *Repository[snap], o1, o2 Loaded[order]) error {
				from, err := r.GetForUpdate(ctx, id)
				if err != nil {
					return err
				}
				v := from.Value()
				if v.OrderID == to {
					_, err = r.Update(ctx, from, v)
					return err
				}
				v.OrderID = to
				_, err = r.Update(ctx, from, v, map[string]Loaded[order]{"o1": o1, "o2": o2}[to])
				return err
			})
		}
		if err := move("d", "o1"); !full(err, 3) || s.of("o1") != 3 {
			t.Fatalf("a move to a full row gave %v", err)
		}
		if err := move("a", "o1"); err != nil {
			t.Fatalf("an update of a row that stays: %v", err)
		}
		if err := move("a", "o2"); err != nil || s.of("o1") != 2 {
			t.Fatalf("a move to a row with room gave %v", err)
		}
		bulk := func(n int, gone string) error {
			return s.edit(func(ctx context.Context, r *Repository[snap], o1, _ Loaded[order]) error {
				if gone != "" {
					from, err := r.GetForDelete(ctx, gone)
					if err != nil {
						return err
					}
					if err := r.Delete(ctx, from); err != nil {
						return err
					}
				}
				var all []snap
				for k := range n {
					all = append(all, snap{ID: fmt.Sprint(gone, "n", k), OrderID: "o1"})
				}
				_, err := r.CreateAll(ctx, all, o1)
				return err
			})
		}
		if err := bulk(2, ""); !full(err, 3) || s.of("o1") != 2 {
			t.Fatalf("two rows for one place gave %v and %d rows", err, s.of("o1"))
		}
		if err := bulk(2, "b"); err != nil || s.of("o1") != 3 {
			t.Fatalf("two rows after a delete gave %v and %d rows", err, s.of("o1"))
		}
		// A row that goes after the last place was taken gives it back too.
		if err := s.edit(func(ctx context.Context, r *Repository[snap], o1, _ Loaded[order]) error {
			for _, id := range []string{"c", "bn0"} {
				from, err := r.GetForDelete(ctx, id)
				if err != nil {
					return err
				}
				if err := r.Delete(ctx, from); err != nil {
					return err
				}
				if _, err := r.Create(ctx, snap{ID: id + "-new", OrderID: "o1"}, o1); err != nil {
					return err
				}
			}
			return nil
		}); err != nil || s.of("o1") != 3 {
			t.Fatalf("a delete between two creates gave %v and %d rows", err, s.of("o1"))
		}
	})

	t.Run("ST-SUP-RP10-LC65-T03 Rows over a limit that a release brings stay and can change, and no new one comes until there is room", func(t *testing.T) {
		s := newSnapper(t, 2)
		s.exec(`INSERT INTO snaps (tenant_id, id, order_id) SELECT 't1', 'x' || n, 'o1' FROM generate_series(1, 4) AS n`)
		one := func(gone ...string) error {
			return s.edit(func(ctx context.Context, r *Repository[snap], o1, _ Loaded[order]) error {
				from, err := r.GetForUpdate(ctx, "x4")
				if err != nil {
					return err
				}
				if _, err := r.Update(ctx, from, from.Value()); err != nil {
					return err
				}
				for _, id := range gone {
					row, err := r.GetForDelete(ctx, id)
					if err != nil {
						return err
					}
					if err := r.Delete(ctx, row); err != nil {
						return err
					}
				}
				if gone == nil {
					return nil
				}
				_, err = r.Create(ctx, snap{ID: "new", OrderID: "o1"}, o1)
				return err
			})
		}
		if err := one(); err != nil {
			t.Fatalf("a change of a row that is there: %v", err)
		}
		if err := one("x1"); !full(err, 2) || s.of("o1") != 4 {
			t.Fatalf("a new row while 3 are left gave %v", err)
		}
		if err := one("x1", "x2", "x3"); err != nil || s.of("o1") != 2 {
			t.Fatalf("a new row with room gave %v", err)
		}
	})
}

func TestAtMostSpec(t *testing.T) {
	t.Run("ST-SUP-RP10-LC65-T04 A limit out of range, or with no statement that counts, is refused at the start", func(t *testing.T) {
		if _, err := NewEntity(snapSpec(MaxAtMost, countSnaps)); err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string]EntitySpec[snap]{"below 1": snapSpec(-1, countSnaps), "zero": snapSpec(0, countSnaps), "over the most": snapSpec(MaxAtMost+1, countSnaps),
			"no statement": snapSpec(3, ""), "a statement with no bound": snapSpec(3, strings.ReplaceAll(countSnaps, "$3", "4"))} {
			if _, err := NewEntity(s); err == nil {
				t.Errorf("%s is accepted", name)
			}
		}
	})
}
