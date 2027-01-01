package command

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// cleaned gives the papers of the messages of the clean-up, sorted.
func (c *cabinet) cleaned() []string {
	return c.texts(`SELECT k FROM stego_outbox.messages m, jsonb_array_elements_text(convert_from(m.payload, 'UTF8')::jsonb -> 'keys') k
 WHERE m.destination = 'authz.cleanup' AND convert_from(m.payload, 'UTF8')::jsonb ->> 'resource_type' = 'paper' ORDER BY 1`)
}

// texts gives the one column of the rows of the query.
func (c *cabinet) texts(query string, args ...any) []string {
	c.t.Helper()
	rows, err := c.admin.QueryContext(c.ctx, query, args...)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			c.t.Fatal(err)
		}
		out = append(out, text)
	}
	if err := rows.Err(); err != nil {
		c.t.Fatal(err)
	}
	return out
}

func TestCleanup(t *testing.T) {
	id := func() string { return uuid.NewString() }
	sorted := func(ids ...string) []string { return slices.Sorted(slices.Values(ids)) }
	// relayed gives the operations and relations of the messages of the relay for the paper, in their order.
	relayed := func(c *cabinet, paper string) string {
		return strings.Join(c.texts(`SELECT convert_from(payload, 'UTF8')::jsonb ->> 'op' || ' ' || (convert_from(payload, 'UTF8')::jsonb #>> '{tuple,relation}')
 FROM stego_outbox.messages WHERE destination = 'authz' AND resource_key = $1 ORDER BY sequence`, "paper:"+paper), ", ")
	}
	const created, cleared = "touch order", "delete_relation order, delete_relation parent"
	removeAll := func(c *cabinet) error {
		_, err := c.write("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[paper], _ Loaded[order]) error {
			_, err := r.DeleteAll(ctx, c.ofOrder.With("o1"), nil)
			return err
		})
		return err
	}

	t.Run("ST-SUP-RP06-LC29-T07 DeleteAll and the removal of a tree give the clean-up the rows that they deleted, a single delete and the marked row go to the relay, and an entity with no Cleanup changes nothing", func(t *testing.T) {
		for _, cleanup := range []bool{true, false} {
			c := newCabinet(t)
			c.papers.spec.Cleanup = cleanup
			one, root, below, deep, last := id(), id(), id(), id(), id()
			c.addAll([]string{one}, []string{root, last}, []string{below + "<" + root}, []string{deep + "<" + below})
			if err := c.removeOne(one); err != nil {
				t.Fatal(err)
			}
			// The rows below leave the list, so DeleteAll marks root and deletes last.
			c.exec(`UPDATE papers SET order_id = 'o2' WHERE parent_id IS NOT NULL`)
			if err := removeAll(c); err != nil {
				t.Fatal(err)
			}
			if got, want := c.cleaned(), []string{last}; cleanup && !slices.Equal(got, want) {
				t.Errorf("DeleteAll gave the clean-up %v, want %v", got, want)
			}
			c.finish()
			want := map[string]string{one: created + ", " + cleared, root: created + ", " + cleared}
			if cleanup {
				if got := c.cleaned(); !slices.Equal(got, sorted(last, below, deep)) {
					t.Errorf("the clean-up got %v, want the deleted rows %v", got, sorted(last, below, deep))
				}
				want[last], want[deep] = created, "touch order, touch parent"
			} else {
				if got := c.cleaned(); len(got) != 0 {
					t.Errorf("the clean-up got %v", got)
				}
				want[last], want[deep] = created+", "+cleared, "touch order, touch parent, "+cleared
			}
			for paper, messages := range want {
				if got := relayed(c, paper); got != messages {
					t.Errorf("cleanup %v: the relay got %q for a paper, want %q", cleanup, got, messages)
				}
			}
			if got := c.rows(); got != "" {
				t.Errorf("the papers are %q", got)
			}
		}
	})

	t.Run("ST-SUP-RP06-LC29-T08 Create and CreateAll with the ID of a removed row clear its relationships before the grants of the new row, also in one transaction with the delete, and no other row is cleared", func(t *testing.T) {
		c := newCabinet(t)
		c.papers.spec.Cleanup = true
		a, b, fresh := id(), id(), id()
		c.addAll([]string{a, b})
		again := func(all bool, papers ...string) func(ctx context.Context, h *Handle[testProbe], r *Repository[paper], o Loaded[order]) error {
			return func(ctx context.Context, h *Handle[testProbe], r *Repository[paper], o Loaded[order]) error {
				var values []paper
				for _, one := range papers {
					values = append(values, paper{ID: one, OrderID: "o1"})
				}
				if all {
					_, err := r.CreateAll(ctx, values, o)
					return err
				}
				for _, value := range values {
					if _, err := r.Create(ctx, value, o); err != nil {
						return err
					}
				}
				return nil
			}
		}
		// Replace the rows in one transaction, as a fill that stores a whole list does.
		if _, err := c.write("", func(ctx context.Context, h *Handle[testProbe], r *Repository[paper], o Loaded[order]) error {
			if _, err := r.DeleteAll(ctx, c.ofOrder.With("o1"), nil); err != nil {
				return err
			}
			return again(true, a, fresh)(ctx, h, r, o)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.write("", again(false, b)); err != nil {
			t.Fatal(err)
		}
		for paper, want := range map[string]string{a: created + ", " + cleared + ", " + created, b: created + ", " + cleared + ", " + created, fresh: created} {
			if got := relayed(c, paper); got != want {
				t.Errorf("the relay got %q, want %q", got, want)
			}
		}
		// The grants of the new row wait for these removals, so none of them lets another message pass (ST-SUP-RP06-LC30).
		if got := c.texts(`SELECT resource_key FROM stego_outbox.messages WHERE destination = 'authz' AND yields`); len(got) != 0 {
			t.Errorf("the removals before a new row yield: %v", got)
		}
		// Once the clean-up is done, a create has nothing to clear.
		if err := removeAll(c); err != nil {
			t.Fatal(err)
		}
		c.exec(`UPDATE stego_outbox.messages SET state = 'done', done_at = now()`)
		if _, err := c.write("", again(false, fresh)); err != nil {
			t.Fatal(err)
		}
		if got := relayed(c, fresh); got != created+", "+created {
			t.Errorf("after the clean-up the relay got %q", got)
		}
	})
}
