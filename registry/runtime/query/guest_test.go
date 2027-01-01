package query

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// TestGuest proves that a guest reads no row of an entity whose read decides nothing. A member reads each of them, so the
// refusal is the one of the guest.
func TestGuest(t *testing.T) {
	t.Run("ST-SUP-RP11-LC31-T01 A read, a list and a stream of an entity with no resource type give a guest nothing, and neither does a query in which no permission was decided", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.reservations (tenant_id, id, sku) VALUES ('t1', 'r-1', 'a')")
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total, authz_token) VALUES ('t1', 'o-1', 1, 'r1'), ('t1', 'o-2', 2, 'r1')")
		// The guest may view the order o-1 only.
		rt := e.runtimeOf(t, &fakeDecision{decide: func(r authz.EvaluationRequest) bool {
			return r.Subject.Type != authz.GuestType || keyOf(r.Resource) == "o-1"
		}, search: func(authz.SearchRequest) authz.SearchResult {
			return authz.SearchResult{Resources: []authz.Resource{resourceIn(t, "t1", "order", "o-1")}}
		}})
		open, orders := reservationEntity(t), orderEntity(t, false)
		linkSpec := open.e.spec
		linkSpec.Name, linkSpec.Link = "reservationLink", true
		link, err := NewEntity(linkSpec, open.load)
		if err != nil {
			t.Fatal(err)
		}
		q := mustQuery(t, "look", open, orders, link)
		get := func(entity *Entity[Reservation]) func(context.Context, *Handle[noProbe]) error {
			return func(ctx context.Context, h *Handle[noProbe]) error {
				r, err := Repo(h, entity)
				if err != nil {
					return err
				}
				_, err = r.Get(ctx, "r-1")
				return err
			}
		}
		list := func(where ...Equal) func(context.Context, *Handle[noProbe]) error {
			return func(ctx context.Context, h *Handle[noProbe]) error {
				r, err := Repo(h, open)
				if err != nil {
					return err
				}
				_, err = r.List(ctx, ListRequest{Where: where})
				return err
			}
		}
		for _, c := range []struct {
			name string
			fill func(context.Context, *Handle[noProbe]) error
			want error
		}{
			{"the read of a row", get(open), ErrNotFound},
			{"the list", list(), ErrNotFound},
			// A list with no row is refused as one with rows is, so it does not tell that there is none.
			{"the list that no row matches", list(Equal{Field: "sku", Value: "none"}), ErrNotFound},
			{"the check of the path of a row alone", get(link), ErrNotFound},
			{"the check of the path of a row before the read of a row", func(ctx context.Context, h *Handle[noProbe]) error {
				if err := get(link)(ctx, h); err != nil {
					return err
				}
				r, err := Repo(h, orders)
				if err != nil {
					return err
				}
				_, err = r.Get(ctx, "o-1")
				return err
			}, nil},
			{"an answer from another source", func(context.Context, *Handle[noProbe]) error { return nil }, ErrNotFound},
			{"an answer after a dropped refusal", func(ctx context.Context, h *Handle[noProbe]) error {
				_ = get(open)(ctx, h)
				return nil
			}, ErrNotFound},
			{"an answer after a dropped denied row", func(ctx context.Context, h *Handle[noProbe]) error {
				r, err := Repo(h, orders)
				if err != nil {
					return err
				}
				_, _ = r.Get(ctx, "o-2")
				return nil
			}, ErrNotFound},
			{"the list of a protected entity", func(ctx context.Context, h *Handle[noProbe]) error {
				r, err := Repo(h, orders)
				if err != nil {
					return err
				}
				page, err := r.List(ctx, ListRequest{})
				want := 2
				if h.Principal().IsGuest() {
					want = 1
				}
				if err == nil && len(page.Items) != want {
					t.Errorf("the list gives %s %d orders, want %d", h.Principal().Subject(), len(page.Items), want)
				}
				return err
			}, nil},
		} {
			for subject, want := range map[string]error{"user:g-1": nil, "guest:g-1": c.want} {
				_, err := Run(context.Background(), rt, q, bound(t, "t1", subject, "look"), struct{}{},
					func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (struct{}, error) {
						return struct{}{}, c.fill(ctx, h)
					})
				if !errors.Is(err, want) {
					t.Errorf("%s gives %s %v, want %v", c.name, subject, err, want)
				}
			}
		}
		// A stream reads through the same handle, and decides each message again.
		for subject, want := range map[string]int{"user:g-1": 1, "guest:g-1": 0} {
			sent := 0
			_, err := RunStream(context.Background(), rt, q, bound(t, "t1", subject, "look"), struct{}{}, open,
				func(Reservation) error { sent++; return nil },
				func(ctx context.Context, _ struct{}, s *Stream[Reservation, noProbe]) error {
					r, err := Repo(s.Handle(), open)
					if err != nil {
						return err
					}
					value, err := r.Get(ctx, "r-1")
					if err != nil {
						return err
					}
					return s.Send(ctx, value)
				})
			if sent != want || (want == 0) != errors.Is(err, ErrNotFound) {
				t.Errorf("the stream sends %s %d messages and gives %v, want %d", subject, sent, err, want)
			}
		}
		linkSpec.ResourceType, linkSpec.ReadPermission, linkSpec.ListPermission = "reservation", "view", "view"
		if _, err := NewEntity(linkSpec, open.load); err == nil {
			t.Error("a link with a resource type passes")
		}
	})

	t.Run("ST-SUP-RP11-LC31-T02 A list of a guest reads only the rows that they may view, so its pages do not tell how many others the tenant has", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) SELECT 't1', 'o-' || lpad(g::text, 5, '0'), g FROM generate_series(1, 2500) AS g")
		seen := []string{"o-00001", "o-02500"}
		rt := e.runtimeOf(t, &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return slices.Contains(seen, keyOf(r.Resource)) },
			search: func(authz.SearchRequest) authz.SearchResult {
				return authz.SearchResult{Resources: []authz.Resource{resourceIn(t, "t1", "order", seen[0]), resourceIn(t, "t1", "order", seen[1])}}
			}})
		orders := orderEntity(t, false)
		q := mustQuery(t, "look", orders)
		for subject, want := range map[string]int{"user:g-1": 3, "guest:g-1": 1} {
			for name, request := range map[string]ListRequest{"in the order of the key": {}, "in an order of its own": {Order: []OrderBy{{Field: "total", Descending: true}}}} {
				calls, got := 0, 0
				_, err := Run(context.Background(), rt, q, bound(t, "t1", subject, "look"), struct{}{}, func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (struct{}, error) {
					r, err := Repo(h, orders)
					for more := true; more && err == nil && calls < 10; calls++ {
						var page ListResult[Order]
						if page, err = r.List(ctx, request); err == nil {
							got, more, request.After = got+len(page.Items), page.More, page.Next
						}
					}
					return struct{}{}, err
				})
				if err != nil || got != 2 || calls != want {
					t.Errorf("the list %s gives %s %d orders in %d pages (%v), want 2 in %d", name, subject, got, calls, err, want)
				}
			}
		}
	})

	t.Run("ST-SUP-RP11-LC31-T03 A list of a guest never pages the table: over its bound, and with no search, it fails, whatever the tenant holds", func(t *testing.T) {
		tenants := map[int]*env{0: newEnv(t), 2500: newEnv(t)}
		for hidden, e := range tenants {
			e.insert(t, fmt.Sprintf("INSERT INTO app.orders (tenant_id, id, total) SELECT 't1', 'h-' || g, g FROM generate_series(1, %d) AS g", hidden))
			e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o-0', 1)")
		}
		for _, c := range []struct {
			name         string
			own, foreign int
			small        bool // the entity declares a small expected cardinality
			unsearched   bool
			want         error
		}{
			{name: "a guest of many tenants", own: 1, foreign: MaxGuestForeignResults - 1},
			{name: "a guest of many tenants, of a small entity", own: 1, foreign: MaxForeignResults + 1, small: true},
			{name: "a guest of more tenants than the bound", own: 1, foreign: MaxGuestForeignResults + MaxLimit, want: ErrGuestList},
			{name: "the same with no row of their own first", foreign: MaxGuestForeignResults + MaxLimit, want: ErrGuestList},
			{name: "the same of a small entity", own: 1, foreign: MaxGuestForeignResults + MaxLimit, small: true, want: ErrGuestList},
			{name: "as many rows as the bound", own: MaxSearchKeys},
			{name: "more rows than the bound", own: MaxSearchKeys + 1, want: ErrGuestList},
			{name: "more rows of a small entity than the bound", own: MaxSearchKeys + 1, small: true, want: ErrGuestList},
			{name: "a provider that does not search", own: 1, unsearched: true, want: authz.ErrNoSearch},
		} {
			for hidden, e := range tenants {
				fake := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return keyOf(r.Resource) == "o-0" }}
				if !c.unsearched {
					fake.search = func(r authz.SearchRequest) authz.SearchResult {
						from, _, _ := r.Page.Token.CursorFor("fake")
						at, _ := strconv.Atoi(from)
						out, end := authz.SearchResult{}, min(at+r.Page.Limit, c.own+c.foreign)
						for i := at; i < end; i++ {
							tenant := "t2"
							if i < c.own {
								tenant = "t1"
							}
							out.Resources = append(out.Resources, resourceIn(t, tenant, "order", fmt.Sprintf("o-%d", i)))
						}
						if end < c.own+c.foreign {
							out.Next = authz.NewPageToken("fake", strconv.Itoa(end), authz.Fresh())
						}
						return out
					}
				}
				rt, orders := e.runtimeOf(t, fake), orderEntity(t, c.small)
				q := mustQuery(t, "look", orders)
				page, err := Run(context.Background(), rt, q, bound(t, "t1", "guest:g-1", "look"), struct{}{}, func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (ListResult[Order], error) {
					r, err := Repo(h, orders)
					if err != nil {
						return ListResult[Order]{}, err
					}
					return r.List(ctx, ListRequest{Limit: 2})
				})
				if c.want == nil {
					if err != nil || len(page.Items) != 1 || page.More {
						t.Errorf("%s, with %d hidden rows: %d orders, more %t, %v; want the one order", c.name, hidden, len(page.Items), page.More, err)
					}
					continue
				}
				if !errors.Is(err, c.want) {
					t.Errorf("%s, with %d hidden rows: %v, want %v", c.name, hidden, err, c.want)
				}
				if status, code := answerOf(context.Background(), err, nil); c.want == ErrGuestList && (status != http.StatusUnprocessableEntity || code != "share.list_too_large") {
					t.Errorf("%s is answered %d %s", c.name, status, code)
				}
			}
		}
	})
}
