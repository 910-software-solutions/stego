package command

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"
)

// lockedAnswer is what one request saw and did, whose fill makes one locked read of a child: the answer of the
// service, its audit row, and the decisions and the statements of the read.
type lockedAnswer struct {
	status     int
	answer     string
	audit      string
	decisions  int
	statements []string
}

func (a lockedAnswer) same(b lockedAnswer) bool {
	return a.status == b.status && a.answer == b.answer && a.audit == b.audit && a.decisions == b.decisions &&
		slices.Equal(a.statements, b.statements)
}

// lockedReads serves the command cancel on the order o7, whose fill loads the parents given while the provider works
// and then reads one row with a lock.
type lockedReads struct {
	*env
	subject string
	// swap is the table of the reservations as an entity with two references to an order: order_id with the
	// permission give, and sku with the permission take.
	swap *Entity[reservation]
	call func(t *testing.T, entity *Entity[reservation], lock lockMode, down bool, id string, parents ...string) lockedAnswer
}

func newLockedReads(t *testing.T) *lockedReads {
	e := newEnv(t)
	e.exec(`INSERT INTO orders (tenant_id, id, status, authz_token) VALUES ('t1', 'o5', 'open', 't5'), ('t1', 'o6', 'open', 't6'), ('t1', 'o7', 'open', 't7')`,
		`INSERT INTO reservations (tenant_id, id, order_id, sku) VALUES ('t1', 'r5', 'o5', 's'), ('t1', 'r6', 'o6', 's'), ('t1', 'r56', 'o5', 'o6'), ('t1', 'r65', 'o6', 'o5')`)
	l := &lockedReads{env: e}
	spec := e.underOrder.spec
	spec.Name = "Swap"
	spec.Parent = []Reference[reservation]{
		{Entity: "Order", ResourceType: "order", ReadPermission: "view", Permission: "give", ID: func(v reservation) string { return v.OrderID }},
		{Entity: "Order", ResourceType: "order", ReadPermission: "view", Permission: "take", ID: func(v reservation) string { return v.SKU }},
	}
	var err error
	if l.swap, err = NewEntity(spec); err != nil {
		t.Fatal(err)
	}
	cmd := e.command("cancel", func(s *CommandSpec[testProbe]) {
		s.Permission, s.Resource = "cancel", orderResource()
	}, e.orders, e.underOrder, l.swap)
	var fill func(ctx context.Context, h *Handle[testProbe]) error
	handler, err := Serve(e.rt, ServeSpec[*structpb.Struct, *structpb.Struct, testProbe]{
		Command: cmd, ResourceType: "order", SubjectType: "user", Status: http.StatusOK,
		NewRequest:  func() *structpb.Struct { return &structpb.Struct{} },
		NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
		Resource:    func(r *structpb.Struct) string { return r.GetFields()["order_id"].GetStringValue() },
		Fill: func(ctx context.Context, _ *structpb.Struct, h *Handle[testProbe]) (*structpb.Struct, error) {
			if err := fill(ctx, h); err != nil {
				return nil, err
			}
			return structpb.NewStruct(map[string]any{"done": true})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	key := authntest.NewKey(t, "k1")
	set, err := authn.ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS",
		Keys: set, Accounts: accounttest.Source(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	claims := authntest.Claims("https://issuer.example", "orders", "u-7", time.Now())
	token := authntest.Mint(t, authntest.Header("k1"), claims, key)
	identity, err := accounttest.Verified(t, verifier, token)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := authz.Person("user", identity)
	if err != nil {
		t.Fatal(err)
	}
	l.subject = caller.Subject().String()
	l.call = func(t *testing.T, entity *Entity[reservation], lock lockMode, down bool, id string, parents ...string) lockedAnswer {
		t.Helper()
		var a lockedAnswer
		var got Loaded[reservation]
		reached := false
		fill = func(ctx context.Context, h *Handle[testProbe]) error {
			var refs []Ref
			for _, p := range parents {
				o, err := repo(t, h, e.orders).Get(ctx, p)
				if err != nil {
					return err
				}
				refs = append(refs, o)
			}
			reached = true
			record := e.rt.recorder
			e.rt.recorder = func(query string, args []any) {
				record(query, args)
				a.statements = append(a.statements, query)
			}
			e.decision.setFail(func(string) error {
				a.decisions++
				if down {
					return context.DeadlineExceeded
				}
				return nil
			})
			read := repo(t, h, entity).GetForUpdate
			if lock == lockDelete {
				read = repo(t, h, entity).GetForDelete
			}
			var err error
			got, err = read(ctx, id, refs...)
			e.decision.setFail(nil)
			e.rt.recorder = record
			return err
		}
		before := e.count(`SELECT coalesce(max(seq), 0) FROM stego.audit_event`)
		r := httptest.NewRequest(http.MethodPost, "/orders/o7/cancel", strings.NewReader(`{"order_id":"o7"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		verifier.Middleware(tenanttest.Handler(t, "user", "t1", handler)).ServeHTTP(w, r)
		if !reached || (w.Code == http.StatusOK) != (got != nil) {
			t.Fatalf("the locked read of %s (reached: %t) gave the row %v and the answer %d %s", id, reached, got, w.Code, w.Body)
		}
		a.status = w.Code
		// The seconds of Retry-After are random for each answer, so only its presence is compared.
		a.answer = fmt.Sprintf("%d Retry-After:%t %s", w.Code, w.Header().Get("Retry-After") != "", w.Body)
		if err := e.admin.QueryRowContext(e.ctx, `SELECT coalesce(string_agg(concat_ws(' ', tenant_id, action, outcome, error_code, resource_type, resource_id), '; ' ORDER BY seq), '')
 FROM stego.audit_event WHERE seq > $1`, before).Scan(&a.audit); err != nil {
			t.Fatal(err)
		}
		return a
	}
	return l
}

// grant makes the caller hold view on each order, the permission of the command on o7, and each of grants, such as
// "cancel o5", and nothing else.
func (l *lockedReads) grant(t *testing.T, grants ...string) {
	t.Helper()
	var relations []string
	for _, g := range append([]string{"cancel o7", "view o5", "view o6", "view o7"}, grants...) {
		permission, order, _ := strings.Cut(g, " ")
		relations = append(relations, relation(t, l.subject, permission, "t1", "order", order))
	}
	l.decision.setRelations(relations...)
}

// TestChildLockedReadAnswers proves that neither the answer to a locked read of a child row nor its audit row, its
// decisions or its statements tell that the ID exists, when the provider fails, denies or allows.
func TestChildLockedReadAnswers(t *testing.T) {
	t.Run("ST-SUP-RP10-LC05-T29 A locked read of a child row gives one answer for a row, a row of another parent and a missing row, also when the provider fails or denies", func(t *testing.T) {
		l := newLockedReads(t)
		for name, lock := range map[string]lockMode{"update": lockUpdate, "delete": lockDelete} {
			for _, c := range []struct {
				name string
				// entity is the child, and parents the orders that the fill gives.
				entity  *Entity[reservation]
				parents []string
				grants  []string
				down    bool
				// status and decisions are those of each row of alike, and ok is a row that the read gives, or none.
				status, decisions int
				alike             []string
				ok                string
			}{
				{name: "the provider fails", entity: l.underOrder, parents: []string{"o5"}, grants: []string{"cancel o5"}, down: true,
					status: http.StatusServiceUnavailable, decisions: 1, alike: []string{"r5", "r6", "r-none"}},
				{name: "the provider denies", entity: l.underOrder, parents: []string{"o5"},
					status: http.StatusNotFound, decisions: 1, alike: []string{"r5", "r6", "r-none"}},
				{name: "the provider allows", entity: l.underOrder, parents: []string{"o5"}, grants: []string{"cancel o5"},
					status: http.StatusNotFound, decisions: 1, alike: []string{"r6", "r-none"}, ok: "r5"},
				// The two references have a permission each, and a given parent does not tell which one it is for.
				{name: "the provider fails for two parents", entity: l.swap, parents: []string{"o5", "o6"}, grants: []string{"give o5", "take o6"}, down: true,
					status: http.StatusServiceUnavailable, decisions: 1, alike: []string{"r56", "r65", "r-none"}},
				{name: "the provider denies the second of two parents", entity: l.swap, parents: []string{"o5", "o6"}, grants: []string{"give o5"},
					status: http.StatusNotFound, decisions: 4, alike: []string{"r56", "r65", "r-none"}},
				{name: "the provider allows two parents in one order", entity: l.swap, parents: []string{"o5", "o6"}, grants: []string{"give o5", "take o6"},
					status: http.StatusNotFound, decisions: 4, alike: []string{"r65", "r-none"}, ok: "r56"},
			} {
				l.grant(t, c.grants...)
				want := l.call(t, c.entity, lock, c.down, c.alike[len(c.alike)-1], c.parents...)
				if want.status != c.status || want.decisions != c.decisions {
					t.Errorf("%s: the locked read for %s of a missing row gave %+v; want %d after %d decisions", c.name, name, want, c.status, c.decisions)
				}
				for _, id := range c.alike[:len(c.alike)-1] {
					if got := l.call(t, c.entity, lock, c.down, id, c.parents...); !got.same(want) {
						t.Errorf("%s: the locked read for %s of %s gave %+v; want that of a missing row, %+v", c.name, name, id, got, want)
					}
				}
				if c.ok == "" {
					continue
				}
				if got := l.call(t, c.entity, lock, c.down, c.ok, c.parents...); got.status != http.StatusOK || got.decisions != c.decisions {
					t.Errorf("%s: the locked read for %s of %s gave %+v; want the row after %d decisions", c.name, name, c.ok, got, c.decisions)
				}
			}
		}
	})
}
