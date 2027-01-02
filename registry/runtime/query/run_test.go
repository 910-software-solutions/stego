package query

import (
	"context"
	"database/sql"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
)

// readCharges is a fill that reads the charges ch-1 and ch-2 and returns their amounts.
func readCharges(charges *Entity[Charge]) Fill[struct{}, []int64, noProbe] {
	return func(ctx context.Context, _ struct{}, h *Handle[noProbe]) ([]int64, error) {
		repo, err := Repo(h, charges)
		if err != nil {
			return nil, err
		}
		var amounts []int64
		for _, id := range []string{"ch-1", "ch-2"} {
			charge, err := repo.Get(ctx, id)
			if err != nil {
				return nil, err
			}
			amounts = append(amounts, charge.Value().Amount)
		}
		return amounts, nil
	}
}

func (e *env) count(t *testing.T, statement string, args ...any) int {
	t.Helper()
	var n int
	if err := e.admin.QueryRowContext(context.Background(), statement, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRun(t *testing.T) {
	// The read rows of LC08-T01: one per resource, with the action read, the actor and the query name as operation.
	readRows := func(t *testing.T, e *env, ids ...string) {
		t.Helper()
		for _, id := range ids {
			var n int
			var actorKind, before, after, operation, version, declaration string
			if err := e.admin.QueryRowContext(context.Background(), "SELECT count(*), min(actor_kind), min(before->>'card_last4'), min(after->>'card_last4'), min(operation), min(service_version), min(declaration_version) FROM "+
				audit.RecordSchema+
				"."+
				audit.EventsTable+" WHERE action = 'read' AND outcome = 'ok' AND actor_id = 'user:u-7' AND resource_type = 'charge' AND resource_id = $1 AND tenant_id = 't1' AND hash_version = $2",
				id, audit.HashVersionCurrent).Scan(&n, &actorKind, &before, &after, &operation, &version, &declaration); err != nil {
				t.Fatal(err)
			}
			// A read row carries the version of the release and of the declaration, as a row of a command does
			// (walkthrough 14: 103 pii-read rows had an empty service_version).
			if version != "1.4.2" || declaration != "7" {
				t.Errorf("the read row of %s carries the service version %q and the declaration version %q, want 1.4.2 and 7", id, version, declaration)
			}
			if n != 1 || actorKind != "user" {
				t.Errorf("%s has %d read rows with the actor kind %q, want 1 row of the user user:u-7", id, n, actorKind)
			}
			if operation != "open-reservations" {
				t.Errorf("the read row of %s has the operation %q, want the query name open-reservations", id, operation)
			}
			if before != audit.RedactionMarker || after != audit.RedactionMarker {
				t.Errorf("the read row of %s holds card_last4 %q and %q, want it redacted", id, before, after)
			}
		}
		if n := e.count(t, "SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable); n != len(ids) {
			t.Errorf("the audit table holds %d rows, want one per resource read, %d", n, len(ids))
		}
	}
	insertCharges := func(e *env) {
		e.insert(t, "INSERT INTO app.charges (tenant_id, id, card_last4, amount) VALUES ('t1', 'ch-1', '4242', 700), ('t1', 'ch-2', '1881', 300)")
	}

	t.Run("ST-SUP-RP11-LC08-T01 A query read of pii leaves one read audit row per resource", func(t *testing.T) {
		e := newEnv(t)
		insertCharges(e)
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		charges := chargeEntity(t)
		q := mustQuery(t, "open-reservations", charges)
		read := readCharges(charges)
		// The fill reads ch-1 twice: the second read of the same resource writes no second row.
		twice := func(ctx context.Context, req struct{}, h *Handle[noProbe]) ([]int64, error) {
			amounts, err := read(ctx, req, h)
			if err != nil {
				return nil, err
			}
			repo, _ := Repo(h, charges)
			_, err = repo.Get(ctx, "ch-1")
			return amounts, err
		}
		amounts, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", "open-reservations"), struct{}{}, twice)
		if err != nil || len(amounts) != 2 || amounts[0] != 700 || amounts[1] != 300 {
			t.Fatalf("Run gives %v, %v; want the two amounts", amounts, err)
		}
		readRows(t, e, "ch-1", "ch-2")
	})

	t.Run("ST-SUP-RP11-LC08-T01 A query list of pii leaves one read audit row per listed resource", func(t *testing.T) {
		for _, search := range []bool{false, true} {
			e := newEnv(t)
			insertCharges(e)
			port := &fakeDecision{decide: allowAll, search: func(authz.SearchRequest) authz.SearchResult {
				return authz.SearchResult{Resources: []authz.Resource{resourceIn(t, "t1", "charge", "ch-1"), resourceIn(t, "t1", "charge", "ch-2")}}
			}}
			rt := e.runtimeOf(t, port)
			charges := chargeEntityWith(t, search)
			q := mustQuery(t, "open-reservations", charges)
			n, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", "open-reservations"), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (int, error) {
					repo, err := Repo(h, charges)
					if err != nil {
						return 0, err
					}
					page, err := repo.List(ctx, ListRequest{})
					return len(page.Items), err
				})
			if err != nil || n != 2 {
				t.Fatalf("with search %v the list gives %d values, %v; want 2", search, n, err)
			}
			port.mu.Lock()
			asked := len(port.asked)
			port.mu.Unlock()
			if search != (asked > 0) {
				t.Errorf("with search %v the provider got %d searches", search, asked)
			}
			readRows(t, e, "ch-1", "ch-2")
		}
	})

	t.Run("ST-SUP-RP11-LC08-T02 A failed query audit write returns no result", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.charges (tenant_id, id, card_last4, amount) VALUES ('t1', 'ch-1', '4242', 700), ('t1', 'ch-2', '1881', 300)")
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		charges := chargeEntity(t)
		q := mustQuery(t, "open-reservations", charges)
		// The control: while the audit table takes inserts, the run gives its result and one read row per charge.
		amounts, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", "open-reservations"), struct{}{}, readCharges(charges))
		if err != nil || len(amounts) != 2 {
			t.Fatalf("the control run gives %v, %v", amounts, err)
		}
		if n := e.count(t, "SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable+" WHERE action = 'read' AND actor_id = 'user:u-7'"); n != 2 {
			t.Fatalf("the control run left %d read rows, want 2", n)
		}
		if _, err := e.admin.ExecContext(context.Background(), "REVOKE INSERT ON "+audit.RecordSchema+"."+audit.EventsTable+" FROM "+e.runtime); err != nil {
			t.Fatal(err)
		}
		// A fill that swallows the audit error and returns a result still gives no result.
		swallow := func(ctx context.Context, _ struct{}, h *Handle[noProbe]) ([]int64, error) {
			repo, err := Repo(h, charges)
			if err != nil {
				return nil, err
			}
			if _, err := repo.Get(ctx, "ch-1"); err == nil {
				t.Errorf("the read of ch-1 succeeds while its audit row cannot be written")
			}
			return []int64{1}, nil
		}
		for name, fill := range map[string]Fill[struct{}, []int64, noProbe]{"returns the error": readCharges(charges), "swallows the error": swallow} {
			got, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", "open-reservations"), struct{}{}, fill)
			if err == nil || got != nil {
				t.Errorf("a fill that %s: Run gives %v, %v; want an error and no result", name, got, err)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC09-T01 A kept query handle reads nothing after the query", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o-1', 5)")
		port := &fakeDecision{decide: allowAll}
		rt := e.runtimeOf(t, port)
		orders := orderEntity(t, false)
		q := mustQuery(t, "order-detail", orders)
		var kept *Handle[noProbe]
		var keptRepo *Repository[Order]
		var keptOrder Loaded[Order]
		calls := func() map[string]error {
			_, repoErr := Repo(kept, orders)
			_, getErr := keptRepo.Get(context.Background(), "o-1")
			_, listErr := keptRepo.List(context.Background(), ListRequest{})
			_, evalErr := kept.Authz().Evaluate(context.Background(), "view", keptOrder)
			return map[string]error{"Repo": repoErr, "Get": getErr, "List": listErr, "Evaluate": evalErr}
		}
		var inWindow map[string]error
		// The window: the fill returned and the transaction is still open.
		rt.afterFill = func() { inWindow = calls() }
		_, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", "order-detail"), struct{}{},
			func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (struct{}, error) {
				kept = h
				repo, err := Repo(h, orders)
				if err != nil {
					return struct{}{}, err
				}
				keptRepo = repo
				keptOrder, err = repo.Get(ctx, "o-1")
				return struct{}{}, err
			})
		if err != nil {
			t.Fatal(err)
		}
		decided := len(port.recorded())
		for when, results := range map[string]map[string]error{"before the transaction ends": inWindow, "after Run": calls()} {
			for name, err := range results {
				if !errors.Is(err, ErrClosed) {
					t.Errorf("%s, %s through the kept handle gives %v, want ErrClosed", when, name, err)
				}
			}
		}
		if got := len(port.recorded()); got != decided || decided != 1 {
			t.Errorf("the decision port has %d calls after the query, want the 1 of the fill", got)
		}
	})

	t.Run("ST-SUP-RP11-LC10-T02 A fill that leaves through Goexit returns no result and leaves nothing open", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o-1', 5)")
		port := &fakeDecision{decide: allowAll}
		rt := e.runtimeOf(t, port)
		orders := orderEntity(t, false)
		q := mustQuery(t, "order-detail", orders)
		obs, err := probe.Declare(probe.Spec{Name: "order_seen", Kind: probe.Event, Severity: probe.Info, EmittedBy: []string{"order-detail"}})
		if err != nil {
			t.Fatal(err)
		}
		rec := probe.NewRecorder(nil)
		b := Bound[openReservationsProbe]{Tenant: mustTenant(t, "t1"), Principal: mustPrincipal(t, "user:u-7"),
			Call:  rec.Bind(context.Background(), "t1", "user:u-7", "order-detail"),
			Probe: func(p *probe.Probe) openReservationsProbe { return openReservationsProbe{p: p, obs: obs} }}
		var keptRepo *Repository[Order]
		var keptProbe openReservationsProbe
		got, err := Run(context.Background(), rt, q, b, struct{}{},
			func(ctx context.Context, _ struct{}, h *Handle[openReservationsProbe]) (Loaded[Order], error) {
				repo, err := Repo(h, orders)
				if err != nil {
					return nil, err
				}
				keptRepo, keptProbe = repo, h.Probe()
				order, err := repo.Get(ctx, "o-1")
				if err != nil {
					return nil, err
				}
				runtime.Goexit()
				return order, nil
			})
		if !errors.Is(err, errPanic) || got != nil {
			t.Fatalf("Run gives %v, %v; want errPanic and no result", got, err)
		}
		if keptRepo == nil {
			t.Fatal("the fill did not run")
		}
		if _, err := keptRepo.Get(context.Background(), "o-1"); !errors.Is(err, ErrClosed) {
			t.Errorf("the kept repository gives %v, want ErrClosed", err)
		}
		keptProbe.ReservationLookupEmpty()
		if n := len(rec.All()); n != 0 || rec.Dropped() != 1 {
			t.Errorf("the kept probe recorded %d emissions and dropped %d, want none recorded and 1 dropped", n, rec.Dropped())
		}
		if got := len(port.recorded()); got != 1 {
			t.Errorf("the decision port has %d calls, want the 1 of the fill", got)
		}
		if n := e.count(t, "SELECT count(*) FROM pg_stat_activity WHERE usename = $1 AND state LIKE 'idle in transaction%'", e.runtime); n != 0 {
			t.Errorf("%d connections of the runtime role are idle in a transaction, want none", n)
		}
	})

	t.Run("ST-SUP-RP11-LC10-T01 A query fill panic returns no result and hides the panic value", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.reservations (tenant_id, id, sku) VALUES ('t1', 'r-1', 'sku-1')")
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		reservations := reservationEntity(t)
		q := mustQuery(t, "open-reservations", reservations)
		var kept *Repository[Reservation]
		got, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", "open-reservations"), struct{}{},
			func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (Loaded[Reservation], error) {
				repo, err := Repo(h, reservations)
				if err != nil {
					return nil, err
				}
				kept = repo
				r, err := repo.Get(ctx, "r-1")
				if err != nil {
					t.Errorf("the read before the panic: %v", err)
				}
				_ = r
				panic("secret-42")
			})
		if err == nil || got != nil {
			t.Fatalf("Run gives %v, %v; want an error and no result", got, err)
		}
		if strings.Contains(err.Error(), "secret-42") {
			t.Errorf("the error %q holds the panic value", err)
		}
		if _, err := kept.Get(context.Background(), "r-1"); !errors.Is(err, ErrClosed) {
			t.Errorf("the handle after the panic gives %v, want ErrClosed", err)
		}
		// The transaction ended: no connection of the runtime role is left in it.
		if n := e.count(t, "SELECT count(*) FROM pg_stat_activity WHERE usename = $1 AND state = 'idle in transaction'", e.runtime); n != 0 {
			t.Errorf("%d connections of the runtime role are idle in a transaction, want none", n)
		}
	})

	t.Run("ST-SUP-RP11-LC14-T01 The query runtime commits only through tenant.Commit", func(t *testing.T) {
		calls := commitCalls(t)
		if len(calls) != 0 {
			t.Errorf("the package calls Commit on a store transaction: %v", calls)
		}
		e := newEnv(t)
		plain, err := sql.Open("pgx", e.dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = plain.Close() })
		if _, err := New(Config{DB: plain}); err == nil {
			t.Error("New takes a store pool of sql.Open")
		}
		if _, err := New(Config{DB: e.db, AuditDB: plain, Audit: e.writer, Service: "shop"}); err == nil {
			t.Error("New takes an audit pool of sql.Open")
		}
		if _, err := New(Config{DB: e.db, AuditDB: e.auditDB, Audit: e.writer, Service: "shop"}); err != nil {
			t.Errorf("New refuses the pools of pgconn.Open: %v", err)
		}
	})
}

// typeCheck type-checks the package's files that are not tests with go/types, against the export data that go list
// builds, and gives the package, the selections of its source and its file set.
func typeCheck(t *testing.T) (*types.Package, *types.Info, *token.FileSet) {
	t.Helper()
	out, err := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}={{.Export}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		path, file, _ := strings.Cut(line, "=")
		exports[path] = file
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok || file == "" {
			return nil, os.ErrNotExist
		}
		return os.Open(file)
	})
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	if len(files) < 4 {
		t.Fatalf("the scan reads %d files, want the package's source files", len(files))
	}
	info := &types.Info{Selections: map[*ast.SelectorExpr]*types.Selection{}}
	pkg, err := (&types.Config{Importer: imp}).Check("github.com/910-software-solutions/stego/registry/runtime/query", fset, files, info)
	if err != nil {
		t.Fatalf("type-check the package: %v", err)
	}
	return pkg, info, fset
}

// commitCalls lists each call in the package's files that are not tests of a method Commit on a *sql.Tx, or on a
// type that holds one as a field, at any depth.
func commitCalls(t *testing.T) []string {
	t.Helper()
	_, info, fset := typeCheck(t)
	var calls []string
	for selector, selection := range info.Selections {
		if selector.Sel.Name != "Commit" || selection.Kind() != types.MethodVal {
			continue
		}
		if holdsTx(selection.Recv(), map[types.Type]bool{}) {
			calls = append(calls, fset.Position(selector.Pos()).String())
		}
	}
	return calls
}

// holdsTx tells whether typ is *sql.Tx, or a struct or a pointer to one that holds a *sql.Tx at any depth.
func holdsTx(typ types.Type, seen map[types.Type]bool) bool {
	if seen[typ] {
		return false
	}
	seen[typ] = true
	if ptr, ok := typ.(*types.Pointer); ok {
		if named, ok := ptr.Elem().(*types.Named); ok && named.Obj().Pkg() != nil &&
			named.Obj().Pkg().Path() == "database/sql" && named.Obj().Name() == "Tx" {
			return true
		}
		return holdsTx(ptr.Elem(), seen)
	}
	if named, ok := typ.(*types.Named); ok {
		return holdsTx(named.Underlying(), seen)
	}
	if st, ok := typ.(*types.Struct); ok {
		for i := 0; i < st.NumFields(); i++ {
			if holdsTx(st.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}
