package service

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestAccounts(t *testing.T) {
	const issuer = "https://issuer.example"
	ctx := context.Background()
	endpoint, spiceKey := startSpiceDB(t)
	spice := SpiceDB{Endpoint: endpoint, Key: spiceKey, InsecureLoopback: true}
	f := newFixture(t)
	provisioning := &Provisioning{ResourceType: "service", Provision: "provision", Retire: "retire", AdminRelation: "admin",
		ProvisionRoute: "POST /api/v1/stego/tenants", RetireRoute: "POST /api/v1/stego/tenants/{tenantId}/retire",
		AdminsRoute: "POST /api/v1/stego/tenants/{tenantId}/admins", MyTenantsRoute: "GET /api/v1/stego/my-tenants"}
	job := f.migration(nil)
	job.Parts.Provisioning = provisioning
	if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, job); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", f.database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	signing := authntest.NewKey(t, "k1")
	start := func() (*Service, error) {
		declared := parts(nil, new(int))
		declared.Provisioning, declared.Workers.TenantSchema = provisioning, "stego"
		return New(ctx, Settings{DatabaseURL: f.runtimeURL(), Issuer: issuer, Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared)
	}
	svc, err := start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	token := func(sub string) string {
		return "Bearer " + authntest.Mint(t, authntest.Header("k1"), authntest.Claims(issuer, "todo", sub, time.Now()), signing)
	}
	var reached []authn.Identity
	router := http.NewServeMux()
	router.HandleFunc("GET /api/v1/orders", func(w http.ResponseWriter, r *http.Request) {
		id, _ := authn.FromContext(r.Context())
		reached = append(reached, id)
	})
	handler := svc.RoutedMiddleware(router, router)
	get := func(sub string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
		r.Header.Set("Authorization", token(sub))
		r.Header.Set(tenant.Header, "t1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	call := func(sub string) (context.Context, error) {
		return svc.Authenticate(metadata.NewIncomingContext(ctx, metadata.Pairs(tenant.MetadataKey, "t1")), token(sub))
	}
	accounts := func(t *testing.T) (n int) {
		t.Helper()
		if err := db.QueryRow("SELECT count(*) FROM stego.stego_accounts").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("ST-SUP-RP33-LC03-T06 A sign-in with no account is a caller with nothing, and one with an account is that person, over HTTP and gRPC", func(t *testing.T) {
		if w := get("ann"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), tenant.ErrNotProvisionedCode) || len(reached) != 0 {
			t.Errorf("a sign-in with no account got %d %s", w.Code, w.Body)
		}
		if _, err := call("ann"); status.Code(err) != codes.PermissionDenied {
			t.Errorf("a gRPC call of a sign-in with no account gave %v", err)
		}
		if n := accounts(t); n != 0 {
			t.Fatalf("the requests made %d accounts", n)
		}
		tx, err := svc.pool.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		ann, err := svc.Accounts().Ensure(ctx, tx, issuer, "ann")
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1')"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO stego.stego_members (person, tenant_id) VALUES ('user:' || $1::text, 't1')", ann); err != nil {
			t.Fatal(err)
		}
		if w := get("ann"); w.Code != http.StatusOK || len(reached) != 1 {
			t.Fatalf("the member got %d %s", w.Code, w.Body)
		}
		if got, ok := reached[0].Account(); !ok || got != ann {
			t.Errorf("the handler got the account %q, want %s", got, ann)
		}
		served, err := call("ann")
		if err != nil {
			t.Fatal(err)
		}
		if b, err := command.BindIdentity(served, "user"); err != nil || b.Principal.Subject().String() != "user:"+ann || b.Tenant.ID() != "t1" {
			t.Errorf("the gRPC call is bound to %v in %v, %v, want user:%s in t1", b.Principal.Subject(), b.Tenant, err, ann)
		}
		if w := get("bob"); w.Code != http.StatusForbidden || accounts(t) != 1 {
			t.Errorf("a stranger got %d, and there are %d accounts", w.Code, accounts(t))
		}
		tx, err = svc.pool.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := svc.Accounts().Ensure(ctx, tx, "https://evil.example", "ann"); !errors.Is(err, account.ErrIssuer) {
			t.Errorf("Ensure of an issuer that the settings do not name gave %v", err)
		}
	})
	t.Run("ST-SUP-RP33-LC03-T07 An account that cannot be read is no refusal of the sign-in, over HTTP and gRPC", func(t *testing.T) {
		if _, err := db.Exec("ALTER FUNCTION stego.stego_account_of(text, text) RENAME TO moved"); err != nil {
			t.Fatal(err)
		}
		served := len(reached)
		if w := get("carl"); w.Code != http.StatusInternalServerError || w.Header().Get("WWW-Authenticate") != "" || len(reached) != served {
			t.Errorf("the request got %d %s, want 500 and no handler", w.Code, w.Body)
		}
		if _, err := call("carl"); status.Code(err) != codes.Internal {
			t.Errorf("the gRPC call gave %v, want INTERNAL", err)
		}
	})
	t.Run("ST-SUP-RP33-LC01-T04 A service does not start on a database without the accounts, and a run of the migration job brings them back", func(t *testing.T) {
		if refused, err := start(); !errors.Is(err, ErrMigrationPending) || !strings.Contains(err.Error(), "stego_accounts") {
			if refused != nil {
				_ = refused.Close()
			}
			t.Fatalf("the start gave %v, want ErrMigrationPending that names stego_accounts", err)
		}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, job); err != nil {
			t.Fatal(err)
		}
		again, err := start()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = again.Close() })
		if n := accounts(t); n != 1 {
			t.Errorf("there are %d accounts after the second run, want the one of before", n)
		}
	})
}
