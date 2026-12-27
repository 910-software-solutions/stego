// Package tenanttest gives the tests of a service a tenant and a request in a tenant, with no database and no running
// service. It is for test files only (ST-SUP-RP04-LC16).
//
// It opens no other way to a tenant: it runs the real reader of the list of members, tenant.Members, over a database
// that it stands in for, whose list holds the one membership that the test names. So a test gets what the tenant check
// of the service gives, and no more.
package tenanttest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Tenant gives the tenant with the ID id.
func Tenant(tb testing.TB, id string) tenant.Tenant {
	tb.Helper()
	tenants, err := members(tb, id).Of(context.Background(), member{seal.NewPrincipalMark("user:tenanttest")})
	if err != nil || len(tenants) != 1 {
		tb.Fatalf("tenanttest: the tenant %q was not made: %v", id, err)
	}
	return tenants[0]
}

// Context gives ctx as the tenant check of a service gives it to a handler, for a request of principal that names the
// tenant tenantID, to which principal belongs. A request of another principal gets no tenant from it.
func Context(tb testing.TB, ctx context.Context, principal authz.Principal, tenantID string) context.Context {
	tb.Helper()
	membership, err := members(tb, tenantID).Select(ctx, principal, tenantID)
	if err != nil {
		tb.Fatalf("tenanttest: the membership in the tenant %q was not made: %v", tenantID, err)
	}
	with, err := tenant.WithMembership(ctx, membership)
	if err != nil {
		tb.Fatalf("tenanttest: the membership in the tenant %q was not set: %v", tenantID, err)
	}
	return with
}

type member struct{ seal.PrincipalMark }

func members(tb testing.TB, id string) *tenant.Members {
	tb.Helper()
	db := sql.OpenDB(list(id))
	tb.Cleanup(func() { _ = db.Close() })
	m, err := tenant.NewMembers(db, "public", tenant.MaxMembersAge)
	if err != nil {
		tb.Fatal(err)
	}
	return m
}

// list is a database that answers the one read of tenant.Members with the tenant ID that it holds, for each person, and
// refuses each other statement.
type list string

var errStandIn = errors.New("tenanttest: the stand-in database answers the read of the members only")

func (l list) Connect(context.Context) (driver.Conn, error) { return l, nil }
func (l list) Driver() driver.Driver                        { return l }
func (l list) Open(string) (driver.Conn, error)             { return l, nil }
func (l list) Prepare(string) (driver.Stmt, error)          { return nil, errStandIn }
func (l list) Close() error                                 { return nil }
func (l list) Begin() (driver.Tx, error)                    { return nil, errStandIn }

func (l list) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "stego_tenants_of($1)") {
		return nil, errStandIn
	}
	return &rows{id: string(l)}, nil
}

type rows struct {
	id   string
	done bool
}

func (*rows) Columns() []string { return []string{"tenant_id"} }
func (*rows) Close() error      { return nil }

func (r *rows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done, dest[0] = true, r.id
	return nil
}
