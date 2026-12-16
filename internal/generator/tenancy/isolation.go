package tenancy

import (
	"fmt"
	"go/format"
	"path"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
)

// isolationTables gives the tables of the tenant-owned entities of the declaration, every entity whose tenant is
// owned (or not given), also those that a schema step adds: the tables that the isolation suite checks
// (ST-SUP-RC27-OC08).
func isolationTables(ctx gen.Context) []string {
	var tables []string
	for _, entity := range ctx.Entities {
		if entity.Tenant != "" && entity.Tenant != "owned" {
			continue
		}
		tables = append(tables, postgresadapter.TableName(entity.Name))
	}
	return tables
}

// isolationSource gives the Go text of isolation.go (ST-SUP-RC27-OC08): what the isolation suite of the service
// checks, IsolationTables and IsolationTenantColumn, and Isolation, which runs the suite of the runtime library,
// stegotenant.Isolation of registry/runtime/tenant, as RuntimeRole and against OwnerRole. The suite moved there
// (ST-STD-RUNTIME-R05, 01a27760-0cb1): it refuses to run as any other role, a superuser, a role with BYPASSRLS, or a
// role that is a member of a role with SUPERUSER or BYPASSRLS or of the owner role; for each owned table it checks
// that row-level security is enabled and forced and that the generated policy is the only one, that a read with the
// tenant setting of a tenant that has no row, a read with no tenant setting and a read with an empty one see no row,
// and that an insert of a row of another tenant fails with insufficient_privilege, each case in a transaction that
// it rolls back, and a context that ends stops it with ctx.Err() alone.
func isolationSource(ctx gen.Context, key string) ([]byte, error) {
	tables := isolationTables(ctx)
	quoted := make([]string, len(tables))
	for i, table := range tables {
		quoted[i] = fmt.Sprintf("%q", table)
	}
	source := fmt.Sprintf(`package %s

import (
	"context"
	"database/sql"

	stegotenant "github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// IsolationTables are the tables of the tenant-owned entities, which the isolation suite checks
// (ST-SUP-RC27-OC08).
var IsolationTables = []string{%s}

// IsolationTenantColumn is the tenant column of the owned tables (ST-SUP-RC01-OC40).
const IsolationTenantColumn = %q

// Isolation runs the isolation suite of the runtime library, stegotenant.Isolation, on db, a connection that logs in
// as RuntimeRole, as the service runs, over IsolationTables and against OwnerRole (ST-SUP-RC27-OC08). Its refusal of
// another role wraps stegotenant.ErrIsolationRole, and a table whose rows are not kept apart gives an error that wraps
// stegotenant.ErrIsolation and names the table; when ctx ends, it returns ctx.Err() alone.
func Isolation(ctx context.Context, db *sql.DB) (stegotenant.IsolationReport, error) {
	return stegotenant.Isolation(ctx, db, stegotenant.IsolationConfig{RuntimeRole: RuntimeRole, OwnerRole: OwnerRole,
		Tables: IsolationTables, TenantColumn: IsolationTenantColumn})
}
`, path.Base(ctx.OutputNamespace), strings.Join(quoted, ", "), key)
	formatted, err := format.Source([]byte(source))
	if err != nil {
		return nil, fmt.Errorf("formatting the isolation suite: %w", err)
	}
	return formatted, nil
}
