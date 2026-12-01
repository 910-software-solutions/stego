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

// isolationSource gives the Go text of isolation.go, the isolation test suite that the component emits into its
// package (ST-SUP-RC27-OC08): Isolation runs as the runtime role, and refuses to run as any other role, a superuser
// or a role with BYPASSRLS; for each owned table it asserts that a read with the tenant setting of a tenant that has
// no row sees no row, so that no row of another tenant is visible, and that an insert of a row of another tenant
// fails with insufficient_privilege. PostgreSQL checks the WITH CHECK of a row-level security policy before the
// NOT NULL and check constraints of the row and before its foreign keys, so the insert needs only the tenant column;
// a policy that admits the row of another tenant lets the insert reach those checks, and the suite names the table.
// Each case runs in a transaction that it rolls back, so the suite writes nothing.
func isolationSource(ctx gen.Context, key string) ([]byte, error) {
	tables := isolationTables(ctx)
	quoted := make([]string, len(tables))
	for i, table := range tables {
		quoted[i] = fmt.Sprintf("%q", table)
	}
	source := fmt.Sprintf(`package %s

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// IsolationTables are the tables of the tenant-owned entities, which the isolation suite checks
// (ST-SUP-RC27-OC08).
var IsolationTables = []string{%s}

// IsolationTenantColumn is the tenant column of the owned tables (ST-SUP-RC01-OC40).
const IsolationTenantColumn = %q

// IsolationReport is what the isolation suite read about the role it ran as, and the tables it checked.
type IsolationReport struct {
	// SessionUser is the role that the connection logged in as, and CurrentUser the role the statements ran as.
	SessionUser, CurrentUser string
	// Superuser and BypassRLS are the attributes of that role.
	Superuser, BypassRLS bool
	// Tables are the owned tables that the suite checked, in the order of IsolationTables.
	Tables []string
}

// ErrIsolationRole is the refusal of the isolation suite to run as a role other than RuntimeRole.
var ErrIsolationRole = errors.New("tenancy: the isolation suite runs only as the runtime role")

// ErrIsolation is the error of an isolation suite that found a table whose rows are not kept apart.
var ErrIsolation = errors.New("tenancy: the isolation suite failed")

// Isolation runs the isolation suite of the service on db, a connection that logs in as RuntimeRole, as the service
// runs (ST-SUP-RC27-OC08). It refuses to run as another role, a superuser or a role with BYPASSRLS, before it reads
// a table: row-level security does not hold for them, so a pass would prove nothing. For each table of
// IsolationTables it asserts that a read with the tenant setting of a new tenant, which has no row, sees no row,
// so that no row of another tenant is visible, and that an insert of a row of another tenant fails with
// insufficient_privilege, the refusal of the policy's WITH CHECK or of a missing grant. Each case runs in a
// transaction that it rolls back, so the suite writes nothing. It returns an error that wraps ErrIsolation and names
// each table that failed and why. A read case can fail only on a table that holds a row: run the suite on a
// database that holds rows of tenants.
func Isolation(ctx context.Context, db *sql.DB) (IsolationReport, error) {
	var report IsolationReport
	err := db.QueryRowContext(ctx, "SELECT session_user, current_user, r.rolsuper, r.rolbypassrls FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user").
		Scan(&report.SessionUser, &report.CurrentUser, &report.Superuser, &report.BypassRLS)
	if err != nil {
		return report, fmt.Errorf("tenancy: reading the role of the isolation suite: %%w", err)
	}
	if report.SessionUser != RuntimeRole || report.CurrentUser != RuntimeRole || report.Superuser || report.BypassRLS {
		return report, fmt.Errorf("%%w %%s: the connection logged in as %%s and runs as %%s (superuser %%v, bypassrls %%v)",
			ErrIsolationRole, RuntimeRole, report.SessionUser, report.CurrentUser, report.Superuser, report.BypassRLS)
	}
	reader, err := isolationTenant()
	if err != nil {
		return report, err
	}
	writer, err := isolationTenant()
	if err != nil {
		return report, err
	}
	var faults []string
	for _, table := range IsolationTables {
		report.Tables = append(report.Tables, table)
		name := "public." + isolationIdentifier(table)
		var seen int64
		err := isolationCase(ctx, db, reader, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, "SELECT pg_catalog.count(*) FROM "+name).Scan(&seen)
		})
		switch {
		case err != nil:
			faults = append(faults, fmt.Sprintf("table %%s: the read failed: %%v", table, err))
		case seen != 0:
			faults = append(faults, fmt.Sprintf("table %%s: a cross-tenant read returned %%d rows of other tenants", table, seen))
		}
		err = isolationCase(ctx, db, reader, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO "+name+" ("+isolationIdentifier(IsolationTenantColumn)+") VALUES ($1)", writer)
			return err
		})
		switch {
		case err == nil:
			faults = append(faults, fmt.Sprintf("table %%s: a cross-tenant insert succeeded", table))
		case !isolationDenied(err):
			faults = append(faults, fmt.Sprintf("table %%s: a cross-tenant insert was not refused by row-level security: %%v", table, err))
		}
	}
	if len(faults) > 0 {
		return report, fmt.Errorf("%%w: %%s", ErrIsolation, strings.Join(faults, "; "))
	}
	return report, nil
}

// isolationCase runs fn in a transaction with the transaction-local tenant setting of tenant, and rolls it back.
func isolationCase(ctx context.Context, db *sql.DB, tenant string, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('app.tenant', $1, true)", tenant); err != nil {
		return err
	}
	return fn(tx)
}

// isolationTenant gives the ID of a new tenant, which holds no row.
func isolationTenant() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("tenancy: a tenant of the isolation suite: %%w", err)
	}
	return "stego-isolation-" + hex.EncodeToString(data), nil
}

// isolationDenied reports whether err is PostgreSQL's insufficient_privilege (42501), which a WITH CHECK of a
// row-level security policy and a missing grant both give.
func isolationDenied(err error) bool {
	var state interface{ SQLState() string }
	return errors.As(err, &state) && state.SQLState() == "42501"
}

// isolationIdentifier quotes one SQL name.
func isolationIdentifier(name string) string { return `+"`\"`"+` + strings.ReplaceAll(name, `+"`\"`"+`, `+"`\"\"`"+`) + `+"`\"`"+` }
`, path.Base(ctx.OutputNamespace), strings.Join(quoted, ", "), key)
	formatted, err := format.Source([]byte(source))
	if err != nil {
		return nil, fmt.Errorf("formatting the isolation suite: %w", err)
	}
	return formatted, nil
}
