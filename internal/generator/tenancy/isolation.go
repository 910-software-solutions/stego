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
// package (ST-SUP-RC27-OC08): Isolation runs as the runtime role, and refuses to run as any other role, a superuser,
// a role with BYPASSRLS, or a role that is a member of a role with SUPERUSER or BYPASSRLS or of the owner role, which
// it could SET ROLE to (security review of PR #77, M1). For each owned table it reads the catalog: row-level security
// must be enabled and forced, and the generated policy must be the only one, permissive, for every command and role,
// with the generated USING and WITH CHECK, so a hand-made policy for one command, or one that opens the rows of an
// empty table, fails too (L1). It asserts that a read with the tenant setting of a tenant that has no row, a read with
// no tenant setting and a read with an empty one see no row (M2), and that an insert of a row of another tenant
// fails with insufficient_privilege. PostgreSQL checks the WITH CHECK of a row-level security policy before the NOT
// NULL and check constraints of the row and before its foreign keys, so the insert needs only the tenant column; a
// policy that admits the row of another tenant lets the insert reach those checks, and the suite names the table.
// Each case runs in a transaction that it rolls back, with a transaction-local tenant setting, so no row that it
// writes and no tenant setting outlives the case; an insert that a broken policy admits may still advance a sequence
// and runs the BEFORE INSERT triggers of the table (L2). A context that ends stops the suite with ctx.Err() alone.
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
	// Reached are the roles with SUPERUSER or BYPASSRLS, and the owner role, that the role is a member of, directly
	// or through other roles, so that it can SET ROLE to them and leave row-level security behind.
	Reached []string
	// Tables are the owned tables that the suite checked, in the order of IsolationTables.
	Tables []string
}

// ErrIsolationRole is the refusal of the isolation suite to run as a role other than RuntimeRole.
var ErrIsolationRole = errors.New("tenancy: the isolation suite runs only as the runtime role")

// ErrIsolation is the error of an isolation suite that found a table whose rows are not kept apart.
var ErrIsolation = errors.New("tenancy: the isolation suite failed")

// isolationRoleQuery reads the role of the suite: the login, the role the statements run as, its attributes, and
// the roles with SUPERUSER or BYPASSRLS, and the owner role ($1), that it is a member of in any way.
const isolationRoleQuery = "SELECT session_user, current_user, r.rolsuper, r.rolbypassrls, " +
	"COALESCE((SELECT pg_catalog.string_agg(g.rolname, pg_catalog.chr(10) ORDER BY g.rolname) FROM pg_catalog.pg_roles AS g " +
	"WHERE g.oid <> r.oid AND (g.rolsuper OR g.rolbypassrls OR g.rolname = $1) AND pg_catalog.pg_has_role(r.oid, g.oid, 'MEMBER')), '') " +
	"FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user"

// isolationCatalogQuery reads the row-level security of the table $1: enabled, forced, the number of its policies,
// and the number of them that are the generated policy, permissive, for every command and every role, whose USING
// and WITH CHECK both compare the tenant column $2 with the tenant setting, as PostgreSQL gives the expression back.
const isolationCatalogQuery = "SELECT c.relrowsecurity, c.relforcerowsecurity, " +
	"(SELECT pg_catalog.count(*) FROM pg_catalog.pg_policy AS p WHERE p.polrelid = c.oid), " +
	"(SELECT pg_catalog.count(*) FROM pg_catalog.pg_policy AS p WHERE p.polrelid = c.oid AND p.polpermissive AND p.polcmd = '*' " +
	"AND p.polroles = '{0}'::pg_catalog.oid[] " +
	"AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) = e.expression AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) = e.expression) " +
	"FROM pg_catalog.pg_class AS c, (SELECT '(' OPERATOR(pg_catalog.||) pg_catalog.quote_ident($2) OPERATOR(pg_catalog.||) ' = current_setting(''app.tenant''::text, true))' AS expression) AS e " +
	"WHERE c.oid = pg_catalog.to_regclass($1)"

// Isolation runs the isolation suite of the service on db, a connection that logs in as RuntimeRole, as the service
// runs (ST-SUP-RC27-OC08). It refuses to run as another role, a superuser, a role with BYPASSRLS, or a role that is a
// member of a role with SUPERUSER or BYPASSRLS or of OwnerRole, before it reads a table: row-level security does not
// hold for them, or the role can SET ROLE to one, so a pass would prove nothing. For each table of IsolationTables it
// asserts that row-level security is enabled and forced and that the generated policy is its only policy, so a
// policy that is wrong for one command, or that opens the rows of an empty table, fails too; that a read with the
// tenant setting of a new tenant, which has no row, a read with no tenant setting and a read with an empty one see
// no row, so that no row of another tenant is visible; and that an insert of a row of another tenant fails with
// insufficient_privilege, the refusal of the policy's WITH CHECK or of a missing grant. Each case runs in a
// transaction that it rolls back, with a transaction-local tenant setting, so no row that it writes and no tenant
// setting outlives the case; an insert that a broken policy admits may still advance a sequence and runs the BEFORE
// INSERT triggers of the table, whose effects outside the transaction stay. It returns an error that wraps
// ErrIsolation and names each table that failed and why; when ctx ends, it stops and returns ctx.Err() alone. A read
// case can fail only on a table that holds a row: run the suite on a database that holds rows of tenants.
func Isolation(ctx context.Context, db *sql.DB) (IsolationReport, error) {
	var report IsolationReport
	var reached string
	err := db.QueryRowContext(ctx, isolationRoleQuery, OwnerRole).
		Scan(&report.SessionUser, &report.CurrentUser, &report.Superuser, &report.BypassRLS, &reached)
	if isolationEnded(ctx) {
		return report, ctx.Err()
	}
	if err != nil {
		return report, fmt.Errorf("tenancy: reading the role of the isolation suite: %%w", err)
	}
	if reached != "" {
		report.Reached = strings.Split(reached, "\n")
	}
	if report.SessionUser != RuntimeRole || report.CurrentUser != RuntimeRole || report.Superuser || report.BypassRLS || len(report.Reached) > 0 {
		return report, fmt.Errorf("%%w %%s: the connection logged in as %%s and runs as %%s (superuser %%v, bypassrls %%v, member of %%q)",
			ErrIsolationRole, RuntimeRole, report.SessionUser, report.CurrentUser, report.Superuser, report.BypassRLS, report.Reached)
	}
	reader, err := isolationTenant()
	if err != nil {
		return report, err
	}
	writer, err := isolationTenant()
	if err != nil {
		return report, err
	}
	empty := ""
	reads := []struct {
		tenant *string
		what   string
	}{
		{&reader, "a cross-tenant read returned %%d rows of other tenants"},
		{nil, "a read with no tenant setting returned %%d rows"},
		{&empty, "a read with an empty tenant setting returned %%d rows"},
	}
	var faults []string
	for _, table := range IsolationTables {
		report.Tables = append(report.Tables, table)
		name := "public." + isolationIdentifier(table)
		var enabled, forced bool
		var policies, generated int64
		err := db.QueryRowContext(ctx, isolationCatalogQuery, name, IsolationTenantColumn).Scan(&enabled, &forced, &policies, &generated)
		if isolationEnded(ctx) {
			return report, ctx.Err()
		}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			faults = append(faults, fmt.Sprintf("table %%s: the table does not exist", table))
		case err != nil:
			faults = append(faults, fmt.Sprintf("table %%s: reading its row-level security failed: %%v", table, err))
		default:
			if !enabled {
				faults = append(faults, fmt.Sprintf("table %%s: row-level security is not enabled", table))
			}
			if !forced {
				faults = append(faults, fmt.Sprintf("table %%s: row-level security is not forced", table))
			}
			if policies != 1 || generated != 1 {
				faults = append(faults, fmt.Sprintf("table %%s: its policies are not the generated policy alone (%%d policies, %%d generated): want one permissive policy for every command and role whose USING and WITH CHECK compare %%s with the tenant setting", table, policies, generated, IsolationTenantColumn))
			}
		}
		for _, read := range reads {
			var seen int64
			err := isolationCase(ctx, db, read.tenant, func(tx *sql.Tx) error {
				return tx.QueryRowContext(ctx, "SELECT pg_catalog.count(*) FROM "+name).Scan(&seen)
			})
			if isolationEnded(ctx) {
				return report, ctx.Err()
			}
			switch {
			case err != nil:
				faults = append(faults, fmt.Sprintf("table %%s: the read failed: %%v", table, err))
			case seen != 0:
				faults = append(faults, fmt.Sprintf("table %%s: "+read.what, table, seen))
			}
		}
		err = isolationCase(ctx, db, &reader, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO "+name+" ("+isolationIdentifier(IsolationTenantColumn)+") VALUES ($1)", writer)
			return err
		})
		if isolationEnded(ctx) {
			return report, ctx.Err()
		}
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

// isolationCase runs fn in a transaction, with the transaction-local tenant setting of tenant, or with none when
// tenant is nil, and rolls it back.
func isolationCase(ctx context.Context, db *sql.DB, tenant *string, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if tenant != nil {
		if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('app.tenant', $1, true)", *tenant); err != nil {
			return err
		}
	}
	return fn(tx)
}

// isolationEnded reports whether ctx ended: then the suite stops and returns ctx.Err() alone, not a fault of a table.
func isolationEnded(ctx context.Context) bool { return ctx.Err() != nil }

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
