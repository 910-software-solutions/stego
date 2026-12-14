package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestTenantTransaction(t *testing.T) {
	t.Run("ST-SUP-RP04-LC03-T01 The first statement of every transaction sets the tenant transaction-locally", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		for _, id := range []string{"tenant-a", "tenant-b"} {
			env.statements.reset()
			tx, err := Begin(ctx, env.runtimeDB, mustTenant(t, id), nil)
			if err != nil {
				t.Fatal(err)
			}
			var seen string
			if err := tx.QueryRowContext(ctx, "SELECT current_setting('app.tenant')").Scan(&seen); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			statements, args := env.statements.log()
			if len(statements) != 4 || !strings.HasPrefix(strings.ToLower(statements[0]), "begin") ||
				statements[1] != setTenantStatement ||
				statements[2] != "SELECT current_setting('app.tenant')" || statements[3] != "commit" {
				t.Fatalf("the statement log of the transaction of %s is %q, want begin, %s, the caller's SELECT, commit",
					id, statements, setTenantStatement)
			}
			if len(args[1]) == 0 || args[1][len(args[1])-1] != id {
				t.Fatalf("the tenant setting of the transaction of %s has the arguments %v", id, args[1])
			}
			if seen != id {
				t.Fatalf("the caller's SELECT in the transaction of %s read the tenant %q", id, seen)
			}
		}
	})

	t.Run("ST-SUP-RP04-LC03-T02 The helper runs no session-scoped tenant setting", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		env.runtimeDB.SetMaxOpenConns(1)
		env.statements.reset()
		tx, err := Begin(ctx, env.runtimeDB, mustTenant(t, "tenant-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		var pidIn int
		if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pidIn); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		var pidAfter int
		var after sql.NullString
		if err := env.runtimeDB.QueryRowContext(ctx,
			"SELECT pg_backend_pid(), current_setting('app.tenant', true)").Scan(&pidAfter, &after); err != nil {
			t.Fatal(err)
		}
		if pidAfter != pidIn {
			t.Fatalf("the read after the commit ran on the connection %d, not on %d", pidAfter, pidIn)
		}
		if after.String != "" {
			t.Fatalf("after the commit the connection holds app.tenant = %q, want an empty value", after.String)
		}
		statements, _ := env.statements.log()
		for _, statement := range statements {
			if name, ok := sessionSetting(statement); ok {
				t.Errorf("the statement log holds the session setting %s: %q", name, statement)
			}
		}

		// A function that sets app.tenant with is_local false inside Each fails, and Each rolls its transaction back,
		// so the connection keeps no tenant.
		err = Each(ctx, env.runtimeDB, []Tenant{mustTenant(t, "tenant-a")}, func(ctx context.Context, tx Querier, _ Tenant) error {
			_, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant', 'tenant-b', false)")
			return err
		})
		if !errors.Is(err, ErrTenantChanged) {
			t.Fatalf("Each committed a transaction whose function set the tenant tenant-b with is_local false: %v", err)
		}
		if err := env.runtimeDB.QueryRowContext(ctx, "SELECT current_setting('app.tenant', true)").Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after.String != "" {
			t.Fatalf("after the refused commit the connection holds app.tenant = %q", after.String)
		}

		// The package source holds no session-scoped SET and no set_config with is_local false in a statement.
		falseConfig := regexp.MustCompile(`(?is)set_config\s*\([^)]*,\s*false\s*\)`)
		fset := token.NewFileSet()
		for _, file := range packageFiles(t, fset) {
			ast.Inspect(file, func(node ast.Node) bool {
				literal, ok := node.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatal(err)
				}
				if falseConfig.MatchString(text) {
					t.Errorf("%s holds set_config with is_local false", fset.Position(literal.Pos()))
				}
				for _, statement := range strings.Split(text, ";") {
					if len(strings.Fields(statement)) < 2 {
						continue // a word such as "set" is a token the guard compares, not a statement
					}
					if name, ok := sessionSetting(statement); ok {
						t.Errorf("%s holds a session-scoped SET of %s", fset.Position(literal.Pos()), name)
					}
				}
				return true
			})
		}
	})

	t.Run("ST-SUP-RP04-LC03-T03 A transaction whose tenant setting changed does not commit", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		tx, err := Begin(ctx, env.runtimeDB, mustTenant(t, "tenant-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant', 'tenant-b', true)"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO items (tenant_id, note) VALUES ('tenant-b', 'changed')"); err != nil {
			t.Fatal(err)
		}
		err = Commit(ctx, tx, mustTenant(t, "tenant-a"))
		if !errors.Is(err, ErrTenantChanged) || !errors.Is(err, ErrNotCommitted) {
			t.Fatalf("Commit after the tenant setting changed returned %v, want ErrTenantChanged, marked as not committed", err)
		}
		if strings.Contains(err.Error(), "tenant-a") || strings.Contains(err.Error(), "tenant-b") {
			t.Fatalf("the refusal names a tenant value: %v", err)
		}
		if err := tx.Commit(); !errors.Is(err, sql.ErrTxDone) {
			t.Fatalf("the transaction is not ended after the refusal: %v", err)
		}
		var rows int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM items").Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("items holds %d rows (%v) after the refused commit, want none", rows, err)
		}
	})
}

// sessionSetting reports whether statement starts with a session-scoped SET or RESET or calls set_config with
// is_local not true, and returns the name of the setting. The test scans the statement log and the package source
// with it; the guard itself parses no statement.
func sessionSetting(statement string) (string, bool) {
	words := strings.Fields(strings.ToLower(strings.TrimSpace(statement)))
	if len(words) == 0 {
		return "", false
	}
	switch words[0] {
	case "set":
		rest := words[1:]
		if len(rest) > 0 && rest[0] == "local" {
			return "", false
		}
		if len(rest) > 0 && rest[0] == "session" {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return "(unnamed)", true
		}
		name, _, _ := strings.Cut(rest[0], "=")
		return name, true
	case "reset":
		if len(words) > 1 {
			return strings.TrimSuffix(words[1], ";"), true
		}
		return "(unnamed)", true
	}
	compact := strings.Join(words, "")
	for {
		at := strings.Index(compact, "set_config(")
		if at < 0 {
			return "", false
		}
		compact = compact[at+len("set_config("):]
		end := strings.Index(compact, ")")
		if end < 0 {
			end = len(compact)
		}
		args := strings.Split(compact[:end], ",")
		if len(args) != 3 || args[2] != "true" {
			return strings.Trim(args[0], "'\""), true
		}
	}
}

func TestUnavailable(t *testing.T) {
	t.Run("ST-SUP-RP10-LC43-T01 Begin on a database that cannot serve now gives an error that Unavailable reports, and a refused statement is not unavailable", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		// A server that refuses the connection: a port on the loopback address that nothing listens on.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closed := listener.Addr().String()
		_ = listener.Close()
		refusedURL := *env.url(env.runtime, rolePassword)
		refusedURL.Host = closed
		refused, err := sql.Open("pgx", refusedURL.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = refused.Close() })
		if _, err := Begin(ctx, refused, mustTenant(t, "tenant-a"), nil); err == nil || !Unavailable(err) {
			t.Fatalf("Begin on a refused connection gave %v (unavailable %v), want an unavailable error", err, Unavailable(err))
		}
		// A server that ends the session of the transaction, as at a shutdown: SQLSTATE 57P01 or a lost connection.
		tx, err := Begin(ctx, env.runtimeDB, mustTenant(t, "tenant-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if _, err := env.admin.ExecContext(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, "SELECT 1")
		if err == nil || !Unavailable(err) {
			t.Fatalf("a statement on a terminated session gave %v (unavailable %v), want an unavailable error", err, Unavailable(err))
		}
		_ = tx.Rollback()
		// A statement that the server refuses for its values, a cancel and no error are not unavailable.
		tx, err = Begin(ctx, env.runtimeDB, mustTenant(t, "tenant-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO items (tenant_id, note) VALUES ('tenant-a', NULL)")
		_ = tx.Rollback()
		for name, err := range map[string]error{"a not-null violation": err, "a cancel": context.Canceled, "no error": nil,
			"another error": errors.New("tenant: other")} {
			if Unavailable(err) {
				t.Fatalf("%s (%v) is unavailable, want not", name, err)
			}
		}
		for code, want := range map[string]bool{"08006": true, "08001": true, "57P01": true, "57P03": true, "53300": true, "40001": false, "42501": false} {
			if got := Unavailable(fmt.Errorf("wrapped: %w", sqlStateError(code))); got != want {
				t.Fatalf("SQLSTATE %s is unavailable %v, want %v", code, got, want)
			}
		}
	})
}

// sqlStateError is an error with a SQLSTATE, as a driver gives one.
type sqlStateError string

func (e sqlStateError) Error() string    { return "sqlstate " + string(e) }
func (e sqlStateError) SQLState() string { return string(e) }
