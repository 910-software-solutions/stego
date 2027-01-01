package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// branch is a row of public.orders as a tree: Below is the ID of its parent, or empty.
type branch struct{ ID, Status, Below string }

// branchDDL gives public.orders the parent, the mark and the index of a tree (ST-SUP-RC01-OC59).
const branchDDL = ordersDDL + `
ALTER TABLE public.orders ADD COLUMN IF NOT EXISTS parent_id text, ADD COLUMN IF NOT EXISTS tree_removed_at timestamptz;
CREATE INDEX IF NOT EXISTS orders_parent_id_tree ON public.orders (tenant_id, parent_id, id);`

func branchEntity(t *testing.T) *command.Entity[branch] {
	t.Helper()
	const columns = "id, status, coalesce(parent_id, ''), version, authz_token"
	row := "SELECT " + columns + " FROM public.orders WHERE tenant_id = $1 AND id = $2 AND tree_removed_at IS NULL"
	e, err := command.NewEntity(command.EntitySpec[branch]{
		Name: "Order", ResourceType: "order", ReadPermission: "view", ListPermission: "view",
		Select: row, SelectForUpdate: row + " FOR NO KEY UPDATE", SelectForDelete: row + " FOR UPDATE",
		Insert: "INSERT INTO public.orders (tenant_id, id, status, parent_id) VALUES ($1, $2, $3, nullif($4, '')) RETURNING " + columns,
		Update: "UPDATE public.orders SET status = $5, parent_id = nullif($6, ''), version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND $4::text = id RETURNING " + columns,
		Delete: "DELETE FROM public.orders WHERE tenant_id = $1 AND id = $2 AND version = $3",
		Scan: func(s command.Scanner) (branch, command.Meta, error) {
			var v branch
			var m command.Meta
			err := s.Scan(&v.ID, &v.Status, &v.Below, &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		Values:     func(v branch) []any { return []any{v.ID, v.Status, v.Below} },
		State:      func(v branch) map[string]any { return map[string]any{"id": v.ID, "status": v.Status} },
		KeyChanged: func(a, b branch) bool { return a.Below != b.Below },
		Clone:      func(v branch) branch { return v },
		ValidID:    func(id string) bool { return id != "" },
		Parent: []command.Reference[branch]{{Entity: "Order", ResourceType: "order", ID: func(v branch) string { return v.Below }, Permission: "view",
			Relation: "owner", Field: "parent_id"}},
		Relations: []string{"owner"},
		Tree: &command.Tree{Field: "parent_id", MaxDepth: 10, Removable: true,
			Above: `WITH RECURSIVE up AS (SELECT id, parent_id, tree_removed_at, 1 AS level FROM public.orders WHERE tenant_id = $1 AND id = $2 UNION ALL
 SELECT n.id, n.parent_id, n.tree_removed_at, up.level + 1 FROM up JOIN public.orders n ON n.tenant_id = $1 AND n.id = up.parent_id WHERE up.level < $3)
 SELECT id, parent_id, tree_removed_at IS NOT NULL FROM up ORDER BY level`,
			AboveAll: `WITH RECURSIVE up AS (SELECT id, parent_id, tree_removed_at FROM public.orders WHERE tenant_id = $1 AND id = ANY($2::text[]) UNION
 SELECT n.id, n.parent_id, n.tree_removed_at FROM up JOIN public.orders n ON n.tenant_id = $1 AND n.id = up.parent_id)
 SELECT id, parent_id, tree_removed_at IS NOT NULL FROM up`,
			Height: `WITH RECURSIVE down AS (SELECT id, 1 AS level FROM public.orders WHERE tenant_id = $1 AND parent_id = $2 UNION ALL
 SELECT n.id, down.level + 1 FROM down JOIN public.orders n ON n.tenant_id = $1 AND n.parent_id = down.id WHERE down.level < $3)
 SELECT coalesce(max(level), 0) FROM down`,
			HasBelow: `SELECT EXISTS (SELECT 1 FROM public.orders WHERE tenant_id = $1 AND parent_id = $2)`,
			Mark:     `UPDATE public.orders SET parent_id = NULL, tree_removed_at = now(), version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND tree_removed_at IS NULL`,
			Below: `SELECT n.id, EXISTS (SELECT 1 FROM public.orders c WHERE c.tenant_id = $1 AND c.parent_id = n.id) FROM public.orders n
 WHERE n.tenant_id = $1 AND n.parent_id = $2 ORDER BY n.id LIMIT $3`,
			SelectMarked: `SELECT version FROM public.orders WHERE tenant_id = $1 AND id = $2 AND tree_removed_at IS NOT NULL`}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// branches is the migration of the test service whose orders are a tree.
func (f *fixture) branches() Migration {
	m := f.migration(nil)
	m.Ledger = func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, branchDDL)
		return err
	}
	m.Parts.Workers.TreeTables = []string{"orders"}
	return m
}

func TestTree(t *testing.T) {
	t.Run("ST-SUP-RP11-LC28-T17 The job lets the worker role remove the viewers of a row only for a service with a tree, by the columns that name the row, and takes it back", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		settings := MigrationSettings{DatabaseURL: f.database, SpiceDB: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
		held := func() string {
			t.Helper()
			var got string
			if err := f.admin.QueryRow(`SELECT concat_ws(',', CASE WHEN has_schema_privilege($1, 'stego_viewers', 'USAGE') THEN 'USAGE' END,
 (SELECT string_agg(p || ' ' || t, ',' ORDER BY t, p) FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) p, unnest(ARRAY['entries', 'forgotten']) t WHERE has_table_privilege($1, 'stego_viewers.' || t, p)),
 (SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 'stego_viewers.entries'::regclass AND attnum > 0 AND has_column_privilege($1, attrelid, attnum, 'SELECT')))`, f.worker).Scan(&got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		tree, flat := f.branches(), f.migration(nil)
		tree.Parts.ViewersKept, flat.Parts.ViewersKept = 30*24*time.Hour, 30*24*time.Hour
		const removes = "USAGE,DELETE entries,tenant_id,resource_type,resource_id"
		for _, step := range []struct {
			name string
			job  Migration
			want string
		}{{"a service with no tree", flat, ""}, {"a service with a tree", tree, removes}, {"the same service again", tree, removes}, {"a service with no tree any more", flat, ""}} {
			// The job ends with its check of the schema manifest, which holds the grants exactly.
			if err := Migrate(context.Background(), settings, step.job); err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
			if got := held(); got != step.want {
				t.Errorf("%s: the worker role holds %q on the viewers, want %q", step.name, got, step.want)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC03-T37 The job lets the worker role end the shares of deleted rows only for a service with a tree whose rows can be shared, by functions alone, and takes it back", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		settings := MigrationSettings{DatabaseURL: f.database, SpiceDB: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
		// held gives the functions of the shares and of the stored answers that the worker role may call, and then its rights on
		// their tables.
		held := func() string {
			t.Helper()
			var got string
			if err := f.admin.QueryRow(`SELECT concat_ws(';',
 (SELECT string_agg(p.proname, ',' ORDER BY p.proname) FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND has_function_privilege($1, p.oid, 'EXECUTE')
  AND (p.proname LIKE '%share%' OR p.proname LIKE 'idempotency%' OR p.proname IN ('stego_lock_members', 'stego_guest_tenants_of', 'stego_invite_to_row', 'stego_withdraw_to_row', 'stego_invitations_to_rows', 'stego_invitation_to_row_of', 'stego_accept_to_row'))),
 (SELECT string_agg(p || ' ' || t, ',' ORDER BY t, p) FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) p,
  unnest(ARRAY['stego_shares', 'stego_share_invitations', 'idempotency_keys', 'idempotency_rows']) t WHERE has_table_privilege($1, 'public.' || t, p)))`, f.worker).Scan(&got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		shared, unshared := f.branches(), f.branches()
		shared.Parts.Guests, unshared.Parts.Guests = &Guests{}, &Guests{}
		shared.Parts.Workers.TreeShares = true
		const ends = "idempotency_guest_close,idempotency_guest_keys,stego_end_shares_of"
		for _, step := range []struct {
			name string
			job  Migration
			want string
		}{{"a tree whose rows nobody shares", unshared, ""}, {"a tree whose rows can be shared", shared, ends}, {"the same service again", shared, ends}, {"a tree whose rows nobody shares any more", unshared, ""}} {
			// The job ends with its check of the schema manifest, which holds the grants on the tables exactly.
			if err := Migrate(context.Background(), settings, step.job); err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
			if got := held(); got != step.want {
				t.Errorf("%s: the worker role holds %q, want %q", step.name, got, step.want)
			}
			tx, err := f.admin.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("SET LOCAL ROLE " + quote(f.worker)); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("SELECT response_body FROM public.idempotency_keys"); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("%s: a read of the stored answers as the worker role gave %v, want no privilege", step.name, err)
			}
			_ = tx.Rollback()
		}
	})

	t.Run("ST-SUP-RP14-LC03-T35 The job gives the worker role SELECT and DELETE on the table of a tree and nothing more, and takes them back when the table is no tree", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		settings := MigrationSettings{DatabaseURL: f.database, SpiceDB: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
		held := func(table string) string {
			t.Helper()
			var got []string
			for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
				var has bool
				if err := f.admin.QueryRow(`SELECT has_table_privilege($1, $2, $3)`, f.worker, table, privilege).Scan(&has); err != nil {
					t.Fatal(err)
				}
				if has {
					got = append(got, privilege)
				}
			}
			return strings.Join(got, ",")
		}
		attempts, consuming := f.branches(), f.branches()
		attempts.Parts.Workers.TreeAttempts = true
		consuming.Parts.Workers.Consumers = func(*command.Runtime, *outbox.Worker, func(string) command.WorkerObserver) error { return nil }
		consuming.Parts.Workers.ConsumerTables = []string{"orders"}
		personal, withFiles, noTree := f.branches(), f.branches(), f.branches()
		personal.Parts.Workers.TreeValues = true
		withFiles.Parts.Workers.TreeValues, withFiles.Parts.Files = true, &FileParts{Entities: []files.Entity{{ID: "ST-ORDER", Table: "orders"}}}
		noTree.Parts.Workers.TreeTables, noTree.Parts.Files = nil, withFiles.Parts.Files
		none := map[string]string{"public.orders": "", "public.audit_event": "", "public.audit_chain_heads": "", "public.idempotency_keys": "", "public.idempotency_rows": "",
			"public.attempt_counts": "", "public.authz_floor": "", "public.stego_tenants": ""}
		with := func(changed map[string]string) map[string]string {
			out := map[string]string{}
			for table, privileges := range none {
				out[table] = privileges
			}
			for table, privileges := range changed {
				out[table] = privileges
			}
			return out
		}
		record := map[string]string{"public.orders": "SELECT,DELETE", "public.audit_event": "INSERT", "public.audit_chain_heads": "SELECT,INSERT,UPDATE"}
		counts := with(record)
		counts["public.attempt_counts"] = "SELECT,DELETE"
		// A row with a personal value or a file closes the stored answers that can hold it, and its file goes with it.
		answers := with(record)
		answers["public.idempotency_keys"], answers["public.idempotency_rows"] = "SELECT,INSERT,UPDATE", "SELECT,DELETE"
		stored := with(answers)
		stored["stego_files.files"] = "SELECT,INSERT,UPDATE,DELETE"
		taken := with(nil)
		taken["stego_files.files"] = ""
		for _, step := range []struct {
			name string
			job  Migration
			want map[string]string
		}{
			{"a tree with counts of wrong checks", attempts, counts},
			{"a tree with none", f.branches(), with(record)},
			{"a tree that a consuming worker writes too", consuming, with(map[string]string{"public.orders": "SELECT,INSERT,UPDATE,DELETE", "public.audit_event": "INSERT",
				"public.audit_chain_heads": "SELECT,INSERT,UPDATE", "public.idempotency_keys": "SELECT,INSERT,UPDATE", "public.idempotency_rows": "SELECT,DELETE", "public.authz_floor": "SELECT"})},
			{"a tree with a personal value", personal, answers},
			{"a tree with a file", withFiles, stored},
			{"a table with a file that is no tree any more", noTree, taken},
			{"a table that is no tree any more", f.migration(nil), none},
		} {
			// The job ends with its check of the schema manifest, which holds the grants exactly.
			if err := Migrate(context.Background(), settings, step.job); err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
			for table, want := range step.want {
				if got := held(table); got != want {
					t.Errorf("%s: the worker role holds %q on %s, want %q", step.name, got, table, want)
				}
			}
		}
		// The worker role never gets a table that the runtime role does not.
		foreign := f.branches()
		foreign.Parts.Workers.TreeTables = []string{"foreign_orders"}
		if err := Migrate(context.Background(), settings, foreign); Stage(err) != "migrate."+StepSettings {
			t.Errorf("the job with the tree foreign_orders gave %v at the stage %q, want %s", err, Stage(err), StepSettings)
		}
	})

	t.Run("ST-SUP-RP14-LC04-T05 The worker mode of a service with a tree and no declared worker deletes the rows below a deleted row as the worker role", func(t *testing.T) {
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.branches()); err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			"ALTER ROLE " + f.worker + " LOGIN PASSWORD '" + rolePassword + "'",
			"ALTER ROLE " + f.relay + " LOGIN PASSWORD '" + rolePassword + "'",
			"GRANT SELECT (tenant_id, id), UPDATE (authz_token) ON public.orders TO " + f.worker,
			"INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1')",
			"INSERT INTO public.orders (tenant_id, id, status, parent_id) VALUES ('t1', 'keep', 'open', NULL), ('t1', 'root', 'open', NULL), ('t1', 'a', 'open', 'root')",
			"INSERT INTO public.orders (tenant_id, id, status, parent_id) SELECT 't1', 'b' || i, 'open', 'a' FROM generate_series(1, 250) i",
		} {
			if _, err := f.admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		relate(t, f, endpoint, key, "order", "root", "owner", "user:u-7")
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		rows := branchEntity(t)
		p := parts([]command.Declared{rows}, nil)
		p.Workers = workerParts(&recordingSink{}, &deliveries{})
		p.Workers.Trees = map[string]command.TreeEntity{"Order": rows}
		// A service whose parts name no table for its tree does not start: its worker could delete nothing.
		if svc, err := New(ctx, settings, p); err == nil || !strings.Contains(err.Error(), "WorkerParts.TreeTables") {
			if svc != nil {
				_ = svc.Close()
			}
			t.Fatalf("New with a tree and no table of it gave %v", err)
		}
		p.Workers.TreeTables = []string{"orders"}
		svc, err := New(ctx, settings, p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		if svc.WorkerCommands() != nil {
			t.Fatal("the service has a declared worker")
		}
		remove, err := command.NewCommand(command.CommandSpec[struct{}]{Name: "delete-order", Writes: []command.Declared{rows},
			Probe: func(*probe.Probe) struct{} { return struct{}{} }, Permission: "view", Resource: &command.Resource{Type: "order",
				Token:   "SELECT authz_token FROM public.orders WHERE tenant_id = $1 AND id = $2 FOR SHARE",
				ValidID: func(id string) bool { return id != "" }}})
		if err != nil {
			t.Fatal(err)
		}
		fingerprint, err := idempotency.Fingerprint("DELETE", "/orders/root", []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := command.Run(ctx, svc.Commands(), remove, command.Request{Tenant: mustTenant(t, "t1"), Principal: mustPrincipal(t, "user:u-7"),
			Key: "k-remove", Fingerprint: fingerprint, Body: []byte(`{}`), Resource: "root"},
			func([]byte) (struct{}, error) { return struct{}{}, nil },
			func(ctx context.Context, _ struct{}, h *command.Handle[struct{}]) (idempotency.Response, error) {
				repo, err := command.Repo(h, rows)
				if err != nil {
					return idempotency.Response{}, err
				}
				root, err := repo.GetForDelete(ctx, "root")
				if err != nil {
					return idempotency.Response{}, err
				}
				return idempotency.Response{Status: 204, Body: []byte(`{}`)}, repo.Delete(ctx, root)
			}); err != nil {
			t.Fatalf("the delete gave %v", err)
		}
		fast := outbox.DefaultWorkerConfig()
		fast.PollInterval = 20 * time.Millisecond
		workers, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Worker}, WorkerConfig: &fast,
			Workers: WorkerSettings{WorkerDatabaseURL: f.loginURL(f.worker), RelayDatabaseURL: f.loginURL(f.relay)}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = workers.Shutdown(ctx) })
		state := func() string {
			var left, waiting, audited int
			var ids sql.NullString
			if err := f.admin.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM public.orders), (SELECT string_agg(id, ',') FROM public.orders WHERE id NOT LIKE 'b%'),
				(SELECT count(*) FROM stego_outbox.messages WHERE destination = $1 AND state <> 'done'),
				(SELECT count(*) FROM public.audit_event WHERE action LIKE '%delete-order%' AND actor_id LIKE '%u-7%')`, command.TreeRemovalDestination).Scan(&left, &ids, &waiting, &audited); err != nil {
				return err.Error()
			}
			return fmt.Sprintf("%d rows (%s), %d messages, %d audit rows", left, ids.String, waiting, audited)
		}
		eventually(t, "the worker deleted the rows below the root", func() bool { return strings.HasPrefix(state(), "1 rows (keep), 0 messages") })
		if got := state(); got != "1 rows (keep), 0 messages, 252 audit rows" {
			t.Errorf("after the removal: %s, want each of the 252 rows audited as deleted by user:u-7", got)
		}
		// The resolver of the parked messages knows the destination: a message that is not there is not found, and not of
		// a destination that the release does not declare.
		relate(t, f, endpoint, key, "outbox_destination", command.TreeRemovalDestination, "operator", "user:u-7")
		tx, err := tenant.Begin(ctx, svc.pool, mustTenant(t, "t1"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := svc.parked.resolver.Resolve(ctx, tx, outbox.ResolveRequest{ID: uuid.New(), Destination: command.TreeRemovalDestination,
			Principal: mustPrincipal(t, "user:u-7"), Resolution: outbox.NotActed}); !errors.Is(err, outbox.ErrNotFound) {
			t.Errorf("the resolve of a removal that is not there gave %v, want ErrNotFound", err)
		}
	})
}
