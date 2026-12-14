package lease

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestBackfillTenants(t *testing.T) {
	t.Run("ST-SUP-RP09-LC09-T08 A copy of an owned table runs each batch in a transaction of one tenant, with the tenant set first, and passes over every tenant of the list", func(t *testing.T) {
		d := openDatabase(t)
		ctx := context.Background()
		// A role that is not a superuser, so the forced row-level security of the table binds it as it binds the owner
		// role of the migration job; it owns the table, so it may validate its CHECK.
		var suffix [6]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			t.Fatal(err)
		}
		role := "lease_tenants_" + hex.EncodeToString(suffix[:])
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'p' NOSUPERUSER NOBYPASSRLS")
		t.Cleanup(func() {
			_, _ = d.other.ExecContext(context.Background(), "DROP OWNED BY "+role)
			_, _ = d.other.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+role)
		})
		for _, ddl := range []string{
			"CREATE TABLE public.stego_tenants (tenant_id text PRIMARY KEY)",
			"INSERT INTO public.stego_tenants VALUES ('t1'), ('t2'), ('t3')",
			"CREATE TABLE public.docs (tenant_id text NOT NULL, id uuid PRIMARY KEY, old text, new text)",
			"INSERT INTO public.docs SELECT 't1', gen_random_uuid(), 'a' || n FROM generate_series(1, 5) AS n",
			"INSERT INTO public.docs SELECT 't2', gen_random_uuid(), 'b' || n FROM generate_series(1, 3) AS n",
			"ALTER TABLE public.docs ADD CONSTRAINT docs_complete CHECK (old IS NULL OR new IS NOT NULL) NOT VALID",
			"ALTER TABLE public.docs OWNER TO " + role,
			"ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY",
			"ALTER TABLE public.docs FORCE ROW LEVEL SECURITY",
			"CREATE POLICY tenant_wall ON public.docs USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
			"GRANT SELECT ON public.stego_tenants TO " + role,
			"GRANT SELECT, UPDATE ON public.leases TO " + role,
			"GRANT USAGE ON SCHEMA stego_schema TO " + role,
			"GRANT SELECT, UPDATE ON stego_schema.backfills TO " + role,
			"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA stego_schema TO " + role,
		} {
			d.exec(t, ddl)
		}
		d.exec(t, "INSERT INTO stego_schema.backfills (change_id) VALUES ($1)", backfillChange)
		config, err := pgx.ParseConfig(d.dsn)
		if err != nil {
			t.Fatal(err)
		}
		config.User, config.Password = role, "p"
		rec := &recorder{}
		config.Tracer = rec
		db := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = db.Close() })
		db.SetMaxOpenConns(1)

		c := Copy{Change: backfillChange, Table: "docs", TenantColumn: "tenant_id", From: "old", To: "new", Tenants: "public.stego_tenants", Check: "docs_complete"}
		step, err := c.Step()
		if err != nil {
			t.Fatal(err)
		}
		key, parts := c.Settings()
		b, err := NewBackfill(backfillChange, step, BackfillSettings{Key: key, KeyParts: parts, BatchSize: 2, Validate: c.Validate(), Check: c.Check, Tenants: c.Tenants})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewBackfill(backfillChange, step, BackfillSettings{Key: KeyUUID, Tenants: c.Tenants}); err == nil {
			t.Fatal("a backfill of a tenant list with a uuid key was accepted, want a refusal")
		}
		if err := b.Run(ctx, db, heldLease(t, d, "a", Settings{})); err != nil {
			t.Fatalf("Run: %v", err)
		}
		var left, copied int
		if err := d.other.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE new IS NULL), count(*) FILTER (WHERE new = old) FROM public.docs").Scan(&left, &copied); err != nil {
			t.Fatal(err)
		}
		if left != 0 || copied != 8 {
			t.Fatalf("%d rows are left and %d copied, want 0 and 8", left, copied)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 8 {
			t.Fatalf("the checkpoint row is %+v, want complete with 8 rows moved", got)
		}
		// Each transaction that sets the tenant sets it once, as its first statement, and each batch statement of the
		// copy in it reads the rows of that tenant alone; no transaction sets app.tenant after its first statement.
		var txs [][]statement
		for _, s := range rec.all() {
			if strings.EqualFold(strings.TrimSpace(s.sql), "begin") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.sql)), "begin ") {
				txs = append(txs, nil)
				continue
			}
			if len(txs) > 0 {
				txs[len(txs)-1] = append(txs[len(txs)-1], s)
			}
		}
		batches := map[string]int{}
		for _, tx := range txs {
			tenant := ""
			for i, s := range tx {
				if strings.Contains(s.sql, "set_config('app.tenant'") {
					if i != 0 || tenant != "" {
						t.Errorf("a transaction sets app.tenant as its statement %d: %q", i+1, s.sql)
					}
					tenant = s.args[len(s.args)-1].(string)
				}
				if strings.HasPrefix(s.sql, "WITH batch AS") {
					if tenant == "" || len(s.args) != 3 || s.args[2] != tenant {
						t.Errorf("a batch statement with the arguments %v runs in a transaction of the tenant %q", s.args, tenant)
					}
					batches[tenant]++
				}
			}
		}
		// Five rows of t1 in batches of two, three of t2 and none of t3: each tenant's last batch reads no row.
		if batches["t1"] != 3+1 || batches["t2"] != 2+1 || batches["t3"] != 1 || len(batches) != 3 {
			t.Errorf("the batches by tenant are %v, want t1 4, t2 3 and t3 1", batches)
		}
	})
}
