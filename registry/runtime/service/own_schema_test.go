package service

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestOwnSchema holds the migration job to the schema of the runtime: each shared table and function of the runtime is
// in the schema stego, and public holds the tables of the entities alone.
func TestOwnSchema(t *testing.T) {
	t.Run("ST-SUP-RP14-LC03-T01 The job makes the schema stego with USAGE for the roles of the service, and public holds only the tables of the entities", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		settings := MigrationSettings{DatabaseURL: f.database, SpiceDB: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
		list := func(query string, args ...any) []string {
			t.Helper()
			rows, err := f.admin.Query(query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			return out
		}
		want := []string{f.runtime, f.worker, f.relay, f.purge, f.outboxRelay}
		for i := range want {
			want[i] += " USAGE"
		}
		slices.Sort(want)
		for _, pass := range []string{"a fresh database", "the same database again"} {
			if err := Migrate(context.Background(), settings, f.migration(nil)); err != nil {
				t.Fatalf("Migrate on %s: %v", pass, err)
			}
			if got := list(`SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') ORDER BY 1`); !slices.Equal(got, []string{"orders"}) {
				t.Errorf("after the job on %s public holds the relations %v, want the table of the entity alone", pass, got)
			}
			if got := list(`SELECT p.proname FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace`); len(got) != 0 {
				t.Errorf("after the job on %s public holds the functions %v, want none", pass, got)
			}
			if got := list(`SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'stego'`); !slices.Equal(got, []string{f.owner}) {
				t.Errorf("after the job on %s the schema stego belongs to %v, want the owner role", pass, got)
			}
			got := list(`SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END || ' ' || a.privilege_type || CASE WHEN a.is_grantable THEN ' GRANT' ELSE '' END
 FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'stego' AND a.grantee <> n.nspowner`)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("after the job on %s the schema stego grants %v, want %v", pass, got, want)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC03-T01 The text of the schema names each role once, and no relay role when the parts name none", func(t *testing.T) {
		m := Migration{RuntimeRole: "a_rt", WorkerRole: "a_worker", PurgeRole: "a_purge", OutboxRelayRole: "a_outbox", Parts: &Parts{RelayRole: "a_worker"}}
		if got := ownSchemaText(m); !strings.HasSuffix(got, `GRANT USAGE ON SCHEMA "stego" TO "a_rt", "a_worker", "a_purge", "a_outbox";`+"\n") || strings.Contains(got, "CREATE ON") {
			t.Errorf("the text is\n%s", got)
		}
		m.Parts = nil
		if got := ownSchemaRoles(m); !slices.Equal(got, []string{"a_rt", "a_worker", "a_purge", "a_outbox"}) {
			t.Errorf("the roles are %v", got)
		}
	})
}
