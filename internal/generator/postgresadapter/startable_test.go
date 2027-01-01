package postgresadapter

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestStartable holds the tables to ST-DECL-INV135: a table or a unique key that PostgreSQL would refuse is refused
// with its entity, and the one at the bound is accepted. A table with the name of a table of the runtime library is
// accepted, since that one is in the schema stego.
func TestStartable(t *testing.T) {
	table := func(name string, columns, unique int, lead ...string) tableModel {
		m := tableModel{name: name, entity: "Thing", lead: lead}
		for i := range columns {
			m.columns = append(m.columns, columnModel{name: fmt.Sprintf("f%d", i), typ: "boolean"})
		}
		var key []string
		for i := range unique {
			key = append(key, fmt.Sprintf("f%d", i))
		}
		m.unique = [][]string{key}
		return m
	}
	for _, c := range []struct {
		name    string
		table   tableModel
		refused string
	}{
		{"the most columns", table("things", 1600, 1), ""},
		{"too many columns", table("things", 1601, 1), "1601 columns"},
		{"the longest key", table("things", 40, 31, "tenant_id"), ""},
		{"a key that is too long", table("things", 40, 32, "tenant_id"), "33 columns"},
		{"the longest key with no tenant", table("things", 40, 32), ""},
		{"the leases of the runtime", table(TableName("Lease"), 3, 1), ""},
		{"a table of stego", table(TableName("StegoTenant"), 3, 1), ""},
		{"the heads of the audit chain", table(TableName("AuditChainHead"), 3, 1), ""},
		{"a message of the application", table(TableName("Message"), 3, 1), ""},
		{"an audit log of the application", table(TableName("AuditLog"), 3, 1), ""},
	} {
		t.Run("ST-SUP-RC01-OC12-T12 "+c.name, func(t *testing.T) {
			err := checkStartable([]tableModel{c.table})
			if c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
				t.Errorf("got %v, want a refusal with %q, or none for an empty text", err, c.refused)
			}
		})
	}
	t.Run("ST-SUP-RC01-OC12-T12 an entity with the name of a table of the runtime has its table in public", func(t *testing.T) {
		ctx := gen.Context{OutputNamespace: "internal/storage", PeerNamespaces: map[string]string{"command": "commands", "query": "queries"},
			ComponentConfig: map[string]any{"schema_generation": "basic-v1"}}
		tables := map[string]string{"Lease": "leases", "StegoTenant": "stego_tenants", "AuditEvent": "audit_events", "AuditChainHead": "audit_chain_heads",
			"IdempotencyKey": "idempotency_keys", "AttemptCount": "attempt_counts", "Account": "accounts"}
		for entity := range tables {
			ctx.Entities = append(ctx.Entities, types.Entity{Name: entity, Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}})
		}
		files, wiring, err := (&Generator{}).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var source strings.Builder
		for _, file := range files {
			source.Write(file.Content)
		}
		for entity, name := range tables {
			if TableName(entity) != name || !strings.Contains(source.String(), "CREATE TABLE public.\""+name+"\" (") ||
				!strings.Contains(source.String(), fmt.Sprintf("{Schema: \"public\", Name: %q,", name)) {
				t.Errorf("the generated code does not make the table public.%s of the entity %s and name it in the schema manifest", name, entity)
			}
			// The move of an older database knows the table of an entity by these columns (ST-SUP-RP14-LC29).
			_, text, _ := strings.Cut(source.String(), "CREATE TABLE public.\""+name+"\" (")
			text, _, _ = strings.Cut(text, ");")
			for _, column := range []string{"id", "created_time", "updated_time"} {
				if !strings.Contains(text, "\""+column+"\" ") {
					t.Errorf("the table of the entity %s has no column %s:\n%s", entity, column, text)
				}
			}
			if !slices.ContainsFunc(wiring.DatabaseAccess, func(o gen.DatabaseObject) bool { return o.Schema == "public" && o.Name == name }) {
				t.Errorf("the runtime role gets no grant on public.%s", name)
			}
		}
	})
	t.Run("ST-SUP-RC01-OC12-T13 A bound has each digit that PostgreSQL gives back", func(t *testing.T) {
		for _, c := range []struct {
			bound float64
			want  string
		}{{1e200, "('1" + strings.Repeat("0", 200) + "'::numeric)::double precision"}, {5e-324, "(0." + strings.Repeat("0", 323) + "5)::double precision"},
			{math.MaxFloat64, "('17976931348623157" + strings.Repeat("0", 292) + "'::numeric)::double precision"}} {
			bound := c.bound
			checks := columnChecks(types.Field{Name: "n", Type: types.FieldTypeDouble, Max: &bound}, "double precision")
			if len(checks) == 0 || !strings.Contains(checks[0].deparsed, c.want) {
				t.Errorf("the bound %g is written as %v, want %s", bound, checks, c.want)
			}
		}
	})
}
