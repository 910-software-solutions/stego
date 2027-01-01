package query

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/generator/capability"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestColumnTypes(t *testing.T) {
	t.Run("ST-SUP-RC33-OC14-T01 The entity of a query declares the type of each column, with a pii field and without one", func(t *testing.T) {
		source := strings.Join(strings.Fields(string(generated(t, shopContext(t))["queries/queries.go"])), " ")
		want := `Types: map[string]query.ColumnType{"id": query.ColumnText, "order_id": query.ColumnText, ` +
			`"card_last4": query.ColumnText, "amount": query.ColumnInt, "created_time": query.ColumnTime, ` +
			`"updated_time": query.ColumnTime, "version": query.ColumnInt},`
		// An entity with no pii field declares them too: the runtime takes a prefix condition only on a column of the
		// type text (security review sec-73, L1).
		order := `Types: map[string]query.ColumnType{"id": query.ColumnText, "status": query.ColumnText, "total": query.ColumnInt, "created_time": query.ColumnTime, "updated_time": query.ColumnTime, "version": query.ColumnInt},`
		if n := strings.Count(source, "Types: map[string]query.ColumnType{"); n != strings.Count(source, "query.NewEntity(query.Spec{") || !strings.Contains(source, want) || !strings.Contains(source, order) {
			t.Fatalf("queries.go has %d Types declarations, want one for each entity, %s for Charge and %s for Order:\n%s", n, want, order, source)
		}
		// No entity names a prefix index with no index change; with the index change of Order.status, a public string
		// field in the search, the Spec of Order names its column in Prefixed, so the runtime takes a prefix condition
		// on it (ST-SUP-RC01-OC55; decision on the security review sec-73, M2).
		if strings.Contains(source, "Prefixed:") {
			t.Errorf("queries.go names a prefix index with no index change:\n%s", source)
		}
		indexed := shopContext(t)
		indexed.SchemaChanges = append(indexed.SchemaChanges, types.SchemaChange{ID: "order-status-index", Kind: "index", Entity: "Order", Field: "status"})
		withIndex := strings.Join(strings.Fields(string(generated(t, indexed)["queries/queries.go"])), " ")
		if n := strings.Count(withIndex, `Prefixed: []string{"status"},`); n == 0 || strings.Count(withIndex, "Prefixed:") != n {
			t.Errorf("with the index change of Order.status, queries.go names the prefix indexes %d times, want Prefixed: []string{\"status\"} for Order only:\n%s", n, withIndex)
		}
		for read, want := range map[string]string{
			capability.ReadText: "ColumnText", capability.ReadInt: "ColumnInt", capability.ReadInt32: "ColumnInt",
			capability.ReadBool: "ColumnBool", capability.ReadTime: "ColumnTime", capability.ReadFloat: "ColumnFloat",
			capability.ReadBytes: "ColumnBytes", capability.ReadJSON: "ColumnJSON",
		} {
			if got := columnType(capability.Field{Read: read}); got != want {
				t.Errorf("the read %s has the column type %s, want %s", read, got, want)
			}
		}
		// A read with no column type gives a type that the query runtime refuses at NewEntity (fail closed).
		if got := columnType(capability.Field{Read: "decimal"}); got != `ColumnType("decimal")` {
			t.Errorf("the read decimal has the column type %s, want ColumnType(\"decimal\")", got)
		}
	})
}
