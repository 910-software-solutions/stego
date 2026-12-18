package postgresadapter_test

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// orderEntities gives the purchase order fixture of decision ST-SUP-Q242 (a): a listed PurchaseOrder with the ref
// vendor_id, which searchable gives, the ref buyer_id with no searchable setting and the ref site_id with
// searchable: false.
func orderEntities(searchable *bool) []types.Entity {
	no := false
	return []types.Entity{
		{Name: "Vendor", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}},
		{Name: "PurchaseOrder", Fields: []types.Field{
			{Name: "vendor_id", Type: types.FieldTypeRef, To: "Vendor", Searchable: searchable},
			{Name: "buyer_id", Type: types.FieldTypeRef, To: "Vendor", Optional: true},
			{Name: "site_id", Type: types.FieldTypeRef, To: "Vendor", Optional: true, Searchable: &no},
			{Name: "number", Type: types.FieldTypeString},
		}},
	}
}

func TestSearchedRef(t *testing.T) {
	t.Run("ST-SUP-RC01-OC54-T01 A ref with searchable true has a search index, and a ref without it has none", func(t *testing.T) {
		yes := true
		collections := []types.Collection{
			{Name: "vendors", Entity: "Vendor", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}},
			{Name: "purchase-orders", Entity: "PurchaseOrder", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}},
		}
		searched := migrationsText(t, runtimeService("internal/storage", "internal/tenancy", orderEntities(&yes), collections))
		index := `CREATE INDEX "purchase_orders_vendor_id_search" ON public."purchase_orders" ("tenant_id" COLLATE pg_catalog."C", "vendor_id");`
		if !strings.Contains(searched, index) {
			t.Errorf("the migrations of a ref with searchable: true have no search index of it:\n%s", searched)
		}
		for _, column := range []string{"buyer_id", "site_id"} {
			if strings.Contains(searched, "purchase_orders_"+column+"_search") {
				t.Errorf("the ref %s with no searchable: true has a search index:\n%s", column, searched)
			}
		}
		// The string field keeps its index, as before.
		if !strings.Contains(searched, "purchase_orders_number_search") {
			t.Errorf("the string field number lost its search index:\n%s", searched)
		}
		// With no searchable setting the ref has no index, as before decision ST-SUP-Q242.
		plain := migrationsText(t, runtimeService("internal/storage", "internal/tenancy", orderEntities(nil), collections))
		if strings.Contains(plain, "purchase_orders_vendor_id_search") {
			t.Errorf("a ref with no searchable setting has a search index:\n%s", plain)
		}
		// An entity that no collection lists has no search index, also of a searched ref.
		unlisted := migrationsText(t, runtimeService("internal/storage", "internal/tenancy", orderEntities(&yes), collections[:1]))
		if strings.Contains(unlisted, "purchase_orders_vendor_id_search") {
			t.Errorf("an entity that no collection lists has a search index of its searched ref:\n%s", unlisted)
		}
		// The check against the base reads the same rule (ST-GEN-INV33).
		if !postgresadapter.Searchable(types.Field{Name: "vendor_id", Type: types.FieldTypeRef, To: "Vendor", Searchable: &yes}) ||
			postgresadapter.Searchable(types.Field{Name: "vendor_id", Type: types.FieldTypeRef, To: "Vendor"}) {
			t.Error("Searchable does not give true for a ref with searchable: true and false for one with no setting")
		}
	})
}
