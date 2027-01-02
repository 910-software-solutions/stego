package declaration

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
	"gopkg.in/yaml.v3"
)

func TestValidateAPIBreaks(t *testing.T) {
	good := types.APIBreak{Field: "Customer.fax", Reason: "it shows a private number"}
	for _, c := range []struct {
		name   string
		breaks []types.APIBreak
		says   string
	}{
		{"a field, a field of a message, an operation and a parameter", []types.APIBreak{good, {Parameter: "Stego-Tenant", Reason: "r"}, {Field: "shop.v1.Line.name", Reason: "r"}, {Operation: "DELETE /api/shop/v1/orders/{id}", Reason: "r"}}, ""},
		{"neither a field nor an operation", []types.APIBreak{{Reason: "r"}}, "names one field, one operation or one parameter"},
		{"a field and an operation", []types.APIBreak{{Field: "Customer.fax", Operation: "GET /x", Reason: "r"}}, "names one field, one operation or one parameter"},
		{"a field and a parameter", []types.APIBreak{{Field: "Customer.fax", Parameter: "Stego-Tenant", Reason: "r"}}, "names one field, one operation or one parameter"},
		{"an operation and a parameter", []types.APIBreak{{Operation: "GET /x", Parameter: "Stego-Tenant", Reason: "r"}}, "names one field, one operation or one parameter"},
		{"the same parameter twice", []types.APIBreak{{Parameter: "Stego-Tenant", Reason: "r"}, {Parameter: "Stego-Tenant", Reason: "s"}}, "name the same"},
		{"a field with no entity", []types.APIBreak{{Field: "fax", Reason: "r"}}, "<Entity>.<field>"},
		{"no reason", []types.APIBreak{{Field: "Customer.fax", Reason: " "}}, "gives the reason"},
		{"the same field twice", []types.APIBreak{good, {Field: "Customer.fax", Reason: "another"}}, "name the same"},
	} {
		t.Run("ST-GEN-INV46-T "+c.name, func(t *testing.T) {
			faults := validateAPIBreaks(&types.ServiceDeclaration{APIBreaks: c.breaks})
			if c.says == "" {
				if len(faults) != 0 {
					t.Fatalf("got %+v, want no fault", faults)
				}
				return
			}
			if len(faults) != 1 || faults[0].Rule != "api-break" || !strings.Contains(faults[0].Message, c.says) {
				t.Fatalf("got %+v, want one api-break fault that says %q", faults, c.says)
			}
		})
	}
}

func TestValidateAPIVersions(t *testing.T) {
	const service = `kind: service
name: shop
archetype: rest-crud
language: go
base_path: /api/shop/v3
earlier_versions:
  - {version: 1, deprecated: 2027-01-10, until: 2027-06-30}
  - {version: 2, deprecated: 2027-06-01, until: 2027-12-31}
entities:
  - name: Customer
    fields:
      - {name: name, type: string}
      - {name: fax, type: string, optional: true, last_version: 1}
      - {name: rank, type: int32, default: 0, last_version: 2}
  - name: Order
    fields:
      - {name: customer_id, type: ref, to: Customer}
      - {name: code, type: string}
collections:
  customers:
    entity: Customer
    operations: [create, read, list, patch]
    patchable: [name]
    old_operations: [{name: delete, last_version: 1}]
    old_patchable: [{name: rank, last_version: 1}]
  orders:
    entity: Order
    scope: {customer_id: Customer}
    operations: [list]
  codes:
    entity: Order
    operations: [upsert]
    upsert_key: [code]
    last_version: 2
commands:
  - {name: close, writes: [Order], fill: close, route: "POST /orders/{id}/close", last_version: 1}
  - {name: close-again, writes: [Order], fill: close-again, route: "POST /orders/{id}/close"}
queries:
  - {name: totals, reads: [Order], fill: totals, route: GET /totals, last_version: 2}
`
	parse := func(t *testing.T, text string) *types.ServiceDeclaration {
		t.Helper()
		var parsed types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(text), &parsed); err != nil {
			t.Fatal(err)
		}
		return &parsed
	}
	for _, c := range []struct{ name, old, new, says string }{
		{"a service with three versions", "", "", ""},
		{"a base path with no version", "base_path: /api/shop/v3", "base_path: /api/shop", "a base_path that ends in /v and the number"},
		{"an earlier version that is the current one", "{version: 2, dep", "{version: 3, dep", "a number from 1 to 2"},
		{"a version twice", "{version: 2, dep", "{version: 1, dep", "two entries of earlier_versions have the version 1"},
		{"no day", "deprecated: 2027-01-10, ", "", "deprecated is the day"},
		{"no last day", "until: 2027-06-30", "until: soon", "until is the last day"},
		{"a last day before the first", "until: 2027-06-30", "until: 2027-01-09", "is before the day from which it is deprecated"},
		{"a version that is not served", "  - {version: 1, deprecated: 2027-01-10, until: 2027-06-30}\n", "", "last_version of the field Customer.fax names the version 1, and the earlier versions of the service are 2"},
		{"a required field with no default", "default: 0, last_version: 2", "last_version: 2", "make it optional, or give it a default"},
		{"a unique required field", "default: 0, last_version: 2", "default: 0, unique: true, last_version: 2", "make it optional first"},
		{"a field of the scope", "{name: customer_id, type: ref, to: Customer}", "{name: customer_id, type: ref, to: Customer, optional: true, last_version: 1}", "the collection orders takes the field Order.customer_id"},
		{"an upsert key that goes before its collection", "{name: code, type: string}", "{name: code, type: string, optional: true, last_version: 1}", "the collection codes takes the field Order.code"},
		{"an upsert key that goes with its collection", "{name: code, type: string}", "{name: code, type: string, optional: true, last_version: 2}", ""},
		{"a parent that goes before its child", "    old_operations: [{name: delete, last_version: 1}]\n", "    last_version: 2\n", "the path of the collection orders holds that of customers"},
		{"the version that each document states", "base_path: /api/shop/v3\nearlier_versions:\n  - {version: 1, dep", "base_path: /api/shop/v3\napi_version: 3.0.12\nearlier_versions:\n  - {version: 1, api_version: 1.4.7, dep", ""},
		{"an API version of another address", "base_path: /api/shop/v3", "base_path: /api/shop/v3\napi_version: 2.1.0", "such as 3.2.0"},
		{"an API version with two numbers", "base_path: /api/shop/v3", "base_path: /api/shop/v3\napi_version: '3.1'", "the version of the API is three numbers"},
		{"an API version with a zero in front", "base_path: /api/shop/v3", "base_path: /api/shop/v3\napi_version: 3.01.0", "the version of the API is three numbers"},
		{"an API version with a name behind it", "base_path: /api/shop/v3", "base_path: /api/shop/v3\napi_version: 3.1.0-beta", "the version of the API is three numbers"},
		{"an earlier version that states the version of another address", "{version: 2, dep", "{version: 2, api_version: 3.0.0, dep", "such as 2.2.0"},
		{"an old operation with no last version", "{name: delete, last_version: 1}", "{name: delete}", "gives the operation and its last_version"},
	} {
		t.Run("ST-DECL-INV129-T "+c.name, func(t *testing.T) {
			if !strings.Contains(service, c.old) {
				t.Fatalf("the declaration has no %q", c.old)
			}
			faults := validateAPIVersions(parse(t, strings.Replace(service, c.old, c.new, 1)))
			if c.says == "" {
				if len(faults) != 0 {
					t.Fatalf("got %+v, want no fault", faults)
				}
				return
			}
			if !slices.ContainsFunc(faults, func(f ValidationError) bool { return f.Rule == "api-version" && strings.Contains(f.Message, c.says) }) {
				t.Fatalf("got %+v, want an api-version fault that says %q", faults, c.says)
			}
		})
	}
	const unversioned = "kind: service\nname: shop\narchetype: rest-crud\nlanguage: go\nentities:\n  - {name: Order, fields: [{name: code, type: string}]}\n"
	const (
		collection = "collections:\n  orders: {entity: Order, operations: [read]}\n"
		command    = "commands:\n  - {name: close, writes: [Order], fill: close, route: \"POST /orders/{id}/close\"}\n"
		method     = "commands:\n  - {name: close, writes: [Order], fill: close, method: shop.v1.Shop/Close}\n"
		query      = "queries:\n  - {name: totals, reads: [Order], fill: totals, route: GET /totals}\n"
	)
	for _, c := range []struct {
		name, declaration string
		refused           bool
	}{
		{"a collection and no base path", unversioned + collection, true},
		{"a collection and a base path with no version", unversioned + "base_path: /api/shop\n" + collection, true},
		{"a command route and no version", unversioned + "base_path: /api/shop\n" + command, true},
		{"a query route and no version", unversioned + "base_path: /api/shop\n" + query, true},
		{"a collection and the version 1", unversioned + "base_path: /api/shop/v1\n" + collection, false},
		{"a command with a gRPC method only", unversioned + method, false},
		{"no route and no collection", unversioned, false},
	} {
		t.Run("ST-DECL-INV129-T "+c.name, func(t *testing.T) {
			faults := validateAPIVersions(parse(t, c.declaration))
			if !c.refused {
				if len(faults) != 0 {
					t.Fatalf("got %+v, want no fault", faults)
				}
				return
			}
			if len(faults) != 1 || faults[0].Rule != "api-version" || faults[0].Path != "base_path" || !strings.Contains(faults[0].Message, "ends in /v and the number of its API version") {
				t.Fatalf("got %+v, want one api-version fault at base_path", faults)
			}
		})
	}
	t.Run("ST-DECL-INV129-T two commands of one version have two routes", func(t *testing.T) {
		if faults := validateOperationRoutes(parse(t, service), Facts{}); len(faults) != 0 {
			t.Errorf("a route in two versions got %+v", faults)
		}
		if faults := validateOperationRoutes(parse(t, strings.Replace(service, `close", last_version: 1}`, `close"}`, 1)), Facts{}); len(faults) != 1 {
			t.Errorf("a route twice in one version got %+v, want one fault", faults)
		}
	})
	t.Run("ST-DECL-INV129-T a declaration is written as it was read", func(t *testing.T) {
		first := parse(t, service)
		if got := first.Collections[0]; !slices.Contains(got.Operations, types.OpDelete) || !slices.Contains(got.Patchable, "rank") {
			t.Fatalf("the collection has the operations %v and the patchable fields %v", got.Operations, got.Patchable)
		}
		text, err := yaml.Marshal(first)
		if err != nil {
			t.Fatal(err)
		}
		if again := parse(t, string(text)); !reflect.DeepEqual(again.Collections, first.Collections) || !reflect.DeepEqual(again.Entities, first.Entities) || !reflect.DeepEqual(again.EarlierVersions, first.EarlierVersions) {
			t.Errorf("the declaration came back as\n%s", text)
		}
	})
}
