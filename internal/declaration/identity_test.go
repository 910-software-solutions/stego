package declaration

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
	"gopkg.in/yaml.v3"
)

// identityDeclaration has a service, an entity, a field, a command and a worker with an id that is not the name, and
// references by name.
const identityDeclaration = `kind: service
name: store
id: shop
archetype: rest-crud
language: go
base_path: /api/shop/v1
entities:
  - name: Client
    id: Customer
    fields:
      - {name: surname, id: last_name, type: string}
      - {name: city, type: string}
  - name: Order
    fields:
      - {name: client_id, type: ref, to: Client}
collections:
  clients: {entity: Client, operations: [create, read, patch], patchable: [surname]}
commands:
  - {name: reserve, id: book, writes: [Order]}
queries:
  - {name: open-orders, reads: [Order]}
workers:
  - {name: nightly-prices, id: sync, trigger: every 1h, writes: [Order]}
controllers:
  - {name: sweeper}
observations:
  - {name: booked, kind: event, severity: info, emitted_by: [reserve, clients.after_create]}
`

func TestPermanentIDFaults(t *testing.T) {
	t.Parallel()
	faults := func(t *testing.T, text string) []ValidationError {
		t.Helper()
		var service types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(text), &service); err != nil {
			t.Fatal(err)
		}
		return validateIdentities(&service)
	}
	t.Run("ST-DECL-INV126-T A declaration whose ids each stand for one thing has no fault", func(t *testing.T) {
		t.Parallel()
		if got := faults(t, identityDeclaration); len(got) != 0 {
			t.Errorf("want no fault, got %+v", got)
		}
	})
	t.Run("ST-DECL-INV126-T An id or a name that stands for two things, an id with a wrong form and a reference by an id are refused", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct{ name, from, to, path, says string }{
			{"two fields with one id", "{name: city, type", "{name: city, id: last_name, type", "entities[0].fields[1].id", "has the id last_name, and so has"},
			{"two entities with one id", "  - name: Order\n", "  - name: Order\n    id: Customer\n", "entities[1].id", "has the id Customer, and so has"},
			{"an id that is the name and the id of another field", "{name: surname, id: last_name", "{name: surname, id: city", "entities[0].fields[0].id", "has the id city, and so has the field city"},
			{"two fields with one name and two ids", "{name: city, type", "{name: surname, id: town, type", "entities[0].fields[1].name", "have the name surname, with the ids last_name and town"},
			{"a name that is the id of another live field", "{name: city, type", "{name: last_name, id: city, type", "entities[0].fields[1].name", "is free for a new field only after a drop of surname"},
			{"a service id with a wrong form", "id: shop\n", "id: Shop_1\n", "id", `the id "Shop_1" of the service store`},
			{"an entity id with a wrong form", "id: Customer", "id: customer", "entities[0].id", `the id "customer" of the entity Client`},
			{"a field id with a wrong form", "id: last_name", "id: LastName", "entities[0].fields[0].id", `the id "LastName" of the field surname`},
			{"a service name with a wrong form beside an id", "name: store\n", "name: Store\n", "name", `the service name "Store" does not match`},
			{"a reference to an entity by its id", "to: Client", "to: Customer", "entities[1].fields[0].to", "names the entity Customer by its id; a reference takes the name, so write Client"},
			{"a reference to a field by its id", "patchable: [surname]", "patchable: [last_name]", "", "names the field last_name by its id; a reference takes the name, so write surname"},
			{"a worker with the id of a command", "id: sync, trigger", "id: book, trigger", "workers[0].id", "the worker nightly-prices of the declaration has the id book, and so has the command reserve"},
			{"a worker with the id that is the name of a query", "id: sync, trigger", "id: open-orders, trigger", "workers[0].id", "has the id open-orders, and so has the query open-orders"},
			{"a controller with the name that is the id of a worker", "{name: sweeper}", "{name: sync, id: sweeper}", "controllers[0].name", "the controller sync of the declaration has the name that is the id of the worker nightly-prices"},
			{"a query and a command with one name and two ids", "{name: open-orders, reads", "{name: reserve, reads", "queries[0].name", "two of the commands, queries, workers and controllers of the declaration have the name reserve, with the ids book and reserve"},
			{"a worker id with a wrong form", "id: sync, trigger", "id: Sync_1, trigger", "workers[0].id", `the id "Sync_1" of the worker nightly-prices`},
			{"a worker name with a wrong form beside an id", "{name: nightly-prices,", "{name: Nightly,", "workers[0].name", `the worker name "Nightly" does not match`},
			{"a reference to a command by its id", "emitted_by: [reserve,", "emitted_by: [book,", "observations[0].emitted_by[0]", "names the command, query or worker book by its id; a reference takes the name, so write reserve"},
		} {
			if !strings.Contains(identityDeclaration, c.from) {
				t.Fatalf("%s: the declaration holds no %q", c.name, c.from)
			}
			found := false
			got := faults(t, strings.Replace(identityDeclaration, c.from, c.to, 1))
			for _, f := range got {
				found = found || (c.path == "" || f.Path == c.path) && strings.Contains(f.Message, c.says)
			}
			if !found {
				t.Errorf("%s: want a fault at %q that says %q, got %+v", c.name, c.path, c.says, got)
			}
		}
	})
	t.Run("ST-DECL-INV126-T A schema change and a component setting that use a name where the ID goes are refused with the ID", func(t *testing.T) {
		t.Parallel()
		read := func(text string) *types.ServiceDeclaration {
			var service types.ServiceDeclaration
			if err := yaml.Unmarshal([]byte(text), &service); err != nil {
				t.Fatal(err)
			}
			return &service
		}
		for _, c := range []struct{ change, says string }{
			{"{id: a, kind: require, entity: Client, field: city}", "so write entity: Customer"},
			{"{id: a, kind: require, entity: Customer, field: surname}", "so write field: last_name"},
		} {
			got := validateSchemaChangeEntity(read(identityDeclaration + "schema_changes:\n  - " + c.change + "\nschema_history:\n  - {change: a, phase: expand}\n"))
			found := false
			for _, f := range got {
				found = found || strings.Contains(f.Message, c.says)
			}
			if !found {
				t.Errorf("the schema change %s: want a fault that says %q, got %+v", c.change, c.says, got)
			}
		}
		schema := map[string]types.ConfigField{"entity": {Type: "entity-ref"}, "scope": {Type: "field-ref"}}
		service := read(identityDeclaration)
		if got := ValidateSettingIdentities(service, "overrides.x", map[string]any{"entity": "Customer", "scope": "last_name"}, schema); len(got) != 0 {
			t.Errorf("a setting with the ids: want no fault, got %+v", got)
		}
		got := ValidateSettingIdentities(service, "overrides.x", map[string]any{"entity": "Client", "scope": "surname"}, schema)
		if len(got) != 2 || got[0].Path != "overrides.x.entity" || !strings.Contains(got[0].Message, "so write Customer") || got[1].Path != "overrides.x.scope" || !strings.Contains(got[1].Message, "so write last_name") {
			t.Errorf("a setting with the names: want a fault for each that gives the id, got %+v", got)
		}
	})
}

func TestOldNameFaults(t *testing.T) {
	t.Parallel()
	faults := func(t *testing.T, names string) []ValidationError {
		t.Helper()
		text := strings.Replace(identityDeclaration, "{name: surname, id: last_name,", "{name: surname, id: last_name, old_names: ["+names+"],", 1)
		text = strings.Replace(text, "base_path: /api/shop/v1\n", "base_path: /api/shop/v2\n", 1)
		var service types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(text), &service); err != nil {
			t.Fatal(err)
		}
		return validateOldNames(&service)
	}
	t.Run("ST-SUP-RC20-OC73-T04 An old name of a field up to a major version of the API is accepted", func(t *testing.T) {
		if got := faults(t, "{name: last_name, last_version: 2}, {name: family, last_version: 1}"); len(got) != 0 {
			t.Errorf("want no fault, got %+v", got)
		}
	})
	t.Run("ST-SUP-RC20-OC77-T02 An old name of an entity stands for this entity only", func(t *testing.T) {
		for names, says := range map[string]string{
			"{name: Customer, last_version: 1}": "",
			"{name: Order, last_version: 1}":    "the API would show Order for the entity Client and for the entity Order",
			"{name: Client, last_version: 1}":   "the API would show Client",
			"{name: buyer, last_version: 1}":    "does not match",
			"{name: Buyer, last_version: 2}":    "from 1 to 1",
		} {
			var service types.ServiceDeclaration
			if err := yaml.Unmarshal([]byte(strings.Replace(identityDeclaration, "    id: Customer\n", "    id: Customer\n    old_names: ["+names+"]\n", 1)), &service); err != nil {
				t.Fatal(err)
			}
			got := validateOldNames(&service)
			if says == "" && len(got) != 0 || says != "" && (len(got) != 1 || !strings.Contains(got[0].Message, says)) {
				t.Errorf("%s: want %q, got %+v", names, says, got)
			}
		}
	})
	t.Run("ST-SUP-RC20-OC73-T04 An old name that stands for two fields, has a wrong form or names no major version so far is refused", func(t *testing.T) {
		for _, c := range []struct{ name, names, says string }{
			{"the name of another field", "{name: city, last_version: 2}", "the API would show city for the field surname and for the field city"},
			{"the present name", "{name: surname, last_version: 2}", "the API would show surname"},
			{"one name twice", "{name: last_name, last_version: 2}, {name: last_name, last_version: 2}", "the API would show last_name"},
			{"a wrong form", "{name: LastName, last_version: 2}", "does not match"},
			{"no version", "{name: last_name}", "has the last version 0"},
			{"a version that is not there yet", "{name: last_name, last_version: 3}", "from 1 to 2, the version of the base path"},
			{"a member of each entity", "{name: kind, last_version: 2}", "a member kind of its own"},
		} {
			got := faults(t, c.names)
			if len(got) != 1 || !strings.Contains(got[0].Message, c.says) {
				t.Errorf("%s: want one fault that says %q, got %+v", c.name, c.says, got)
			}
		}
	})
}
