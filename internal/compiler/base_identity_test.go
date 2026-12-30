package compiler

import (
	"slices"
	"strings"
	"testing"
)

// identityBase is the declaration of a release with renamed things of an earlier one: the service store was shop, and
// Client.surname was Customer.last_name.
const identityBase = `kind: service
name: store
id: shop
archetype: rest-crud
language: go
entities:
  - name: Client
    id: Customer
    fields:
      - {name: surname, id: last_name, type: string}
      - {name: city, type: string}
      - {name: email, type: string, optional: true}
  - name: Order
    fields:
      - {name: client_id, type: ref, to: Client}
collections:
  clients: {entity: Client, operations: [create, read]}
`

func TestBaseIdentity(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, base, head string) BaseCheck {
		t.Helper()
		got, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: []byte(base), Record: recordFor([]byte(base))}, parseHead(t, head))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	change := func(t *testing.T, text string, pairs ...string) string {
		t.Helper()
		for i := 0; i < len(pairs); i += 2 {
			if !strings.Contains(text, pairs[i]) {
				t.Fatalf("the declaration holds no %q", pairs[i])
			}
			text = strings.Replace(text, pairs[i], pairs[i+1], 1)
		}
		return text
	}
	t.Run("ST-GEN-INV44-T A new name with the id of the base is accepted, and the check names each name that is not its ID", func(t *testing.T) {
		t.Parallel()
		head := change(t, identityBase, "name: store", "name: market", "name: Client\n", "name: Buyer\n    old_names: [{name: Client, last_version: 1}]\n", "to: Client", "to: Buyer", "entity: Client", "entity: Buyer",
			"{name: city,", "{name: town, id: city, old_names: [{name: city, last_version: 1}],",
			"{name: surname, id: last_name,", "{name: family_name, id: last_name, old_names: [{name: surname, last_version: 1}],")
		got := check(t, identityBase, head)
		if got.HasFaults() {
			t.Errorf("new names with their ids: want no fault, got %+v", got.Faults)
		}
		var lines []string
		for _, r := range got.Renamed {
			lines = append(lines, r.String())
		}
		text := strings.Join(lines, "\n")
		for _, want := range []string{"the service market has the id shop", "Buyer has the id Customer", "Buyer.family_name has the id last_name", "Buyer.town has the id city"} {
			if !strings.Contains(text, want) {
				t.Errorf("the check does not say %q:\n%s", want, text)
			}
		}
		if len(got.Renamed) != 4 {
			t.Errorf("the check names %d things, want 4:\n%s", len(got.Renamed), text)
		}
	})
	t.Run("ST-SUP-RC20-OC73-T04 ST-SUP-RC20-OC77-T02 A name that leaves the API in the same major version is refused with the line that keeps it, and may leave it in the next", func(t *testing.T) {
		t.Parallel()
		base := change(t, identityBase, "language: go\n", "language: go\nbase_path: /api/shop/v1\n",
			"{name: surname, id: last_name,", "{name: surname, id: last_name, old_names: [{name: last_name, last_version: 1}],")
		one := change(t, base, "old_names: [{name: last_name, last_version: 1}],", "")
		for _, c := range []struct{ name, head, says string }{
			{"an old name taken away", one, "old_names: [{name: last_name, last_version: 1}] on the line of surname"},
			{"a new name with no old name", change(t, base, "{name: city,", "{name: town, id: city,"), "old_names: [{name: city, last_version: 1}] on the line of town"},
			{"an entity with a new name and no old name", change(t, base, "name: Client\n", "name: Buyer\n", "to: Client", "to: Buyer", "entity: Client", "entity: Buyer"), "old_names: [{name: Client, last_version: 1}] below the name Buyer"},
			{"a second new name that drops the first", change(t, base, "name: surname,", "name: family_name,"), "old_names: [{name: surname, last_version: 1}, {name: last_name, last_version: 1}] on the line of family_name"},
		} {
			got, rule := check(t, base, c.head), APINamesRule
			if strings.HasPrefix(c.name, "an entity") {
				rule = APIAddressRule
			}
			if len(got.Faults) != 1 || got.Faults[0].Rule != rule || !strings.Contains(got.Faults[0].Message, c.says) {
				t.Errorf("%s: want one fault that says %q, got %+v", c.name, c.says, got.Faults)
			}
		}
		if got := check(t, base, change(t, one, "/api/shop/v1", "/api/shop/v2")); got.HasFaults() {
			t.Errorf("the next major version with no old name: want no fault, got %+v", got.Faults)
		}
		if got := check(t, base, change(t, base, "  - name: Order\n    fields:\n      - {name: client_id,", "  - name: Order\n    fields:\n      - {name: buyer_id, id: client_id,")); got.HasFaults() {
			t.Errorf("a new name of a field that no API shows: want no fault, got %+v", got.Faults)
		}
	})
	t.Run("ST-GEN-INV44-T A lost, changed, crossed or unknown ID is refused, and the fault tells the line to write", func(t *testing.T) {
		t.Parallel()
		dropEmail := "schema_changes:\n  - {id: customer-email-drop, kind: drop, entity: Customer, field: email}\nschema_history:\n  - {change: customer-email-drop, phase: expand}\n"
		dropped := change(t, identityBase, "      - {name: email, type: string, optional: true}\n", "") + dropEmail
		for _, c := range []struct {
			name, base, head, entity, field string
			says                            []string
		}{
			{"the service with a new name and no id", identityBase, change(t, identityBase, "name: store\nid: shop\n", "name: market\n"), "", "",
				[]string{"the service market has no id, and the base has it with the id shop", "write id: shop below its name", "a folder and a record of its own"}},
			{"the service that lost its id", identityBase, change(t, identityBase, "id: shop\n", ""), "", "",
				[]string{"the service store has no id", "write id: shop below its name"}},
			{"the service with another id", identityBase, change(t, identityBase, "id: shop\n", "id: shopp\n"), "", "",
				[]string{"the service store states the id shopp", "write id: shop below its name"}},
			{"the service with its first name and an id", change(t, identityBase, "name: store\nid: shop\n", "name: shop\n"), change(t, identityBase, "name: store\nid: shop\n", "name: shop\nid: store\n"), "", "",
				[]string{"take the line id: store away"}},
			{"a field that lost its id", identityBase, change(t, identityBase, "id: last_name, ", ""), "Customer", "surname",
				[]string{"a name that stays keeps its id", "Write id: last_name on the line of surname"}},
			{"a field with a new name and no id", identityBase, change(t, identityBase, "name: city", "name: town"), "Customer", "city",
				[]string{"write id: city on the line of its new name", "the one new field is town", "deletes them for good"}},
			{"an entity that lost its id", identityBase, change(t, identityBase, "    id: Customer\n", ""), "Client", "",
				[]string{"a name that stays keeps its id", "Write id: Customer on the line of Client"}},
			{"two fields that changed their ids", identityBase, change(t, identityBase, "id: last_name", "id: city", "{name: city,", "{name: city, id: last_name,"), "Customer", "city",
				[]string{"a name that stays keeps its id", "Write id: last_name on the line of surname"}},
			{"an id that the base does not have", identityBase, change(t, identityBase, "{name: city,", "{name: town, id: citty,"), "Customer", "citty",
				[]string{"the base has no such field", "the ids of the base with no line in the head are city"}},
			{"a new field with the name of a dropped one", dropped, change(t, dropped, "      - {name: city,", "      - {name: email, type: string, optional: true}\n      - {name: city,"), "Customer", "email",
				[]string{"is used up", "write id: email_2 on the line of email"}},
			{"a new field with the id of a dropped one", dropped, change(t, dropped, "      - {name: city,", "      - {name: mail, id: email, type: string, optional: true}\n      - {name: city,"), "Customer", "email",
				[]string{"is used up", "write id: email_2 on the line of mail"}},
		} {
			got := check(t, c.base, c.head)
			at := slices.IndexFunc(got.Faults, func(f BaseFault) bool {
				return f.Entity == c.entity && (c.field == "" || f.Field == c.field) && strings.Contains(f.Message, c.says[0])
			})
			if at != 0 {
				t.Errorf("%s: want the first fault on %s.%s to say %q, got %+v", c.name, c.entity, c.field, c.says[0], got.Faults)
				continue
			}
			for _, want := range c.says {
				if !strings.Contains(got.Faults[at].Message, want) {
					t.Errorf("%s: the fault does not say %q: %s", c.name, want, got.Faults[at].Message)
				}
			}
		}
	})
	t.Run("ST-GEN-INV44-T A new field that takes a used-up name with a new id needs only its add", func(t *testing.T) {
		t.Parallel()
		base := change(t, identityBase, "      - {name: email, type: string, optional: true}\n", "") + "schema_changes:\n  - {id: customer-email-drop, kind: drop, entity: Customer, field: email}\nschema_history:\n  - {change: customer-email-drop, phase: expand}\n"
		head := change(t, base, "      - {name: city,", "      - {name: email, id: email_2, type: string, optional: true}\n      - {name: city,")
		for _, f := range check(t, base, head).Faults {
			if f.Rule == BaseIdentityRule {
				t.Errorf("an email with the id email_2 after a drop: %s", f.Message)
			}
		}
	})
	t.Run("ST-GEN-INV44-T A first release may state an id, and has no base to hold it to", func(t *testing.T) {
		t.Parallel()
		got, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: []byte(identityBase)}, parseHead(t, identityBase))
		if err != nil || got.HasFaults() || got.Released {
			t.Errorf("a base with no record: got %+v and %v, want no fault", got, err)
		}
	})
}
