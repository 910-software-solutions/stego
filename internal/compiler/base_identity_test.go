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
	actions := identityBase + `commands:
  - {name: reserve, id: book, writes: [Order]}
  - {name: cancel, writes: [Order], effects: [{name: tell, destination: mail}]}
queries:
  - {name: open-orders, reads: [Order]}
workers:
  - {name: send-mail, trigger: consumes mail, writes: [Order]}
  - {name: prices, trigger: every 1h, writes: [Order]}
controllers:
  - {name: sweeper}
`
	t.Run("ST-GEN-INV44-T A command, a query, a worker and a controller take a new name with the id of the base", func(t *testing.T) {
		t.Parallel()
		got := check(t, actions, change(t, actions, "{name: reserve, id: book,", "{name: take, id: book,", "{name: open-orders,", "{name: waiting, id: open-orders,",
			"{name: send-mail,", "{name: write-to-people, id: send-mail,", "{name: sweeper}", "{name: cleaner, id: sweeper}"))
		if got.HasFaults() {
			t.Errorf("want no fault, got %+v", got.Faults)
		}
		var lines []string
		for _, r := range got.Renamed {
			lines = append(lines, r.String())
		}
		for _, want := range []string{"the command take has the id book", "the query waiting has the id open-orders", "the worker write-to-people has the id send-mail", "the controller cleaner has the id sweeper"} {
			if !strings.Contains(strings.Join(lines, "\n"), want) {
				t.Errorf("the check does not say %q:\n%s", want, strings.Join(lines, "\n"))
			}
		}
	})
	t.Run("ST-GEN-INV44-T A lost, crossed, unknown or taken ID of a command, a query, a worker or a controller is refused with the line to write", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct {
			name, head string
			says       []string
		}{
			{"a consuming worker with a new name and no id", change(t, actions, "{name: send-mail,", "{name: write-to-people,"),
				[]string{"the head has no worker with the id send-mail", "write id: send-mail on the line of its new name", "the one new worker is write-to-people", "first take out what sends to its destination mail, in a release of its own: in the base, the command cancel"}},
			{"a consuming worker that goes", change(t, actions, "  - {name: send-mail, trigger: consumes mail, writes: [Order]}\n", ""),
				[]string{"the head has no worker with the id send-mail", "the head has no new worker now", "first take out what sends to its destination mail"}},
			{"a worker on a schedule with a new name and no id", change(t, actions, "{name: prices,", "{name: nightly-prices,"),
				[]string{"write id: prices on the line of its new name", "take it out in a release of its own, with no new worker"}},
			{"a command with a new name that lost its id", change(t, actions, "{name: reserve, id: book,", "{name: take,"),
				[]string{"the head has no command with the id book (reserve in the base)", "write id: book on the line of its new name (the one new command is take)"}},
			{"a command that lost its id", change(t, actions, "{name: reserve, id: book,", "{name: reserve,"),
				[]string{"a name that stays keeps its id", "Write id: book on the line of reserve"}},
			{"two commands that changed their ids", change(t, actions, "{name: reserve, id: book,", "{name: reserve, id: cancel,", "{name: cancel,", "{name: undo, id: book,"),
				[]string{"the base has the name reserve for the command with the id book", "Write id: book on the line of reserve"}},
			{"an id that the base does not have", change(t, actions, "{name: open-orders,", "{name: waiting, id: open-order,"),
				[]string{"the query waiting states the id open-order, and the base has no such query", "the ids of the base with no line in the head are open-orders"}},
			{"a command with the id of a query that goes", change(t, actions, "  - {name: open-orders, reads: [Order]}\n", "", "queries:\n", "", "destination: mail}]}\n", "destination: mail}]}\n  - {name: open-orders, writes: [Order]}\n"),
				[]string{"the command open-orders has the id open-orders, which the base has for the query open-orders"}},
			{"a controller with a new name and no id", change(t, actions, "{name: sweeper}", "{name: cleaner}"),
				[]string{"write id: sweeper on the line of its new name", "its leases go by the id"}},
		} {
			got := check(t, actions, c.head)
			if len(got.Faults) != 1 || got.Faults[0].Rule != BaseIdentityRule {
				t.Errorf("%s: want one fault of %s, got %+v", c.name, BaseIdentityRule, got.Faults)
				continue
			}
			for _, want := range c.says {
				if !strings.Contains(got.Faults[0].Message, want) {
					t.Errorf("%s: the fault does not say %q: %s", c.name, want, got.Faults[0].Message)
				}
			}
		}
	})
	t.Run("ST-GEN-INV44-T A command, a query, a worker on a schedule and a controller go in a release with no new one of their kind", func(t *testing.T) {
		t.Parallel()
		got := check(t, actions, change(t, actions, "  - {name: reserve, id: book, writes: [Order]}\n", "", "queries:\n  - {name: open-orders, reads: [Order]}\n", "",
			"  - {name: prices, trigger: every 1h, writes: [Order]}\n", "", "controllers:\n  - {name: sweeper}\n", ""))
		if got.HasFaults() {
			t.Errorf("want no fault, got %+v", got.Faults)
		}
	})
	t.Run("ST-GEN-INV44-T A worker that consumes a destination goes once the base sends nothing to it", func(t *testing.T) {
		t.Parallel()
		retired := change(t, actions, ", effects: [{name: tell, destination: mail}]", "")
		consuming := "  - {name: send-mail, trigger: consumes mail, writes: [Order]}\n"
		for name, step := range map[string][2]string{
			"the release that takes out what sends": {actions, retired},
			"the release that takes out the worker": {retired, change(t, retired, consuming, "")},
		} {
			if got := check(t, step[0], step[1]); got.HasFaults() {
				t.Errorf("%s: want no fault, got %+v", name, got.Faults)
			}
		}
		got := check(t, retired, change(t, retired, "{name: send-mail,", "{name: write-to-people,"))
		if len(got.Faults) != 1 || !strings.Contains(got.Faults[0].Message, "write id: send-mail on the line of its new name") || !strings.Contains(got.Faults[0].Message, "with no new worker") {
			t.Errorf("a retiring worker with a new name and no id: want one fault that gives the id and the release of its own, got %+v", got.Faults)
		}
	})
	parts := actions + `  - {name: janitor}
subscriptions:
  - {name: feed, source: billing, events: [billing.invoice.created]}
invariants:
  - {name: one_open, kind: unique, on: Order, by: [client_id]}
overrides:
  https-destination: {destinations: [{name: partner, origin: "https://api.example"}]}
`
	parts = change(t, parts, "destination: mail}]}\n", "destination: mail}, {name: ship, destination: partner}]}\n",
		"controllers:\n", "  - {name: take-bills, trigger: consumes feed, writes: [Order]}\ncontrollers:\n",
		"collections:\n", "  - name: Wallet\n    kind: ledger\n    fields: [{name: memo, type: string}]\n    ledger: {transfer_codes: [topup, purchase], accounts: [{name: member, normal: credit}, {name: shop, normal: debit}]}\ncollections:\n")
	renamedParts := change(t, parts, "trigger: consumes mail,", "trigger: consumes letters, destination_id: mail,",
		"{name: tell, destination: mail}", "{name: greet, id: tell, destination: letters}",
		"{name: ship, destination: partner}", "{name: send, id: ship, destination: carrier}", "{name: partner,", "{name: carrier, id: partner,",
		"{name: feed,", "{name: bills, id: feed,", "consumes feed", "consumes bills",
		"{name: one_open,", "{name: single_open, id: one_open,", "topup,", "{name: refill, id: topup},", "{name: member,", "{name: customer, id: member,",
		"  clients: {", "  buyers: {id: clients, ")
	t.Run("ST-GEN-INV44-T A collection, a destination, a subscription, an effect, an invariant and a ledger code take a new name with the id of the base", func(t *testing.T) {
		t.Parallel()
		got := check(t, parts, renamedParts)
		if got.HasFaults() {
			t.Errorf("want no fault, got %+v", got.Faults)
		}
		var lines []string
		for _, r := range got.Renamed {
			lines = append(lines, r.String())
		}
		for _, want := range []string{"the collection buyers has the id clients", "the destination letters has the id mail", "the destination carrier has the id partner", "the subscription bills has the id feed",
			"the effect greet of the destination letters has the id tell", "the invariant single_open has the id one_open", "the account customer of the ledger Wallet has the id member", "the transfer code refill of the ledger Wallet has the id topup"} {
			if !strings.Contains(strings.Join(lines, "\n"), want) {
				t.Errorf("the check does not say %q:\n%s", want, strings.Join(lines, "\n"))
			}
		}
	})
	t.Run("ST-GEN-INV44-T A lost ID of a collection, a destination, a subscription, an effect, an invariant or a ledger code is refused with the line to write", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct {
			name, head string
			says       []string
		}{
			{"a collection", change(t, parts, "  clients: {", "  buyers: {"), []string{"no collection with the id clients", "write id: clients on the line of its new name (the one new collection is buyers)"}},
			{"a destination that a worker consumes", change(t, parts, "consumes mail,", "consumes letters,", "destination: mail}", "destination: letters}"),
				[]string{"no destination with the id mail", "write destination_id: mail on the worker that consumes it (the one new destination is letters)", "first take out what sends to it", "the command cancel"}},
			{"a destination of a component", change(t, parts, "{name: partner,", "{name: carrier,", "destination: partner}", "destination: carrier}"),
				[]string{"no destination with the id partner", "write id: partner on the line of its new name (the one new destination is carrier)"}},
			{"a subscription", change(t, parts, "{name: feed,", "{name: bills,", "consumes feed", "consumes bills"),
				[]string{"no subscription with the id feed", "write id: feed on the line of its new name (the one new subscription is bills)", "its consumer group"}},
			{"an effect", change(t, parts, "{name: tell,", "{name: greet,"), []string{"no effect with the id tell of the destination mail", "write id: tell", "the key that a partner knows"}},
			{"an account", change(t, parts, "{name: member,", "{name: customer,"), []string{"no account with the id member of the ledger Wallet", "write id: member", "It cannot go"}},
			{"an account that goes", change(t, parts, "{name: member, normal: credit}, ", ""), []string{"no account with the id member of the ledger Wallet", "its rows and its balances stay", "give it a new name if you want one, and stop using it"}},
			{"a transfer code that goes", change(t, parts, "topup, ", ""), []string{"no transfer code with the id topup of the ledger Wallet", "It cannot go"}},
		} {
			got := check(t, parts, c.head)
			if len(got.Faults) != 1 || got.Faults[0].Rule != BaseIdentityRule {
				t.Errorf("%s: want one fault of %s, got %+v", c.name, BaseIdentityRule, got.Faults)
				continue
			}
			for _, want := range c.says {
				if !strings.Contains(got.Faults[0].Message, want) {
					t.Errorf("%s: the fault does not say %q: %s", c.name, want, got.Faults[0].Message)
				}
			}
		}
	})
	t.Run("ST-GEN-INV44-T An effect, and then the worker and the destination that it went to, go in two releases", func(t *testing.T) {
		t.Parallel()
		retired := change(t, parts, "{name: tell, destination: mail}, ", "")
		for name, step := range map[string][2]string{
			"the effect": {parts, retired},
			"the worker": {retired, change(t, retired, "  - {name: send-mail, trigger: consumes mail, writes: [Order]}\n", "")},
		} {
			if got := check(t, step[0], step[1]); got.HasFaults() {
				t.Errorf("%s: want no fault, got %+v", name, got.Faults)
			}
		}
		got := check(t, parts, change(t, parts, "  - {name: send-mail, trigger: consumes mail, writes: [Order]}\n", "", "{name: tell, destination: mail}, ", ""))
		if len(got.Faults) != 1 || !strings.Contains(got.Faults[0].Message, "first take out what sends to its destination mail") {
			t.Errorf("both in one release: want the one fault of the worker, got %+v", got.Faults)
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
