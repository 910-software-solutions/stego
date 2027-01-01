package declaration

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/910-software-solutions/stego/internal/types"
)

// referencesSchema is the schema of the reference test: an order refers to its customer and its product.
const referencesSchema = `definition user {}
definition service {
	relation operator: user
	relation opener: user | user:*
	relation admin: user
	permission provision = operator
	permission retire = operator
	permission open_tenant = opener
}
definition customer {
	relation owner: user
	permission place_order = owner
	permission view = owner
}
definition product {
	relation viewer: user
	permission view = viewer
}
definition order {
	relation owner: user
	relation customer: customer
	relation product: product
	permission view = owner
}
`

// referencesService is a pooled declaration with authorization whose Order refers to Customer and Product.
const referencesService = `kind: service
name: shop
archetype: rest-crud
language: go
base_path: /api/shop/v1
tenancy:
  kind: pooled
  key: tenant_id
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
entities:
  - name: Customer
    resource_type: customer
    permissions: {read: view, list: view}
    fields:
      - name: name
        type: string
  - name: Product
    resource_type: product
    permissions: {read: view, list: view}
    fields:
      - name: title
        type: string
  - name: Order
    resource_type: order
    permissions: {read: view, list: view}
    references:
      customer_id: {relation: customer, permission: place_order}
      product_id: {relation: product, permission: view}
    fields:
      - name: customer_id
        type: ref
        to: Customer
      - name: product_id
        type: ref
        to: Product
`

func TestReferences(t *testing.T) {
	t.Run("ST-DECL-INV85-T A reference to a protected entity with no relation, no permission or an undeclared name is refused, naming the field", func(t *testing.T) {
		check := func(service string) []ValidationError {
			t.Helper()
			decl := readTD03(t, service)
			return validateReferences(decl.Entities, compileTD03(t, referencesSchema))
		}
		expectAccepted(t, check(referencesService))
		// Through the whole authorization check, the accepted declaration gets no reference fault either.
		decl := readTD03(t, referencesService)
		for _, fault := range CheckAuthorization(decl, fstest.MapFS{"authz/schema.zed": {Data: []byte(referencesSchema)}}) {
			if fault.Rule == "entity-references" {
				t.Fatalf("the accepted declaration got %+v", fault)
			}
		}
		expectOneFault(t, check(change(t, referencesService, "      product_id: {relation: product, permission: view}\n", "")),
			"entity-references", "product_id")
		expectOneFault(t, check(change(t, referencesService, "{relation: product, permission: view}", "{permission: view}")),
			"entity-references", "product_id", "relation")
		expectOneFault(t, check(change(t, referencesService, "{relation: product, permission: view}", "{relation: product}")),
			"entity-references", "product_id", "permission")
		expectOneFault(t, check(change(t, referencesService, "{relation: product, permission: view}", "{relation: maker, permission: view}")),
			"entity-references", "product_id", "maker")
		expectOneFault(t, check(change(t, referencesService, "{relation: customer, permission: place_order}", "{relation: customer, permission: refund}")),
			"entity-references", "customer_id", "refund")
		// A relation of the schema for another subject type is not the reference's relation.
		expectOneFault(t, check(change(t, referencesService, "{relation: product, permission: view}", "{relation: customer, permission: view}")),
			"entity-references", "product_id", "customer")
		// References of a field that is no reference to a protected entity are refused too.
		expectOneFault(t, check(change(t, referencesService, "      product_id: {relation: product, permission: view}\n",
			"      product_id: {relation: product, permission: view}\n      note: {relation: product, permission: view}\n")),
			"entity-references", "note")
	})
}

// TestOneWriterOfRelation proves that no two parts of an entity write one relation of its rows. The runtime refuses such
// an entity when the service starts, so a declaration with one must not pass.
func TestOneWriterOfRelation(t *testing.T) {
	t.Run("ST-DECL-INV85-T Two parts of an entity that write one relation are refused, naming both", func(t *testing.T) {
		const second = "      product_id: {relation: product, permission: view}\n"
		gift := change(t, change(t, referencesService, second, second+"      payer_id: {relation: customer, permission: view}\n"),
			"      - name: product_id\n", "      - name: payer_id\n        type: ref\n        to: Customer\n      - name: product_id\n")
		owned := func(service, relationships string) string {
			return change(t, service, "    references:\n      customer_id", "    relationships:\n"+relationships+"    references:\n      customer_id")
		}
		const owner = "      - {relation: owner, subject_source: caller, subject_type: user}\n"
		tenanted := change(t, change(t, referencesSchema, "definition order {\n", "definition order {\n\trelation tenant: tenant | user\n"), "definition user {}\n", "definition user {}\ndefinition tenant {}\n")
		shared := change(t, referencesSchema, "\trelation customer: customer\n", "\trelation customer: customer | user\n\trelation payer: customer\n")
		for _, c := range []struct {
			name, service, schema string
			// path and texts are of the one fault; an empty path is an accepted declaration.
			path  string
			texts []string
		}{
			{"two references with a relation each", change(t, gift, "payer_id: {relation: customer,", "payer_id: {relation: payer,"), shared, "", nil},
			{"two references with one relation", gift, referencesSchema, "entities[2].references.payer_id.relation", []string{"payer_id", "customer_id", "customer"}},
			{"a relationship and references", owned(referencesService, owner), referencesSchema, "", nil},
			{"a relationship given twice", owned(referencesService, owner+owner), referencesSchema, "entities[2].relationships[1].relation", []string{"order#owner"}},
			{"a relationship with the relation of a reference", owned(referencesService, "      - {relation: customer, subject_source: caller, subject_type: user}\n"), shared,
				"entities[2].references.customer_id.relation", []string{"customer_id", "order#customer"}},
			{"a relationship with the relation of the row to its tenant", owned(referencesService, "      - {relation: tenant, subject_source: caller, subject_type: user}\n"), tenanted,
				"entities[2].relationships[0].relation", []string{"order#tenant", "tenant"}},
		} {
			var got []ValidationError
			for _, fault := range CheckAuthorization(readTD03(t, c.service), fstest.MapFS{"authz/schema.zed": {Data: []byte(c.schema)}}) {
				if fault.Rule == "relation-writer" {
					got = append(got, fault)
				}
				if fault.Rule == "entity-references" || fault.Rule == "schema-parse" {
					t.Fatalf("%s: the fixture has another fault: %+v", c.name, fault)
				}
			}
			if c.path == "" {
				expectAccepted(t, got)
				continue
			}
			if len(got) != 1 || got[0].Path != c.path {
				t.Fatalf("%s gave %+v, want one fault at %s", c.name, got, c.path)
			}
			for _, text := range c.texts {
				if !strings.Contains(got[0].Message, text) {
					t.Errorf("%s: the fault does not name %s: %s", c.name, text, got[0].Message)
				}
			}
		}
	})
}

// childService is referencesService with OrderLine, a child entity: it has no resource type of its own, a required
// reference to an Order and one to a Product (ST-SUP-RP10-LC05).
const childService = referencesService + `  - name: OrderLine
    references:
      order_id: {permission: view}
      product_id: {permission: view}
    fields:
      - name: order_id
        type: ref
        to: Order
      - name: product_id
        type: ref
        to: Product
        optional: true
      - name: quantity
        type: int32
`

// TestChildReferences proves the references of a child entity (ST-DECL-Q57): each names the permission alone.
func TestChildReferences(t *testing.T) {
	files := fstest.MapFS{"authz/schema.zed": {Data: []byte(referencesSchema)}}
	check := func(t *testing.T, service string) []ValidationError {
		t.Helper()
		var kept []ValidationError
		// The whole authorization check, so no other rule of it refuses a child that this one accepts.
		for _, fault := range CheckAuthorization(readTD03(t, service), files) {
			if fault.Rule != "authorization-coverage" && !strings.Contains(fault.Message, "outbox_destination") {
				kept = append(kept, fault)
			}
		}
		return kept
	}
	t.Run("ST-DECL-INV85-T A child entity names the permission of each reference and no relation", func(t *testing.T) {
		expectAccepted(t, check(t, childService))
		for _, c := range []struct {
			name, from, to string
			want           []string
		}{
			{"no reference", "      order_id: {permission: view}\n", "", []string{"entities[3].references.order_id", "OrderLine", "name the permission of Order", "no relation"}},
			{"a relation alone", "order_id: {permission: view}", "order_id: {relation: customer}", nil},
			{"a relation beside the permission", "order_id: {permission: view}", "order_id: {relation: customer, permission: view}",
				[]string{"entities[3].references.order_id.relation", `remove the relation "customer"`, "resource type of its own"}},
			{"no permission", "order_id: {permission: view}", "order_id: {}", []string{"entities[3].references.order_id.permission", "name the permission"}},
			{"an unknown permission", "order_id: {permission: view}", "order_id: {permission: ship}",
				[]string{"entities[3].references.order_id.permission", `no permission "ship" on "order"`}},
			{"references of another field", "      order_id: {permission: view}\n", "      order_id: {permission: view}\n      quantity: {permission: view}\n",
				[]string{"entities[3].references.quantity", "quantity"}},
		} {
			t.Run(c.name, func(t *testing.T) {
				faults := check(t, change(t, childService, c.from, c.to))
				if c.want == nil {
					// Both faults are told at once: the relation to remove and the permission to name.
					if len(faults) != 2 || !strings.HasSuffix(faults[0].Path, "order_id.relation") || !strings.HasSuffix(faults[1].Path, "order_id.permission") {
						t.Fatalf("got the faults %+v, want one of the relation and one of the permission", faults)
					}
					return
				}
				expectOneFault(t, faults, "entity-references", c.want...)
			})
		}
	})
	t.Run("ST-DECL-INV85-T A child entity whose references are all optional is refused, because a row with none would have no parent", func(t *testing.T) {
		optional := change(t, childService, "        to: Order\n      - name: product_id", "        to: Order\n        optional: true\n      - name: product_id")
		expectOneFault(t, check(t, optional), "child-entity", "entities[3].fields", "order_id, product_id", "required")
	})
	t.Run("ST-DECL-INV85-T An entity with a resource type of its own keeps its relation", func(t *testing.T) {
		// The same reference is a fault on an entity with a resource type, as it was before a child was accepted.
		typed := change(t, childService, "  - name: OrderLine\n", "  - name: OrderLine\n    resource_type: order_line\n    permissions: {read: view, list: view}\n")
		schema := referencesSchema + "definition order_line {\n\trelation order: order\n\trelation product: product\n\tpermission view = order->view\n}\n"
		faults := validateReferences(readTD03(t, typed).Entities, compileTD03(t, schema))
		if len(faults) != 2 || !strings.HasSuffix(faults[0].Path, "order_id.relation") || !strings.HasSuffix(faults[1].Path, "product_id.relation") {
			t.Fatalf("got the faults %+v, want one of the relation of each reference", faults)
		}
	})
}

// TestChildEntityPaths proves that each path with no decision on the parent of a child entity is refused, so no
// declaration opens a row of a child to a caller that may not read its parent (ST-DECL-Q57).
func TestChildEntityPaths(t *testing.T) {
	check := func(t *testing.T, service string) []ValidationError {
		t.Helper()
		return validateChildEntities(readTD03(t, service))
	}
	// A note of a line has no resource type and refers to the line alone, so it reaches the order only through it.
	const lineNote = "  - name: LineNote\n    fields:\n      - {name: line_id, type: ref, to: OrderLine}\n"
	worker := func(writes, reads string) string {
		return "workers:\n  - {name: pick, trigger: every 1m, writes: [" + writes + "], reads: [" + reads + "], resource_type: order, permission: view, fill: pick}\n"
	}
	t.Run("ST-DECL-INV31-T A child entity that no undecided path reaches is accepted", func(t *testing.T) {
		expectAccepted(t, check(t, childService))
		expectAccepted(t, check(t, childService+lineNote+worker("Order", "Product")))
		// A command decides each row of a child, and a collection that only reads takes no reference from a request.
		expectAccepted(t, check(t, childService+"commands:\n  - {name: add-line, writes: [OrderLine], reads: [Order], resource_type: order, permission: view, resource_member: order_id, fill: add-line, route: \"POST /orders/{order_id}/lines\"}\n"))
		expectAccepted(t, check(t, childService+"collections:\n  orders: {entity: Order, operations: [create, read, list]}\n"))
	})
	for _, c := range []struct {
		name, service string
		want          []string
	}{
		{"permissions that nothing decides", change(t, childService, "  - name: OrderLine\n", "  - name: OrderLine\n    permissions: {read: view}\n"),
			[]string{"entities[3].permissions", "OrderLine", "remove the permissions"}},
		{"relationships that nothing writes", change(t, childService, "  - name: OrderLine\n", "  - name: OrderLine\n    relationships: [{relation: owner, subject_source: caller, subject_type: user}]\n"),
			[]string{"entities[3].relationships", "OrderLine", "remove the relationships"}},
		{"context fields that nothing reads", change(t, childService, "  - name: OrderLine\n", "  - name: OrderLine\n    context_fields: [request.region]\n"),
			[]string{"entities[3].context_fields", "OrderLine"}},
		{"the tenant system", change(t, childService, "  - name: OrderLine\n", "  - name: OrderLine\n    tenant: system\n"),
			[]string{"entities[3].tenant", "OrderLine", "tenant owns"}},
		{"a worker that writes a child", childService + worker("Order, OrderLine", ""), []string{"workers[0].writes[1]", "pick", "OrderLine", "command"}},
		{"a worker that reads a child", childService + worker("Order", "OrderLine"), []string{"workers[0].reads[0]", "pick", "OrderLine", "command"}},
		{"a worker that reads a child of a child", childService + lineNote + worker("Order", "LineNote"), []string{"workers[0].reads[0]", "pick", "LineNote"}},
		{"a query that reads a child", childService + "queries:\n  - {name: open-lines, reads: [Order, OrderLine], resource_type: order, permission: view, fill: open-lines, route: GET /open-lines}\n",
			[]string{"queries[0].reads[1]", "open-lines", "OrderLine", "command"}},
		{"a collection whose request names a row of a child", childService + `  - name: Return
    resource_type: return
    permissions: {create: public, read: view}
    public_reasons: {create: the order decides it}
    fields:
      - {name: line_id, type: ref, to: OrderLine}
collections:
  returns: {entity: Return, operations: [create, read]}
`, []string{"collections.returns.operations", "line_id", "OrderLine", "command"}},
	} {
		t.Run("ST-DECL-INV31-T A child entity is refused with "+c.name, func(t *testing.T) {
			expectOneFault(t, check(t, c.service), "child-entity", c.want...)
		})
	}
	// A command loads the row of a parent only through an entity of its writes or its reads.
	addLine := func(writes, reads string) string {
		return childService + "commands:\n  - {name: add-line, writes: [" + writes + "], reads: [" + reads + "], resource_type: order, permission: view, resource_member: order_id, fill: add-line, route: \"POST /orders/{order_id}/lines\"}\n"
	}
	t.Run("ST-DECL-INV38-T A command that writes a child entity and names its required parent is accepted", func(t *testing.T) {
		expectAccepted(t, check(t, addLine("OrderLine", "Order")))
		expectAccepted(t, check(t, addLine("OrderLine, Order", "")))
		// A command that only reads the child loads no parent, because the read decides on the ID of the parent.
		expectAccepted(t, check(t, addLine("Product", "OrderLine")))
	})
	t.Run("ST-DECL-INV38-T A command that writes a child entity and does not name its required parent is refused", func(t *testing.T) {
		expectOneFault(t, check(t, addLine("OrderLine", "")), "child-entity", "commands[0].writes[0]", "add-line", "OrderLine", "Order", "order_id", "add Order to reads")
		expectOneFault(t, check(t, addLine("Product, OrderLine", "")), "child-entity", "commands[0].writes[1]", "add-line", "OrderLine", "Order", "order_id")
	})
	t.Run("ST-DECL-INV31-T A collection over a child entity is refused, naming the entity and the collection", func(t *testing.T) {
		service := readTD03(t, childService+"collections:\n  lines: {entity: OrderLine, operations: [read]}\n")
		expectOneFault(t, validateAuthorizationCoverage(service), "authorization-coverage", "OrderLine", "lines")
	})
}

// withinService is a pooled declaration whose Ticket of a Project refers to an optional Sprint of a Project, with
// the references of sprint_id given, and the schema changes given (ST-DECL-Q42).
func withinService(sprint string, changes ...string) string {
	service := `kind: service
name: tracker
archetype: rest-crud
language: go
base_path: /api/tracker/v1
tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
entities:
  - name: Project
    resource_type: project
    permissions: {read: view, list: view}
    fields:
      - {name: name, type: string}
  - name: Label
    fields:
      - {name: name, type: string}
  - name: Sprint
    resource_type: sprint
    permissions: {read: view, list: view}
    references:
      project_id: {relation: project, permission: edit}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: label_id, type: ref, to: Label}
      - {name: note_id, type: ref, to: Project, optional: true}
  - name: Ticket
    resource_type: ticket
    permissions: {read: view, list: view}
    references:
      project_id: {relation: project, permission: edit}
      sprint_id: ` + sprint + `
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: sprint_id, type: ref, to: Sprint, optional: true}
      - {name: label_id, type: ref, to: Label}
      - {name: note_id, type: ref, to: Project, optional: true}
      - {name: board_id, type: ref, to: Project}
`
	if len(changes) > 0 {
		service += "schema_changes:\n"
		var steps []string
		for _, change := range changes {
			service += "  - " + change + "\n"
			id, _, _ := strings.Cut(strings.TrimPrefix(change, "{id: "), ",")
			steps = append(steps, "  - {change: "+id+", phase: expand}\n")
		}
		service += "schema_history:\n" + strings.Join(steps, "")
	}
	return service
}

func TestReferenceWithin(t *testing.T) {
	within := func(t *testing.T, sprint string) []ValidationError {
		t.Helper()
		decl := readTD03(t, withinService(sprint))
		return validateWithin(decl.Entities, decl.Collections)
	}
	t.Run("ST-DECL-INV93-T A within that both rows declare as a required reference to the same entity, or none, is accepted", func(t *testing.T) {
		expectAccepted(t, within(t, "{relation: sprint, permission: edit, within: project_id}"))
		expectAccepted(t, within(t, "{relation: sprint, permission: edit, within: none}"))
		expectAccepted(t, within(t, "{relation: sprint, permission: edit}"))
		// A required reference to an entity with no resource type is a within too.
		expectAccepted(t, within(t, "{relation: sprint, permission: edit, within: label_id}"))
	})
	for _, c := range []struct{ name, within, names string }{
		{"the reference itself", "sprint_id", "held within itself"},
		{"a field that the referenced entity does not declare", "board_id", `"Sprint" declares no required reference "board_id"`},
		{"a field that neither entity declares", "ticket_label", `"Ticket" declares no required reference "ticket_label"`},
		{"a field that is no reference", "name", `"Ticket" declares no required reference "name"`},
		{"an optional reference on both rows that no collection scopes", "note_id", `"Ticket" declares no required reference "note_id"`},
	} {
		t.Run("ST-DECL-INV93-T A within of "+c.name+" is refused, naming the entity, the reference and the field", func(t *testing.T) {
			faults := within(t, "{relation: sprint, permission: edit, within: "+c.within+"}")
			if len(faults) != 1 || faults[0].Rule != "reference-within" || faults[0].Path != "entities[3].references.sprint_id.within" || faults[0].Found != c.within ||
				!strings.Contains(faults[0].Message, `"Ticket"`) || !strings.Contains(faults[0].Message, `"sprint_id"`) || !strings.Contains(faults[0].Message, c.names) {
				t.Fatalf("want one reference-within fault that names Ticket, sprint_id and %s, got %+v", c.names, faults)
			}
		})
	}
	t.Run("ST-DECL-INV93-T A within whose two fields refer to different entities is refused", func(t *testing.T) {
		decl := readTD03(t, withinService("{relation: sprint, permission: edit, within: label_id}"))
		for i := range decl.Entities[2].Fields {
			if decl.Entities[2].Fields[i].Name == "label_id" {
				decl.Entities[2].Fields[i].To = "Project"
			}
		}
		faults := validateWithin(decl.Entities, decl.Collections)
		if len(faults) != 1 || !strings.Contains(faults[0].Message, `"label_id" refers to Label on "Ticket" and to Project on "Sprint"`) {
			t.Fatalf("want one fault that names both entities, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV93-T An optional reference that a collection scopes is a within", func(t *testing.T) {
		decl := readTD03(t, withinService("{relation: sprint, permission: edit, within: note_id}"))
		expectAccepted(t, func() []ValidationError {
			decl.Collections = []types.Collection{{Name: "project-tickets", Entity: "Ticket", Scope: map[string]string{"note_id": "Project"}},
				{Name: "project-sprints", Entity: "Sprint", Scope: map[string]string{"note_id": "Project"}}}
			return validateWithin(decl.Entities, decl.Collections)
		}())
	})
	t.Run("ST-DECL-INV93-T A reference with no within between two entities that refer to the same entity is warned about, and not refused", func(t *testing.T) {
		warnings := WithinWarnings(readTD03(t, withinService("{relation: sprint, permission: edit}")))
		if len(warnings) != 1 || warnings[0].Rule != "reference-within" || warnings[0].Path != "entities[3].references.sprint_id" ||
			!strings.Contains(warnings[0].Message, "within: project_id") || !strings.Contains(warnings[0].Message, "within: none") {
			t.Fatalf("want one warning on Ticket.sprint_id that tells within: project_id and within: none, got %+v", warnings)
		}
		for _, sprint := range []string{"{relation: sprint, permission: edit, within: project_id}", "{relation: sprint, permission: edit, within: none}"} {
			if warnings := WithinWarnings(readTD03(t, withinService(sprint))); len(warnings) != 0 {
				t.Errorf("a reference that states its within %s is warned about: %+v", sprint, warnings)
			}
		}
		// The warning is among the warnings of checking.
		found := false
		for _, w := range Warnings(readTD03(t, withinService("{relation: sprint, permission: edit}"))) {
			found = found || w.Rule == "reference-within"
		}
		if !found {
			t.Error("checking does not give the within warning")
		}
	})
}

func TestWithinSchemaChange(t *testing.T) {
	kept := func(t *testing.T, service string, rules ...string) []ValidationError {
		t.Helper()
		return compositionFaults(t, service, Facts{}, rules...)
	}
	held := "{relation: sprint, permission: edit, within: project_id}"
	t.Run("ST-DECL-INV57-T A within with its field and its expand step is accepted", func(t *testing.T) {
		wantNoFault(t, kept(t, withinService(held, "{id: ticket-sprint-within, kind: within, entity: Ticket, field: sprint_id}"), "schema-change-kind", "schema-change-entity", "schema-step"))
	})
	for _, c := range []struct{ name, change, names string }{
		{"a within with no Field", "{id: ticket-sprint-within, kind: within, entity: Ticket}", "no field"},
		{"a within with a From", "{id: ticket-sprint-within, kind: within, entity: Ticket, field: sprint_id, from: x}", "from"},
	} {
		t.Run("ST-DECL-INV57-T A schema change with "+c.name+" is refused", func(t *testing.T) {
			wantFault(t, kept(t, withinService(held, c.change), "schema-change-kind"), c.names)
		})
	}
	for _, c := range []struct{ name, sprint, field string }{
		{"a reference that declares no within", "{relation: sprint, permission: edit}", "sprint_id"},
		{"a reference that declares within: none", "{relation: sprint, permission: edit, within: none}", "sprint_id"},
		{"a field that is no reference", held, "label"},
	} {
		t.Run("ST-DECL-INV58-T A within of "+c.name+" is refused", func(t *testing.T) {
			change := "{id: ticket-sprint-within, kind: within, entity: Ticket, field: " + c.field + "}"
			wantFault(t, kept(t, withinService(c.sprint, change), "schema-change-entity"), `"ticket-sprint-within"`, `"Ticket"`)
		})
	}
	t.Run("ST-DECL-INV59-T A within with a contract step is refused", func(t *testing.T) {
		service := withinService(held, "{id: ticket-sprint-within, kind: within, entity: Ticket, field: sprint_id}") + "  - {change: ticket-sprint-within, phase: contract}\n"
		wantFault(t, kept(t, service, "schema-step"), "within has an expand step only")
	})
}

func TestRelateSchemaChange(t *testing.T) {
	kept := func(t *testing.T, service string, rules ...string) []ValidationError {
		t.Helper()
		return compositionFaults(t, service, Facts{}, rules...)
	}
	held := "{relation: sprint, permission: edit}"
	for _, change := range []string{"{id: ticket-sprint-relate, kind: relate, entity: Ticket, relation: sprint}",
		"{id: ticket-tenant-relate, kind: relate, entity: Ticket, relation: tenant}"} {
		t.Run("ST-DECL-INV57-T A relate of a relation that the runtime writes, with its expand step, is accepted", func(t *testing.T) {
			wantNoFault(t, kept(t, withinService(held, change), "schema-change-kind", "schema-change-entity", "schema-step", "schema-change-mode"))
		})
	}
	for _, c := range []struct{ name, change, names string }{
		{"a relate with no relation", "{id: ticket-sprint-relate, kind: relate, entity: Ticket}", "no relation"},
		{"a relate with a field", "{id: ticket-sprint-relate, kind: relate, entity: Ticket, relation: sprint, field: sprint_id}", "field"},
		{"a relation on another kind", "{id: ticket-sprint-within, kind: within, entity: Ticket, field: sprint_id, relation: sprint}", "relation"},
	} {
		t.Run("ST-DECL-INV57-T A schema change with "+c.name+" is refused", func(t *testing.T) {
			wantFault(t, kept(t, withinService("{relation: sprint, permission: edit, within: project_id}", c.change), "schema-change-kind"), c.names)
		})
	}
	for _, c := range []struct{ name, change, names string }{
		{"a relation that the runtime does not write", "{id: ticket-watcher-relate, kind: relate, entity: Ticket, relation: watcher}", "no relationship with a field subject"},
		{"an entity with no resource type", "{id: label-tenant-relate, kind: relate, entity: Label, relation: tenant}", "no resource type"},
	} {
		t.Run("ST-DECL-INV58-T A relate of "+c.name+" is refused", func(t *testing.T) {
			wantFault(t, kept(t, withinService(held, c.change), "schema-change-entity"), c.names)
		})
	}
	t.Run("ST-DECL-INV59-T A relate with a contract step is refused", func(t *testing.T) {
		service := withinService(held, "{id: ticket-sprint-relate, kind: relate, entity: Ticket, relation: sprint}") + "  - {change: ticket-sprint-relate, phase: contract}\n"
		wantFault(t, kept(t, service, "schema-step"), "relate has an expand step only")
	})
	t.Run("ST-DECL-INV61-T A relate in a service that does not run the controller is refused", func(t *testing.T) {
		service := withinService(held, "{id: ticket-sprint-relate, kind: relate, entity: Ticket, relation: sprint}") + "modes: [api]\n"
		wantFault(t, kept(t, service, "schema-change-mode"), "ticket-sprint-relate", "controller")
	})
}

func TestRelateSchema(t *testing.T) {
	t.Run("ST-DECL-INV58-T A relate of tenant needs the relation tenant of the subject type tenant in the schema", func(t *testing.T) {
		decl := readTD03(t, withinService("{relation: sprint, permission: edit}", "{id: ticket-tenant-relate, kind: relate, entity: Ticket, relation: tenant}"))
		for schema, refused := range map[string]bool{
			"definition user {}\ndefinition tenant {}\ndefinition ticket {\n\trelation tenant: tenant\n}\n": false,
			"definition user {}\ndefinition tenant {}\ndefinition ticket {\n\trelation owner: user\n}\n":    true,
			"definition user {}\ndefinition tenant {}\ndefinition ticket {\n\trelation tenant: user\n}\n":   true,
		} {
			compiled, err := CompileAuthzSchema("authz/schema.zed", []byte(schema))
			if err != nil {
				t.Fatal(err)
			}
			faults := relateSchema(decl, compiled)
			if refused != (len(faults) == 1 && strings.Contains(faults[0].Message, "ticket#tenant")) || (!refused && len(faults) != 0) {
				t.Errorf("the relate of tenant with the schema\n%s\ngave %+v, want refused %v", schema, faults, refused)
			}
		}
	})
}

func TestRelateWarnings(t *testing.T) {
	t.Run("ST-DECL-INV58-T A relate of a reference warns that it grants from the stored values, and a relate of tenant does not", func(t *testing.T) {
		decl := readTD03(t, withinService("{relation: sprint, permission: edit}", "{id: ticket-sprint-relate, kind: relate, entity: Ticket, relation: sprint}",
			"{id: ticket-tenant-relate, kind: relate, entity: Ticket, relation: tenant}"))
		warnings := RelateWarnings(decl)
		if len(warnings) != 1 || warnings[0].Rule != "relate-stored-values" || !strings.Contains(warnings[0].Message, `"ticket-sprint-relate"`) ||
			!strings.Contains(warnings[0].Message, "the reference sprint_id") || !strings.Contains(warnings[0].Message, "check those values before the release") {
			t.Fatalf("want one warning of the relate of sprint, got %+v", warnings)
		}
		found := false
		for _, w := range Warnings(decl) {
			found = found || w.Rule == "relate-stored-values"
		}
		if !found {
			t.Error("checking does not give the relate warning")
		}
	})
}

// moveService is a declaration whose Document may move from one Folder to another by an update of its collection.
const moveService = `kind: service
name: files
archetype: rest-crud
language: go
base_path: /api/files/v1
tenancy: {kind: pooled, key: tenant_id}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
entities:
  - name: Folder
    resource_type: folder
    permissions: {read: view, list: view}
    fields:
      - {name: title, type: string}
  - name: Document
    resource_type: document
    permissions: {read: view, list: view, update: edit, patch: edit, upsert: edit, delete: edit}
    references:
      folder_id: {relation: folder, permission: edit}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: code, type: string, max_length: 40}
      - {name: text, type: string}
collections:
  documents: {entity: Document, operations: [read, update, list]}
`

// moveSchema is its schema, with the permission edit of a document as the test gives it.
func moveSchema(edit string) string {
	return `definition user {}
definition folder {
	relation owner: user
	relation editor: user
	permission manage = owner
	permission edit = editor + manage
	permission view = edit
}
definition document {
	relation folder: folder
	relation shared: folder
	relation owner: user
	permission direct = owner
	permission inherited = folder->edit
	permission edit = ` + edit + `
	permission view = edit
}
`
}

// TestMoveAccessWarnings proves which references of a collection stego validate warns about while the upgrade to the
// release that decides a move on the row that it leaves is pending.
func TestMoveAccessWarnings(t *testing.T) {
	warnings := func(t *testing.T, service, edit string) []ValidationError {
		t.Helper()
		schema, err := CompileAuthzSchema("authz/schema.zed", []byte(moveSchema(edit)))
		if err != nil {
			t.Fatal(err)
		}
		return MoveAccessWarnings(readTD03(t, service), schema)
	}
	t.Run("ST-DECL-INV85-T A reference that a collection can move with no permission on the old row is warned about once, with what the owner can do", func(t *testing.T) {
		got := warnings(t, moveService, "direct + folder->edit")
		if len(got) != 1 || got[0].Rule != "move-access" || got[0].Path != "entities[1].references.folder_id" || got[0].Found != "document#edit" {
			t.Fatalf("got the warnings %+v, want one move-access at entities[1].references.folder_id for document#edit", got)
		}
		for _, want := range []string{"the update of collections.documents", "the permission edit of Folder through the relation folder", "on the Folder that the row leaves",
			"gets 404", "change nothing: this warning ends with stego apply", "writable: create", "references.folder_id a permission of folder that they hold"} {
			if !strings.Contains(got[0].Message, want) {
				t.Errorf("the warning %q does not hold %q", got[0].Message, want)
			}
		}
	})
	t.Run("ST-DECL-INV85-T The permission of the row decides if a reference that can move is warned about", func(t *testing.T) {
		for edit, want := range map[string]int{
			"direct": 1, "direct + folder->edit": 1, "folder->view": 1, "folder->edit - direct": 0, "direct - folder->edit": 1,
			// Another relation to a folder is another folder.
			"shared->edit": 1,
			"folder->edit": 0, "folder->manage": 0, "inherited": 0, "direct & folder->edit": 0, "(direct + folder->view) & inherited": 0,
		} {
			if got := warnings(t, moveService, edit); len(got) != want {
				t.Errorf("edit = %s gave %d warnings, want %d: %+v", edit, len(got), want, got)
			}
		}
	})
	t.Run("ST-DECL-INV85-T Only a write of a collection that can change the reference is warned about", func(t *testing.T) {
		const update = "documents: {entity: Document, operations: [read, update, list]}"
		const field = "{name: folder_id, type: ref, to: Folder}"
		for _, c := range []struct {
			name, from, to string
			want           int
		}{
			{"an upsert", update, "documents: {entity: Document, operations: [read, upsert, list], upsert_key: [code]}", 1},
			{"an upsert whose key holds the reference", update, "documents: {entity: Document, operations: [read, upsert, list], upsert_key: [folder_id, code]}", 0},
			{"an update and an upsert with one permission", update, "documents: {entity: Document, operations: [update, upsert], upsert_key: [code]}", 1},
			{"two collections with one permission", update, update + "\n  drafts: {entity: Document, operations: [update]}", 1},
			{"no write", update, "documents: {entity: Document, operations: [read, list]}", 0},
			{"a patch and a delete", update, "documents: {entity: Document, operations: [patch, delete], patchable: [text]}", 0},
			{"the scope field", update, "documents: {entity: Document, operations: [update], scope: {folder_id: Folder}}", 0},
			{"an implicit field", update, "documents: {entity: Document, operations: [update], implicit: {folder_id: f-1}}", 0},
			{"writable create", field, "{name: folder_id, type: ref, to: Folder, writable: create}", 0},
			{"writable always", field, "{name: folder_id, type: ref, to: Folder, writable: always}", 1},
			{"an optional reference", field, "{name: folder_id, type: ref, to: Folder, optional: true}", 1},
		} {
			service := strings.Replace(moveService, c.from, c.to, 1)
			if service == moveService {
				t.Fatalf("%s: the declaration did not change", c.name)
			}
			if got := warnings(t, service, "direct"); len(got) != c.want {
				t.Errorf("%s gave %d warnings, want %d: %+v", c.name, len(got), c.want, got)
			}
		}
		if got := MoveAccessWarnings(readTD03(t, moveService), nil); got != nil {
			t.Errorf("a schema that does not compile gave %+v, want none", got)
		}
	})
}

func TestAtMost(t *testing.T) {
	const at = "entities[3].references.sprint_id.at_most"
	of := func(t *testing.T, sprint string) *types.ServiceDeclaration {
		t.Helper()
		return readTD03(t, withinService("{relation: sprint, permission: edit, within: project_id, "+sprint+"}"))
	}
	t.Run("ST-DECL-INV127-T An at_most from 1 to 10,000 is accepted, and each other one is refused with its place", func(t *testing.T) {
		for _, most := range []string{"1", "10000"} {
			expectAccepted(t, validateAtMost(of(t, "at_most: "+most).Entities))
		}
		for _, most := range []string{"0", "-1", "10001"} {
			faults := validateAtMost(of(t, "at_most: "+most).Entities)
			if len(faults) != 1 || faults[0].Path != at || faults[0].Found != most || !strings.Contains(faults[0].Message, "from 1 to 10000") {
				t.Errorf("at_most %s gives %+v", most, faults)
			}
		}
		service := of(t, "at_most: 5")
		service.Entities[3].References["name"] = service.Entities[3].References["sprint_id"]
		if faults := validateAtMost(service.Entities); len(faults) != 1 || faults[0].Path != "entities[3].references.name.at_most" {
			t.Errorf("an at_most of a field that is no reference gives %+v", faults)
		}
		if !slices.ContainsFunc(Validate(service).Entities, func(f ValidationError) bool { return f.Rule == "reference-at-most" }) {
			t.Error("the whole check does not hold the rule")
		}
	})
	t.Run("ST-DECL-INV127-T An at_most that counts with no index is warned about, and a list that is scoped by the reference brings the index", func(t *testing.T) {
		service := of(t, "at_most: 5")
		if w := AtMostWarnings(service); len(w) != 1 || w[0].Path != at || !strings.Contains(w[0].Message, "scope sprint_id") {
			t.Errorf("no index gives %+v", w)
		}
		service.Collections = []types.Collection{{Name: "sprint-tickets", Entity: "Ticket", Scope: map[string]string{"sprint_id": "Sprint"}, Operations: []types.Operation{types.OpList}}}
		if w := AtMostWarnings(service); len(w) != 0 {
			t.Errorf("a scoped list gives %+v", w)
		}
		if w := AtMostWarnings(of(t, "at_most: null")); len(w) != 0 {
			t.Errorf("no limit gives %+v", w)
		}
	})
}
