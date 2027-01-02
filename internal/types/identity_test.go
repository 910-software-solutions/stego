package types

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// declarationKeys marks each key of the declaration that holds a text of the author: whether the text names an entity,
// a field or an action by its written name (reference), names one by its permanent ID (id), or names none (none). A key of a map
// is <Type>.<key>{key}, and its value <Type>.<key>.
var declarationKeys = map[string]string{
	"APIBreak.field":                               "id", // the entity and the field as the document of the API names them
	"APIBreak.operation":                           "none",
	"APIBreak.parameter":                           "none",
	"APIBreak.reason":                              "none",
	"ArgoCDDelivery.project":                       "none",
	"Audit.level":                                  "none",
	"Audit.pii":                                    "none",
	"Audit.reason":                                 "none",
	"Audit.retention":                              "none",
	"Audit.sink":                                   "none",
	"Audit.viewers_kept":                           "none",
	"Authorization.provider":                       "none",
	"Authorization.schema_path":                    "none",
	"Authorization.subject_from_identity":          "none",
	"Authorization.system_subject_type":            "none",
	"JoinByDirectory.roles":                        "none",
	"JoinByDomain.admin_claim_wait":                "none",
	"JoinByDomain.roles":                           "none",
	"TenantGuests.invitation_life":                 "none",
	"Collection.can":                               "none",
	"EarlierVersion.api_version":                   "none",
	"EarlierVersion.deprecated":                    "none",
	"EarlierVersion.until":                         "none",
	"VersionedName.name":                           "reference", // of old_patchable; one of old_operations is no field
	"Collection.concurrency":                       "none",
	"Collection.entity":                            "reference",
	"Collection.id":                                "id",
	"Collection.implicit":                          "none",
	"Collection.implicit{key}":                     "reference",
	"Collection.operations":                        "none",
	"Collection.patchable":                         "reference",
	"Collection.path_prefix":                       "none",
	"Collection.rate_limits{key}":                  "none",
	"Collection.scope":                             "reference",
	"Collection.scope{key}":                        "reference",
	"Collection.shared":                            "none",
	"Collection.upsert_key":                        "reference",
	"Command.fill":                                 "none",
	"Command.lock_timeout":                         "none",
	"Command.method":                               "none",
	"Command.id":                                   "id",
	"Command.name":                                 "reference", // the name itself, which reading replaces with the ID
	"Command.permission":                           "none",
	"Command.reads":                                "reference",
	"Command.relationships_written":                "none",
	"Command.resets_attempts":                      "reference",
	"Command.resource_member":                      "none", // a member of the request message
	"Command.resource_type":                        "none",
	"Command.retry_on_conflict":                    "none",
	"Command.route":                                "none",
	"Command.writes":                               "reference",
	"CommandFiles.members":                         "none", // members of the request message
	"Controller.lease_ttl":                         "none",
	"Controller.id":                                "id",
	"Controller.name":                              "reference", // the name itself, which reading replaces with the ID
	"Controller.resync":                            "none",
	"Controller.sources":                           "none",
	"Controller.tenants":                           "none",
	"DeclaredInvariant.by":                         "reference",
	"DeclaredInvariant.kind":                       "none",
	"DeclaredInvariant.id":                         "id",
	"DeclaredInvariant.name":                       "reference", // the name itself, which reading replaces with the ID
	"DeclaredInvariant.on":                         "reference",
	"DeclaredInvariant.parent":                     "reference",
	"DeclaredInvariant.range":                      "reference",
	"DeclaredInvariant.where":                      "reference",
	"Delivery.ci":                                  "none",
	"DeliveryEnvironments.path":                    "none",
	"DeliveryEnvironments.repo":                    "none",
	"DeliveryEnvironments.revision":                "none",
	"DeliverySource.path":                          "none",
	"DeliverySource.repo":                          "none",
	"Effect.destination":                           "reference",
	"Effect.id":                                    "id",
	"Effect.name":                                  "reference", // the name itself, which reading replaces with the ID
	"Entity.activity_after_delete":                 "none",
	"Entity.cleanup_owners":                        "none",
	"Entity.cleanup_targets":                       "reference",
	"Entity.cleanup_targets{key}":                  "none",
	"Entity.conditions":                            "none", // condition types
	"Entity.conditions{key}":                       "none",
	"Entity.dropped_by":                            "none", // the ID of a schema change
	"Entity.generation_fields":                     "reference",
	"Entity.id":                                    "id",
	"Entity.kind":                                  "none",
	"Entity.name":                                  "reference", // the name itself, which reading replaces with the ID
	"Entity.observations":                          "reference",
	"Entity.observations{key}":                     "none",
	"Entity.tenant":                                "none",
	"Entity.viewers_after_erasure":                 "none",
	"EntityAuthorization.context_fields":           "none", // request.<caveat parameter>
	"EntityAuthorization.expected_cardinality":     "none",
	"EntityAuthorization.permissions":              "none",
	"EntityAuthorization.permissions{key}":         "none",
	"EntityAuthorization.public_reasons":           "none",
	"EntityAuthorization.public_reasons{key}":      "none",
	"EntityAuthorization.references{key}":          "reference",
	"EntityAuthorization.resource_type":            "none",
	"EntityAuthorization.shares{key}":              "none", // a relation of the authorization schema
	"EntityEvents.fields":                          "reference",
	"EntityEvents.pii_reasons":                     "none",
	"EntityEvents.pii_reasons{key}":                "reference",
	"ExperimentalAcceptance.accepted_until":        "none",
	"ExperimentalAcceptance.component":             "none",
	"ExperimentalAcceptance.reason":                "none",
	"Field.currency":                               "none",
	"Field.default":                                "none",
	"Field.deleting":                               "none",
	"Field.filled_by":                              "none", // a fill
	"Field.format":                                 "none",
	"Field.id":                                     "id",
	"Field.media_types":                            "none",
	"Field.name":                                   "reference", // the name itself, which reading replaces with the ID
	"Field.name_from":                              "reference",
	"Field.pattern":                                "none",
	"Field.sensitivity":                            "none",
	"Field.to":                                     "reference",
	"Field.type":                                   "none",
	"Field.unique_composite":                       "reference",
	"Field.unobserved":                             "none",
	"Field.value_from":                             "none",
	"Field.values":                                 "none",
	"Field.versions":                               "none",
	"Field.writable":                               "none",
	"FieldAttempts.unlock_after":                   "none",
	"FileScan.keep_refused":                        "none",
	"SelfService.permission":                       "none",
	"MemberRole.given_by":                          "none",
	"MemberRole.label":                             "none",
	"RecentSignIn.proof":                           "none",
	"RecentSignIn.reason":                          "none",
	"RecentSignIn.within":                          "none",
	"TenantMembers.admin_given_by":                 "none",
	"TenantMembers.invitation_life":                "none",
	"TenantMembers.recovery_wait":                  "none",
	"TenantMembers.permission":                     "none",
	"TenantMembers.roles{key}":                     "none",
	"TenantMembers.view":                           "none",
	"TenantProvisioning.operator":                  "none",
	"TenantProvisioning.opener":                    "none",
	"FileScan.provider":                            "none",
	"FileScan.too_large":                           "none",
	"FillModule.module":                            "none",
	"FillModule.reason":                            "none",
	"Idempotency.fingerprint":                      "none",
	"Idempotency.required_on":                      "none",
	"Idempotency.retention":                        "none",
	"Ledger.currency":                              "none",
	"Ledger.pending_timeout":                       "none",
	"LedgerAccount.id":                             "id",
	"LedgerAccount.name":                           "reference", // the name itself, which reading replaces with the ID
	"LedgerAccount.normal":                         "none",
	"LedgerAccount.owner":                          "none", // a code in lower snake case, which no entity name has
	"ListTerm.field":                               "reference",
	"ListTerm.op":                                  "none",
	"ListTerm.param":                               "none",
	"ListTerm.value":                               "none",
	"Money.currency":                               "none",
	"Observation.counts":                           "none",
	"Observation.emitted_by":                       "reference", // a command, a query or a worker; or a slot binding, which stays
	"Observation.kind":                             "none",
	"Observation.name":                             "none",
	"Observation.outcome_measured":                 "none",
	"Observation.severity":                         "none",
	"Observation.value":                            "none",
	"ObservationField.name":                        "none",
	"ObservationField.type":                        "reference",
	"OldName.name":                                 "none", // a name that the API still serves, never a stored one
	"Query.fill":                                   "none",
	"Query.method":                                 "none",
	"Query.id":                                     "id",
	"Query.name":                                   "reference", // the name itself, which reading replaces with the ID
	"Query.permission":                             "none",
	"Query.reads":                                  "reference",
	"Query.resource_member":                        "none",
	"Query.resource_type":                          "none",
	"Query.route":                                  "none",
	"RateLimit.burst":                              "none",
	"RateLimit.rate":                               "none",
	"RateLimits.mode":                              "none",
	"RateLimits.reason":                            "none",
	"Reference.permission":                         "none",
	"Reference.relation":                           "none",
	"Reference.within":                             "reference",
	"Refusal.code":                                 "none",
	"Refusal.name":                                 "none",
	"Relationship.relation":                        "none",
	"Relationship.subject_field":                   "reference",
	"Relationship.subject_source":                  "none",
	"Relationship.subject_type":                    "none",
	"RouteLimit.reason":                            "none",
	"SchemaChange.conversion":                      "none",
	"SchemaChange.definition":                      "id", // after F
	"SchemaChange.entity":                          "id",
	"SchemaChange.field":                           "id",
	"SchemaChange.fill_value":                      "none",
	"SchemaChange.from":                            "id",
	"SchemaChange.id":                              "none",
	"SchemaChange.inverse_conversion":              "none",
	"SchemaChange.kind":                            "none",
	"SchemaChange.relation":                        "none",
	"SchemaStep.change":                            "none",
	"SchemaStep.phase":                             "none",
	"ServiceDeclaration.api_version":               "none",
	"ServiceDeclaration.archetype":                 "none",
	"ServiceDeclaration.base_path":                 "none",
	"ServiceDeclaration.component_namespaces":      "none",
	"ServiceDeclaration.component_namespaces{key}": "none",
	"ServiceDeclaration.declaration_version":       "none",
	"ServiceDeclaration.error_type_base":           "none",
	"ServiceDeclaration.id":                        "id",
	"ServiceDeclaration.kind":                      "none",
	"ServiceDeclaration.language":                  "none",
	"ServiceDeclaration.mixins":                    "none",
	"ServiceDeclaration.modes":                     "none",
	"ServiceDeclaration.name":                      "none", // the name itself, which reading replaces with the ID
	"ServiceDeclaration.overrides":                 "id",   // a setting of the type entity-ref or field-ref
	"ServiceDeclaration.overrides{key}":            "none",
	"Share.given_by":                               "none",
	"SlotAuthorization.relationships_written":      "none",
	"SlotDeclaration.audit_annotations":            "none",
	"SlotDeclaration.chain":                        "none",
	"SlotDeclaration.collection":                   "reference",
	"SlotDeclaration.fan-out":                      "none",
	"SlotDeclaration.gate":                         "none",
	"SlotDeclaration.runs_as":                      "none",
	"SlotDeclaration.slot":                         "none",
	"Subscription.events":                          "none", // kinds of another service
	"Subscription.id":                              "id",
	"Subscription.name":                            "reference", // the name itself, which reading replaces with the ID
	"Subscription.source":                          "none",
	"Trash.keep_for":                               "none",
	"Tenancy.key":                                  "none", // the tenant column, which is no field
	"Tenancy.kind":                                 "none",
	"Tenancy.reason":                               "none",
	"TenantGuests.new_tenants":                     "none",
	"TenantGuests.permission":                      "none",
	"TenantProvisioning.admin":                     "none",
	"TenantProvisioning.provision":                 "none",
	"TenantProvisioning.resource_type":             "none",
	"TenantProvisioning.retire":                    "none",
	"Tree.count_by":                                "reference",
	"Tree.parent":                                  "reference",
	"Worker.fill":                                  "none",
	"Worker.lease_ttl":                             "none",
	"Worker.id":                                    "id",
	"Worker.name":                                  "reference", // the name itself, which reading replaces with the ID
	"Worker.permission":                            "none",
	"Worker.reads":                                 "reference",
	"Worker.resource_type":                         "none",
	"TransferCode.id":                              "id",
	"TransferCode.name":                            "reference", // the name itself, which reading replaces with the ID
	"Worker.destination_id":                        "id",
	"Worker.trigger":                               "none", // an interval or a destination, which reading replaces with the ID (testPartsHoldTheirIDs)
	"Worker.writes":                                "reference",
	"WorkerList.entity":                            "reference",
	"WorkerList.name":                              "none",
}

// declarationTexts walks a value of a declaration type and gives, by the marks' keys, each text that it holds. With a
// zero value it still gives each key, as it walks the types.
func declarationTexts(t *testing.T, value reflect.Value, typ reflect.Type, key string, texts map[string][]string) {
	add := func(key, text string) { texts[key] = append(texts[key], text) }
	switch typ.Kind() {
	case reflect.Pointer:
		if value.IsValid() && !value.IsNil() {
			declarationTexts(t, value.Elem(), typ.Elem(), key, texts)
		} else {
			declarationTexts(t, reflect.Value{}, typ.Elem(), key, texts)
		}
	case reflect.String:
		texts[key] = append(texts[key], []string{}...)
		if value.IsValid() && value.String() != "" {
			add(key, value.String())
		}
	case reflect.Interface:
		texts[key] = append(texts[key], []string{}...)
		if value.IsValid() && !value.IsNil() {
			add(key, fmt.Sprint(value.Interface()))
		}
	case reflect.Slice:
		declarationTexts(t, reflect.Value{}, typ.Elem(), key, texts)
		if value.IsValid() {
			for i := range value.Len() {
				declarationTexts(t, value.Index(i), typ.Elem(), key, texts)
			}
		}
	case reflect.Map:
		declarationTexts(t, reflect.Value{}, typ.Key(), key+"{key}", texts)
		declarationTexts(t, reflect.Value{}, typ.Elem(), key, texts)
		if value.IsValid() {
			for _, k := range value.MapKeys() {
				declarationTexts(t, k, typ.Key(), key+"{key}", texts)
				declarationTexts(t, value.MapIndex(k), typ.Elem(), key, texts)
			}
		}
	case reflect.Struct:
		if typ == reflect.TypeFor[time.Time]() || typ == reflect.TypeFor[MinorUnits]() || typ == reflect.TypeFor[ByteSize]() {
			return
		}
		for i := range typ.NumField() {
			f := typ.Field(i)
			name, options, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "-" && f.Name != "Collections" && f.Name != "DroppedEntities" && f.Name != "DroppedCollections" {
				continue // no key of the file
			}
			field := reflect.Value{}
			if value.IsValid() {
				field = value.Field(i)
			}
			if options == "inline" {
				declarationTexts(t, field, f.Type, "", texts)
				continue
			}
			if name == "" {
				t.Fatalf("%s.%s has no yaml key", typ.Name(), f.Name)
			}
			declarationTexts(t, field, f.Type, typ.Name()+"."+name, texts)
		}
	case reflect.Bool, reflect.Int, reflect.Int64, reflect.Float64:
	default:
		t.Fatalf("%s has the kind %s, which this test does not know", key, typ.Kind())
	}
}

// renamedDeclaration names an entity, a field or an action in every key that takes a reference. Each written name
// starts with New, new_ or new-, and each ID with Old, old_ or old-.
const renamedDeclaration = `
kind: service
name: new-shop
id: old-shop
archetype: rest-crud
language: go
base_path: /api/v1
entities:
  - name: NewCustomer
    id: OldCustomer
    versioned: true
    generation_fields: [new_name]
    observations: {agent: [new_seen]}
    cleanup_owners: [agent]
    cleanup_targets: {agent: new_name}
    fields:
      - {name: new_name, id: old_name, type: string, unique_composite: [new_name, new_seen]}
      - {name: new_seen, id: old_seen, type: string, optional: true}
      - {name: new_limit, id: old_limit, type: int64}
  - name: NewOrder
    id: OldOrder
    relationships: [{relation: buyer, subject_source: field, subject_field: new_buyer}]
    references:
      new_buyer: {relation: buyer, permission: read, within: new_group}
      new_group: {relation: group, permission: read, within: none}
    events: {fields: [new_total], pii_reasons: {new_total: the invoice needs it}}
    fields:
      - {name: new_buyer, id: old_buyer, type: ref, to: NewCustomer}
      - {name: new_group, id: old_group, type: string}
      - {name: new_total, id: old_total, type: int64, old_names: [{name: total_before, last_version: 1}]}
      - {name: new_state, id: old_state, type: string}
      - {name: new_start, id: old_start, type: timestamp}
      - {name: new_end, id: old_end, type: timestamp}
      - {name: new_paper, id: old_paper, type: file, sensitivity: pii, name_from: new_state}
  - name: NewPlace
    id: OldPlace
    tree: {parent: new_above, count_by: new_kind}
    fields:
      - {name: new_above, id: old_above, type: ref, to: NewPlace, optional: true}
      - {name: new_kind, id: old_kind, type: enum, values: [room, site]}
  - name: NewNote
    id: OldNote
    dropped_by: drop-note
    fields:
      - {name: new_body, id: old_body, type: string}
      - {name: new_order, id: old_order, type: ref, to: NewOrder}
  - name: NewWallet
    id: OldWallet
    kind: ledger
    fields:
      - {name: new_memo, id: old_memo, type: string}
    ledger:
      transfer_codes: [{name: new_topup, id: old_topup}]
      accounts: [{name: new_member, id: old_member, normal: credit}]
collections:
  new-orders:
    id: old-orders
    entity: NewOrder
    operations: [list]
    scope: {new_buyer: NewCustomer}
    implicit: {new_state: new_state}
    upsert_key: [new_total]
    patchable: [new_state]
    old_patchable: [{name: new_end, last_version: 1}]
  new-notes:
    id: old-notes
    entity: NewNote
    operations: [list]
    scope: {new_order: NewOrder}
invariants:
  - {name: new_open, id: old_open, kind: unique, on: NewOrder, by: [new_buyer], where: "new_state = 'new_state' and new_total <> 0"}
  - {name: new_clash, id: old_clash, kind: no_overlap, on: NewOrder, by: [new_buyer], range: "new_start, new_end"}
  - {name: new_within, id: old_within, kind: sum_limit, on: NewOrder.new_total, parent: newcustomer.new_limit}
  - {name: new_by, id: old_by, kind: sum_limit, on: NewOrder.new_total, parent: new_buyer.new_limit}
commands:
  - name: new-pay
    id: old-pay
    writes: [NewOrder]
    reads: [NewCustomer]
    resets_attempts: [NewCustomer.new_name]
    effects: [{name: new-greet, id: old-greet, destination: new-letters}, {name: new-ship, id: old-ship, destination: new-partner}]
    lists: [{name: open, entity: NewOrder, filter: [{field: new_state, op: equals, value: new_state}]}]
queries:
  - {name: new-find, id: old-find, reads: [NewOrder]}
workers:
  - name: new-sweep
    id: old-sweep
    trigger: every 1m
    writes: [NewOrder]
    reads: [NewCustomer]
    lists: [{name: open, entity: NewOrder, filter: [{field: new_state, op: is_set}]}]
  - {name: new-write, id: old-write, trigger: consumes new-letters, destination_id: old-letters, writes: [NewOrder], effects: [{name: new-ship, id: old-ship, destination: new-partner}]}
  - {name: new-take, id: old-take, trigger: consumes new-feed, writes: [NewOrder]}
subscriptions:
  - {name: new-feed, id: old-feed, source: billing, events: [billing.invoice.created]}
slots:
  - {slot: after_create, collection: new-orders, chain: [tell]}
overrides:
  https-destination: {destinations: [{name: new-partner, id: old-partner, must_land: true}]}
controllers:
  - {name: new-loop, id: old-loop}
observations:
  - {name: paid, kind: event, severity: info, emitted_by: [new-pay, new-find, new-sweep, new-orders.after_create], fields: [{name: total, type: NewOrder.new_total}, {name: how, type: enum(new_state | other)}]}
schema_changes:
  - {id: drop-note, kind: drop, entity: OldNote}
schema_history:
  - {change: drop-note, phase: expand}
`

func readRenamed(t *testing.T, text string) ServiceDeclaration {
	t.Helper()
	var sd ServiceDeclaration
	if err := yaml.Unmarshal([]byte(text), &sd); err != nil {
		t.Fatal(err)
	}
	return sd
}

// Each key of the declaration is marked as one that names an entity, a field or an action or as one that does not, and reading puts the ID in each that does. A new key fails this test until somebody marks it.
func testEachReferenceOfTheDeclarationIsResolved(t *testing.T) {
	sd := readRenamed(t, renamedDeclaration)
	for _, f := range sd.IdentityFaults {
		t.Errorf("a reference by name gives the fault %s: %s", f.Path, f.Message)
	}
	texts := map[string][]string{}
	declarationTexts(t, reflect.ValueOf(sd), reflect.TypeOf(sd), "", texts)
	for key, held := range texts {
		mark, marked := declarationKeys[key]
		if !marked {
			t.Errorf("the key %s is new: mark in declarationKeys whether it names an entity, a field or an action, and resolve it in references.rewrite when it does", key)
			continue
		}
		if mark != "reference" {
			continue
		}
		if len(held) == 0 {
			t.Errorf("renamedDeclaration holds no value for %s, so nothing shows that reading resolves it", key)
		}
		for _, text := range held {
			text = strings.ReplaceAll(strings.ReplaceAll(text, "'new_state'", ""), "enum(new_state | other)", "")
			if strings.Contains(strings.ToLower(text), "new") {
				t.Errorf("%s holds %q after reading; a reference holds the ID", key, text)
			}
			if text != "" && text != "none" && !strings.Contains(strings.ToLower(text), "old") {
				t.Errorf("%s holds %q after reading, with no ID", key, text)
			}
		}
	}
	for key := range declarationKeys {
		if _, ok := texts[key]; !ok {
			t.Errorf("the declaration has no key %s any more; take its mark away", key)
		}
	}
	if want := "old_state = 'new_state' and old_total <> 0"; sd.Invariants[0].Where != want {
		t.Errorf("the where is %q, want %q: a quoted text is a value and no name", sd.Invariants[0].Where, want)
	}
	if want := "old_start, old_end"; sd.Invariants[1].Range != want {
		t.Errorf("the range is %q, want %q", sd.Invariants[1].Range, want)
	}
	if got := sd.Commands[0].Lists[0].Filter[0].Value; got != "new_state" {
		t.Errorf("the value of a list term is %v, want new_state: a value is no name", got)
	}
	if got := sd.Collections[0].Implicit["old_state"]; got != "new_state" {
		t.Errorf("the value of an implicit field is %q, want new_state: a value is no name", got)
	}
	if !slices.Equal(sd.EntityOrder, []string{"OldCustomer", "OldOrder", "OldPlace", "OldNote", "OldWallet"}) || len(sd.DroppedEntities) != 1 || len(sd.DroppedCollections) != 1 {
		t.Errorf("the order is %v with %d dropped entities and %d dropped collections; the parts must agree on the IDs", sd.EntityOrder, len(sd.DroppedEntities), len(sd.DroppedCollections))
	}
	if sd.Name != "old-shop" || sd.WrittenName() != "new-shop" {
		t.Errorf("the service has the ID %s and the name %s, want old-shop and new-shop", sd.Name, sd.WrittenName())
	}
	if e := sd.Entities[0]; e.WrittenName() != "NewCustomer" || e.Fields[0].WrittenName() != "new_name" {
		t.Errorf("the written names are %s and %s", e.WrittenName(), e.Fields[0].WrittenName())
	}
}

// A declaration written back holds the names, the ids and the references as the author wrote them.
func testDeclarationIsWrittenBackByItsNames(t *testing.T) {
	sd := readRenamed(t, renamedDeclaration)
	data, err := yaml.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	again := readRenamed(t, string(data))
	if len(again.IdentityFaults) != 0 {
		t.Fatalf("the written declaration has the faults %v:\n%s", again.IdentityFaults, data)
	}
	if !reflect.DeepEqual(sd.AllEntities(), again.AllEntities()) || !reflect.DeepEqual(sd.AllCollections(), again.AllCollections()) {
		t.Errorf("the entities or the collections changed on the way:\n%s", data)
	}
	// The marshaled text leaves some parts out, so the copy that it writes shows them.
	written := sd.asWritten()
	for i, p := range sd.Parts() {
		if got := written.Parts()[i]; got.ID != p.Name || got.Name != p.Name || got.Kind != p.Kind {
			t.Errorf("the part %v is written as %v", p, got)
		}
	}
	if got := written.Observations[0].EmittedBy; !slices.Equal(got, []string{"new-pay", "new-find", "new-sweep", "new-orders.after_create"}) || written.Workers[0].ID != "old-sweep" || written.Workers[1].DestinationID != "old-letters" {
		t.Errorf("the emitters are written as %v and the workers as %+v", got, written.Workers)
	}
	if item := settingDestinations(written.Overrides["https-destination"])[0]; item["name"] != "new-partner" || item["id"] != "old-partner" {
		t.Errorf("the destination of the component is written as %v", item)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(strings.ToLower(line), "old") && !slices.Contains([]string{"old_names:", "old_patchable:"}, strings.TrimSpace(line)) && !strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-")), "id: ") {
			t.Errorf("the line %q holds an ID outside an id", line)
		}
	}
	if again.Name != "old-shop" || again.Label != "new-shop" {
		t.Errorf("the service came back with the ID %s and the name %s", again.Name, again.Label)
	}
	if sd.Entities[0].Name != "OldCustomer" || sd.Name != "old-shop" || sd.Workers[0].Name != "old-sweep" || sd.Controllers[0].Name != "old-loop" || sd.Collections[0].UpsertKey[0] != "old_total" {
		t.Error("writing the declaration back changed the one in memory")
	}
}

// A declaration with no id reads as before ids.
func testDeclarationWithNoIDStaysAsWritten(t *testing.T) {
	var lines []string
	for _, line := range strings.Split(renamedDeclaration, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "id: ") {
			lines = append(lines, line)
		}
	}
	text := strings.Join(lines, "\n")
	for _, name := range []string{"name", "seen", "limit", "buyer", "group", "total", "state", "start", "end", "paper", "body", "order", "above", "kind"} {
		text = strings.ReplaceAll(text, ", id: old_"+name, "")
	}
	text = regexp.MustCompile(`, (destination_)?id: old[-_][a-z]+`).ReplaceAllString(text, "")
	sd := readRenamed(t, strings.ReplaceAll(text, "OldNote", "NewNote"))
	if len(sd.IdentityFaults) != 0 || len(sd.Renamed()) != 0 {
		t.Fatalf("a declaration with no id has the faults %v and the renamed things %v", sd.IdentityFaults, sd.Renamed())
	}
	if sd.Entities[0].Label != "" || sd.Invariants[2].Parent != "newcustomer.new_limit" || sd.Invariants[1].Range != "new_start, new_end" {
		t.Errorf("reading changed a text: %+v", sd.Invariants)
	}
}

// Each part has its ID after reading, and its name beside it.
func testPartsHoldTheirIDs(t *testing.T) {
	sd := readRenamed(t, renamedDeclaration)
	if len(sd.IdentityFaults) != 0 {
		t.Fatalf("reading gives the faults %v", sd.IdentityFaults)
	}
	var got []string
	for _, p := range sd.Parts() {
		got = append(got, fmt.Sprintf("%s %s=%s in %q: %s", p.Kind, p.Name, p.ID, p.In, p.Where))
	}
	want := []string{
		"command new-pay=old-pay in \"\": ", "query new-find=old-find in \"\": ",
		"worker new-sweep=old-sweep in \"\": ", "worker new-write=old-write in \"\": ", "worker new-take=old-take in \"\": ",
		"controller new-loop=old-loop in \"\": ",
		"collection new-orders=old-orders in \"\": ", "collection new-notes=old-notes in \"\": ",
		"invariant new_open=old_open in \"\": ", "invariant new_clash=old_clash in \"\": ", "invariant new_within=old_within in \"\": ", "invariant new_by=old_by in \"\": ",
		"subscription new-feed=old-feed in \"\": ",
		"destination new-letters=old-letters in \"\": ", "destination new-partner=old-partner in \"\": ",
		"effect new-greet=old-greet in \"old-letters\": the destination new-letters", "effect new-ship=old-ship in \"old-partner\": the destination new-partner",
		"account new_member=old_member in \"OldWallet\": the ledger NewWallet", "transfer code new_topup=old_topup in \"OldWallet\": the ledger NewWallet",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the parts are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if sd.Workers[1].Trigger != "consumes old-letters" || sd.Workers[2].Trigger != "consumes old-feed" {
		t.Errorf("the triggers are %q and %q", sd.Workers[1].Trigger, sd.Workers[2].Trigger)
	}
	// The setting of a component has the ID alone, as the messages in the queue have.
	if item := settingDestinations(sd.Overrides["https-destination"])[0]; item["name"] != "old-partner" || item["id"] != nil || item["must_land"] != true {
		t.Errorf("the component gets the destination %v", item)
	}
	// The mark of the schema is a digest of the JSON, which shows a code as a text.
	if data, err := json.Marshal(sd.AllEntities()[4].Ledger); err != nil || !strings.Contains(string(data), `"TransferCodes":["old_topup"]`) || strings.Contains(string(data), "new") {
		t.Errorf("the ledger is %s in JSON (%v)", data, err)
	}
}

// A component never sees an id, also one that is the name.
func testComponentSeesNoID(t *testing.T) {
	sd := readRenamed(t, "kind: service\nname: shop\noverrides:\n  https-destination: {destinations: [{name: partner, id: partner}]}\n")
	if item := settingDestinations(sd.Overrides["https-destination"])[0]; len(item) != 1 || item["name"] != "partner" || len(sd.IdentityFaults) != 0 {
		t.Errorf("the component gets the destination %v, with the faults %v", item, sd.IdentityFaults)
	}
}

// One text never stands for two parts of one scope.
func testPartIDsStandForOneThing(t *testing.T) {
	for _, c := range []struct{ name, old, new, path, says string }{
		{"two lines of one effect with two ids", "writes: [NewOrder], effects: [{name: new-ship, id: old-ship,", "writes: [NewOrder], effects: [{name: new-ship,", "workers[1].effects[0].id", "it is one effect, so write the same id on each of its lines"},
		{"a destination with the id of a subscription", "destination_id: old-letters", "destination_id: old-feed", "workers[1].destination_id", "has the id old-feed, and so has the subscription new-feed"},
		{"a destination_id for a subscription", "trigger: consumes new-feed,", "trigger: consumes new-feed, destination_id: old-feed,", "workers[2].destination_id", "write the id on the line of the subscription"},
		{"a destination_id with a schedule", "trigger: every 1m\n", "trigger: every 1m\n    destination_id: old-tick\n", "workers[0].destination_id", "consumes no destination"},
		{"an effect that names its destination by the id", "id: old-greet, destination: new-letters", "id: old-greet, destination: old-letters", "commands[0].effects[0].destination", "so write new-letters"},
		{"a slot that names its collection by the id", "collection: new-orders,", "collection: old-orders,", "slots[0].collection", "so write new-orders"},
		{"an id that is no name", "{name: new_member, id: old_member,", "{name: new_member, id: Old-Member,", "entities[4].ledger.accounts[0].id", "does not match"},
	} {
		if strings.Count(renamedDeclaration, c.old) != 1 {
			t.Fatalf("%s: the declaration holds %q %d times", c.name, c.old, strings.Count(renamedDeclaration, c.old))
		}
		sd := readRenamed(t, strings.Replace(renamedDeclaration, c.old, c.new, 1))
		if !slices.ContainsFunc(sd.IdentityFaults, func(f IdentityFault) bool { return f.Path == c.path && strings.Contains(f.Message, c.says) }) {
			t.Errorf("%s: want a fault at %s that says %q, got %+v", c.name, c.path, c.says, sd.IdentityFaults)
		}
	}
}

func TestPermanentIDs(t *testing.T) {
	t.Run("ST-DECL-INV125-T Each part has its ID after reading, and its name beside it", testPartsHoldTheirIDs)
	t.Run("ST-DECL-INV125-T A component never sees an id, also one that is the name", testComponentSeesNoID)
	t.Run("ST-DECL-INV126-T One text never stands for two parts of one scope", testPartIDsStandForOneThing)
	t.Run("ST-DECL-INV125-T Reading puts the ID in each reference by name, and every key of the declaration is marked", testEachReferenceOfTheDeclarationIsResolved)
	t.Run("ST-DECL-INV125-T A declaration is written back with its names, its ids and its references as the author wrote them", testDeclarationIsWrittenBackByItsNames)
	t.Run("ST-DECL-INV125-T A declaration with no id reads as before ids", testDeclarationWithNoIDStaysAsWritten)
}
