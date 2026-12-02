package types

import (
	"fmt"
	"strings"
	"testing"
)

func TestObservationDeclarationsRejectAmbiguousOwnership(t *testing.T) {
	valid := func() Entity {
		return Entity{Name: "Record", Versioned: true, GenerationFields: []string{"desired"}, Observations: map[string][]string{"health": {"status"}}, Fields: []Field{{Name: "desired", Type: FieldTypeString}, {Name: "status", Type: FieldTypeString, Optional: true}}}
	}
	for _, test := range []struct {
		name   string
		change func(*Entity)
	}{
		{"no revisions", func(e *Entity) { e.Versioned = false }},
		{"no inputs", func(e *Entity) { e.GenerationFields = nil }},
		{"unknown input", func(e *Entity) { e.GenerationFields = []string{"unknown"} }},
		{"repeated input", func(e *Entity) { e.GenerationFields = []string{"desired", "desired"} }},
		{"empty group", func(e *Entity) { e.Observations["health"] = nil }},
		{"unsafe group", func(e *Entity) { e.Observations["not/a/group"] = []string{"status"} }},
		{"input overlap", func(e *Entity) { e.GenerationFields = append(e.GenerationFields, "status") }},
		{"group overlap", func(e *Entity) { e.Observations["other"] = []string{"status"} }},
		{"unknown field", func(e *Entity) { e.Observations["health"] = []string{"unknown"} }},
		{"required field", func(e *Entity) { e.Fields[1].Optional = false }},
		{"default observation", func(e *Entity) { e.Fields[1].Default = "Healthy" }},
		{"computed observation", func(e *Entity) { e.Fields[1].Computed = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			entity := valid()
			test.change(&entity)
			if len(ValidateVersioned([]Entity{entity})) == 0 {
				t.Fatal("invalid observation declaration accepted")
			}
		})
	}
	if problems := ValidateVersioned([]Entity{valid()}); len(problems) != 0 {
		t.Fatal(problems)
	}
	for _, collection := range []Collection{{Entity: "Record", UpsertKey: []string{"status"}}, {Entity: "Record", Patchable: []string{"status"}}} {
		if len(ValidateVersioned([]Entity{valid()}, []Collection{collection})) == 0 {
			t.Fatal("collection can mutate an observation")
		}
	}
}

func TestUnobservedValuesAreValidated(t *testing.T) {
	for _, test := range []struct {
		name, value string
		change      func(*Entity)
		valid       bool
	}{
		{name: "empty", valid: true},
		{name: "literal", value: "Pending \\ ' ?", valid: true},
		{name: "non observation", change: func(e *Entity) { e.Observations = nil }},
		{name: "non string", change: func(e *Entity) { e.Fields[1].Type = FieldTypeInt64 }},
		{name: "invalid utf8", value: string([]byte{0xff})},
		{name: "nul", value: "a\x00b"},
		{name: "pattern", value: "Pending", change: func(e *Entity) { e.Fields[1].Pattern = "^Healthy$" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := Entity{Name: "Record", Versioned: true, GenerationFields: []string{"desired"}, Observations: map[string][]string{"worker": {"status"}}, Fields: []Field{{Name: "desired", Type: FieldTypeString}, {Name: "status", Type: FieldTypeString, Optional: true, Unobserved: &test.value}}}
			if test.change != nil {
				test.change(&e)
			}
			problems := ValidateVersioned([]Entity{e})
			if (len(problems) == 0) != test.valid {
				t.Fatal(problems)
			}
		})
	}
}

func TestCleanupOwnerContracts(t *testing.T) {
	for _, test := range []struct {
		name      string
		owners    []string
		versioned bool
		field     string
	}{
		{"not versioned", []string{"worker"}, false, ""},
		{"duplicate", []string{"worker", "worker"}, true, ""},
		{"empty", []string{""}, true, ""},
		{"unsafe", []string{"worker/status"}, true, ""},
		{"metadata", []string{"worker"}, true, "cleanup_state"},
		{"method", []string{"worker"}, true, "cleanup_complete"},
	} {
		e := Entity{Name: "Record", Versioned: test.versioned, CleanupOwners: test.owners}
		if test.field != "" {
			e.Fields = []Field{{Name: test.field, Type: FieldTypeString}}
		}
		if len(ValidateVersioned([]Entity{e})) == 0 {
			t.Fatal("invalid cleanup contract accepted", test.name)
		}
	}
	if result := ValidateVersioned([]Entity{{Name: "Record", Versioned: true, CleanupOwners: []string{"worker", "identity"}}}); len(result) != 0 {
		t.Fatal(result)
	}
}

func TestCleanupTargetsRequireDeclaredOwnersAndRequiredInputFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		targets map[string]string
		field   Field
		valid   bool
	}{
		{"string", map[string]string{"worker": "target"}, Field{Name: "target", Type: FieldTypeString}, true},
		{"reference", map[string]string{"worker": "target"}, Field{Name: "target", Type: FieldTypeRef}, true},
		{"unknown owner", map[string]string{"other": "target"}, Field{Name: "target", Type: FieldTypeString}, false},
		{"unknown field", map[string]string{"worker": "missing"}, Field{Name: "target", Type: FieldTypeString}, false},
		{"optional", map[string]string{"worker": "target"}, Field{Name: "target", Type: FieldTypeString, Optional: true}, false},
		{"number", map[string]string{"worker": "target"}, Field{Name: "target", Type: FieldTypeInt64}, false},
		{"reserved", map[string]string{"worker": "cleanup_targets"}, Field{Name: "cleanup_targets", Type: FieldTypeString}, false},
	} {
		e := Entity{Name: "Placement", Versioned: true, CleanupOwners: []string{"worker"}, CleanupTargets: tc.targets, Fields: []Field{tc.field}}
		if result := ValidateVersioned([]Entity{e}); (len(result) == 0) != tc.valid {
			t.Fatal(tc.name, result)
		}
	}
}

func TestCleanupFinalizationMetadataIsReserved(t *testing.T) {
	for _, name := range []string{"stego_finalized_at", "StegoFinalizedAt", "deletion_finalized_at", "DeletionFinalizedAt"} {
		entity := Entity{Name: "Record", Versioned: true, CleanupOwners: []string{"archive"}, Fields: []Field{{Name: name, Type: FieldTypeTimestamp}}}
		if len(ValidateVersioned([]Entity{entity})) == 0 {
			t.Fatalf("accepted reserved finalization field %s", name)
		}
	}
}

func TestDeletingObservationValuesRequireValidCleanupContract(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		change      func(*Entity)
		valid       bool
	}{
		{name: "literal", value: "Removing \\ ' ?", valid: true},
		{name: "empty", valid: true},
		{name: "no cleanup", change: func(e *Entity) { e.CleanupOwners = nil }},
		{name: "desired field", change: func(e *Entity) { e.Fields[0].Deleting = e.Fields[1].Deleting; e.Fields[1].Deleting = nil }},
		{name: "non string", change: func(e *Entity) { e.Fields[1].Type = FieldTypeInt64 }},
		{name: "invalid utf8", value: string([]byte{0xff})},
		{name: "nul", value: "bad\x00value"},
		{name: "pattern", value: "Removing", change: func(e *Entity) { e.Fields[1].Pattern = "^Ready$" }},
		{name: "maximum", value: "Removing", change: func(e *Entity) { n := 2; e.Fields[1].MaxLength = &n }},
		{name: "minimum", value: "", change: func(e *Entity) { n := 1; e.Fields[1].MinLength = &n }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := Entity{Name: "Parcel", Versioned: true, GenerationFields: []string{"name"}, CleanupOwners: []string{"retention"}, Observations: map[string][]string{"readiness": {"state"}}, Fields: []Field{{Name: "name", Type: FieldTypeString}, {Name: "state", Type: FieldTypeString, Optional: true, Deleting: &tc.value}}}
			if tc.change != nil {
				tc.change(&e)
			}
			if errs := ValidateVersioned([]Entity{e}); (len(errs) == 0) != tc.valid {
				t.Fatal(errs)
			}
		})
	}
}

// wellFormedVersioned is a versioned entity with each kind of resource version metadata, well formed and within its
// limits: generation fields, an observation group, conditions, cleanup owners and a cleanup target.
func wellFormedVersioned() Entity {
	return Entity{Name: "Record", Versioned: true, GenerationFields: []string{"desired"},
		Observations:   map[string][]string{"health": {"status"}},
		Conditions:     map[string][]string{"health": {"Ready", "Degraded"}},
		CleanupOwners:  []string{"worker"},
		CleanupTargets: map[string]string{"worker": "target"},
		Fields: []Field{{Name: "desired", Type: FieldTypeString}, {Name: "status", Type: FieldTypeString, Optional: true},
			{Name: "target", Type: FieldTypeString}}}
}

func TestVersionedMetadata(t *testing.T) {
	t.Run("ST-DECL-INV34-T Resource version metadata on an entity that is not versioned, or malformed, is refused", func(t *testing.T) {
		if problems := ValidateVersioned([]Entity{wellFormedVersioned()}); len(problems) != 0 {
			t.Fatalf("a versioned entity with well-formed metadata is refused: %v", problems)
		}
		manyOwners := map[string][]string{}
		for i := range 9 {
			manyOwners[fmt.Sprintf("owner_%d", i)] = []string{"Ready"}
		}
		manyTypes := []string{}
		for i := range 33 {
			manyTypes = append(manyTypes, fmt.Sprintf("Type%d", i))
		}
		for _, tc := range []struct {
			name, reason string
			change       func(*Entity)
			collections  []Collection
		}{
			// Each kind of metadata on an entity that is not versioned.
			{"generation fields without versioned", "require versioned", func(e *Entity) {
				*e = Entity{Name: "Record", GenerationFields: []string{"desired"}, Fields: e.Fields}
			}, nil},
			{"observations without versioned", "require versioned", func(e *Entity) {
				*e = Entity{Name: "Record", Observations: map[string][]string{"health": {"status"}}, Fields: e.Fields}
			}, nil},
			{"conditions without versioned", "require versioned", func(e *Entity) {
				*e = Entity{Name: "Record", Conditions: map[string][]string{"health": {"Ready"}}, Fields: e.Fields}
			}, nil},
			{"cleanup owners without versioned", "require versioned", func(e *Entity) {
				*e = Entity{Name: "Record", CleanupOwners: []string{"worker"}, Fields: e.Fields}
			}, nil},
			{"cleanup targets without versioned", "require versioned", func(e *Entity) {
				*e = Entity{Name: "Record", CleanupTargets: map[string]string{"worker": "target"}, Fields: e.Fields}
			}, nil},
			// Repeated or badly named owners and conditions.
			{"repeated cleanup owner", "repeated cleanup owner", func(e *Entity) { e.CleanupOwners = []string{"worker", "worker"} }, nil},
			{"badly named cleanup owner", "repeated cleanup owner", func(e *Entity) { e.CleanupOwners = []string{"Worker"}; e.CleanupTargets = nil }, nil},
			{"badly named condition owner", "invalid condition owner", func(e *Entity) { e.Conditions = map[string][]string{"Health": {"Ready"}} }, nil},
			{"condition owner with no condition", "invalid condition owner", func(e *Entity) { e.Conditions = map[string][]string{"health": nil} }, nil},
			{"repeated condition", "repeated condition Ready", func(e *Entity) { e.Conditions = map[string][]string{"health": {"Ready", "Ready"}} }, nil},
			{"badly named condition", "repeated condition ready", func(e *Entity) { e.Conditions = map[string][]string{"health": {"ready"}} }, nil},
			// Conditions over their limits: more than 8 owners, more than 32 types.
			{"nine condition owners", "exceed 8 owners or 32 types", func(e *Entity) { e.Conditions = manyOwners }, nil},
			{"thirty-three condition types", "exceed 8 owners or 32 types", func(e *Entity) { e.Conditions = map[string][]string{"health": manyTypes} }, nil},
			// Generation fields: a computed one, a repeated one.
			{"computed generation field", "invalid or repeated generation field desired", func(e *Entity) { e.Fields[0].Computed = true }, nil},
			{"repeated generation field", "invalid or repeated generation field desired", func(e *Entity) { e.GenerationFields = []string{"desired", "desired"} }, nil},
			// An observation field that is required, has a default or is an upsert key.
			{"required observation field", "observation field status must be", func(e *Entity) { e.Fields[1].Optional = false }, nil},
			{"observation field with a default", "observation field status must be", func(e *Entity) { e.Fields[1].Default = "Healthy" }, nil},
			{"observation field in an upsert key", "observation field status cannot be an upsert key", func(e *Entity) {},
				[]Collection{{Name: "records", Entity: "Record", UpsertKey: []string{"status"}}}},
			{"patchable observation field", "observation field status cannot be an upsert key or patchable", func(e *Entity) {},
				[]Collection{{Name: "records", Entity: "Record", Patchable: []string{"status"}}}},
			// A versioned entity with a field of a reserved name.
			{"field resource_version", "field resource_version conflicts with resource version metadata", func(e *Entity) {
				e.Fields = append(e.Fields, Field{Name: "resource_version", Type: FieldTypeString})
			}, nil},
			{"field conditions", "field conditions conflicts with condition metadata", func(e *Entity) {
				e.Fields = append(e.Fields, Field{Name: "conditions", Type: FieldTypeString})
			}, nil},
			{"field cleanup_state", "field cleanup_state conflicts with cleanup metadata", func(e *Entity) {
				e.Fields = append(e.Fields, Field{Name: "cleanup_state", Type: FieldTypeString})
			}, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				entity := wellFormedVersioned()
				tc.change(&entity)
				problems := ValidateVersioned([]Entity{entity}, tc.collections)
				var said []string
				for _, problem := range problems {
					said = append(said, problem.Error())
				}
				if !strings.Contains(strings.Join(said, "\n"), tc.reason) {
					t.Errorf("ValidateVersioned gives %q, want a refusal that says %q", said, tc.reason)
				}
			})
		}
	})
}
