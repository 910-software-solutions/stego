package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/httpapplication"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestHTTPResponseMappingsGateOutput(t *testing.T) {
	t.Run("ST-GEN-INV20-T an invalid HTTP response mapping stops the run before any provider renders", func(t *testing.T) {
		testHTTPResponseMappingsGateOutput(t, false, false, false, false, false)
	})
}
func TestHTTPResponseJSONMappingsGateOutput(t *testing.T) {
	t.Run("ST-GEN-INV20-T an invalid HTTP response mapping stops the run before any provider renders", func(t *testing.T) {
		testHTTPResponseMappingsGateOutput(t, true, false, false, false, false)
	})
}
func TestHTTPResponsePreparedInputsGateOutput(t *testing.T) {
	t.Run("ST-GEN-INV20-T an invalid HTTP response mapping stops the run before any provider renders", func(t *testing.T) {
		testHTTPResponseMappingsGateOutput(t, true, true, false, false, false)
	})
}

func TestHTTPResponseEnumMappingsGateOutput(t *testing.T) {
	t.Run("ST-GEN-INV20-T an invalid HTTP response mapping stops the run before any provider renders", func(t *testing.T) {
		testHTTPResponseMappingsGateOutput(t, false, false, true, false, false)
	})
}

func TestHTTPResponseNullableMappingsGateOutput(t *testing.T) {
	t.Run("ST-GEN-INV20-T an invalid HTTP response mapping stops the run before any provider renders", func(t *testing.T) {
		testHTTPResponseMappingsGateOutput(t, false, false, false, true, false)
	})
}

func TestHTTPResponseObjectMappingsGateOutput(t *testing.T) {
	t.Run("ST-GEN-INV20-T an invalid HTTP response mapping stops the run before any provider renders", func(t *testing.T) {
		testHTTPResponseMappingsGateOutput(t, false, false, false, false, true)
	})
}

func testHTTPResponseMappingsGateOutput(t *testing.T, lists, prepared, enums, nullable, objects bool) {
	t.Helper()
	input := applicationPreflightInput(t, new(httpapplication.Generator), "domain")
	archetypePath := filepath.Join(input.RegistryDir, "archetypes/test-arch/archetype.yaml")
	archetype, err := os.ReadFile(archetypePath)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, archetypePath, strings.Replace(string(archetype), "  storage-adapter: stub-store", "  storage-adapter: stub-store\n  auth-provider: jwt-auth", 1))
	metadata, err := os.ReadFile("../../registry/components/http-application/component.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The stub takes http-application's settings, not its companions: the test registry holds no command or query
	// component, so the hands_work_to list of http-application would fail the registry load (ST-SUP-INV21).
	writeFile(t, filepath.Join(input.RegistryDir, "components/stub-api/component.yaml"), withoutHandsWorkTo(strings.Replace(string(metadata), "name: http-application", "name: stub-api", 1)))
	probe := &modelProbe{models: []gen.GoModel{{Name: "Parcel", GoType: "Parcel", Fields: []gen.GoModelField{{Name: "id", Selection: "ID", Type: types.FieldTypeString}}}}}
	if lists || objects {
		probe.models[0].Fields = append(probe.models[0].Fields, gen.GoModelField{Name: "tags", Selection: "Tags", Type: types.FieldTypeJsonb})
	}
	input.Generators["stub-store"] = probe
	servicePath := filepath.Join(input.ProjectDir, "service.yaml")
	service, err := os.ReadFile(servicePath)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, servicePath, withoutCollections(t, string(service))+`
overrides:
  stub-api:
    factory_package: domain
    document: responses.yaml
    response_mappings:
      - name: Parcel
        provider: stub-store
        model: Parcel
        schema: Parcel
        fields:
          - {target: id, source: id}
`)
	schema := `openapi: 3.0.3
info: {title: Shipping, version: '1'}
paths:
  /parcels:
    get:
      operationId: getParcel
      responses:
        '200':
          description: Parcel
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Parcel'}
components:
  schemas:
    Parcel:
      type: object
      required: [id]
      properties:
        id: {type: string}
`
	if lists {
		schema += "        tags: {type: array, items: {type: string}}\n"
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, string(current)+"          - {target: tags, source: tags, conversion: json_strings, max_bytes: 64, max_items: 3, max_item_bytes: 16}\n")
	}
	if objects {
		schema += "        tags: {type: object}\n"
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, string(current)+"          - {target: tags, source: tags, conversion: json_object, max_bytes: 64, max_nodes: 16, max_depth: 4, max_scalar_bytes: 16, on_empty: omit}\n")
	}
	if prepared {
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(current), "        fields:", "        inputs:\n          - {name: Tags, type: jsonb}\n        fields:", 1)
		changed = strings.Replace(changed, "target: tags, source: tags", "target: tags, input: Tags", 1)
		writeFile(t, servicePath, changed)
	}
	if enums {
		schema = strings.Replace(schema, "id: {type: string}", "id: {type: string, enum: [ready, sent]}", 1)
	}
	if nullable {
		probe.models[0].Fields[0].Pointer = true
		schema = strings.Replace(schema, "id: {type: string}", "id: {type: string, nullable: true}", 1)
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, strings.Replace(string(current), "target: id, source: id", "target: id, source: id, on_absent: emit_null", 1))
	}
	writeFile(t, filepath.Join(input.ProjectDir, "responses.yaml"), schema)
	if result, err := Validate(input); err != nil || result.HasErrors() {
		t.Fatal("valid HTTP mapping rejected", result, err)
	}
	if nullable {
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, strings.Replace(string(current), "on_absent: emit_null", "on_absent: omit", 1))
		if result, err := Validate(input); err != nil || !result.HasErrors() {
			t.Fatal("required nullable omission passed validation", result, err)
		}
		if plan, err := Reconcile(input); err == nil || plan != nil {
			t.Fatal("required nullable omission produced output", plan, err)
		}
		if probe.renders != 0 {
			t.Fatal("nullable validation ran after provider generation")
		}
		writeFile(t, servicePath, string(current))
	}
	if enums {
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, strings.Replace(string(current), "target: id, source: id", "target: id, constant: unknown", 1))
		if result, err := Validate(input); err != nil || !result.HasErrors() {
			t.Fatal("invalid enum passed validation", result, err)
		}
		if plan, err := Reconcile(input); err == nil || plan != nil {
			t.Fatal("invalid enum produced output", plan, err)
		}
		if probe.renders != 0 {
			t.Fatal("enum validation ran after provider generation")
		}
		writeFile(t, servicePath, string(current))
	}
	if prepared {
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, strings.Replace(string(current), "input: Tags", "input: Missing", 1))
		if result, err := Validate(input); err != nil || !result.HasErrors() {
			t.Fatal("undeclared prepared input passed validation", result, err)
		}
		if plan, err := Reconcile(input); err == nil || plan != nil {
			t.Fatal("undeclared prepared input produced output", plan, err)
		}
		if probe.renders != 0 {
			t.Fatal("prepared input validation ran after provider generation")
		}
		writeFile(t, servicePath, string(current))
	}
	if lists || objects {
		diagnostic := "json_strings limits are invalid"
		if objects {
			diagnostic = "json_object limits or empty input policy are invalid"
		}
		current, err := os.ReadFile(servicePath)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, servicePath, strings.Replace(string(current), "max_bytes: 64", "max_bytes: 0", 1))
		if result, err := Validate(input); err != nil || !result.HasErrors() || !strings.Contains(FormatValidation(result), diagnostic) {
			t.Fatal("invalid JSON limit passed validation", result, err)
		}
		if plan, err := Reconcile(input); err == nil || plan != nil || !strings.Contains(err.Error(), diagnostic) {
			t.Fatal("invalid JSON limit produced output", plan, err)
		}
		if probe.renders != 0 {
			t.Fatal("JSON limit validation ran after provider generation")
		}
		writeFile(t, servicePath, string(current))
	}
	writeFile(t, filepath.Join(input.ProjectDir, "responses.yaml"), schema+"        new_field: {type: string}\n")
	result, err := Validate(input)
	if err != nil || !result.HasErrors() || !strings.Contains(FormatValidation(result), `property "new_field" has no mapping`) {
		t.Fatal("new response property did not require a mapping", result, err)
	}
	if plan, err := Reconcile(input); plan != nil || err == nil || !strings.Contains(err.Error(), `property "new_field" has no mapping`) {
		t.Fatal("incomplete response mapping returned an output plan", plan, err)
	}
	if probe.renders != 0 {
		t.Fatal("a provider rendered before response validation completed")
	}
	retained, err := os.ReadFile(filepath.Join(input.ProjectDir, "out/retained.txt"))
	if err != nil || string(retained) != "retained output" {
		t.Fatal("response validation changed existing output", err)
	}
}

// withoutCollections gives the fixture declaration with its collections, the last part of it, removed: an
// application component serves no collection, and checking refuses a collection that no component serves
// (ST-DECL-INV92).
func withoutCollections(t *testing.T, service string) string {
	t.Helper()
	at := strings.Index(service, "\ncollections:\n")
	if at < 0 {
		t.Fatal("the fixture declaration declares no collections")
	}
	return service[:at+1]
}

// withoutHandsWorkTo drops the hands_work_to list of a component's metadata: its key line and the list items after it.
func withoutHandsWorkTo(metadata string) string {
	var out []string
	skipping := false
	for _, line := range strings.Split(metadata, "\n") {
		if line == "hands_work_to:" {
			skipping = true
			continue
		}
		if skipping && strings.HasPrefix(line, "  - ") {
			continue
		}
		skipping = false
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
