package typescriptsdk

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
)

const sample = `openapi: 3.0.3
info: {title: Records, version: '1'}
paths:
  /api/prototype:
    get:
      operationId: __proto__
      responses:
        '200':
          description: Found
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Record'}
  /api/records:
    post:
      operationId: createRecord
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Record'}
      responses:
        '201':
          description: Created
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Record'}
  /api/records/{id}:
    get:
      operationId: getRecord
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
        - {name: search, in: query, schema: {type: string}}
      responses:
        '200':
          description: Found
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Record'}
    delete:
      operationId: deleteRecord
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses:
        '204': {description: Deleted}
    put:
      operationId: replaceRecord
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
        - {name: If-Match, in: header, required: true, schema: {type: string}, x-stego-row-version: true}
      responses:
        '204': {description: Replaced}
  /api/records/{id}/archive:
    post:
      operationId: archiveRecord
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
        - {name: Idempotency-Key, in: header, required: true, schema: {type: string}}
        - {name: Prefer, in: header, schema: {type: string}}
      responses:
        '204': {description: Archived}
  /api/records/{id}/scan:
    get:
      operationId: downloadScan
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses:
        '200':
          description: The bytes
          content:
            application/pdf: {schema: {type: string, format: binary, maxLength: 3145728}}
            image/png: {schema: {type: string, format: binary, maxLength: 3145728}}
        '304': {description: The same file}
    put:
      operationId: uploadScan
      x-stego-upload: true
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
        - {name: Repr-Digest, in: header, schema: {type: string}}
        - {name: Prefer, in: header, schema: {type: string}}
      requestBody:
        required: true
        content:
          application/pdf: {schema: {type: string, format: binary, maxLength: 3145728}}
          image/png: {schema: {type: string, format: binary, maxLength: 3145728}}
      responses:
        '200': {description: The same file, content: {application/json: {schema: {$ref: '#/components/schemas/File'}}}}
        '201': {description: Stored, content: {application/json: {schema: {$ref: '#/components/schemas/File'}}}}
  /api/records/{id}/anything:
    put:
      operationId: uploadAnything
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      requestBody:
        required: true
        content:
          '*/*': {schema: {type: string, format: binary, maxLength: 100}}
      responses:
        '201': {description: Stored, content: {application/json: {schema: {$ref: '#/components/schemas/File'}}}}
  /api/records:addScans:
    post:
      operationId: addScans
      requestBody:
        required: true
        content:
          application/json: {schema: {$ref: '#/components/schemas/AddScans'}}
          multipart/form-data:
            schema:
              type: object
              required: [request]
              properties: {request: {$ref: '#/components/schemas/AddScans'}}
              additionalProperties: {type: string, format: binary, maxLength: 1048576}
      responses:
        '200': {description: Added, content: {application/json: {schema: {$ref: '#/components/schemas/File'}}}}
  /api/records:importScans:
    post:
      operationId: importScans
      requestBody:
        required: true
        content:
          multipart/form-data:
            schema:
              type: object
              required: [request]
              properties: {request: {$ref: '#/components/schemas/AddScans'}}
              additionalProperties: {type: string, format: binary, maxLength: 1048576}
      responses:
        '200': {description: Added, content: {application/json: {schema: {$ref: '#/components/schemas/File'}}}}
components:
  schemas:
    File:
      type: object
      additionalProperties: false
      required: [state]
      properties: {state: {type: string}}
    AddScans:
      type: object
      additionalProperties: false
      properties: {names: {type: array, items: {type: string, maxLength: 100}}}
    Record:
      type: object
      additionalProperties: false
      required: [id, name, count, enabled, server_id]
      properties:
        server_id: {type: string, readOnly: true}
        secret: {type: string, writeOnly: true}
        id: {type: string}
        name: {type: string, minLength: 1, maxLength: 200}
        count: {type: integer, minimum: 0}
        enabled: {type: boolean}
        description: {type: string, nullable: true}
        created_at: {type: string, format: date-time}
        mode: {type: string, nullable: true, enum: [ready]}
        endpoint: {type: string, format: uri}
        ref: {type: string, format: uuid}
        blob: {type: string, format: byte}
        big: {type: string, format: int64}
`

func fixture() gen.Context {
	return gen.Context{ModuleName: "example.com/records", OutDirName: "out", OutputNamespace: "sdk", ComponentConfig: map[string]any{"document": "api.yaml", "error_codes": []any{"record_name_exists", "record.not_draft"}}, Inputs: map[string][]byte{"api.yaml": []byte(sample)}}
}
func TestGeneration(t *testing.T) {
	ctx := fixture()
	g := new(Generator)
	files, w, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	again, other, err := g.Generate(ctx)
	if err != nil || !reflect.DeepEqual(files, again) || !reflect.DeepEqual(w, other) {
		t.Fatal("generation changed", err)
	}
	if len(files) != 3 {
		t.Fatal("unexpected output")
	}
	for _, change := range []struct{ old, new string }{{"count: {type: integer, minimum: 0}", "count: {type: integer, minimum: 0, pattern: '^[0-9]+$'}"}, {"operationId: createRecord", "operationId: session"}, {"operationId: createRecord", "operationId: login"}, {"in: path", "in: cookie"}, {"format: date-time", "format: unknown"}, {"minLength: 1", "minLenght: 1"}, {"type: string, minLength: 1, maxLength: 200", "minLength: 1"}, {"schema: {type: string}", "schema: {type: string, nullable: true}"}} {
		c := fixture()
		c.Inputs["api.yaml"] = []byte(strings.ReplaceAll(sample, change.old, change.new))
		if g.ValidateContext(c) == nil {
			t.Fatalf("invalid contract accepted: %s", change.new)
		}
	}
}
func TestStrictRequest(t *testing.T) {
	t.Run("ST-SUP-RC20-OC55-T04 The TypeScript client is made from a document whose closed request schemas hold x-kept and x-output-only members", func(t *testing.T) {
		document := strings.Replace(sample, `            schema: {$ref: '#/components/schemas/Record'}
      responses:
        '201':`, `            schema: {$ref: '#/components/schemas/RecordCreateRequest'}
      responses:
        '201':`, 1) + `    RecordCreateRequest:
      type: object
      additionalProperties: false
      required: [name]
      properties:
        kind: {type: string, enum: [Record]}
        name: {type: string}
        mode: {type: string, x-kept: true, description: The body may leave it out or give its default.}
        id: {nullable: true, x-output-only: true, description: The server sets this member.}
`
		c := fixture()
		c.Inputs["api.yaml"] = []byte(document)
		g := new(Generator)
		if err := g.ValidateContext(c); err != nil {
			t.Fatalf("a document with a closed request schema is refused: %v", err)
		}
		files, _, err := g.Generate(c)
		if err != nil || len(files) != 3 {
			t.Fatalf("the client of a document with a closed request schema: %d files, %v", len(files), err)
		}
		c.Inputs["api.yaml"] = []byte(strings.Replace(document, "x-output-only: true", "x-other: true", 1))
		if g.ValidateContext(c) == nil {
			t.Error("a document with the extension x-other passed preflight")
		}
	})
}

func TestGeneratedRuntime(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
			t.Fatal("Node.js is required")
		}
		t.Skip("Node.js is unavailable")
	}
	project := t.TempDir()
	files, _, err := new(Generator).Generate(fixture())
	if err != nil {
		t.Fatal(err)
	}
	sessionFiles, err := BrowserSessionFiles("session", "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, sessionFiles...)
	for _, f := range files {
		name := filepath.Join(project, f.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, f.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"runtime.test.mjs", "usage.mts", "session.test.mjs", "session-usage.mts"} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, node, args...)
		cmd.Dir = project
		cmd.Env = append(os.Environ(), "NODE_OPTIONS=--max-old-space-size=256")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("generated SDK check: %v\n%s", err, out)
		} else {
			t.Logf("%s", out)
		}
	}
	run("--test", "runtime.test.mjs")
	run("--test", "session.test.mjs")
	tsc := os.Getenv("STEGO_TEST_TSC_FILE")
	if tsc == "" {
		tsc, _ = filepath.Abs("testdata/node_modules/typescript/lib/tsc.js")
	}
	if _, err := os.Stat(tsc); err != nil {
		if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
			t.Fatal("TypeScript compiler fixture is required")
		}
		t.Log("TypeScript compiler check was not run")
		return
	}
	run(tsc, "--strict", "--noEmit", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext", "usage.mts")
	run(tsc, "--strict", "--noEmit", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext", "session-usage.mts")
}

func TestHeaderParameters(t *testing.T) {
	t.Run("ST-SUP-RC24-OC15-T02 Generation takes only the header parameters that the browser backend forwards, each under its own input name", func(t *testing.T) {
		g := new(Generator)
		c, err := compile(fixture())
		if err != nil {
			t.Fatal(err)
		}
		var headers []string
		for _, p := range c.Operations["archiveRecord"].Parameters {
			if p.In == "header" {
				headers = append(headers, p.Name+"="+p.Header)
			}
		}
		if want := []string{"idempotencyKey=Idempotency-Key", "prefer=Prefer"}; !reflect.DeepEqual(headers, want) {
			t.Errorf("the header parameters of archiveRecord are %v, want %v", headers, want)
		}
		for _, change := range []struct{ old, new string }{
			{"name: Prefer, in: header", "name: X-Tenant, in: header"},
			{"name: Prefer, in: header", "name: Authorization, in: header"},
			{"name: Prefer, in: header, schema: {type: string}", "name: Prefer, in: header, schema: {type: integer}"},
			{"- {name: Prefer, in: header, schema: {type: string}}", "- {name: Prefer, in: header, schema: {type: string}}\n        - {name: idempotencyKey, in: query, schema: {type: string}}"},
		} {
			ctx := fixture()
			ctx.Inputs["api.yaml"] = []byte(strings.Replace(sample, change.old, change.new, 1))
			if g.ValidateContext(ctx) == nil {
				t.Errorf("a document with %s is accepted", change.new)
			}
		}
	})
}

func TestTenantHeader(t *testing.T) {
	t.Run("ST-SUP-RC24-OC15-T03 A required Stego-Tenant is a required input of the operation, and an operation without it takes none", func(t *testing.T) {
		ctx := fixture()
		ctx.Inputs["api.yaml"] = []byte(strings.Replace(sample, "- {name: Prefer, in: header, schema: {type: string}}", "- {name: Stego-Tenant, in: header, required: true, schema: {type: string}}", 1))
		c, err := compile(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for name, o := range c.Operations {
			for _, p := range o.Parameters {
				if p.Header != "Stego-Tenant" {
					continue
				}
				found++
				if name != "archiveRecord" || p.Name != "stegoTenant" || !p.Required {
					t.Errorf("the operation %s takes %+v, want archiveRecord with the required input stegoTenant", name, p)
				}
			}
		}
		if found != 1 {
			t.Errorf("%d operations take the tenant, want 1", found)
		}
	})
}

func TestServiceDocument(t *testing.T) {
	t.Run("ST-SUP-RC24-OC14-T01 With no document the browser client is made from the service's own OpenAPI document, and with neither it is refused", func(t *testing.T) {
		g := new(Generator)
		want, _, err := g.Generate(fixture())
		if err != nil {
			t.Fatal(err)
		}
		own := fixture()
		own.ComponentConfig = map[string]any{"error_codes": []any{"record_name_exists", "record.not_draft"}}
		own.Inputs, own.ServiceOpenAPI = nil, []byte(sample)
		if names, err := g.InputFiles(own.ComponentConfig); err != nil || len(names) != 0 {
			t.Fatalf("with no document the SDK names the inputs %v, %v; want none", names, err)
		}
		got, _, err := g.Generate(own)
		if err != nil {
			t.Fatalf("the client of the service's own document: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Error("the client of the service's own document differs from the client of the same document given as a file")
		}
		own.ServiceOpenAPI = nil
		if err := g.ValidateContext(own); err == nil || !strings.Contains(err.Error(), "the setting document") {
			t.Errorf("with no document and no service document the SDK gives %v, want a refusal that names the setting", err)
		}
	})
}

func TestErrorCodeConfiguration(t *testing.T) {
	g := new(Generator)
	for _, value := range []any{"wrong", []any{""}, []any{"Bad-Code"}, []any{".record"}, []any{"record/not_draft"}, []any{"same", "same"}, []any{1}, []any{strings.Repeat("a", 129)}, make([]any, 65)} {
		ctx := fixture()
		ctx.ComponentConfig["error_codes"] = value
		if g.ValidateContext(ctx) == nil {
			t.Fatalf("invalid error_codes accepted: %v", value)
		}
	}
	ctx := fixture()
	delete(ctx.ComponentConfig, "error_codes")
	if _, _, err := g.Generate(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestFixedCodes(t *testing.T) {
	for _, c := range []struct{ id, code string }{
		{"ST-SUP-RC24-OC16-T01 The browser client lists the code revocation_pending, with or without declared codes, once and in order", "revocation_pending"},
		{"ST-SUP-RC24-OC19-T01 The browser client lists the code reference.in_use, with or without declared codes, once and in order", "reference.in_use"},
	} {
		t.Run(c.id, func(t *testing.T) {
			for _, declared := range []any{nil, []any{"record_name_exists", "zebra"}, []any{c.code, "a_code"}} {
				config := map[string]any{}
				if declared != nil {
					config["error_codes"] = declared
				}
				codes, err := errorCodes(config)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.IsSorted(codes) || slices.Index(codes, c.code) < 0 || len(codes) != len(slices.Compact(slices.Clone(codes))) {
					t.Fatalf("with error_codes %v the client lists %v, want %s once, in order", declared, codes, c.code)
				}
			}
			ctx := fixture()
			delete(ctx.ComponentConfig, "error_codes")
			files, _, err := new(Generator).Generate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range files {
				// The contract is JSON in a quoted JavaScript string, so the quotes of a code have a backslash.
				if text := string(f.Content); strings.Contains(text, "errorCodes") && strings.Contains(text, `\"`+c.code+`\"`) {
					found = true
				}
			}
			if !found {
				t.Fatalf("no emitted file lists %s", c.code)
			}
		})
	}
}

func TestRateLimitCodes(t *testing.T) {
	t.Run("ST-SUP-RC24-OC17-T02 The browser client lists the two codes of the rate limits, with or without declared codes, once and in order", func(t *testing.T) {
		for _, declared := range []any{nil, []any{"record_name_exists"}, []any{"rate.tenant_limited", "a_code"}} {
			config := map[string]any{}
			if declared != nil {
				config["error_codes"] = declared
			}
			codes, err := errorCodes(config)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.IsSorted(codes) || !slices.Contains(codes, "rate.caller_limited") || !slices.Contains(codes, "rate.tenant_limited") || len(codes) != len(slices.Compact(slices.Clone(codes))) {
				t.Errorf("with error_codes %v the client lists %v, want the two codes once, in order", declared, codes)
			}
		}
	})
}

func TestPattern(t *testing.T) {
	t.Run("ST-SUP-RC24-OC14-T03 A document whose string member has a pattern is made into a client that does not hold or check the pattern", func(t *testing.T) {
		// walkthrough 29, TS-PATTERN: the rest-api document of a field with a pattern gives the pattern.
		const pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}$"
		const evil = "(a+)+$"
		document := strings.Replace(sample, "type: string, minLength: 1, maxLength: 200", "type: string, minLength: 1, maxLength: 200, pattern: '"+pattern+"'", 1)
		document = strings.Replace(document, "endpoint: {type: string, format: uri}", "endpoint: {type: string, format: uri, pattern: '"+evil+"'}", 1)
		if document == sample || !strings.Contains(document, evil) {
			t.Fatal("the sample document has no member to give a pattern")
		}
		c := fixture()
		c.Inputs["api.yaml"] = []byte(document)
		g := &Generator{}
		if err := g.ValidateContext(c); err != nil {
			t.Fatalf("a document with a string pattern is refused: %v", err)
		}
		files, _, err := g.Generate(c)
		if err != nil {
			t.Fatal(err)
		}
		plain := fixture()
		want, _, err := g.Generate(plain)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(files, want) {
			t.Fatal("the client of a document with patterns is not the client of the same document with no pattern")
		}
		for _, f := range files {
			if strings.Contains(string(f.Content), "pattern") {
				t.Fatalf("%s names a pattern", f.Path)
			}
		}
		// The check of a schema only reads it; a step of its own removes the pattern (infra review of PR #25).
		member := map[string]any{"type": "string", "pattern": evil}
		checked := schema{"type": "object", "properties": map[string]any{"name": member}}
		if err := checkSchema(checked, nil, 0); err != nil || member["pattern"] != evil {
			t.Fatalf("the check of a schema gave %v and changed it: %v", err, checked)
		}
		// A pattern in each other place of a schema that the client holds: an array item, a map value, a parameter,
		// a response and a member of allOf, oneOf and anyOf (security review sec-65).
		nested := sample
		for _, change := range []struct{ old, new string }{
			{"        big: {type: string, format: int64}\n", "        big: {type: string, format: int64}\n        tags: {type: array, items: {type: string}}\n        labels: {type: object, additionalProperties: {type: string}}\n        all: {allOf: [{type: string}]}\n        one: {oneOf: [{type: string}, {type: integer}]}\n        any: {anyOf: [{type: string}, {type: integer}]}\n"},
			{"      operationId: __proto__\n      responses:\n        '200':\n          description: Found\n          content:\n            application/json:\n              schema: {$ref: '#/components/schemas/Record'}\n", "      operationId: __proto__\n      responses:\n        '200':\n          description: Found\n          content:\n            application/json:\n              schema: {type: object, properties: {code: {type: string}}}\n"},
		} {
			if !strings.Contains(nested, change.old) {
				t.Fatalf("the sample document has no %q", change.old)
			}
			nested = strings.Replace(nested, change.old, change.new, 1)
		}
		c = fixture()
		c.Inputs["api.yaml"] = []byte(nested)
		want, _, err = g.Generate(c)
		if err != nil {
			t.Fatalf("the document with nested schemas is refused: %v", err)
		}
		for place, change := range map[string]struct{ old, new string }{
			"an array item":   {"items: {type: string}", "items: {type: string, pattern: '" + evil + "'}"},
			"a map value":     {"additionalProperties: {type: string}", "additionalProperties: {type: string, pattern: '" + evil + "'}"},
			"a parameter":     {"{name: search, in: query, schema: {type: string}}", "{name: search, in: query, schema: {type: string, pattern: '" + evil + "'}}"},
			"a response":      {"code: {type: string}", "code: {type: string, pattern: '" + evil + "'}"},
			"an allOf member": {"allOf: [{type: string}]", "allOf: [{type: string, pattern: '" + evil + "'}]"},
			"a oneOf member":  {"oneOf: [{type: string}, ", "oneOf: [{type: string, pattern: '" + evil + "'}, "},
			"an anyOf member": {"anyOf: [{type: string}, ", "anyOf: [{type: string, pattern: '" + evil + "'}, "},
		} {
			if strings.Count(nested, change.old) != 1 {
				t.Fatalf("%s: the document has %d of %q", place, strings.Count(nested, change.old), change.old)
			}
			c := fixture()
			c.Inputs["api.yaml"] = []byte(strings.Replace(nested, change.old, change.new, 1))
			files, _, err := g.Generate(c)
			if err != nil {
				t.Errorf("a document with a pattern in %s is refused: %v", place, err)
				continue
			}
			if !reflect.DeepEqual(files, want) {
				t.Errorf("the client of a document with a pattern in %s is not the client of the same document with no pattern", place)
			}
		}
	})
}
