package typescriptsdk

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
)

// resumable is the fixture with an upload that can continue, as the rest-api component writes it for object storage.
func resumable(t *testing.T) gen.Context {
	t.Helper()
	ctx := fixture()
	name := ctx.ComponentConfig["document"].(string)
	text := string(ctx.Inputs[name])
	for old, new := range map[string]string{
		"maxLength: 3145728":                "maxLength: 31457280",
		"      operationId: downloadScan\n": "      operationId: downloadScan\n",
		"  /api/records/{id}/anything:\n": `  /api/records/{id}/scan/uploads/{upload}:
    head:
      operationId: showRecordsScanUpload
      parameters: [{name: id, in: path, required: true, schema: {type: string}}, {name: upload, in: path, required: true, schema: {type: string}}]
      responses: {'204': {description: There}}
    patch:
      operationId: continueRecordsScanUpload
      parameters: [{name: id, in: path, required: true, schema: {type: string}}, {name: upload, in: path, required: true, schema: {type: string}}, {name: Upload-Offset, in: header, required: true, schema: {type: integer}}]
      requestBody: {required: true, content: {application/partial-upload: {schema: {type: string, format: binary, maxLength: 31457280}}}}
      responses: {'204': {description: Stored}}
    delete:
      operationId: cancelRecordsScanUpload
      parameters: [{name: id, in: path, required: true, schema: {type: string}}, {name: upload, in: path, required: true, schema: {type: string}}]
      responses: {'204': {description: Gone}}
  /api/records/{id}/anything:
`,
		"        '304': {description: The same file}\n":                       "        '304': {description: The same file}\n        '206': {description: A part, content: {application/pdf: {schema: {type: string, format: binary, maxLength: 31457280}}}}\n",
		"        - {name: Repr-Digest, in: header, schema: {type: string}}\n": "        - {name: Repr-Digest, in: header, schema: {type: string}}\n        - {name: Upload-Complete, in: header, schema: {type: string}}\n        - {name: Upload-Length, in: header, schema: {type: integer}}\n        - {name: Stego-Tenant, in: header, schema: {type: string}}\n        - {name: If-Match, in: header, schema: {type: string}}\n",
	} {
		if !strings.Contains(text, old) {
			t.Fatalf("the fixture has no %q", old)
		}
		text = strings.ReplaceAll(text, old, new)
	}
	inputs := map[string][]byte{}
	for k, v := range ctx.Inputs {
		inputs[k] = v
	}
	inputs[name] = []byte(text)
	ctx.Inputs = inputs
	return ctx
}

func TestResume(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
			t.Fatal("Node.js is required")
		}
		t.Skip("Node.js is unavailable")
	}
	project := t.TempDir()
	files, _, err := new(Generator).Generate(resumable(t))
	if err != nil {
		t.Fatal(err)
	}
	test, err := os.ReadFile("testdata/resume.test.mjs")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{files[0].Path: files[0].Bytes(), files[1].Path: files[1].Bytes(), files[2].Path: files[2].Bytes(), "resume.test.mjs": test,
		"usage.mts": []byte("import {createBrowserClient} from './sdk/index.js';\nconst client = createBrowserClient();\nawait client.uploadScan({id: 'r1', file: new Blob()}, {onProgress: (stored, size) => { const n: number = stored + size; void n; }});\n// @ts-expect-error Only an upload that can continue tells its progress.\nclient.uploadAnything({id: 'r1', file: new Blob()}, {onProgress: () => {}});\n")} {
		path := filepath.Join(project, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, node, args...)
		cmd.Dir = project
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the generated client: %v\n%s", err, out)
		}
	}
	run("--test", "resume.test.mjs")
	if tsc, _ := filepath.Abs("testdata/node_modules/typescript/lib/tsc.js"); fileThere(tsc) {
		run(tsc, "--strict", "--noEmit", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext", "usage.mts")
	}
}

func fileThere(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func TestNoResume(t *testing.T) {
	t.Run("ST-SUP-RC24-OC20-T04 A client of a document with no upload that can continue holds no part of it", func(t *testing.T) {
		words := []string{"onProgress", "Upload-Complete", "partial-upload", `uploads\/`, "file.offset", "resume"}
		held := func(ctx gen.Context) (found []string) {
			files, _, err := new(Generator).Generate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range words {
				if strings.Contains(string(files[0].Bytes())+string(files[1].Bytes()), word) {
					found = append(found, word)
				}
			}
			return found
		}
		if found := held(fixture()); len(found) != 0 {
			t.Errorf("the client holds %v", found)
		}
		if found := held(resumable(t)); len(found) != len(words) {
			t.Errorf("the client with an upload that can continue holds only %v", found)
		}
	})
}
