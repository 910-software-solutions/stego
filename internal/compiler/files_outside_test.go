package compiler

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// newFilesOutsideProject gives the example service with file fields that keeps them in object storage and scans the
// sounds, which may be large, and a video too. It has a name of its own, because the database roles of a service carry its name and belong to the server,
// which the check of the example service without object storage uses at the same time.
func newFilesOutsideProject(t *testing.T) *wiringProject {
	t.Helper()
	p := newFilesProject(t)
	text := p.read("service.yaml")
	for old, new := range map[string]string{
		"name: files-example\n":       "name: files-outside\n",
		"files: {tenant_bytes: 2GiB}": "files: {tenant_bytes: 2GiB, object_storage: true}",
		// The albums have no preview here, so the sound of the clips is the last file field.
		"      # A list of albums shows the preview of each one, and nobody opened the album.\n      - { name: preview, type: file, max_bytes: 100KiB, media_types: [image/jpeg, image/png], sensitivity: public, counts_as_view: false }\n": "",
		"upload: edit, delete: edit, viewers: edit}\n    public_reasons: {create: a new album": "delete: edit, viewers: edit}\n    public_reasons: {create: a new album",
		"        max_bytes: 25MiB\n": "        max_bytes: 5GiB\n        scan: {provider: clamav, keep_refused: 72h, too_large: accept_video_not_scanned}\n",
		"[audio/flac, audio/wav]":    "[audio/flac, audio/wav, video/mp4]",
		// The file of a document keeps its versions, and has a new name beside its old one in the same version of the API.
		"{ name: content, type: file, ": "{ name: paper, id: content, old_names: [{name: content, last_version: 1}], type: file, versions: keep, ",
		"      album_id: {relation: album, permission: edit}\n    fields:\n      - { name: album_id, type: ref, to: Album }\n      - { name: name, type: string, max_length: 200, format: file_name }\n": "      album_id: {relation: album, permission: edit, at_most: 5}\n    fields:\n      - { name: album_id, type: ref, to: Album }\n      - { name: name, type: string, max_length: 200, format: file_name }\n",
	} {
		if strings.Count(text, old) != 1 {
			t.Fatalf("service.yaml holds %q %d times", old, strings.Count(text, old))
		}
		text = strings.Replace(text, old, new, 1)
	}
	p.write("service.yaml", text)
	return p
}

// filesOutsideChecks are the checks of the example service with object storage and a scan.
var filesOutsideChecks = []string{
	"ST-SUP-RP31-LC06-T10 In a generated service nobody reads a file before its scan is clean, and nobody reads a refused one",
	"ST-SUP-RP31-LC04-T19 In a generated service a file goes to the bucket, a download reads it and a part of it there, and it goes with its row",
	"ST-SUP-RC20-OC67-T09 In a generated service an upload goes on after a break, and only for a person who may upload",
	"ST-SUP-RP31-LC07-T07 In a generated service a file of more than 100 MiB goes straight to the bucket, is scanned and read there, and goes with its row",
	"ST-SUP-RC20-OC74-T20 In a generated service a version that came in parts and an earlier one in the bucket are read by the old and the new name of the field, and go with their row",
	"ST-SUP-RP31-LC04-T20 In a generated service the operator brings the files back to the database",
	"ST-SUP-RC32-OC33-T01 In a generated service 20 creates at one time give an album its 5 clips and no more, and each other one is a 409 that names the field",
	"ST-SUP-RP14-LC01-T05 A generated service with object storage does not start with a missing or a wrong setting of it, and names the setting",
	"ST-SUP-RC01-OC47-T04 A drop of a file field leaves no object of it in the bucket, and the drop of the last one waits until the bucket is empty",
}

// filesOutsideReleases are the releases of the example service with object storage after its first one, in their order:
// the file field of the documents goes, and then the one of the clips, which is the last one of the service. Each one has
// the steps of the ones before it and one step more.
var filesOutsideReleases = []struct{ change, phase string }{
	{"document-content-drop", "expand"},
	{"document-content-drop", "contract"},
	{"clip-sound-drop", "expand"},
	{"clip-sound-drop", "contract"},
}

// filesOutsideRelease gives the project of the release number i of filesOutsideReleases. A command that takes or makes a
// file goes with the field.
func filesOutsideRelease(t *testing.T, i int) *wiringProject {
	t.Helper()
	p := newFilesOutsideProject(t)
	text := p.read("service.yaml")
	cut := func(from, to, by string) {
		t.Helper()
		start := strings.Index(text, from)
		end := strings.Index(text[max(start, 0):], to)
		if start < 0 || end < 0 {
			t.Fatalf("service.yaml has no %q before %q", from, to)
		}
		text = text[:start] + by + text[start+end:]
	}
	fill := func(name string) {
		if err := os.RemoveAll(filepath.Join(p.dir, "fills", name)); err != nil {
			t.Fatal(err)
		}
	}
	changes := "schema_changes:\n  - {id: document-content-drop, kind: drop, entity: Document, field: content, definition: \"file, after name\"}\n"
	cut("  - name: add-cover-sheet\n", "  - name: empty-album\n", "")
	fill("add-cover-sheet")
	cut("      # No sensitivity:", "\ncollections:", "")
	cut("upload: edit, delete: edit, viewers: edit}\n    public_reasons: {create: a new document", "delete: edit, viewers: edit}\n    public_reasons: {create: a new document", "")
	if filesOutsideReleases[i].change == "clip-sound-drop" {
		changes += "  - {id: clip-sound-drop, kind: drop, entity: Clip, field: sound, definition: \"file, after seconds\"}\n"
		cut("  - name: add-clips\n", "  - name: empty-album\n", "")
		fill("add-clips")
		cut("      - name: sound\n", "  - name: Document\n", "\n")
		cut("upload: edit, delete: edit}\n    public_reasons: {create: a new clip", "delete: edit}\n    public_reasons: {create: a new clip", "")
		cut("files: {tenant_bytes", "\nentities:", "")
	}
	history := "schema_history:\n"
	for _, r := range filesOutsideReleases[:i+1] {
		history += "  - {change: " + r.change + ", phase: " + r.phase + "}\n"
	}
	p.write("service.yaml", text+"\n"+changes+history)
	p.useLocalRuntime()
	p.mustQualifyFills()
	return p
}

// TestFilesOutsideService generates the example service with object storage and a scan, builds it, and runs its check
// against local PostgreSQL and SpiceDB servers and against stand-ins of a bucket and of clamd in the process of the
// check. No bucket of a provider is used.
func TestFilesOutsideService(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p := newFilesOutsideProject(t)
	p.useLocalRuntime()
	p.stego("apply")
	for to, from := range map[string]string{
		"files_test.go":            filepath.Join(filesFixture, "check", "files_test.go"),
		"outside_test.go":          filepath.Join(filesFixture, "check", "outside_test.go"),
		"objecttest/objecttest.go": filepath.Join("..", "..", "registry", "runtime", "internal", "objecttest", "objecttest.go"),
	} {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		p.write("out/filescheck/"+to, string(data))
	}
	// The next releases are built beside the first one, one after the other, because they share most packages.
	projects := make([]*wiringProject, len(filesOutsideReleases))
	for i := range filesOutsideReleases {
		projects[i] = filesOutsideRelease(t, i)
	}
	next := func(i int) string { return filepath.Join(projects[i].dir, "bin", "service") }
	built := buildBeside(t, func() error {
		for i, r := range filesOutsideReleases {
			if err := projects[i].release(next(i)); err != nil {
				return fmt.Errorf("the release %s of %s: %w", r.phase, r.change, err)
			}
		}
		return nil
	})
	p.goCommand("mod", "tidy")
	binary := filepath.Join(p.dir, "bin", "service")
	p.goCommand("build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
	p.goCommand("vet", "-trimpath", "./out/...")
	if err := built(); err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RP14-LC27-T11 The binary of a service with object storage, a scan and a secret key ring passes its start check with no setting read", func(t *testing.T) {
		if records, output, err := runStart(binary, hostSettings, "check"); err != nil || len(records) != 0 {
			t.Errorf("the start check of the service with files: %v\n%s", err, output)
		}
	})
	endpoint, key := startWiringSpiceDB(t)
	run := exec.Command(wiringPinnedGo(), "test", "-trimpath", "-count=1", "-timeout=480s", "-v", "-run", "^TestFilesOutside$", "./out/filescheck")
	run.Dir = p.dir
	run.Env = localtest.GoEnv(wiringPath(), "GOFLAGS=-mod=mod", "STEGO_TEST_POSTGRES_DSN="+localtest.PostgresDSN(t),
		"STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_FILES_BINARY="+binary,
		"STEGO_FILES_DROP_BINARY="+next(0), "STEGO_FILES_DROPPED_BINARY="+next(1), "STEGO_FILES_LAST_BINARY="+next(2), "STEGO_FILES_NONE_BINARY="+next(3))
	output, err := run.CombinedOutput()
	if err != nil {
		t.Errorf("the check of the generated service: %v\n%s", err, output)
	}
	for _, id := range filesOutsideChecks {
		t.Run(id, func(t *testing.T) {
			if !strings.Contains(string(output), "--- PASS: TestFilesOutside/"+strings.ReplaceAll(id, " ", "_")+" ") {
				t.Error("the check of the generated service did not run and pass")
			}
		})
	}
}

func TestNoFilesOutside(t *testing.T) {
	if testing.Short() {
		t.Skip("generates two services")
	}
	t.Parallel()
	var document []byte
	t.Run("ST-SUP-RP31-LC04-T21 A service with files that declares no object storage and no scan gets no setting, need, route, job or client of them", func(t *testing.T) {
		// The words of the generated code, the API document and the deployment that only the two switches bring.
		words := []string{"files/objectstore", "files/clamav", "STEGO_FILES_STORE_", "STEGO_FILES_FORMER_", "STEGO_FILES_HOME", "STEGO_FILES_CLAMAV_ADDRESS", "files-store",
			"ObjectStorage", "ReadFileStoreSettings", "ReadFileScanners", "CheckedField", "Scan: true", "ReadLargeFileSettings", "LargeVideo", "file.not_scannable", "ServeResumableUpload", "Ranges:",
			"uploads/{upload}", "Upload-Complete", "partial-upload", "Content-Range", "file.waiting", "uploadID"}
		if found := filesHeld(t, newFilesProject(t), words); len(found) != 0 {
			t.Errorf("a service with neither holds %v", found)
		}
		// The same search finds each word in the service with both, so it proves something.
		outside := newFilesOutsideProject(t)
		with := filesHeld(t, outside, words)
		for _, word := range words {
			if with[word] == "" {
				t.Errorf("the service with both does not hold %s", word)
			}
		}
		document = []byte(outside.read("out/internal/api/openapi.json"))
	})
	t.Run("ST-SUP-RC06-OC16-T01 The clients of a service with object storage come from its own document, with one upload and one download for each file", func(t *testing.T) {
		if document == nil {
			t.Fatal("the service with object storage has no document")
		}
		ctx := gen.Context{ModuleName: "example.com/client", OutputNamespace: "sdk", ComponentConfig: map[string]any{"document": "api.json"}, Inputs: map[string][]byte{"api.json": document}}
		for name, client := range map[string]interface {
			Generate(gen.Context) ([]gen.File, *gen.Wiring, error)
		}{"Go": new(gosdk.Generator), "browser": new(typescriptsdk.Generator)} {
			files, _, err := client.Generate(ctx)
			if err != nil {
				t.Errorf("the %s client: %v", name, err)
				continue
			}
			var text strings.Builder
			for _, file := range files {
				if !strings.HasSuffix(file.Path, "/wire/api.go") {
					text.Write(file.Bytes())
				}
			}
			for _, word := range []string{"uploadClipsSound", "downloadClipsSound", "uploadDocumentsPaper", "downloadDocumentsPaperVersion", "listDocumentsPaperVersions"} {
				if !strings.Contains(strings.ToLower(text.String()), strings.ToLower(word)) {
					t.Errorf("the %s client has no %s", name, word)
				}
			}
			for _, word := range []string{"checkClipsSoundUpload", "continueClipsSoundUpload", "cancelClipsSoundUpload", "DocumentsContent"} {
				if strings.Contains(strings.ToLower(text.String()), strings.ToLower(word)) {
					t.Errorf("the %s client has %s", name, word)
				}
			}
		}
	})
}
