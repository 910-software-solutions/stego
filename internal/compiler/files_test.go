package compiler

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// filesFixture is the example service with file fields: its project files and the check that runs in its module.
const filesFixture = "testdata/files"

// newFilesProject gives the example service with file fields in a project folder of its own.
func newFilesProject(t *testing.T) *wiringProject {
	t.Helper()
	p := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join(filesFixture, "project"))); err != nil {
		t.Fatal(err)
	}
	return p
}

// filesReleases are the releases of the example service after its first one, in their order: the file field content of
// the documents gets the name paper, goes, and a new field gets the name content. Each one has the steps of the ones
// before it and one step more.
var filesReleases = []struct{ env, change, phase string }{
	{"STEGO_FILES_RENAME_BINARY", "document-paper-rename", "expand"},
	{"STEGO_FILES_RENAMED_BINARY", "document-paper-rename", "contract"},
	{"STEGO_FILES_DROP_BINARY", "document-paper-drop", "expand"},
	{"STEGO_FILES_DROPPED_BINARY", "document-paper-drop", "contract"},
	{"STEGO_FILES_AGAIN_BINARY", "document-content-add", "expand"},
}

// filesRelease gives the project of the release number i of filesReleases. The command that writes the file field of the
// documents goes with the field.
func filesRelease(t *testing.T, i int) *wiringProject {
	t.Helper()
	const field = "      - { name: content, type: file, media_types: [application/pdf, image/jpeg, image/png], name_from: name }\n"
	p := newFilesProject(t)
	text := p.read("service.yaml")
	replace := func(old, by string) {
		if strings.Count(text, old) != 1 {
			t.Fatalf("service.yaml has %d of %q, want one", strings.Count(text, old), old)
		}
		text = strings.Replace(text, old, by, 1)
	}
	declared := map[string]string{
		"document-paper-rename": "{id: document-paper-rename, kind: rename, entity: Document, field: paper, from: content}",
		"document-paper-drop":   "{id: document-paper-drop, kind: drop, entity: Document, field: paper, definition: \"file, after name\"}",
		"document-content-add":  "{id: document-content-add, kind: add, entity: Document, field: content}",
	}
	changes, history := "schema_changes:\n", "schema_history:\n"
	for k, r := range filesReleases[:i+1] {
		if k == 0 || filesReleases[k-1].change != r.change {
			changes += "  - " + declared[r.change] + "\n"
		}
		history += "  - {change: " + r.change + ", phase: " + r.phase + "}\n"
	}
	switch filesReleases[i].change {
	case "document-paper-rename":
		replace(field, strings.Replace(field, "name: content", "name: paper", 1))
	default:
		from, to := strings.Index(text, "  - name: add-cover-sheet\n"), strings.Index(text, "  - name: empty-album\n")
		if from < 0 || to < from {
			t.Fatal("service.yaml has no command add-cover-sheet before empty-album")
		}
		text = text[:from] + text[to:]
		if err := os.RemoveAll(filepath.Join(p.dir, "fills", "add-cover-sheet")); err != nil {
			t.Fatal(err)
		}
		if filesReleases[i].change == "document-paper-drop" {
			replace(field, "")
			replace("permissions: {create: public, read: view, list: view, upload: edit, delete: edit}\n    public_reasons: {create: a new document",
				"permissions: {create: public, read: view, list: view, delete: edit}\n    public_reasons: {create: a new document")
		}
	}
	p.write("service.yaml", text+"\n"+changes+history)
	p.useLocalRuntime()
	p.mustQualifyFills()
	return p
}

// filesChecks are the checks of the example service with file fields, each with the ID of the test record it proves.
var filesChecks = []string{
	"ST-SUP-RC20-OC63-T13 A generated service takes a file at its route and shows only its state, size, type and hash in the row",
	"ST-SUP-RC20-OC64-T07 A stranger, a person of another tenant and a path of another parent get 404 for the upload and the download",
	"ST-SUP-RC20-OC63-T14 An upload of another type, with no length or over the size, and a patch of the file, leave nothing",
	"ST-SUP-RC20-OC63-T15 In a generated service the same bytes change nothing and other bytes give 409",
	"ST-SUP-RC20-OC66-T05 A generated command takes 1,000 files in one request, and a replay gives the same answer",
	"ST-SUP-RC20-OC66-T06 A generated command whose files do not fit its request adds nothing",
	"ST-SUP-RC20-OC64-T08 A command writes a file, and its download writes one audit row when it is personal data",
	"ST-SUP-RP31-LC03-T03 A parent with 4,000 files goes in steps of 1,000, and no file stays",
	"ST-SUP-RC20-OC65-T09 The number of the deployment bounds the files of a tenant, and a delete gives the space back",
	"ST-SUP-RP31-LC02-T10 The controller removes an old upload, and moves each file key to the new key of the ring",
	"ST-SUP-RC20-OC65-T10 A setting of the files that is no number, or that the memory cannot hold, stops the start at its stage",
	"ST-SUP-RP31-LC02-T13 A renamed file field keeps its files, and the upload, the download and the delete go on in each release",
	"ST-SUP-RC01-OC47-T03 A drop of a file field waits while a file of it is left, and then leaves no file and no used space",
	"ST-SUP-RP31-LC02-T14 A new file field with the name of a field of before sees no file of it",
}

// TestFilesService generates the example service with file fields, builds it, and runs its check in its module: the
// check runs the migration job and the binary against a local PostgreSQL server and a local SpiceDB container. A missing
// server fails the test: a missing result is not a pass.
func TestFilesService(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p := newFilesProject(t)
	p.useLocalRuntime()
	p.stego("apply")
	check, err := os.ReadFile(filepath.Join(filesFixture, "check", "files_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	p.write("out/filescheck/files_test.go", string(check))
	// The next releases are built beside the first one, one after the other, because they share most packages.
	var next []string
	projects := map[string]*wiringProject{}
	for i, r := range filesReleases {
		projects[r.env] = filesRelease(t, i)
		next = append(next, r.env+"="+filepath.Join(projects[r.env].dir, "bin", "service"))
	}
	built := buildBeside(t, func() error {
		for _, r := range filesReleases {
			if err := projects[r.env].release(filepath.Join(projects[r.env].dir, "bin", "service")); err != nil {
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
	if dir := os.Getenv("STEGO_KEEP"); dir != "" {
		_ = os.CopyFS(dir, os.DirFS(p.dir))
	}
	endpoint, key := startWiringSpiceDB(t)
	run := exec.Command(wiringPinnedGo(), "test", "-trimpath", "-count=1", "-timeout=480s", "-v", "./out/filescheck")
	run.Dir = p.dir
	run.Env = append(localtest.GoEnv(wiringPath(), "GOFLAGS=-mod=mod", "STEGO_TEST_POSTGRES_DSN="+localtest.PostgresDSN(t), "STEGO_TEST_SPICEDB="+endpoint,
		"STEGO_TEST_SPICEDB_KEY="+key, "STEGO_FILES_BINARY="+binary), next...)
	output, err := run.CombinedOutput()
	if err != nil {
		t.Errorf("the check of the generated service: %v\n%s", err, output)
	}
	for _, id := range filesChecks {
		t.Run(id, func(t *testing.T) {
			if !strings.Contains(string(output), "--- PASS: TestFiles/"+strings.ReplaceAll(id, " ", "_")+" ") {
				t.Error("the check of the generated service did not run and pass")
			}
		})
	}
}

func TestNoFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("generates two services")
	}
	t.Parallel()
	t.Run("ST-SUP-RP31-LC02-T11 A service with no file field gets no table, route, job, setting or permission of files", func(t *testing.T) {
		// The words of the generated code, the API document, the deployment and the clients that only files bring.
		words := []string{"registry/runtime/files", "STEGO_FILES_", "FileParts", "ReadFileSettings", "ServeUpload", "ServeDownload",
			"multipart/form-data", "RequestFiles", "DeleteRows", "x-stego-upload", "files.File"}
		held := func(p *wiringProject) map[string]string {
			p.useLocalRuntime()
			p.stego("apply")
			found := map[string]string{}
			for _, folder := range []string{"out", "deploy", "architecture"} {
				err := filepath.WalkDir(filepath.Join(p.dir, folder), func(name string, entry os.DirEntry, err error) error {
					if err != nil || entry.IsDir() {
						return err
					}
					data, err := os.ReadFile(name)
					for _, word := range words {
						if strings.Contains(string(data), word) {
							found[word] = strings.TrimPrefix(name, p.dir)
						}
					}
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			return found
		}
		if found := held(newWiringProject(t, stegoBinary(t), runtimeArchetype)); len(found) != 0 {
			t.Errorf("a service with no file field holds %v", found)
		}
		// The same search finds each word in the example with files, so it proves something.
		with := held(newFilesProject(t))
		for _, word := range words {
			if with[word] == "" {
				t.Errorf("the example with files does not hold %s", word)
			}
		}
	})
}
