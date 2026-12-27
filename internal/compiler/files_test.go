package compiler

import (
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

// filesDropRelease gives a release of the example service that drops the file field of the documents, with the steps
// given, and with it the command that writes it.
func filesDropRelease(t *testing.T, phases ...string) *wiringProject {
	t.Helper()
	p := newFilesProject(t)
	if err := os.RemoveAll(filepath.Join(p.dir, "fills", "add-cover-sheet")); err != nil {
		t.Fatal(err)
	}
	text := p.read("service.yaml")
	cut := func(from, to, by string) {
		i := strings.Index(text, from)
		j := strings.Index(text, to)
		if i < 0 || j < i {
			t.Fatalf("service.yaml has no text from %q to %q", from, to)
		}
		text = text[:i] + by + text[j:]
	}
	cut("  - name: add-cover-sheet\n", "  - name: empty-album\n", "")
	cut("      # No sensitivity: a file is personal data", "\ncollections:\n", "")
	cut("permissions: {read: view, list: view, upload: edit, delete: edit}\n    references:\n      album_id: {relation: album, permission: edit}\n    fields:\n      - { name: album_id, type: ref, to: Album }\n      - { name: name, type: string, max_length: 200, format: file_name, sensitivity: pii }",
		"\n    references:\n      album_id: {relation: album, permission: edit}\n    fields:\n      - { name: album_id, type: ref, to: Album }\n      - { name: name, type: string, max_length: 200, format: file_name, sensitivity: pii }",
		"permissions: {read: view, list: view, delete: edit}")
	steps := "schema_changes:\n  - {id: document-content-drop, kind: drop, entity: Document, field: content, definition: \"file, after name\"}\nschema_history:\n"
	for _, phase := range phases {
		steps += "  - {change: document-content-drop, phase: " + phase + "}\n"
	}
	p.write("service.yaml", text+"\n"+steps)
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
	"ST-SUP-RC01-OC47-T03 A drop of a file field waits while a file of it is left, and then leaves no file and no used space",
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
	// The two next releases drop the file field of the documents, at expand and at contract. They are built beside the
	// first one.
	expand, contract := filesDropRelease(t, "expand"), filesDropRelease(t, "expand", "contract")
	expandBinary, contractBinary := filepath.Join(expand.dir, "bin", "service"), filepath.Join(contract.dir, "bin", "service")
	expandBuilt := buildBeside(t, func() error { return expand.release(expandBinary) })
	contractBuilt := buildBeside(t, func() error { return contract.release(contractBinary) })
	p.goCommand("mod", "tidy")
	binary := filepath.Join(p.dir, "bin", "service")
	p.goCommand("build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
	p.goCommand("vet", "-trimpath", "./out/...")
	for name, built := range map[string]func() error{"expand": expandBuilt, "contract": contractBuilt} {
		if err := built(); err != nil {
			t.Fatalf("the release of the %s: %v", name, err)
		}
	}
	if dir := os.Getenv("STEGO_KEEP"); dir != "" {
		_ = os.CopyFS(dir, os.DirFS(p.dir))
	}
	endpoint, key := startWiringSpiceDB(t)
	run := exec.Command(wiringPinnedGo(), "test", "-trimpath", "-count=1", "-timeout=480s", "-v", "./out/filescheck")
	run.Dir = p.dir
	run.Env = localtest.GoEnv(wiringPath(), "GOFLAGS=-mod=mod", "STEGO_TEST_POSTGRES_DSN="+localtest.PostgresDSN(t), "STEGO_TEST_SPICEDB="+endpoint,
		"STEGO_TEST_SPICEDB_KEY="+key, "STEGO_FILES_BINARY="+binary, "STEGO_FILES_EXPAND_BINARY="+expandBinary,
		"STEGO_FILES_CONTRACT_BINARY="+contractBinary)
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

// filesHeld applies the project and gives each of the words that its generated code, API document, deployment files and
// architecture hold, with one file that holds it.
func filesHeld(t *testing.T, p *wiringProject, words []string) map[string]string {
	t.Helper()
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

func TestNoFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("generates two services")
	}
	t.Parallel()
	t.Run("ST-SUP-RP31-LC02-T11 A service with no file field gets no table, route, job, setting or permission of files", func(t *testing.T) {
		// The words of the generated code, the API document, the deployment and the clients that only files bring.
		words := []string{"registry/runtime/files", "STEGO_FILES_", "FileParts", "ReadFileSettings", "ServeUpload", "ServeDownload",
			"multipart/form-data", "RequestFiles", "DeleteRows", "x-stego-upload", "files.File"}
		if found := filesHeld(t, newWiringProject(t, stegoBinary(t), runtimeArchetype), words); len(found) != 0 {
			t.Errorf("a service with no file field holds %v", found)
		}
		// The same search finds each word in the example with files, so it proves something.
		with := filesHeld(t, newFilesProject(t), words)
		for _, word := range words {
			if with[word] == "" {
				t.Errorf("the example with files does not hold %s", word)
			}
		}
	})
}
