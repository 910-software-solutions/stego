package compiler

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// newFilesOutsideProject gives the example service with file fields that keeps them in object storage and scans the
// sounds.
func newFilesOutsideProject(t *testing.T) *wiringProject {
	t.Helper()
	p := newFilesProject(t)
	text := p.read("service.yaml")
	for old, new := range map[string]string{
		"files: {tenant_bytes: 2GiB}": "files: {tenant_bytes: 2GiB, object_storage: true}",
		"        max_bytes: 25MiB\n":  "        max_bytes: 100MiB\n        scan: {provider: clamav, keep_refused: 72h}\n",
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
	"ST-SUP-RC20-OC67-T09 In a generated service an upload goes on after a break, up to 100 MiB, and only for a person who may upload",
	"ST-SUP-RP31-LC04-T20 In a generated service the operator brings the files back to the database",
	"ST-SUP-RC32-OC33-T01 In a generated service 20 creates at one time give an album its 5 clips and no more, and each other one is a 409 that names the field",
	"ST-SUP-RP14-LC01-T05 A generated service with object storage does not start with a missing or a wrong setting of it, and names the setting",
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
	p.goCommand("mod", "tidy")
	binary := filepath.Join(p.dir, "bin", "service")
	p.goCommand("build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
	p.goCommand("vet", "-trimpath", "./out/...")
	if dir := os.Getenv("STEGO_KEEP"); dir != "" {
		_ = os.CopyFS(dir, os.DirFS(p.dir))
	}
	endpoint, key := startWiringSpiceDB(t)
	run := exec.Command(wiringPinnedGo(), "test", "-trimpath", "-count=1", "-timeout=480s", "-v", "-run", "^TestFilesOutside$", "./out/filescheck")
	run.Dir = p.dir
	run.Env = localtest.GoEnv(wiringPath(), "GOFLAGS=-mod=mod", "STEGO_TEST_POSTGRES_DSN="+localtest.PostgresDSN(t), "STEGO_TEST_SPICEDB="+endpoint,
		"STEGO_TEST_SPICEDB_KEY="+key, "STEGO_FILES_BINARY="+binary)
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
	t.Run("ST-SUP-RP31-LC04-T21 A service with files that declares no object storage and no scan gets no setting, need, route, job or client of them", func(t *testing.T) {
		// The words of the generated code, the API document and the deployment that only the two switches bring.
		words := []string{"files/objectstore", "files/clamav", "STEGO_FILES_STORE_", "STEGO_FILES_FORMER_", "STEGO_FILES_HOME", "STEGO_FILES_CLAMAV_ADDRESS", "files-store",
			"ObjectStorage", "ReadFileStoreSettings", "ReadFileScanners", "CheckedField", "Scan: true", "ServeResumableUpload", "Ranges:",
			"uploads/{upload}", "Upload-Complete", "partial-upload", "Content-Range", "file.waiting", "uploadID"}
		if found := filesHeld(t, newFilesProject(t), words); len(found) != 0 {
			t.Errorf("a service with neither holds %v", found)
		}
		// The same search finds each word in the service with both, so it proves something.
		with := filesHeld(t, newFilesOutsideProject(t), words)
		for _, word := range words {
			if with[word] == "" {
				t.Errorf("the service with both does not hold %s", word)
			}
		}
	})
}
