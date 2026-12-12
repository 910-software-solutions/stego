package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/fill"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

// writeRecordedModule writes the module path@version, with the files, into the download folder of a module cache in
// the folder root (root/cache/download), as stego build download records one, and gives its go.sum lines.
func writeRecordedModule(t *testing.T, root, path, version string, files map[string]string) string {
	t.Helper()
	source := t.TempDir()
	for name, data := range files {
		writeTestFile(t, source, name, data)
	}
	escaped, err := module.EscapePath(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "cache", "download", filepath.FromSlash(escaped), "@v")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	archive, err := os.Create(filepath.Join(dir, version+".zip"))
	if err != nil {
		t.Fatal(err)
	}
	if err := modzip.CreateFromDir(archive, module.Version{Path: path, Version: version}, source); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{version + ".mod": files["go.mod"], version + ".info": `{"Version":"` + version + `","Time":"2026-01-01T00:00:00Z"}`, "list": version + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	zipHash, err := dirhash.HashZip(filepath.Join(dir, version+".zip"), dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	modHash, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(files["go.mod"])), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", path, version, zipHash, path, version, modHash)
}

// writeTestFile writes the file name, a slash-separated path in the folder dir, and its folders.
func writeTestFile(t *testing.T, dir, name, data string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fillDigestOf is the fill digest of the named file digests, as the fill digest combines them (ST-EXT-DS01): each
// name with its length and the digest of its content, in the order of the names.
func fillDigestOf(files map[string]string) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		fmt.Fprintf(hash, "%s:%s\x00%s\n", strconv.Itoa(len(name)), name, files[name])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// TestCheckBuildFillsLocalModule runs the source check of stego build (checkBuildFills) on a service whose fill gate
// reaches the local fill module example.com/erp/rules only through example.com/erp/remote, which only the module
// cache that stego build download recorded holds.
func TestCheckBuildFillsLocalModule(t *testing.T) {
	t.Run("ST-EXT-DS01-T12 stego build counts the local fill modules that a fill reaches, from the module cache of the build", func(t *testing.T) {
		// Security review of PR #15, M15e: no test drove stego build with a local fill module, so a check of the
		// revision with no fill modules survived.
		example := filepath.Join("..", "..", "examples", "user-management")
		dir := t.TempDir()
		for _, name := range []string{".stego", "out"} {
			if err := os.CopyFS(filepath.Join(dir, name), os.DirFS(filepath.Join(example, name))); err != nil {
				t.Fatal(err)
			}
		}
		cache := t.TempDir()
		sum := writeRecordedModule(t, cache, "example.com/erp/remote", "v1.0.0", map[string]string{
			"go.mod":    "module example.com/erp/remote\n\ngo 1.26.12\n\nrequire example.com/erp/rules v0.0.0\n",
			"remote.go": "package remote\n\nimport \"example.com/erp/rules/roles\"\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return roles.Admin(role) }\n",
		})
		for name, data := range map[string]string{
			"go.mod": "module github.com/example/service\n\ngo 1.26.12\n\nrequire (\n\texample.com/erp/remote v1.0.0\n\texample.com/erp/rules v0.0.0\n)\n\nreplace example.com/erp/rules => ./rules\n",
			"go.sum": sum,
			"service.yaml": "kind: service\nname: user-management\narchetype: rest-crud\nlanguage: go\n" +
				"fill_modules:\n  - module: example.com/erp/remote\n    reason: the workflow rules\n  - module: example.com/erp/rules\n    reason: the roles\n" +
				"slots:\n  - collection: org-users\n    slot: before_create\n    gate:\n      - gate\n",
			"fills/gate/fill.yaml":      "kind: fill\nname: gate\nimplements: rest-api.before_create\ncollection: org-users\n",
			"fills/gate/policy.go":      "package gate\n\nimport \"example.com/erp/remote\"\n\nfunc allowed(role string) bool { return remote.MayCreate(role) }\n",
			"fills/gate/policy_test.go": "package gate\n\nimport \"testing\"\n\nfunc TestAllowed(t *testing.T) { _ = allowed(\"admin\") }\n",
			"rules/go.mod":              "module example.com/erp/rules\n\ngo 1.26.12\n",
			"rules/roles/roles.go":      "package roles\n\n// Admin tells whether the role is admin.\nfunc Admin(role string) bool { return role == \"admin\" }\n",
		} {
			writeTestFile(t, dir, name, data)
		}
		// The evidence of the fill as stego fill test records it: the files of the fill folder and of ./rules.
		files, err := fill.FileDigests(filepath.Join(dir, "fills", "gate"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"go.mod", "roles/roles.go"} {
			data, err := os.ReadFile(filepath.Join(dir, "rules", filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			files["module:example.com/erp/rules/"+name] = hex.EncodeToString(sum[:])
		}
		evidence := fill.FillEvidence{FillDigest: fillDigestOf(files), ContractDigest: strings.Repeat("c", 64), PassedAt: time.Now().UTC().Truncate(time.Second), Files: files}
		fills := filepath.Join(dir, "fills")
		if err := fill.WriteEvidence(fills, "gate", evidence); err != nil {
			t.Fatal(err)
		}
		f, err := fill.ParseFill(filepath.Join(fills, "gate", "fill.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := fill.EvidenceDigest(f)
		if err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(t.TempDir(), "signer")
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "signer", "-f", key).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
		public, err := os.ReadFile(key + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(string(public))
		writeTestFile(t, dir, "SIGNERS", "listed@example.com "+fields[0]+" "+fields[1]+"\n")
		sign := exec.Command("ssh-keygen", "-Y", "sign", "-n", fill.SSHNamespace, "-f", key)
		sign.Stdin = strings.NewReader(digest)
		armored, err := sign.Output()
		if err != nil {
			t.Fatalf("ssh-keygen -Y sign: %v", err)
		}
		if err := fill.WriteSignOff(fills, "gate", fill.FillSignOff{EvidenceDigest: digest, Signature: fill.Signature{KeyType: fill.KeySSH, Signer: "listed@example.com", Armored: string(armored)}, SignedAt: time.Now().UTC().Truncate(time.Second)}); err != nil {
			t.Fatal(err)
		}
		// The host's module cache holds no module, as on a build host: the check takes them from the recorded one.
		t.Setenv("GOMODCACHE", t.TempDir())
		t.Setenv("GOFLAGS", "-modcacherw")
		if err := checkBuildFills(dir, "go", cache); err != nil {
			t.Fatalf("the source check refused the fill with its modules as signed: %v", err)
		}
		writeTestFile(t, dir, "rules/roles/roles.go", "package roles\n\nfunc Admin(role string) bool { return true }\n")
		err = checkBuildFills(dir, "go", cache)
		if err == nil || !strings.Contains(err.Error(), `fill "gate" is stale`) || !strings.Contains(err.Error(), "module:example.com/erp/rules/roles/roles.go") {
			t.Fatalf("after a change to ./rules, the source check gave %v, want the fill stale, naming the file of the module", err)
		}
	})
}
