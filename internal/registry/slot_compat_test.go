package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedBufRefusals(t *testing.T) {
	t.Run("ST-SUP-UC08-R02-T05 A buf with the pinned sha256 but another version, a platform with no pin and a pin that does not parse are refused", func(t *testing.T) {
		// The embedded pin parses and pins the platforms of the CI image and of the developer workstations.
		pin := PinnedBuf()
		for _, platform := range []string{"Linux-x86_64", "Linux-aarch64", "Darwin-arm64", "Darwin-x86_64"} {
			if pin.SHA256[platform] == "" {
				t.Errorf("%s pins no sha256 for %s", BufPinFile, platform)
			}
		}
		if got := BufPlatform("linux", "arm64"); got != "Linux-aarch64" {
			t.Errorf("BufPlatform(linux, arm64) = %s", got)
		}
		if got := BufPlatform("darwin", "arm64"); got != "Darwin-arm64" {
			t.Errorf("BufPlatform(darwin, arm64) = %s", got)
		}
		for _, bad := range []string{"", "version 1.76.0\n", "version 1.76\nsha256 Linux-x86_64 " + strings.Repeat("a", 64) + "\n",
			"version 1.76.0\nversion 1.76.0\nsha256 Linux-x86_64 " + strings.Repeat("a", 64) + "\n",
			"version 1.76.0\nsha256 Linux-x86_64 " + strings.Repeat("a", 63) + "\n", "version 1.76.0\nsha256 Linux-x86_64 " + strings.Repeat("A", 64) + "\n"} {
			if _, err := ParseBufPin([]byte(bad)); err == nil {
				t.Errorf("ParseBufPin accepts %q", bad)
			}
		}

		// A program with the pinned sha256 that prints another version is refused, and so is one with the version but
		// another sha256.
		fake := filepath.Join(t.TempDir(), "buf")
		if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 1.75.0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(fake)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		test := BufPin{Version: "1.76.0", SHA256: map[string]string{"Linux-x86_64": hex.EncodeToString(sum[:])}}
		noLookup := func(string) (string, error) { return "", errors.New("no buf on PATH") }
		refused := func(err error, words ...string) {
			t.Helper()
			var bufErr *BufError
			if !errors.As(err, &bufErr) {
				t.Fatalf("got %v, want a refusal of the pinned buf", err)
			}
			for _, word := range append(words, "1.76.0", "ci/install-buf.sh", "STEGO_BUF", BufPinFile) {
				if !strings.Contains(err.Error(), word) {
					t.Errorf("the refusal does not name %q:\n%v", word, err)
				}
			}
		}
		_, err = openBuf(fake, noLookup, test, "Linux-x86_64")
		refused(err, "1.75.0", "not the pinned 1.76.0")
		test.Version = "1.75.0"
		runner, err := openBuf(fake, noLookup, test, "Linux-x86_64")
		if err != nil {
			t.Fatalf("a buf with the pinned sha256 and version is refused: %v", err)
		}
		runner.Close()
		test.Version = "1.76.0"
		_, err = openBuf(fake, noLookup, test, "Darwin-arm64")
		refused(err, "no sha256 for the platform Darwin-arm64")
		test.SHA256["Linux-x86_64"] = strings.Repeat("0", 64)
		_, err = openBuf(fake, noLookup, test, "Linux-x86_64")
		refused(err, "sha256")
		_, err = openBuf("", noLookup, test, "Linux-x86_64")
		refused(err, "PATH holds no buf")
		_, err = openBuf(filepath.Join(t.TempDir(), "absent"), noLookup, test, "Linux-x86_64")
		refused(err, "missing")
	})
}

// slotHistory is a Git repository with a registry in its folder registry, as STEGO's own, whose component api-a was
// released at 1.0.0 with the contract slotV1 of the slot before_create in its first commit.
type slotHistory struct{ dir string }

const (
	slotContract = "registry/components/api-a/slots/before_create.proto"
	slotRecord   = "registry/components/api-a/releases.yaml"
	slotV1       = "syntax = \"proto3\";\npackage a;\nmessage Request {\n  string actor = 1;\n}\nservice BeforeCreate {\n  rpc Check(Request) returns (Request);\n}\n"
	recordV1     = "kind: releases\ncomponent: api-a\nreleases:\n  - version: 1.0.0\n    emitted: {}\n"
)

// slotV2 changes the number of a field of slotV1, which Buf's FILE rules refuse.
var slotV2 = strings.Replace(slotV1, "actor = 1", "actor = 2", 1)

func slotGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "commit.gpgsign=false",
		"-c", "user.name=test", "-c", "user.email=test@example.com"}, args...)...)
	command.Dir = dir
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func newSlotHistory(t *testing.T) *slotHistory {
	t.Helper()
	h := &slotHistory{dir: t.TempDir()}
	slotGit(t, h.dir, "init", "-q", "-b", "main")
	slotGit(t, h.dir, "config", "uploadpack.allowFilter", "true")
	h.commit(t, map[string]string{
		"registry/components/api-a/component.yaml": "kind: component\nname: api-a\nversion: 1.0.0\nstage: ga\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports: {}\n" +
			"output_namespace: internal/a\nrequires: []\nprovides: []\nslots:\n  - name: before_create\n    phase: before_store\n    operations: [create]\n    proto: a.BeforeCreate\n",
		slotContract: slotV1,
		slotRecord:   recordV1,
	})
	return h
}

func (h *slotHistory) commit(t *testing.T, files map[string]string) {
	t.Helper()
	for name, data := range files {
		target := filepath.Join(h.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	slotGit(t, h.dir, "add", "--all")
	slotGit(t, h.dir, "commit", "-q", "-m", "change")
}

// blobless clones the repository with no blob but those of its head, checks that the clone lacks missing objects, and
// gives the faults of the slot contracts in the clone, with its remote moved to remote unless that is empty.
func (h *slotHistory) blobless(t *testing.T, missing int, remote string) []string {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone")
	slotGit(t, h.dir, "clone", "-q", "--filter=blob:none", "file://"+h.dir, clone)
	if got := strings.Count("\n"+slotGit(t, clone, "rev-list", "--objects", "--missing=print", "HEAD"), "\n?"); got != missing {
		t.Fatalf("the blobless clone lacks %d objects, want %d", got, missing)
	}
	if remote != "" {
		slotGit(t, clone, "remote", "set-url", "origin", remote)
	}
	reg, err := LoadDirectories(filepath.Join(clone, "registry"))
	if err != nil {
		t.Fatal(err)
	}
	return slotContractFaults(reg, "api-a", "")
}

func TestSlotContractsInBloblessCheckout(t *testing.T) {
	t.Run("ST-SUP-UC08-R02-T06 In a blobless checkout the released contract is fetched and compared, and one that cannot be read is refused", func(t *testing.T) {
		// No buf is at this path, so a changed contract that is read and compared gives the refusal of the pinned buf.
		t.Setenv("STEGO_BUF", filepath.Join(t.TempDir(), "absent"))
		// Port 1 of the loopback address refuses the connection. The password must not be in a refusal.
		const unreachable = "http://reader:slot-secret@127.0.0.1:1/registry.git"
		refused := func(faults []string, words ...string) {
			t.Helper()
			if len(faults) != 1 {
				t.Fatalf("got the faults %q, want one", faults)
			}
			for _, word := range append(words, "api-a", "1.0.0") {
				if !strings.Contains(faults[0], word) {
					t.Errorf("the refusal does not name %q:\n%s", word, faults[0])
				}
			}
			if strings.Contains(faults[0], "slot-secret") {
				t.Errorf("the refusal holds the password of the remote:\n%s", faults[0])
			}
		}

		// The contract changed after the release, so the clone lacks the released one.
		changed := newSlotHistory(t)
		changed.commit(t, map[string]string{slotContract: slotV2})
		refused(changed.blobless(t, 1, ""), "before_create", "changes its contract", "buf is missing")
		refused(changed.blobless(t, 1, unreachable), "before_create", "cannot be read", "partial clone")

		// The contract is the released one again: the clone lacks only the one between, which nothing reads.
		same := newSlotHistory(t)
		same.commit(t, map[string]string{slotContract: slotV2})
		same.commit(t, map[string]string{slotContract: slotV1})
		if faults := same.blobless(t, 1, unreachable); len(faults) != 0 {
			t.Errorf("an unchanged contract is refused: %q", faults)
		}

		// A slot that the release did not hold has no released contract to compare with, remote or not.
		added := newSlotHistory(t)
		component, err := os.ReadFile(filepath.Join(added.dir, "registry/components/api-a/component.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		added.commit(t, map[string]string{
			"registry/components/api-a/component.yaml":           string(component) + "  - name: after_create\n    phase: after_store\n    operations: [create]\n    proto: a.BeforeCreate\n",
			"registry/components/api-a/slots/after_create.proto": slotV2,
		})
		if faults := added.blobless(t, 1, unreachable); len(faults) != 0 {
			t.Errorf("a slot that the last release did not hold is refused: %q", faults)
		}

		// The release record changed with the contract: the clone lacks the record of the commit that released it, and
		// the later commit, which holds the changed contract, is not taken in its place.
		rewritten := newSlotHistory(t)
		rewritten.commit(t, map[string]string{slotContract: slotV2, slotRecord: "# The release record of api-a.\n" + recordV1})
		refused(rewritten.blobless(t, 2, ""), "before_create", "changes its contract", "buf is missing")
		refused(rewritten.blobless(t, 2, unreachable), "cannot be compared", "releases.yaml", "partial clone")

		// An import that cannot be read is an error; only one that is not there is read at its other path.
		lost := errors.New("the bytes cannot be fetched")
		for _, c := range []struct{ cause, want error }{{lost, lost}, {fs.ErrNotExist, nil}} {
			_, err := contractFiles("a.proto", func(name string) ([]byte, error) {
				switch name {
				case "a.proto":
					return []byte("import \"stego/common/b.proto\";\n"), nil
				case "common/b.proto":
					return nil, c.cause
				}
				return nil, nil
			})
			if !errors.Is(err, c.want) {
				t.Errorf("an import whose read gives %v gives %v, want %v", c.cause, err, c.want)
			}
		}
	})
}
