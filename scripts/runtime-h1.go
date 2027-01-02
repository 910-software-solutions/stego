//go:build ignore

// runtime-h1 computes the go.sum hash (h1) of the runtime library in registry/runtime, as the module zip of a
// version gives it, and with -check compares it with the pins of that version. scripts/runtime-bump.sh calls it for
// the hash of a new version, and the sdlc.yaml check runtime-h1 calls it with -check.
//
// Usage, from the root of a checkout:
//
//	go run -mod=readonly scripts/runtime-h1.go [-version vX.Y.Z]   # prints the h1 of registry/runtime at the version
//	go run -mod=readonly scripts/runtime-h1.go -check              # compares it with the pins
//
// The version is the one that registry/archetypes/rest-crud/archetype.yaml pins when -version is not given. The zip
// holds the files of registry/runtime that git tracks, with their content in the working tree, as the tag of the
// version will hold them: a file that git does not track (build output, a scratch file) does not change the hash.
// It leaves out the BUILD.bazel files, which only tell Bazel how to build the folder.
//
// -check fails when the three archetypes do not pin one version and sum, when the sum is not the h1 of
// registry/runtime, or when internal/appbuild/download.go or internal/migrationidentity/migration_identity.go has no
// entry, or another entry, for that version. A change to registry/runtime, also to a test of it, needs a new runtime
// version: run scripts/runtime-bump.sh.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/zip"
)

const (
	modulePath = "github.com/910-software-solutions/stego/registry/runtime"
	runtimeDir = "registry/runtime"
	bumpScript = "scripts/runtime-bump.sh"
)

var archetypes = []string{
	"registry/archetypes/rest-crud/archetype.yaml",
	"registry/archetypes/browser-service/archetype.yaml",
	"registry/archetypes/rpc-service/archetype.yaml",
}

// entryFiles hold a Go map of each runtime version to its h1.
var entryFiles = []string{
	"internal/appbuild/download.go",
	"internal/migrationidentity/migration_identity.go",
}

var (
	pinVersion = regexp.MustCompile(`(?m)^  version: (v[0-9]+\.[0-9]+\.[0-9]+)$`)
	pinSum     = regexp.MustCompile(`(?m)^  sum: (h1:[A-Za-z0-9+/=]+)$`)
)

func main() {
	root := flag.String("root", ".", "the root of the checkout")
	version := flag.String("version", "", "the runtime version to hash (default: the version the archetypes pin)")
	check := flag.Bool("check", false, "compare the h1 with the pins of the archetypes, appbuild and migrationidentity")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: go run scripts/runtime-h1.go [-root DIR] [-version vX.Y.Z] [-check]")
		os.Exit(2)
	}
	if err := run(*root, *version, *check); err != nil {
		fmt.Fprintln(os.Stderr, "runtime-h1:", err)
		os.Exit(1)
	}
}

func run(root, version string, check bool) error {
	pinnedVersion, pinnedSum, err := archetypePin(root)
	if err != nil {
		return err
	}
	if version == "" {
		version = pinnedVersion
	}
	sum, err := hash(root, version)
	if err != nil {
		return err
	}
	if !check {
		fmt.Println(sum)
		return nil
	}
	var faults []string
	if sum != pinnedSum {
		faults = append(faults, fmt.Sprintf("%s is %s at %s, but the archetypes pin %s", runtimeDir, sum, version, pinnedSum))
	}
	for _, name := range entryFiles {
		got, err := entry(filepath.Join(root, name), version)
		if err != nil {
			faults = append(faults, err.Error())
		} else if got != sum {
			faults = append(faults, fmt.Sprintf("%s gives %s the sum %s, not %s", name, version, got, sum))
		}
	}
	if len(faults) > 0 {
		for _, f := range faults {
			fmt.Fprintln(os.Stderr, f)
		}
		return fmt.Errorf("the pins of runtime %s do not match %s: a change to %s, also to a test of it, needs a new runtime version; run %s", version, runtimeDir, runtimeDir, bumpScript)
	}
	fmt.Printf("%s %s matches the archetypes, %s and %s\n", version, sum, entryFiles[0], entryFiles[1])
	return nil
}

// archetypePin reads the runtime version and sum that the archetypes pin, and refuses archetypes that disagree.
func archetypePin(root string) (string, string, error) {
	var version, sum string
	for _, name := range archetypes {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return "", "", err
		}
		v, s := pinVersion.FindAllSubmatch(data, -1), pinSum.FindAllSubmatch(data, -1)
		if len(v) != 1 || len(s) != 1 {
			return "", "", fmt.Errorf("%s: want one runtime version and one sum", name)
		}
		if version == "" {
			version, sum = string(v[0][1]), string(s[0][1])
		} else if string(v[0][1]) != version || string(s[0][1]) != sum {
			return "", "", fmt.Errorf("%s pins %s %s, but %s pins %s %s; run %s", name, v[0][1], s[0][1], archetypes[0], version, sum, bumpScript)
		}
	}
	return version, sum, nil
}

// entry reads the h1 that a Go map entry "version": "h1:..." of the file gives.
func entry(name, version string) (string, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(version) + `": "(h1:[A-Za-z0-9+/=]+)"`)
	m := re.FindAllSubmatch(data, -1)
	if len(m) != 1 {
		return "", fmt.Errorf("%s has %d entries for %s, want 1", filepath.ToSlash(name), len(m), version)
	}
	return string(m[0][1]), nil
}

// hash gives the h1 of the module zip of registry/runtime at the version, from the files that git tracks.
func hash(root, version string) (string, error) {
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", runtimeDir).Output()
	if err != nil {
		return "", fmt.Errorf("git ls-files %s: %w", runtimeDir, err)
	}
	var files []zip.File
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if name == "" || filepath.Base(name) == "BUILD.bazel" {
			// Keep it the same as runtimeFiles in internal/registry/runtime.go and in internal/appbuild/download.go.
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(full)
		if os.IsNotExist(err) {
			continue // deleted in the working tree
		}
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			continue // zip.CreateFromDir also leaves out what is not a regular file
		}
		files = append(files, trackedFile{path: strings.TrimPrefix(name, runtimeDir+"/"), full: full, info: info})
	}
	if len(files) == 0 {
		return "", fmt.Errorf("git tracks no file under %s", runtimeDir)
	}
	tmp, err := os.CreateTemp("", "runtime-h1-*.zip")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := zip.Create(tmp, module.Version{Path: modulePath, Version: version}, files); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return dirhash.HashZip(tmp.Name(), dirhash.Hash1)
}

type trackedFile struct {
	path, full string
	info       os.FileInfo
}

func (f trackedFile) Path() string                 { return f.path }
func (f trackedFile) Lstat() (os.FileInfo, error)  { return f.info, nil }
func (f trackedFile) Open() (io.ReadCloser, error) { return os.Open(f.full) }
