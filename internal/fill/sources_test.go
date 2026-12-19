package fill

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/910-software-solutions/stego/internal/compiler"
)

// sumsFile writes the go.sum lines into a new file of the test and gives its path.
func sumsFile(t *testing.T, lines ...string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "go.sum")
	if err := os.WriteFile(name, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestTestModuleSources(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T21 The fill checks of a test binary take their modules from the checked module cache of localtest and reach no network, and a program that is not a test binary panics", func(t *testing.T) {
		// Decision on the sec-510c side note (2026-11-27): moduleSources put proxy.golang.org in place of each GOPROXY
		// that is not off, so stego plan and apply in tests reached the network.
		// A file proxy of the test, as the download folder of the checked module cache of localtest is one. This
		// package does not import localtest: Extending may not import Supplying (ST-STD-CODE-R03).
		proxy := "file://" + filepath.ToSlash(t.TempDir())
		sums := sumsFile(t, "example.com/checked v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		for _, bad := range []string{"https://proxy.golang.org", "file://", "file://host/x", proxy + ",https://proxy.golang.org", proxy + "|direct", "direct"} {
			if restore, err := UseTestModuleSources(bad, sums); err == nil {
				restore()
				t.Errorf("the test module proxy %q is taken", bad)
			}
		}
		// A sums file that is missing, empty or holds a line that is not a go.sum line is refused: a test module source
		// never runs with no checked hash to give.
		for name, file := range map[string]string{"missing": filepath.Join(t.TempDir(), "none"), "empty": sumsFile(t), "not go.sum": sumsFile(t, "example.com/checked v1.0.0")} {
			if restore, err := UseTestModuleSources(proxy, file); err == nil {
				restore()
				t.Errorf("the %s sums file is taken", name)
			}
		}
		restore, err := UseTestModuleSources(proxy, sums)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := UseTestModuleSources(proxy, sums); err == nil {
			again()
			t.Error("a second test took the test module sources while the first held them")
		}
		env := moduleSources(filepath.Join(t.TempDir(), "runtime"))
		got, sumDB := "", ""
		for _, entry := range env {
			if value, ok := strings.CutPrefix(entry, "GOPROXY="); ok {
				got = value
			}
			if value, ok := strings.CutPrefix(entry, "GOSUMDB="); ok {
				sumDB = value
			}
		}
		if !strings.HasSuffix(got, ","+proxy+",off") || strings.Contains(got, "proxy.golang.org") || !strings.HasPrefix(got, "file://") {
			t.Errorf("the module sources give GOPROXY=%q, want the runtime folder, the checked cache and off", got)
		}
		if sumDB != noSumDatabase {
			t.Errorf("the module sources give GOSUMDB=%q, want sum.golang.org at a file URL that cannot be reached, %q", sumDB, noSumDatabase)
		}
		// A module that the cache does not hold is not found, and no request leaves the host: the sources end in off.
		module := t.TempDir()
		if err := os.WriteFile(filepath.Join(module, "go.mod"), []byte("module example.com/probe\n\ngo 1.26\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		download := exec.Command("go", "mod", "download", "-json", "example.com/not-in-the-cache@v1.0.0")
		download.Dir = module
		download.Env = append(os.Environ(), append([]string{"GOMODCACHE=" + t.TempDir(), "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local"}, env...)...)
		output, err := download.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "module lookup disabled by GOPROXY=off") && !strings.Contains(string(output), "not found") {
			t.Errorf("a download of a module that the cache does not hold gave %v, want not found with no network:\n%s", err, output)
		}
		restore()
		for _, entry := range moduleSources("") {
			if entry == "GOPROXY="+proxy+",off" || entry == "GOSUMDB="+noSumDatabase {
				t.Errorf("the restore did not give the module sources back: %s", entry)
			}
		}
		// A main package of the root module, in testdata so that no build of the module reaches it, calls the
		// function: built with go build, it is no test binary.
		root, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		binary := filepath.Join(t.TempDir(), "notatest")
		build := exec.Command("go", "build", "-o", binary, "./internal/fill/testdata/notatest")
		build.Dir = root
		build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly", "GOTOOLCHAIN=local")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build of a program that calls UseTestModuleSources: %v\n%s", err, output)
		}
		output, err = exec.Command(binary).CombinedOutput()
		if err == nil || !strings.Contains(string(output), "UseTestModuleSources is only for the checked module cache of a test binary") {
			t.Fatalf("the program gave %v, want the panic of UseTestModuleSources:\n%s", err, output)
		}
	})
}

// proxyModule writes the module path@version, whose one package p holds the source, into the module proxy folder
// proxy, as the download folder of a module cache holds it, and gives its go.sum lines: the hash of its zip and the
// hash of its go.mod.
func proxyModule(t *testing.T, proxy, path, version, source string) (zipLine, modLine string) {
	t.Helper()
	escaped, err := module.EscapePath(path)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(proxy, filepath.FromSlash(escaped), "@v")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	mod := "module " + path + "\n\ngo 1.26\n"
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for name, text := range map[string]string{"go.mod": mod, "p/p.go": source} {
		file, err := writer.Create(path + "@" + version + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	zipFile := filepath.Join(folder, version+".zip")
	for name, data := range map[string][]byte{version + ".zip": archive.Bytes(), version + ".mod": []byte(mod),
		version + ".info": []byte(`{"Version":"` + version + `","Time":"2026-01-01T00:00:00Z"}` + "\n"), "list": []byte(version + "\n")} {
		if err := os.WriteFile(filepath.Join(folder, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	zipHash, err := dirhash.HashZip(zipFile, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	modHash, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(mod)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return path + " " + version + " " + zipHash, path + " " + version + "/go.mod " + modHash
}

func TestTestModuleSourcesOffline(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T34 The fill checks of a test binary verify each module against the checked go.sum lines of localtest with the network unreachable, and refuse a module that no checked line names or whose hash a checked line does not give", func(t *testing.T) {
		// Runner run 2764 (go-test-compiler-runtime): stego test reached sum.golang.org from a test, as moduleSources
		// kept GOSUMDB=sum.golang.org with the checked cache of localtest as its proxy, and a stream error of
		// sum.golang.org failed the check. The test module sources now hold the checked go.sum lines too: the hashes
		// come from them, and the sum database is sum.golang.org at a URL that cannot be reached.
		// The network is unreachable for each go command of this test: a proxy that refuses each connection.
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
		t.Setenv("NO_PROXY", "")
		t.Setenv("GOPROXY", "")
		t.Setenv("GOTOOLCHAIN", "local")
		t.Setenv("GOMODCACHE", t.TempDir())
		t.Setenv("GOPATH", t.TempDir())
		t.Setenv("GOFLAGS", "-modcacherw")
		if pinned := os.Getenv("STEGO_TEST_PINNED_GO"); pinned != "" {
			before := GoCommand
			GoCommand = pinned
			t.Cleanup(func() { GoCommand = before })
		}
		// Before the test selects the local sources, callers get the
		// ordinary flags even when the environment names a local cache.
		plain, _, cleanup, err := GoTestSetup(compiler.FillCheck{ProjectDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		cleanup()
		if slices.Contains(plain, "-trimpath") || slices.Contains(plain, "-count=1") {
			t.Fatalf("test flags without test sources: %v", plain)
		}
		proxy := t.TempDir()
		checkedZip, checkedMod := proxyModule(t, proxy, "example.com/checked", "v1.0.0", "package p\n")
		proxyModule(t, proxy, "example.com/unchecked", "v1.0.0", "package p\n")
		tamperedZip, tamperedMod := proxyModule(t, proxy, "example.com/tampered", "v1.0.0", "package p\n")
		// The checked lines of the tampered module are those of other code: the proxy serves a zip that is not the one
		// that was checked, as a cache that was changed after its fill would.
		other := t.TempDir()
		otherZip, _ := proxyModule(t, other, "example.com/tampered", "v1.0.0", "package p\n\n// Changed after the check.\n")
		if otherZip == tamperedZip {
			t.Fatal("the changed module has the hash of the module the proxy serves")
		}
		restore, err := UseTestModuleSources("file://"+filepath.ToSlash(proxy), sumsFile(t, checkedZip, checkedMod, otherZip, tamperedMod))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restore)
		// check runs stego test's steps on a service whose fill imports the package of module: the go list of
		// GoTestSetup, which completes the staged go.mod and go.sum, then go test of the fills with the flags and the
		// environment that GoTestSetup gives, as stego test runs it. It gives the error and the output of the first
		// step that failed.
		check := func(t *testing.T, module, projectSum string) (string, error) {
			t.Helper()
			project := t.TempDir()
			files := map[string]string{
				"go.mod":            "module example.com/service\n\ngo 1.26\n",
				"fills/f/f.go":      "package f\n\nimport _ \"" + module + "/p\"\n",
				"fills/f/f_test.go": "package f\n",
			}
			if projectSum != "" {
				files["go.sum"] = projectSum
			}
			for name, text := range files {
				path := filepath.Join(project, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			flags, env, remove, err := GoTestSetup(compiler.FillCheck{ProjectDir: project, Module: "example.com/service"})
			if err != nil {
				return err.Error(), err
			}
			defer remove()
			if !slices.Contains(flags, "-trimpath") || !slices.Contains(flags, "-count=1") {
				t.Fatalf("the test module sources must share package builds and run fresh tests, got %v", flags)
			}
			test := exec.Command(GoCommand, append(append([]string{"test"}, flags...), "./fills/...")...)
			test.Dir = project
			test.Env = append(os.Environ(), env...)
			output, err := test.CombinedOutput()
			return string(output), err
		}
		if output, err := check(t, "example.com/checked", ""); err != nil {
			t.Fatalf("a module with checked lines was refused with the network unreachable: %v\n%s", err, output)
		}
		for name, c := range map[string]struct{ module, projectSum, want string }{
			// go list -e of GoTestSetup leaves out the module whose lookup failed, so go test finds no module for it.
			"a module that no checked line names":       {"example.com/unchecked", "", "cannot find module providing package example.com/unchecked/p"},
			"a module whose zip is not the checked one": {"example.com/tampered", "", "checksum mismatch"},
			// The project's go.sum line is the one the go command checks; a checked line never stands beside it.
			"a module whose hash in the project's go.sum is not that of its zip": {"example.com/checked", "example.com/checked v1.0.0 h1:" + strings.Repeat("A", 43) + "=\n" + checkedMod + "\n", "checksum mismatch"},
		} {
			output, err := check(t, c.module, c.projectSum)
			if err == nil || !strings.Contains(output, c.want) {
				t.Errorf("%s: the fill check gave %v, want a refusal with %q:\n%s", name, err, c.want, output)
			}
			if strings.Contains(output, "proxyconnect") || strings.Contains(output, "https://") {
				t.Errorf("%s: the fill check reached for the network:\n%s", name, output)
			}
		}
		// The lookup of the module that no checked line names goes to sum.golang.org at a path that cannot exist, and
		// fails there with no request: a download with the module sources of the fill check and a go.sum of the checked
		// lines alone, as stageModuleFiles writes it.
		module := t.TempDir()
		if err := os.WriteFile(filepath.Join(module, "go.mod"), []byte("module example.com/probe\n\ngo 1.26\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(module, "go.sum"), seedCheckedSums(nil), 0o644); err != nil {
			t.Fatal(err)
		}
		download := exec.Command(GoCommand, "mod", "download", "example.com/unchecked@v1.0.0", "example.com/checked@v1.0.0")
		download.Dir = module
		download.Env = append(os.Environ(), moduleSources("")...)
		output, err := download.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "example.com/unchecked@v1.0.0: verifying") || !strings.Contains(string(output), "/dev/null/stego-test-sum-database") ||
			strings.Contains(string(output), "example.com/checked@") || strings.Contains(string(output), "proxyconnect") {
			t.Errorf("the download of a module that no checked line names gave %v, want a failed lookup of it alone at the unreachable sum database:\n%s", err, output)
		}
	})
}
