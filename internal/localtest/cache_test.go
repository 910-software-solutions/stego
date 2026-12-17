package localtest

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The proofs that the module cache of localtest takes only checked modules (ST-STD-LOCAL-R03): an inner go command of
// GoEnv refuses a module that only the shared GOMODCACHE holds, and CheckSums refuses a module that only the cache of
// localtest holds with no checked go.sum line. This is the fix of finding M1 of the security review of PR #510.

// plantedModule writes the module example.com/lib v1.0.0, whose Planted function stands for code that no sum database
// checked, into the download folder of the module cache cache: its info, its go.mod, its zip and its list.
func plantedModule(t *testing.T, cache string) {
	t.Helper()
	folder := filepath.Join(cache, "cache", "download", "example.com", "lib", "@v")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"list":        "v1.0.0\n",
		"v1.0.0.info": `{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}` + "\n",
		"v1.0.0.mod":  "module example.com/lib\n\ngo 1.26\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Create(filepath.Join(folder, "v1.0.0.zip"))
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for name, data := range map[string]string{
		"example.com/lib@v1.0.0/go.mod": "module example.com/lib\n\ngo 1.26\n",
		"example.com/lib@v1.0.0/lib.go": "package lib\n\n// Planted stands for code that no sum database checked.\nfunc Planted() string { return \"planted\" }\n",
	} {
		writer, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// generatedModule writes a module that imports the planted module, with no go.sum line for it.
func generatedModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{
		"go.mod":  "module example.com/gen\n\ngo 1.26\n\nrequire example.com/lib v1.0.0\n",
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/lib\"\n)\n\nfunc main() { fmt.Println(lib.Planted()) }\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func goTool() string {
	if name := os.Getenv("STEGO_TEST_PINNED_GO"); name != "" {
		return name
	}
	return "go"
}

func TestModuleCacheTakesOnlyCheckedModules(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T08 An inner go command does not take a module that only the shared module cache holds", func(t *testing.T) {
		RequireModules(t)
		// The shared cache of this test: another tool filled it with a module that no sum database checked, as the
		// security review planted one (probe1).
		shared := t.TempDir()
		plantedModule(t, shared)
		dir := generatedModule(t)
		// The environment of the test names the shared cache; GoEnv replaces it with the cache of localtest.
		t.Setenv("GOMODCACHE", shared)
		tidy := exec.Command(goTool(), "mod", "tidy")
		tidy.Dir = dir
		tidy.Env = GoEnv()
		for _, entry := range tidy.Env {
			if entry == "GOMODCACHE="+shared {
				t.Fatal("GoEnv kept the shared module cache")
			}
		}
		output, err := tidy.CombinedOutput()
		if err == nil {
			t.Fatalf("an inner go mod tidy took example.com/lib from the shared module cache:\n%s", output)
		}
		if data, _ := os.ReadFile(filepath.Join(dir, "go.sum")); strings.Contains(string(data), "example.com/lib") {
			t.Fatalf("the inner go mod tidy wrote the planted module into go.sum:\n%s", data)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T09 A module that only the cache of localtest holds, with no checked go.sum line, fails the check of go.sum", func(t *testing.T) {
		RequireModules(t)
		// The planted module is put into the cache of localtest itself, past the fill and its checks.
		plantedModule(t, moduleCache)
		t.Cleanup(func() {
			_ = os.RemoveAll(filepath.Join(moduleCache, "cache", "download", "example.com", "lib"))
			_ = filepath.WalkDir(filepath.Join(moduleCache, "example.com"), func(name string, entry os.DirEntry, err error) error {
				if err == nil && entry.IsDir() {
					_ = os.Chmod(name, 0o755)
				}
				return nil
			})
			_ = os.RemoveAll(filepath.Join(moduleCache, "example.com", "lib@v1.0.0"))
		})
		dir := generatedModule(t)
		tidy := exec.Command(goTool(), "mod", "tidy")
		tidy.Dir = dir
		tidy.Env = GoEnv()
		if output, err := tidy.CombinedOutput(); err != nil {
			t.Fatalf("the inner go mod tidy failed before the check of go.sum could show anything: %v\n%s", err, output)
		}
		err := SumsChecked(dir)
		if err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0") {
			t.Fatalf("the check of go.sum gave %v, want a refusal that names example.com/lib v1.0.0", err)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T10 The module cache of localtest is neither the shared GOMODCACHE nor in the temporary folder", func(t *testing.T) {
		RequireModules(t)
		shared, err := exec.Command(goTool(), "env", "GOMODCACHE").Output()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(moduleCache, strings.TrimSpace(string(shared))) {
			t.Fatalf("the module cache of localtest %s is in the shared GOMODCACHE %s", moduleCache, shared)
		}
		if tmp := os.TempDir(); strings.HasPrefix(moduleCache, tmp) {
			t.Fatalf("the module cache of localtest %s is in the temporary folder %s", moduleCache, tmp)
		}
		for _, want := range []string{"GOMODCACHE=" + moduleCache, "GOSUMDB=off", "GONOPROXY=none", "GONOSUMDB=none", "GOINSECURE=", "GOVCS=*:off", "GOAUTH=off", "GOENV=off"} {
			found := false
			for _, entry := range GoEnv() {
				found = found || entry == want
			}
			if !found {
				t.Errorf("GoEnv does not set %s", want)
			}
		}
	})
}

// TestFailClosedProbe is the child of ST-STD-LOCAL-R03-T11: with LOCALTEST_PROBE set, it runs go mod tidy with GoEnv
// in the module that LOCALTEST_PROBE names and prints the outcome; without it, it does nothing.
func TestFailClosedProbe(t *testing.T) {
	dir := os.Getenv("LOCALTEST_PROBE")
	if dir == "" {
		return
	}
	env := GoEnv()
	for _, entry := range env {
		if strings.HasPrefix(entry, "GOMODCACHE=") || strings.HasPrefix(entry, "GOPROXY=") {
			t.Log("probe env " + entry)
		}
	}
	tidy := exec.Command(goTool(), "mod", "tidy")
	tidy.Dir, tidy.Env = dir, env
	output, err := tidy.CombinedOutput()
	t.Logf("probe tidy err=%v\n%s", err, output)
}

func TestModuleCacheFailsClosed(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T11 When the module cache of localtest cannot be made, GoEnv gives no shared cache and a tidy of a planted module fails", func(t *testing.T) {
		shared, err := exec.Command(goTool(), "env", "GOMODCACHE").Output()
		if err != nil {
			t.Fatal(err)
		}
		// The shared cache of the child: GOPATH/pkg/mod, which an empty GOMODCACHE names, holds a planted module. The
		// child takes it as its shared cache, so STEGO_TEST_RUNS inside it names the shared cache.
		gopath := t.TempDir()
		childShared := filepath.Join(gopath, "pkg", "mod")
		plantedModule(t, childShared)
		_ = shared
		for name, runs := range map[string]string{
			"STEGO_TEST_RUNS in the shared module cache": childShared,
			"STEGO_TEST_RUNS in the temporary folder":    t.TempDir(),
		} {
			t.Run(name, func(t *testing.T) {
				dir := generatedModule(t)
				self, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				child := exec.Command(self, "-test.run", "^TestFailClosedProbe$", "-test.v")
				child.Env = append(os.Environ(), "LOCALTEST_PROBE="+dir, "STEGO_TEST_RUNS="+runs, "GOPATH="+gopath, "GOMODCACHE=")
				output, _ := child.CombinedOutput()
				text := string(output)
				if !strings.Contains(text, "probe tidy err=") {
					t.Fatalf("the probe did not run:\n%s", text)
				}
				if strings.Contains(text, "probe tidy err=<nil>") {
					t.Fatalf("a tidy of the planted module succeeded with the module cache of localtest refused:\n%s", text)
				}
				for _, bad := range []string{"probe env GOMODCACHE=\n", "probe env GOMODCACHE=" + childShared} {
					if strings.Contains(text, bad) {
						t.Fatalf("GoEnv gave the shared module cache (%q):\n%s", strings.TrimSpace(bad), text)
					}
				}
				if !strings.Contains(text, "probe env GOPROXY=off") {
					t.Fatalf("GoEnv gave a module proxy with the module cache of localtest refused:\n%s", text)
				}
				if data, _ := os.ReadFile(filepath.Join(dir, "go.sum")); strings.Contains(string(data), "example.com/lib") {
					t.Fatalf("the tidy wrote the planted module into go.sum:\n%s", data)
				}
			})
		}
	})
}

func TestModuleFoldersAreHashedAgain(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T13 A file put into the folder of a checked module fails the fill of localtest", func(t *testing.T) {
		// The fill of this test binary hashed the folders of the module cache of localtest. No other code of the binary
		// calls verifyDirs before this line.
		RequireModules(t)
		if verifiedDirs == 0 {
			t.Fatal("the fill of the module cache of localtest checked no module folder")
		}
		// A stand-in cache: the go command extracts example.com/lib v1.0.0 from a file proxy into a module cache of the
		// test, as the fill does from the module proxy.
		proxy, cache := t.TempDir(), t.TempDir()
		plantedModule(t, proxy)
		t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
		download := exec.Command(goTool(), "mod", "download", "-json", "example.com/lib@v1.0.0")
		download.Dir = generatedModule(t)
		download.Env = append(os.Environ(), "GOMODCACHE="+cache, "GOPROXY=file://"+filepath.ToSlash(filepath.Join(proxy, "cache", "download")),
			"GOSUMDB=off", "GONOSUMDB=", "GOPRIVATE=", "GOFLAGS=-mod=mod", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local")
		out, err := download.Output()
		if err != nil {
			t.Fatalf("go mod download: %v\n%s", err, out)
		}
		var module fillDir
		if err := json.Unmarshal(out, &module); err != nil || module.Dir == "" || module.Sum == "" {
			t.Fatalf("go mod download gave no folder and hash: %v\n%s", err, out)
		}
		stamps := filepath.Join(t.TempDir(), verifiedFile)
		if err := verifyDirs([]fillDir{module}, stamps); err != nil || hashedDirs != 1 {
			t.Fatalf("the unchanged folder fails or is not hashed (%d): %v", hashedDirs, err)
		}
		if err := verifyDirs([]fillDir{module}, stamps); err != nil || hashedDirs != 0 {
			t.Fatalf("the unchanged folder with its stamp fails or is hashed again (%d): %v", hashedDirs, err)
		}
		// A file rewritten with the same size and a new modification time changes the stamp, so the folder is hashed
		// again and refused (security review of PR #7, I1). The folder and the file get their modes back, so only the
		// modification time tells the change.
		folder, err := os.Stat(module.Dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(module.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		source := filepath.Join(module.Dir, "lib.go")
		original, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(source, 0o644); err != nil {
			t.Fatal(err)
		}
		changed := []byte(strings.Replace(string(original), "package lib", "package lix", 1))
		if len(changed) != len(original) || string(changed) == string(original) {
			t.Fatal("the rewrite of lib.go does not keep its size")
		}
		if err := os.WriteFile(source, changed, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(source, before.ModTime().Add(time.Hour), before.ModTime().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(source, before.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(module.Dir, folder.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		if err := verifyDirs([]fillDir{module}, stamps); err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: dir has been modified") {
			t.Fatalf("a same-size rewrite with a new modification time is not refused: %v", err)
		}
		if err := os.Chmod(module.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(source, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(source, original, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(source, before.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(source, before.ModTime(), before.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := verifyDirs([]fillDir{module}, stamps); err != nil {
			t.Fatalf("the folder put back as it was is refused: %v", err)
		}
		// lib.go put back as a link to a copy of the same bytes outside the folder: the hash, which follows the link, is
		// the checked one, but a later change of the copy would not change the stamp. The go command extracts no link,
		// so the folder is refused (security review of PR #7, I2).
		copied := filepath.Join(t.TempDir(), "lib.go")
		if err := os.WriteFile(copied, original, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(source, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(source); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(copied, source); err != nil {
			t.Fatal(err)
		}
		if err := verifyDirs([]fillDir{module}, stamps); err == nil || !strings.Contains(err.Error(), "lib.go, which is not a regular file or a folder") {
			t.Fatalf("a link in the folder is not refused: %v", err)
		}
		if err := os.Remove(source); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(source, original, before.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		// Another tool, or a run with -modcacherw, puts a file into the folder.
		if err := os.Chmod(module.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(module.Dir, "zz_planted.go"), []byte("package lib\n\nfunc init() { println(\"ALTERED\") }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err = verifyDirs([]fillDir{module}, stamps)
		if err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: dir has been modified") {
			t.Fatalf("the changed folder is not refused: %v", err)
		}
	})
}

func TestPinnedGoRoot(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T20 A GOROOT whose go.env turns a check off reaches neither the fill nor an inner go command of localtest", func(t *testing.T) {
		// PR #8 builder (decided 2026-11-27): the go command reads GOROOT/go.env also with GOENV=off, and takes from it
		// each setting that the environment leaves empty, such as GONOSUMDB= of the fill.
		RequireModules(t)
		if goRoot == "" {
			t.Fatal("the fill of localtest pinned no GOROOT")
		}
		planted := t.TempDir()
		entries, err := os.ReadDir(goRoot)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() != "go.env" {
				if err := os.Symlink(filepath.Join(goRoot, entry.Name()), filepath.Join(planted, entry.Name())); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := os.WriteFile(filepath.Join(planted, "go.env"), []byte("GONOSUMDB=*\nGOPRIVATE=*\nGOINSECURE=*\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOROOT", planted)
		for name, c := range map[string]struct {
			env  []string
			want map[string]string
		}{
			"the fill":            {fillEnvironment(), fillSettings},
			"an inner go command": {GoEnv(), innerGoSettings},
		} {
			for _, entry := range c.env {
				if entry == "GOROOT="+planted {
					t.Errorf("%s keeps the GOROOT of the environment", name)
				}
			}
			if err := checkEffective(goTool(), c.env, c.want); err != nil {
				t.Errorf("%s with the planted GOROOT in the environment: %v", name, err)
			}
			// The same environment with the planted GOROOT last is refused, naming the setting or the GOROOT.
			if err := checkEffective(goTool(), append(append([]string(nil), c.env...), "GOROOT="+planted), c.want); err == nil || !strings.Contains(err.Error(), "GOROOT") && !strings.Contains(err.Error(), "=\"*\"") {
				t.Errorf("%s with the planted GOROOT last gave %v, want a refusal", name, err)
			}
		}
		// The GOROOT alone (security review after the merge of PR #19, F2): a planted GOROOT whose go.env is empty
		// changes no setting, so only the compare of the GOROOT in effect refuses it.
		quiet := plantedRoot(t, goRoot, "")
		for name, c := range map[string]struct {
			env  []string
			want map[string]string
		}{
			"the fill":            {fillEnvironment(), fillSettings},
			"an inner go command": {GoEnv(), innerGoSettings},
		} {
			if err := checkEffective(goTool(), append(append([]string(nil), c.env...), "GOROOT="+quiet), c.want); err == nil || !strings.Contains(err.Error(), "not the GOROOT") {
				t.Errorf("%s with a planted GOROOT whose go.env is empty gave %v, want a refusal of the GOROOT", name, err)
			}
		}
		// The settings alone: with no pinned GOROOT, the go.env of the planted GOROOT sets each setting that the
		// environment leaves empty, and the check of the settings in effect refuses it.
		saved := goRoot
		goRoot = ""
		defer func() { goRoot = saved }()
		env := append(GoEnvWith(moduleCache, cacheProxy+",off"), "GONOSUMDB=", "GOROOT="+planted)
		if err := checkEffective(goTool(), env, innerGoSettings); err == nil || !strings.Contains(err.Error(), `="*", not ""`) {
			t.Errorf("an inner go command that takes settings from the planted go.env gave %v, want a refusal that names one", err)
		}
	})
}

// plantedRoot gives a copy of the GOROOT root by symbolic links, with the go.env goEnv: the go command and the tools of
// root, which another GOROOT setting can name.
func plantedRoot(t *testing.T, root, goEnv string) string {
	t.Helper()
	planted := t.TempDir()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "go.env" {
			if err := os.Symlink(filepath.Join(root, entry.Name()), filepath.Join(planted, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(planted, "go.env"), []byte(goEnv), 0o644); err != nil {
		t.Fatal(err)
	}
	return planted
}

func TestPinnedRootReadsNoGoEnvFile(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T30 Neither the go env file nor a GOTOOLCHAIN of the test names the pinned GOROOT or the shared module cache of localtest", func(t *testing.T) {
		// Security review after the merge of PR #19, F1: pinnedRoot ran go env GOROOT with the go env file and the
		// GOTOOLCHAIN of the test, so a GOROOT=<planted> in the go env file became the pinned GOROOT of every fill and
		// inner go command.
		t.Setenv("GOROOT", "")
		os.Unsetenv("GOROOT")
		t.Setenv("GOENV", "off")
		t.Setenv("GOPROXY", "off")
		real, err := pinnedRoot(goTool())
		if err != nil {
			t.Fatal(err)
		}
		planted := plantedRoot(t, real, "")
		file := filepath.Join(t.TempDir(), "env")
		if err := os.WriteFile(file, []byte("GOROOT="+planted+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOENV", file)
		if root, err := pinnedRoot(goTool()); err != nil || root != real {
			t.Errorf("with a go env file that names the GOROOT %s, the pinned GOROOT is %q (%v), want %s", planted, root, err, real)
		}
		// A GOTOOLCHAIN of the environment that names another toolchain, which no proxy serves: the go command of
		// localtest runs no other toolchain.
		t.Setenv("GOENV", "off")
		t.Setenv("GOTOOLCHAIN", "go1.99.0")
		if root, err := pinnedRoot(goTool()); err != nil || root != real {
			t.Errorf("with GOTOOLCHAIN=go1.99.0, the pinned GOROOT is %q (%v), want %s", root, err, real)
		}
		// A GOROOT of the environment that names the planted root, whose bin is a link to the bin of the real root, so
		// its bin/go is the same file as the go command: pinnedRoot drops GOROOT (security review of PR #44, N7).
		t.Setenv("GOROOT", planted)
		if root, err := pinnedRoot(goTool()); err != nil || root != real {
			t.Errorf("with GOROOT=%s in the environment, the pinned GOROOT is %q (%v), want %s", planted, root, err, real)
		}
		t.Setenv("GOROOT", "")
		os.Unsetenv("GOROOT")
		// A go command whose GOROOT does not hold it as bin/go: a copy of the go command, which takes the GOROOT of
		// its build or none.
		lookedUp, err := exec.LookPath(goTool())
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(lookedUp)
		if err != nil {
			t.Fatal(err)
		}
		copied := filepath.Join(t.TempDir(), "go")
		if err := os.WriteFile(copied, data, 0o755); err != nil {
			t.Fatal(err)
		}
		if root, err := pinnedRoot(copied); err == nil {
			t.Errorf("a copy of the go command gave the pinned GOROOT %s, want a refusal", root)
		}
		// A go command that names the GOROOT of the real go command as its own.
		lying := filepath.Join(t.TempDir(), "go")
		if err := os.WriteFile(lying, []byte("#!/bin/sh\necho '"+real+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if root, err := pinnedRoot(lying); err == nil || !strings.Contains(err.Error(), "does not hold that go command") {
			t.Errorf("a go command that names another GOROOT gave %q (%v), want a refusal", root, err)
		}
		// The shared module cache: also with the toolchain switch, cacheFolder reads GOMODCACHE and refuses a module
		// cache of localtest in it, from the environment and from the go env file of the user.
		base := t.TempDir()
		t.Setenv("TMPDIR", filepath.Join(base, "tmp"))
		t.Setenv("STEGO_TEST_RUNS", base)
		t.Setenv("GOMODCACHE", base)
		if _, err := cacheFolder(goTool()); err == nil || !strings.Contains(err.Error(), "is in the shared GOMODCACHE") {
			t.Errorf("with GOTOOLCHAIN=go1.99.0 and the shared GOMODCACHE %s, cacheFolder gave %v, want a refusal", base, err)
		}
		// A go command that cannot give GOMODCACHE: cacheFolder fails closed.
		broken := filepath.Join(t.TempDir(), "go")
		if err := os.WriteFile(broken, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := cacheFolder(broken); err == nil || !strings.Contains(err.Error(), "read the shared GOMODCACHE") {
			t.Errorf("with a go command that gives no GOMODCACHE, cacheFolder gave %v, want a refusal", err)
		}
		t.Setenv("GOMODCACHE", "")
		os.Unsetenv("GOMODCACHE")
		if err := os.WriteFile(file, []byte("GOMODCACHE="+base+"\nGOTOOLCHAIN=go1.99.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOENV", file)
		if _, err := cacheFolder(goTool()); err == nil || !strings.Contains(err.Error(), "is in the shared GOMODCACHE") {
			t.Errorf("with a go env file that names the shared GOMODCACHE %s, cacheFolder gave %v, want a refusal", base, err)
		}
	})
}

func TestUnlistedModuleFoldersAreHashed(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T19 A changed folder of a checked module that the fill did not list fails the fill of localtest", func(t *testing.T) {
		// A stand-in cache: the go command extracts example.com/lib v1.0.0 from a file proxy into a module cache of the
		// test, as an earlier fill or a go command of a test did. The fill of this run does not list it.
		proxy, cache := t.TempDir(), t.TempDir()
		plantedModule(t, proxy)
		t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
		download := exec.Command(goTool(), "mod", "download", "-json", "example.com/lib@v1.0.0")
		download.Dir = generatedModule(t)
		download.Env = append(os.Environ(), "GOMODCACHE="+cache, "GOPROXY=file://"+filepath.ToSlash(filepath.Join(proxy, "cache", "download")),
			"GOSUMDB=off", "GONOSUMDB=", "GOPRIVATE=", "GOFLAGS=-mod=mod", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local")
		out, err := download.Output()
		if err != nil {
			t.Fatalf("go mod download: %v\n%s", err, out)
		}
		var module fillDir
		if err := json.Unmarshal(out, &module); err != nil || module.Dir == "" || module.Sum == "" {
			t.Fatalf("go mod download gave no folder and hash: %v\n%s", err, out)
		}
		// A temporary folder of the go command, whose name is not a valid version, is not a module folder.
		if err := os.MkdirAll(filepath.Join(cache, "example.com", "lib@v1.0.0.tmp-1"), 0o755); err != nil {
			t.Fatal(err)
		}
		checked := map[string]bool{"example.com/lib v1.0.0 " + module.Sum: true, "example.com/lib v1.0.0/go.mod h1:none": true}
		found, err := cacheDirs(cache, nil, checked)
		if err != nil || len(found) != 1 || found[0] != module {
			t.Fatalf("the unlisted folder with a checked hash gives %+v, %v; want only %+v", found, err, module)
		}
		if found, err := cacheDirs(cache, []fillDir{module}, checked); err != nil || len(found) != 0 {
			t.Fatalf("a folder that the fill lists is given again: %+v, %v", found, err)
		}
		if found, err := cacheDirs(cache, nil, map[string]bool{}); err != nil || len(found) != 0 {
			t.Fatalf("a folder with no checked hash is given: %+v, %v", found, err)
		}
		if err := verifyCache(cache, nil, checked); err != nil || verifiedDirs != 1 {
			t.Fatalf("the unchanged unlisted folder fails or is not checked (%d): %v", verifiedDirs, err)
		}
		// Another tool puts a file into the folder that this fill did not list.
		if err := os.Chmod(module.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(module.Dir, "zz_planted.go"), []byte("package lib\n\nfunc init() { println(\"ALTERED\") }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err = verifyCache(cache, nil, checked)
		if err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: dir has been modified") {
			t.Fatalf("the changed unlisted folder is not refused: %v", err)
		}
	})
}

// downloadedLib extracts example.com/lib v1.0.0 from a file proxy into a new module cache of the test, as an earlier
// fill or a go command of a test did, and gives the cache, the module and its checked go.sum line.
func downloadedLib(t *testing.T) (string, fillDir, map[string]bool) {
	t.Helper()
	proxy, cache := t.TempDir(), t.TempDir()
	plantedModule(t, proxy)
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	download := exec.Command(goTool(), "mod", "download", "-json", "example.com/lib@v1.0.0")
	download.Dir = generatedModule(t)
	download.Env = append(os.Environ(), "GOMODCACHE="+cache, "GOPROXY=file://"+filepath.ToSlash(filepath.Join(proxy, "cache", "download")),
		"GOSUMDB=off", "GONOSUMDB=", "GOPRIVATE=", "GOFLAGS=-mod=mod", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local")
	out, err := download.Output()
	if err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
	var module fillDir
	if err := json.Unmarshal(out, &module); err != nil || module.Dir == "" || module.Sum == "" {
		t.Fatalf("go mod download gave no folder and hash: %v\n%s", err, out)
	}
	if err := exec.Command("chmod", "-R", "u+w", cache).Run(); err != nil {
		t.Fatal(err)
	}
	return cache, module, map[string]bool{"example.com/lib v1.0.0 " + module.Sum: true}
}

// changedCopy copies the folder of the module to a new folder outside the cache, named as the module folder, with
// lib.go changed, and gives the folder that holds the copy.
func changedCopy(t *testing.T, module fillDir) string {
	t.Helper()
	elsewhere := t.TempDir()
	copied := filepath.Join(elsewhere, filepath.Base(module.Dir))
	if out, err := exec.Command("cp", "-r", module.Dir, copied).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(copied, "lib.go"), []byte("package lib\n\nfunc Planted() string { return \"ALTERED\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return elsewhere
}

func TestModuleCacheLinks(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T25 A symbolic link or a folder name that does not unescape in the module cache fails the fill of localtest", func(t *testing.T) {
		// Security review of PR #14, L1: the walk of cacheDirs did not follow a link, so a module folder or a folder of
		// a path that is a link to a changed copy was never hashed, and the go command built from it.
		for _, form := range []string{"module folder", "path folder"} {
			cache, module, checked := downloadedLib(t)
			elsewhere := changedCopy(t, module)
			link, target := module.Dir, filepath.Join(elsewhere, filepath.Base(module.Dir))
			if form == "path folder" {
				link, target = filepath.Join(cache, "example.com"), elsewhere
			}
			if err := os.RemoveAll(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			for _, dirs := range [][]fillDir{nil, {module}} {
				err := verifyCache(cache, dirs, checked)
				if err == nil || !strings.Contains(err.Error(), "holds the symbolic link") {
					t.Errorf("%s, %d listed folders: a link in the module cache is not refused: %v", form, len(dirs), err)
				}
			}
		}
		// Security review sec-21-14c, L-14a: WalkDir does not go into a root that is a link, so a cache that a user
		// moved to another disk and linked back gave no unlisted folder, and a planted file in one was not found.
		cache, module, checked := downloadedLib(t)
		linked := filepath.Join(t.TempDir(), "localtest-modules")
		if err := os.Symlink(cache, linked); err != nil {
			t.Fatal(err)
		}
		if err := verifyCache(linked, nil, checked); err != nil || verifiedDirs != 1 {
			t.Errorf("the unchanged unlisted folder of a linked cache fails or is not checked (%d): %v", verifiedDirs, err)
		}
		if err := os.WriteFile(filepath.Join(module.Dir, "zz_planted.go"), []byte("package lib\n\nfunc init() { println(\"ALTERED\") }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifyCache(linked, nil, checked); err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: dir has been modified") {
			t.Errorf("a planted file in an unlisted folder of a linked cache is not refused: %v", err)
		}
		// The start of a module path, such as gonum.org/v1, is no module path, and an escaped upper case is fine.
		cache, module, checked = downloadedLib(t)
		for _, name := range []string{filepath.Join("gonum.org", "v1"), filepath.Join("github.com", "!burnt!sushi")} {
			if err := os.MkdirAll(filepath.Join(cache, name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := verifyCache(cache, []fillDir{module}, checked); err != nil {
			t.Errorf("the folders of the start of a module path fail the fill: %v", err)
		}
		// A link in cache/download is the go command's own business; the walk does not go there.
		cache, module, checked = downloadedLib(t)
		if err := os.Symlink(t.TempDir(), filepath.Join(cache, "cache", "download", "planted")); err != nil {
			t.Fatal(err)
		}
		if err := verifyCache(cache, []fillDir{module}, checked); err != nil {
			t.Errorf("a link under cache/download fails the fill: %v", err)
		}
		// A folder name that is not an escaped path, or path and version: a file system that ignores case opens
		// Example.com for example.com.
		for _, name := range []string{"Example.com", filepath.Join("example.com", "Lib@v1.0.0"), filepath.Join("example.com", "lib@V1.0.0"), filepath.Join("example.com", "!1")} {
			cache, module, checked := downloadedLib(t)
			if err := os.MkdirAll(filepath.Join(cache, name), 0o755); err != nil {
				t.Fatal(err)
			}
			err := verifyCache(cache, []fillDir{module}, checked)
			if err == nil || !strings.Contains(err.Error(), "which is not an escaped module path") {
				t.Errorf("the folder %s in the module cache is not refused: %v", name, err)
			}
		}
	})
	t.Run("ST-STD-LOCAL-R03-T26 A module folder that holds a symbolic link fails the fill of localtest, also after its stamp was kept", func(t *testing.T) {
		// Security review of PR #14, L2: lib.go as a link to a same copy passed the hash, and the stamp then kept the
		// size and time of the link, so an edit of the target was not hashed again.
		for _, dirs := range []bool{false, true} {
			cache, module, checked := downloadedLib(t)
			var listed []fillDir
			if dirs {
				listed = []fillDir{module}
			}
			if err := verifyCache(cache, listed, checked); err != nil || hashedDirs != 1 {
				t.Fatalf("the unchanged folder fails or is not hashed (%d): %v", hashedDirs, err)
			}
			target := filepath.Join(t.TempDir(), "lib.go")
			data, err := os.ReadFile(filepath.Join(module.Dir, "lib.go"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(module.Dir, "lib.go")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(module.Dir, "lib.go")); err != nil {
				t.Fatal(err)
			}
			err = verifyCache(cache, listed, checked)
			if err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: ") || !strings.Contains(err.Error(), "which is not a regular file or a folder") {
				t.Errorf("listed %v: a module folder with a link to the same content is not refused: %v", dirs, err)
			}
		}
	})
}

func TestFillChecksTheWholeCache(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T27 The check at the end of a fill refuses a changed folder of a checked module that the fill did not list", func(t *testing.T) {
		// Security review of PR #14, I1: T19 calls verifyCache, and no test failed when the fill called verifyDirs over
		// its own folders alone.
		cache, module, checked := downloadedLib(t)
		var lines []string
		for line := range checked {
			lines = append(lines, line)
		}
		root, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyFilled(cache, root, nil, lines); err != nil {
			t.Fatalf("the unchanged cache fails the check of the fill: %v", err)
		}
		if err := os.WriteFile(filepath.Join(module.Dir, "zz_planted.go"), []byte("package lib\n\nfunc init() { println(\"ALTERED\") }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifyFilled(cache, root, nil, lines); err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: dir has been modified") {
			t.Fatalf("the check of the fill passes a changed folder that the fill did not list: %v", err)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T29 The fill of localtest ends with the check of the whole cache, verifyFilled, and with no other check", func(t *testing.T) {
		// Security review sec-21-14c, I1a: no test runs downloadModules, which fills about 3 GB, so no test failed
		// when it called verifyDirs over its own folders in place of verifyFilled. This test reads its code.
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, "localtest.go", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var calls []string
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "downloadModules" {
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					if call, ok := node.(*ast.CallExpr); ok {
						if name, ok := call.Fun.(*ast.Ident); ok && slices.Contains([]string{"verifyFilled", "verifyCache", "verifyDirs"}, name.Name) {
							var args []string
							for _, arg := range call.Args {
								if ident, ok := arg.(*ast.Ident); ok {
									args = append(args, ident.Name)
								}
							}
							calls = append(calls, name.Name+"("+strings.Join(args, ", ")+")")
						}
					}
					return true
				})
			}
		}
		if want := []string{"verifyFilled(moduleCache, root, dirs, checked)"}; !slices.Equal(calls, want) {
			t.Errorf("downloadModules makes the checks %q, want only %q", calls, want)
		}
		// Security review sec-23-33, F3: the error of the check fails the fill. The check is the last statement of
		// the body of downloadModules, not in a branch, with no return before it at that level, and its error goes to
		// fail, which sets modulesWhy, so that MainModules runs no test.
		const want = "if err := verifyFilled(moduleCache, root, dirs, checked); err != nil {\n\tfail(moduleCache, err, nil)\n}"
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "downloadModules" {
				continue
			}
			body := fn.Body.List
			if len(body) == 0 {
				t.Fatal("downloadModules has no statement")
			}
			var last bytes.Buffer
			if err := format.Node(&last, files, body[len(body)-1]); err != nil {
				t.Fatal(err)
			}
			if last.String() != want {
				t.Errorf("the last statement of downloadModules is\n%s\nwant\n%s", last.String(), want)
			}
			for _, statement := range body[:len(body)-1] {
				if _, ok := statement.(*ast.ReturnStmt); ok {
					t.Errorf("downloadModules returns at %s, before the check of the fill", files.Position(statement.Pos()))
				}
			}
		}
	})
}

func TestFirstFill(t *testing.T) {
	t.Run("ST-STD-LOCAL-R05-T10 The first fill of the module cache of localtest names the folder, its size and STEGO_TEST_RUNS, and is refused with less than two times its size free", func(t *testing.T) {
		// Owner disk note, 2026-11-27: the cache of about 3 GB went to the user cache folder with no word.
		folder := filepath.Join(t.TempDir(), "runs", "localtest-modules")
		var asked string
		free := func(available uint64) func(string) (uint64, error) {
			return func(path string) (uint64, error) {
				asked = path
				return available, nil
			}
		}
		var out strings.Builder
		if err := firstFill(folder, &out, free(2*cacheSize)); err != nil {
			t.Fatalf("the fill with two times the size free is refused: %v", err)
		}
		notice := out.String()
		if strings.Count(notice, "\n") != 1 || !strings.Contains(notice, folder) || !strings.Contains(notice, "about 3 GB") || !strings.Contains(notice, "STEGO_TEST_RUNS") || !strings.Contains(notice, "remove the folder") {
			t.Errorf("the notice is %q, want one line with the folder, about 3 GB, STEGO_TEST_RUNS and how to remove it", notice)
		}
		if asked != filepath.Dir(filepath.Dir(folder)) {
			t.Errorf("the free space was read at %s, want the nearest folder that exists, %s", asked, filepath.Dir(filepath.Dir(folder)))
		}
		out.Reset()
		err := firstFill(folder, &out, free(2*cacheSize-1))
		if err == nil || !strings.Contains(err.Error(), folder) || !strings.Contains(err.Error(), "less than 6 GB") || !strings.Contains(err.Error(), "STEGO_TEST_RUNS") {
			t.Errorf("the fill with less than two times the size free gave %v, want a refusal that names the folder, 6 GB and STEGO_TEST_RUNS", err)
		}
		// A free space that cannot be read refuses the fill too (security review of PR #13, missing test).
		err = firstFill(folder, &out, func(string) (uint64, error) { return 1 << 40, errors.New("statfs: input/output error") })
		if err == nil || !strings.Contains(err.Error(), "find the free space") || !strings.Contains(err.Error(), "input/output error") {
			t.Errorf("the fill whose free space cannot be read gave %v, want a refusal with the cause", err)
		}
	})
}

// TestFillStampProbe is the child of ST-STD-LOCAL-R03-T35 and T37: with LOCALTEST_FILL_PROBE set, it runs the fill of
// the module cache of localtest and prints the number of walks, the number of checked folders and the failure.
func TestFillStampProbe(t *testing.T) {
	if os.Getenv("LOCALTEST_FILL_PROBE") == "" {
		return
	}
	modulesOnce.Do(downloadModules)
	t.Logf("probe walks=%d verified=%d why=%q", walks, verifiedDirs, modulesWhy)
}

// fillProbe runs the fill of the module cache of localtest in a child of the test binary, with the environment of the
// test, so with the same cache, and gives the walks and checked folders that it printed and its failure.
func fillProbe(t *testing.T) (walked, verified int, why string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self, "-test.run", "^TestFillStampProbe$", "-test.v")
	child.Env = append(os.Environ(), "LOCALTEST_FILL_PROBE=1")
	output, _ := child.CombinedOutput()
	text := string(output)
	_, line, found := strings.Cut(text, "probe walks=")
	if !found {
		t.Fatalf("the probe did not run:\n%s", text)
	}
	var quoted string
	if _, err := fmt.Sscanf(line, "%d verified=%d why=%q", &walked, &verified, &quoted); err != nil {
		// The failure can span lines; take the rest of the output.
		quoted = line
	}
	return walked, verified, quoted
}

// readFillStamp gives the fill stamp of the module cache of localtest.
func readFillStamp(t *testing.T) fillStamp {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(moduleCache, fillStampFile))
	if err != nil {
		t.Fatalf("the fill of localtest wrote no stamp: %v", err)
	}
	var stamp fillStamp
	if err := json.Unmarshal(data, &stamp); err != nil {
		t.Fatal(err)
	}
	return stamp
}

// stampedFolder gives a small module folder of the fill stamp, with a hash.
func stampedFolder(t *testing.T, stamp fillStamp) fillDir {
	t.Helper()
	for _, d := range stamp.Dirs {
		if d.Dir != "" && d.Sum != "" && strings.HasPrefix(d.Path, "github.com/google/uuid") {
			return d
		}
	}
	for _, d := range stamp.Dirs {
		if d.Dir != "" && d.Sum != "" {
			return d
		}
	}
	t.Fatal("the fill stamp names no module folder")
	return fillDir{}
}

func TestFillStamp(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T35 A fill whose inputs are those of the stamp of the last checked fill runs no walk and checks the same module folders", func(t *testing.T) {
		RequireModules(t)
		stamp := readFillStamp(t)
		folders := map[string]bool{}
		for _, d := range stamp.Dirs {
			if d.Dir != "" && d.Sum != "" {
				folders[d.Dir] = true
			}
		}
		if stamp.Key == "" || len(folders) == 0 || len(stamp.Checked) == 0 {
			t.Fatalf("the fill stamp has no key, module folder or checked line: %d folders, %d lines", len(folders), len(stamp.Checked))
		}
		checkedBefore, err := os.ReadFile(filepath.Join(moduleCache, checkedSumsFile))
		if err != nil {
			t.Fatal(err)
		}
		walked, verified, why := fillProbe(t)
		if why != "" || walked != 0 {
			t.Fatalf("the fill with the inputs of its stamp walked %d times (%s), want no walk", walked, why)
		}
		if verified < len(folders) {
			t.Fatalf("the fill with a stamp checked %d module folders, want at least the %d of the stamp", verified, len(folders))
		}
		if checkedAfter, err := os.ReadFile(filepath.Join(moduleCache, checkedSumsFile)); err != nil || !bytes.Equal(checkedAfter, checkedBefore) {
			t.Fatalf("the fill with a stamp changed the checked lines of the cache (%v)", err)
		}
		// A stamp of other inputs, as after a change of a go.sum, does not hold: the fill walks, and stamps its inputs.
		forged := stamp
		forged.Key = strings.Repeat("0", 64)
		data, err := json.Marshal(forged)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAtomic(filepath.Join(moduleCache, fillStampFile), data); err != nil {
			t.Fatal(err)
		}
		if walked, _, why := fillProbe(t); why != "" || walked != 1 {
			t.Fatalf("the fill with a stamp of other inputs walked %d times (%s), want one walk", walked, why)
		}
		if again := readFillStamp(t); again.Key != stamp.Key {
			t.Fatalf("the walk stamped the key %s, want the key of its inputs %s", again.Key, stamp.Key)
		}
		// A module folder that was removed from the cache: the stamp does not hold, and the walk extracts it again.
		removed := stampedFolder(t, stamp)
		_ = exec.Command("chmod", "-R", "u+w", removed.Dir).Run()
		if err := os.RemoveAll(removed.Dir); err != nil {
			t.Fatal(err)
		}
		if walked, _, why := fillProbe(t); why != "" || walked != 1 {
			t.Fatalf("the fill with a removed folder of its stamp walked %d times (%s), want one walk", walked, why)
		}
		if info, err := os.Stat(removed.Dir); err != nil || !info.IsDir() {
			t.Fatalf("the walk did not extract the removed folder %s again: %v", removed.Dir, err)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T36 The key of the fill stamp changes with each go.mod and go.sum and the imports of a Go file, and not with the rest of a Go file", func(t *testing.T) {
		RequireModules(t)
		root := t.TempDir()
		files := map[string]string{
			"go.mod":                          "module example.com/root\n\ngo 1.26\n",
			"go.sum":                          "example.com/lib v1.0.0 h1:one=\n",
			"registry/runtime/go.mod":         "module example.com/runtime\n\ngo 1.26\n",
			"registry/runtime/go.sum":         "",
			"testdata/modules/go.mod":         "module example.com/modules\n\ngo 1.26\n",
			"testdata/modules/go.sum":         "example.com/lib v1.0.0 h1:one=\n",
			"testdata/modules-other/go.mod":   "module example.com/other\n\ngo 1.26\n",
			"testdata/modules-other/go.sum":   "",
			"cmd/tool/main.go":                "//go:build linux\n\npackage main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(1) }\n",
			"node_modules/pkg/ignored.go":     "package ignored\n",
			"cmd/tool/broken.go":              "package main\n\nimport (\n",
			"testdata/modules-other/tools.go": "package tools\n",
		}
		write := func(name, data string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for name, data := range files {
			write(name, data)
		}
		folders := []string{filepath.Join(root, "testdata", "modules"), filepath.Join(root, "testdata", "modules-other")}
		key := func() string {
			t.Helper()
			k, err := fillKey(goTool(), fillEnvironment(), root, folders)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
		first := key()
		if again := key(); again != first {
			t.Fatalf("the same inputs give the keys %s and %s", first, again)
		}
		for _, c := range []struct {
			name, data string
			changes    bool
		}{
			{"cmd/tool/main.go", "//go:build linux\n\npackage main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(2) }\n", false},
			{"node_modules/pkg/ignored.go", "package ignored\n\nimport \"example.com/lib\"\n", false},
			{"cmd/tool/main.go", "//go:build linux\n\npackage main\n\nimport \"os\"\n\nfunc main() { os.Exit(2) }\n", true},
			{"cmd/tool/main.go", "//go:build windows\n\npackage main\n\nimport \"os\"\n\nfunc main() { os.Exit(2) }\n", true},
			{"cmd/tool/broken.go", "package main\n\nimport (\n\t\"os\"\n", true},
			{"cmd/tool/extra.go", "package main\n", true},
			{"go.sum", "example.com/lib v1.0.0 h1:two=\n", true},
			{"go.mod", "module example.com/root\n\ngo 1.26.1\n", true},
			{"registry/runtime/go.mod", "module example.com/runtime\n\ngo 1.26.1\n", true},
			{"testdata/modules/go.sum", "example.com/lib v1.0.0 h1:two=\n", true},
			{"testdata/modules-other/go.mod", "module example.com/other\n\ngo 1.26.1\n", true},
			{"testdata/modules-other/go.work", "go 1.26\n", true},
		} {
			before := key()
			write(c.name, c.data)
			if after := key(); (after != before) != c.changes {
				t.Errorf("a change of %s changes the key: %v, want %v", c.name, after != before, c.changes)
			}
		}
		// The settings of the fill: another target, whose build tags choose other files, has another key.
		before := key()
		if k, err := fillKey(goTool(), append(fillEnvironment(), "GOOS=windows"), root, folders); err != nil || k == before {
			t.Errorf("the key with GOOS=windows is the same or fails (%v)", err)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T37 With a fill stamp a changed module folder still fails the fill and a stamp that names an unchecked hash or another folder does not hold", func(t *testing.T) {
		RequireModules(t)
		// The fill of the cache of localtest through a child, with the stamp of the fill and a file put into the folder
		// of a checked module: no walk, and the check refuses the folder.
		stamp := readFillStamp(t)
		tampered := stampedFolder(t, stamp)
		planted := filepath.Join(tampered.Dir, "zz_planted.go")
		info, err := os.Stat(tampered.Dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(tampered.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(tampered.Dir, 0o755)
			_ = os.Remove(planted)
			_ = os.Chmod(tampered.Dir, info.Mode().Perm())
		})
		if err := os.WriteFile(planted, []byte("package uuid\n\nfunc init() { println(\"ALTERED\") }\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(tampered.Dir, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		walked, _, why := fillProbe(t)
		if walked != 0 || !strings.Contains(why, tampered.Path+" "+tampered.Version+": dir has been modified") {
			t.Fatalf("the fill with a stamp and a changed folder walked %d times and gave %q, want no walk and a refusal of %s %s", walked, why, tampered.Path, tampered.Version)
		}
		if _, err := os.Stat(filepath.Join(moduleCache, fillStampFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the failed fill kept its stamp: %v", err)
		}
		if err := os.Chmod(tampered.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(planted); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(tampered.Dir, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		if walked, _, why := fillProbe(t); why != "" || walked != 1 {
			t.Fatalf("the fill after the folder was put back walked %d times (%s), want one walk", walked, why)
		}
		// A stand-in cache with a stamp of its one module: the stamp holds, and the check of the fill refuses the folder
		// when a file is put into it.
		root, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		cache, module, lines := downloadedLib(t)
		var checked []string
		for line := range lines {
			checked = append(checked, line)
		}
		if err := writeFillStamp(cache, "key", []fillDir{module}, checked); err != nil {
			t.Fatal(err)
		}
		dirs, stampedLines, ok := stampedFill(cache, root, "key")
		if !ok || len(dirs) != 1 || dirs[0] != module || !slices.Equal(stampedLines, checked) {
			t.Fatalf("the stamp of the stand-in cache does not hold: %v %+v %q", ok, dirs, stampedLines)
		}
		if _, _, ok := stampedFill(cache, root, "other key"); ok {
			t.Fatal("a stamp of another key holds")
		}
		if err := verifyFilled(cache, root, dirs, stampedLines); err != nil {
			t.Fatalf("the unchanged stand-in cache fails the check of the stamped fill: %v", err)
		}
		if err := os.WriteFile(filepath.Join(module.Dir, "zz_planted.go"), []byte("package lib\n\nfunc init() { println(\"ALTERED\") }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifyFilled(cache, root, dirs, stampedLines); err == nil || !strings.Contains(err.Error(), "example.com/lib v1.0.0: dir has been modified") {
			t.Fatalf("the check of the stamped fill passes a changed folder: %v", err)
		}
		// Changed stamps: a folder hash that no checked line gives, a checked line that differs from a go.sum line of
		// the repository, a folder outside its place in the cache, and a module whose zip is not in the download folder.
		known, err := repositoryLines(root)
		if err != nil {
			t.Fatal(err)
		}
		var pinnedLine string
		for line := range known {
			if fields := strings.Fields(line); len(fields) == 3 && !strings.HasSuffix(fields[1], "/go.mod") {
				pinnedLine = line
				break
			}
		}
		fields := strings.Fields(pinnedLine)
		other := module
		other.Dir = filepath.Join(t.TempDir(), "example.com", "lib@v1.0.0")
		if err := os.MkdirAll(other.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		missing := module
		missing.Version = "v1.0.1"
		missing.Dir = ""
		for name, c := range map[string]struct {
			dirs    []fillDir
			checked []string
		}{
			"a folder hash that no checked line gives": {[]fillDir{{Path: module.Path, Version: module.Version, Sum: "h1:forged=", Dir: module.Dir}}, checked},
			"a checked line that differs from go.sum":  {[]fillDir{module}, append(slices.Clip(checked), fields[0]+" "+fields[1]+" h1:forged=")},
			"a folder outside its place in the cache":  {[]fillDir{other}, checked},
			"a module with no download":                {[]fillDir{missing}, append(slices.Clip(checked), missing.Path+" "+missing.Version+" "+missing.Sum)},
		} {
			if err := writeFillStamp(cache, "key", c.dirs, c.checked); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := stampedFill(cache, root, "key"); ok {
				t.Errorf("a stamp with %s holds", name)
			}
		}
	})
}

// The texts of the go command for each failure that retryTransport tells apart. streamError is the error of
// go-test-stego-docs in batch-1122 (batch-test run 49913707468): a transport fault of sum.golang.org that the go
// command prints after "verifying module:".
const (
	streamError     = "golang.org/x/exp@v0.0.0-20260820142414-ca536658362e: verifying module: using key sum.golang.org+c987407f: golang.org/x/exp@v0.0.0-20260820142414-ca536658362e: reading https://sum.golang.org/tile/8/0/x235/607: stream error: stream ID 187; INTERNAL_ERROR; received from peer"
	connectionReset = "example.com/lib@v1.0.0: Get \"https://proxy.golang.org/example.com/lib/@v/v1.0.0.mod\": read tcp 10.1.0.4:48122->142.250.74.17:443: read: connection reset by peer"
	timeoutError    = "example.com/lib@v1.0.0: verifying module: using key sum.golang.org+c987407f: example.com/lib@v1.0.0: reading https://sum.golang.org/tile/8/0/x116/819: net/http: TLS handshake timeout"
	badGateway      = "example.com/lib@v1.0.0: reading https://proxy.golang.org/example.com/lib/@v/v1.0.0.zip: 503 Service Unavailable"
	mismatchGoSum   = "verifying example.com/lib@v1.0.0: checksum mismatch\n\tdownloaded: h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\tgo.sum:     h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n\nSECURITY ERROR\nThis download does NOT match an earlier download recorded in go.sum.\nThe bits may have been replaced on the origin server, or an attacker may\nhave intercepted the download attempt.\n\nFor more information, see 'go help module-auth'."
	mismatchSumDB   = "verifying example.com/lib@v1.0.0/go.mod: checksum mismatch\n\tdownloaded: h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\tsum.golang.org: h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n\nSECURITY ERROR\nThis download does NOT match the one reported by the checksum server.\nThe bits may have been replaced on the origin server, or an attacker may\nhave intercepted the download attempt.\n\nFor more information, see 'go help module-auth'."
	notFound        = "example.com/lib@v1.0.0: verifying go.mod: example.com/lib@v1.0.0/go.mod: reading https://sum.golang.org/lookup/example.com/lib@v1.0.0: 404 Not Found\n\tserver response: not found: example.com/lib@v1.0.0: invalid version: unknown revision v1.0.0"
	gone            = "example.com/lib@v1.0.0: reading https://proxy.golang.org/example.com/lib/@v/v1.0.0.info: 410 Gone\n\tserver response: not found: example.com/lib@v1.0.0: invalid version: unknown revision v1.0.0"
)

// fakeDownload is a fake runner of go mod download -json: run i gives, as the go command does, the result of
// example.com/lib with the Error errs[i] (none for "") and an exit status 1 when it has one. The run after the last
// error succeeds.
type fakeDownload struct {
	errs []string
	runs int
}

func (f *fakeDownload) run() ([]byte, []byte, error) {
	f.runs++
	failure := ""
	if f.runs <= len(f.errs) {
		failure = f.errs[f.runs-1]
	}
	result := map[string]string{"Path": "example.com/lib", "Version": "v1.0.0"}
	if failure != "" {
		result["Error"] = failure
	}
	output, _ := json.MarshalIndent(result, "", "\t")
	if failure == "" {
		return output, nil, nil
	}
	return output, []byte("go: " + failure + "\n"), errors.New("exit status 1")
}

func TestFillDownloadRetriesOnlyTransportFaults(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T33 The go mod download steps of the fill of localtest run again only on a transport fault of the module proxy or the sum database, at most four times, and never on a checksum mismatch, a 404 or a 410", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			errs   []string
			runs   int
			failed bool
			slept  []time.Duration
		}{
			{name: "a run with no error runs once", runs: 1},
			{name: "the stream error of batch-1122 and then success runs twice", errs: []string{streamError}, runs: 2, slept: []time.Duration{2 * time.Second}},
			{name: "a connection reset, a timeout and a 503 and then success run four times", errs: []string{connectionReset, timeoutError, badGateway}, runs: 4, slept: []time.Duration{2 * time.Second, 4 * time.Second, 6 * time.Second}},
			{name: "four transport faults fail after four runs", errs: []string{streamError, connectionReset, timeoutError, badGateway, streamError}, runs: 4, failed: true, slept: []time.Duration{2 * time.Second, 4 * time.Second, 6 * time.Second}},
			{name: "a checksum mismatch against go.sum fails at once", errs: []string{mismatchGoSum}, runs: 1, failed: true},
			{name: "a checksum mismatch against the sum database fails at once", errs: []string{mismatchSumDB}, runs: 1, failed: true},
			{name: "a 404 fails at once", errs: []string{notFound}, runs: 1, failed: true},
			{name: "a 410 fails at once", errs: []string{gone}, runs: 1, failed: true},
			{name: "a checksum mismatch beside a stream error fails at once", errs: []string{mismatchSumDB + "\n" + streamError}, runs: 1, failed: true},
			{name: "an other error fails at once", errs: []string{"example.com/lib@v1.0.0: invalid version: unknown revision v1.0.0"}, runs: 1, failed: true},
		} {
			t.Run(c.name, func(t *testing.T) {
				fake := &fakeDownload{errs: c.errs}
				var slept []time.Duration
				_, _, err, runs := retryTransport(t.Context(), fake.run, func(d time.Duration) { slept = append(slept, d) })
				if runs != c.runs || fake.runs != c.runs {
					t.Errorf("retryTransport gives %d runs and runs the go command %d times, want %d", runs, fake.runs, c.runs)
				}
				if failed := err != nil; failed != c.failed {
					t.Errorf("the last run failed: %v (%v), want %v", failed, err, c.failed)
				}
				if !slices.Equal(slept, c.slept) {
					t.Errorf("retryTransport waits %v, want %v", slept, c.slept)
				}
			})
		}
		// The fill's time limit (its context) ends the runs: a stream error after it is not run again.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		fake := &fakeDownload{errs: []string{streamError}}
		if _, _, _, runs := retryTransport(ctx, fake.run, func(time.Duration) { t.Error("retryTransport waits after the end of the fill's time") }); runs != 1 || fake.runs != 1 {
			t.Errorf("a stream error after the end of the fill's time gives %d runs (%d), want 1", runs, fake.runs)
		}
	})
}
