package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/localtest"
	"gopkg.in/yaml.v3"
)

// These helpers let a test that ran the stego commands in process, in a working directory and an environment that
// it set (generatingProject, and the dependencyProject that the stego deps tests used), run them with the stego binary in a project folder with an
// environment of its own, so it can run in parallel: t.Chdir and t.Setenv change the whole process.

// pmProject makes an empty project with the declaration in a new folder, as generatingProject does, without changing
// the working directory or the environment, and gives the folder.
func pmProject(t *testing.T, declaration string) string {
	t.Helper()
	dir := serviceFolder(t)
	pmWrite(t, dir, "service.yaml", declaration)
	return dir
}

// pmGenerating is the environment that generatingProject sets, for a run of the stego binary.
func pmGenerating(t testing.TB) []string {
	t.Helper()
	return []string{"STEGO_REGISTRY=" + shippedRegistry(t), "STEGO_MODULE=example.com/generating", "STEGO_GO_VERSION=1.26.12"}
}

// pmOffline is the environment of a run of stego deps on top of pmGenerating, as offlineModules sets it in process: GOWORK=off, GOTOOLCHAIN=local and
// the module settings of localtest.GoEnv that offlineModules sets, with its module proxy (the checked module cache),
// which takes the place of the GOPROXY=off of stegoEnv, as offlineModules sets it in process.
func pmOffline(t testing.TB) []string {
	t.Helper()
	localtest.RequireModules(t)
	env := append(pmGenerating(t), "GOWORK=off", "GOTOOLCHAIN=local")
	for _, entry := range localtest.GoEnv() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "GOMODCACHE", "GOPROXY", "GOSUMDB", "GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE", "GONOPROXY", "GOINSECURE", "GOVCS", "GOAUTH", "GOENV":
			env = append(env, entry)
		}
	}
	return env
}

// pmWrite writes a file of the project in dir, as writeProjectFile does in the working directory. A name that is
// absolute is written where it names.
func pmWrite(t testing.TB, dir, name, data string) {
	t.Helper()
	path := name
	if !filepath.IsAbs(name) {
		path = filepath.Join(dir, name)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	withRuntimeSchema(t, dir, name, data)
}

// pmTree returns every file in the project folder with its content, by its path in the folder, as projectTree does
// for the working directory.
func pmTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		relative, _ := filepath.Rel(dir, path)
		files[filepath.ToSlash(relative)] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// pmRun runs the stego binary in the project folder with the environment added and gives what it printed on
// standard output and the error that the command returned: the text that stego printed after "error: " on standard
// error, which is the text of the error of the command in process, or nil when stego exits 0.
func pmRun(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	stdout, stderr, err := runInProject(t, dir, env, args...)
	if err == nil {
		return stdout, nil
	}
	if _, text, ok := strings.Cut("\n"+stderr, "\nerror: "); ok {
		return stdout, errors.New(strings.TrimSuffix(text, "\n"))
	}
	return stdout, errors.New(err.Error() + "\n" + stderr)
}

// pmMustRun runs the stego binary as pmRun does and fails the test when it fails; it gives standard output.
func pmMustRun(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	printed, err := pmRun(t, dir, env, args...)
	if err != nil {
		t.Fatalf("stego %s: %v\n%s", strings.Join(args, " "), err, printed)
	}
	return printed
}

// pmRecord reads the record of the project with a YAML parser only, as plainRecord does.
func pmRecord(t *testing.T, dir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".stego/state.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := yaml.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

// pmRecordedFiles gives the generated files that the record of the project names, as recordedFiles does.
func pmRecordedFiles(t *testing.T, dir string) map[string]any {
	t.Helper()
	applied, _ := pmRecord(t, dir)["last_applied"].(map[string]any)
	files, _ := applied["files"].(map[string]any)
	if len(files) == 0 {
		t.Fatal("the record lists no generated files")
	}
	return files
}

// pmModuleFiles gives the go.mod and go.sum of the project, as moduleFiles does.
func pmModuleFiles(t *testing.T, dir string) (string, string) {
	t.Helper()
	module, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(dir, "go.sum"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(module), string(sums)
}

// pmNoPendingTransaction fails the test when the project holds an apply journal, as noPendingTransaction does.
func pmNoPendingTransaction(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, ".stego/transaction.yaml")); !os.IsNotExist(err) {
		t.Fatalf("a resolution left an apply journal: %v", err)
	}
}

// pmDependencyProject makes the project of generatingDeclaration in a new folder, applied with the stego binary in the
// environment of pmOffline, and gives the folder and the environment of its runs.
func pmDependencyProject(t *testing.T) (string, []string) {
	t.Helper()
	dir := pmProject(t, generatingDeclaration)
	env := pmOffline(t)
	pmMustRun(t, dir, env, "apply")
	return dir, env
}

// pmInterrupted runs the stego binary as pmRun does and sends it an interrupt (SIGINT) after the delay, as a person
// who presses Ctrl-C does. Only the stego process gets the signal, so other tests of the process go on. It gives
// standard output and the error of the run: the text after "error: " when stego names one, else the exit status.
func pmInterrupted(t *testing.T, dir string, env []string, delay time.Duration, args ...string) (string, error) {
	t.Helper()
	command := exec.Command(stegoBinary(t), args...)
	command.Dir = dir
	command.Env = stegoEnv(env...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(delay, func() { _ = command.Process.Signal(os.Interrupt) })
	err := command.Wait()
	timer.Stop()
	if err == nil {
		return stdout.String(), nil
	}
	if _, text, ok := strings.Cut("\n"+stderr.String(), "\nerror: "); ok {
		return stdout.String(), errors.New(strings.TrimSuffix(text, "\n"))
	}
	return stdout.String(), errors.New(err.Error() + "\n" + stderr.String())
}
