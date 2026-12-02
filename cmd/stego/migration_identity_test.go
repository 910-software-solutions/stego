package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// failingWriter is a standard output that cannot be written.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// identityLine is the output line of stego migration identity: 64 lower-case hex digits.
var identityLine = regexp.MustCompile(`^[0-9a-f]{64}$`)

// exampleCopy copies examples/user-management to a folder of the test and gives its path.
func exampleCopy(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "project")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "examples", "user-management"))); err != nil {
		t.Fatal(err)
	}
	return dir
}

// identityIn runs stego migration identity with args in the folder dir and gives the identity that it prints.
func identityIn(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	command := exec.Command(stegoBinary(t), append([]string{"migration", "identity"}, args...)...)
	command.Dir = dir
	command.Env = stegoEnv(env...)
	out, err := command.Output()
	if err != nil {
		t.Fatalf("stego migration identity %v: %v\n%s", args, err, out)
	}
	line := strings.TrimSuffix(string(out), "\n")
	if !identityLine.MatchString(line) {
		t.Fatalf("stego migration identity printed %q, want one line of 64 lower-case hex digits", out)
	}
	return line
}

func TestMigrationIdentityCommand(t *testing.T) {
	t.Run("ST-DLV-DS03-T07 stego migration identity prints the identity of a project, the same for each STEGO_SERVICE_VERSION", func(t *testing.T) {
		dir := exampleCopy(t)
		want := identityIn(t, dir, nil)
		for _, version := range []string{"v1", "v2"} {
			if got := identityIn(t, dir, []string{"STEGO_SERVICE_VERSION=" + version}); got != want {
				t.Errorf("with STEGO_SERVICE_VERSION=%s the identity is %s, want %s", version, got, want)
			}
		}
		if got := identityIn(t, t.TempDir(), nil, dir); got != want {
			t.Errorf("with the folder as argument the identity is %s, want %s", got, want)
		}
		command := exec.Command(stegoBinary(t), "migration", "identity", "--parts", dir)
		command.Env = stegoEnv()
		out, err := command.Output()
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		if len(lines) < 3 || lines[len(lines)-1] != want {
			t.Fatalf("--parts printed %q, want the parts and the identity %s last", out, want)
		}
		part := regexp.MustCompile(`^[0-9a-f]{64} (runtime|module|decl|file) \S`)
		for _, line := range lines[:len(lines)-1] {
			if !part.MatchString(line) {
				t.Errorf("--parts printed the line %q, want a digest and a part name", line)
			}
		}
		fills, err := filepath.Glob(filepath.Join(dir, "fills", "*", "*.go"))
		if err != nil || len(fills) == 0 {
			t.Fatalf("the example has no fill file: %v", err)
		}
		data, err := os.ReadFile(fills[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fills[0], append(data, []byte("\n// A change of hand-written code.\nvar _ = 1\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := identityIn(t, dir, nil); got != want {
			t.Errorf("after a change of the fill %s the identity is %s, want %s", fills[0], got, want)
		}
		// The job runs the SQL of the first migration from the Go constant InitialTables, not from migrations/*.sql.
		tables := filepath.Join(dir, "out", "internal", "storage", "tables.go")
		data, err = os.ReadFile(tables)
		if err != nil {
			t.Fatal(err)
		}
		changedSQL := strings.Replace(string(data), "character varying(50)", "character varying(60)", 1)
		if changedSQL == string(data) {
			t.Fatalf("%s holds no column of the type character varying(50)", tables)
		}
		if err := os.WriteFile(tables, []byte(changedSQL), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := identityIn(t, dir, nil); got == want {
			t.Errorf("after a change of the SQL constant InitialTables the identity is still %s", got)
		}
	})

	t.Run("ST-DLV-DS03-T08 stego migration identity refuses a wrong call and a project with no migration job", func(t *testing.T) {
		for _, args := range [][]string{{"migration"}, {"migration", "identity", "a", "b"}, {"migration", "identity", "--unknown"}} {
			stdout, stderr, err := runStego(t, args...)
			if code := exitCode(t, err); code != 2 || stdout != "" || !strings.Contains(stderr, "Usage: stego migration identity") {
				t.Errorf("stego %v: exit %d, stdout %q, stderr %q; want exit 2 with the usage", args, code, stdout, stderr)
			}
		}
		stdout, stderr, err := runStego(t, "migration", "identity", t.TempDir())
		if code := exitCode(t, err); code != 1 || stdout != "" || !strings.Contains(stderr, "go.mod") {
			t.Errorf("an empty folder: exit %d, stdout %q, stderr %q; want exit 1 with an error that names go.mod", code, stdout, stderr)
		}
	})

	t.Run("ST-DLV-DS03-T11 stego migration identity never exits 0 without printing the identity", func(t *testing.T) {
		for _, flag := range []string{"-h", "--help"} {
			stdout, stderr, err := runStego(t, "migration", "identity", flag)
			if code := exitCode(t, err); code != 2 || stdout != "" || !strings.Contains(stderr, "Usage: stego migration identity") {
				t.Errorf("stego migration identity %s: exit %d, stdout %q, stderr %q; want exit 2, the usage on standard error and nothing on standard output", flag, code, stdout, stderr)
			}
		}
		project := filepath.Join("..", "..", "examples", "user-management")
		for _, args := range [][]string{{"identity", project}, {"identity", "--parts", project}} {
			err := runMigration(args, failingWriter{}, io.Discard)
			var status exitStatus
			if !errors.As(err, &status) || status.code != 1 || !strings.Contains(status.reason, "standard output") {
				t.Errorf("migration %v with a standard output that cannot be written: %v; want exit 1 that names standard output", args, err)
			}
		}
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		command := exec.Command(stegoBinary(t), "migration", "identity", project)
		command.Env = stegoEnv()
		command.Stdout = f // opened read-only: each write fails
		if code := exitCode(t, command.Run()); code != 1 {
			t.Errorf("with a standard output open only for reading the exit status is %d, want 1", code)
		}
	})
}
