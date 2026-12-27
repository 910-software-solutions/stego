package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// generatedServiceFixture is the folder of the checks that run inside the module of a generated service.
const generatedServiceFixture = "testdata/generated_service/check"

// The checks of TestFingerprint in the module of the generated service, each with the ID of the test record it
// proves.
const (
	fingerprintReplay = "ST-DECL-UC07-R04-T01 A replay with the same key, method, path and body gets the stored response byte for byte"
	fingerprintBody   = "ST-DECL-UC07-R04-T02 The same key with another body is not a replay"
	fingerprintPath   = "ST-DECL-UC07-R04-T03 The same key on another path is not a replay"
	fingerprintMethod = "ST-DECL-UC07-R04-T04 The same key with another method is not a replay"
	listLargePages    = "ST-SUP-RC29-OC04-T02 A large collection pages the database and evaluates one batch per page"
	otherSpiceDB      = "ST-SUP-RC29-OC23-T04 The generated migration job refuses the SpiceDB of another service and writes nothing to it"
	listEmptyFiltered = "ST-SUP-RC29-OC04-T04 An empty filtered list answers 200 with an empty list"
	rolesOverlap      = "ST-STD-LOCAL-R01-T05 A check of a service of the same name waits for the roles while another check holds them, and then carries on"
)

// checkPassed requires a successful go test process and the pass line for id.
// A cleanup can fail after a subtest prints its pass line.
func checkPassed(t *testing.T, output string, runErr error, test, id string) {
	t.Helper()
	if runErr != nil || !strings.Contains(output, "--- PASS: "+test+"/"+strings.ReplaceAll(id, " ", "_")+" ") {
		t.Fatalf("the check %s of the generated service did not run and pass (go test: %v):\n%s", strings.SplitN(id, " ", 2)[0], runErr, output)
	}
}

// fingerprintService is ST-DECL-TD02 with patch, idempotency required on create and patch with the default
// fingerprint, a second collection archive over Todo with create, and the command touch-todo that POST serves on one
// Todo's path, so that a PATCH and a POST on that path reach the idempotency check with only the method different
// (ST-DECL-UC07-R04-T04).
func fingerprintService() string {
	archive := "    patchable: [title, done]\n  archive:\n    entity: Todo\n    path_prefix: /archive\n    operations: [create]\n"
	service := withIdempotency(strings.Replace(td02WithPatch, "    patchable: [title, done]\n", archive, 1), "create, patch")
	service = strings.Replace(service, "overrides:\n", "overrides:\n  command: {proto_files: [{path: proto/todo.proto, import_path: todo.proto}]}\n", 1)
	return service + touchCommand
}

// touchCommand is the command touch-todo of fingerprintService.
const touchCommand = `commands:
  - name: touch-todo
    writes: [Todo]
    resource_type: todo
    permission: edit
    resource_member: id
    fill: touch-todo
    route: POST /todos/{id}
`

// touchProto is the message file of the command touch-todo.
const touchProto = `syntax = "proto3";

package todo.v1;

option go_package = "todo/v1;todov1";

// TouchTodoRequest names the Todo to touch, with a body as a PATCH of the Todo has.
message TouchTodoRequest {
  string id = 1;
  string title = 2;
  bool done = 3;
}

message TouchTodoResponse {
  string id = 1;
}
`

// touchFill is the fill of the command touch-todo: it writes nothing and answers the id of the Todo.
const touchFill = `package touch_todo

import (
	"context"

	commands "example.com/fills/out/commands"
)

// New gives the fill of the command touch-todo.
func New() commands.TouchTodoFill {
	return func(ctx context.Context, request *commands.TouchTodoRequest, h *commands.TouchTodoHandle) (*commands.TouchTodoResponse, error) {
		return &commands.TouchTodoResponse{Id: request.Id}, nil
	}
}
`

// fingerprintProject makes the project of fingerprintService with the fill touch-todo qualified, as a service author
// does: stego test, a sign-off by a key that SIGNERS lists, and an apply that binds the fill.
func fingerprintProject(t *testing.T) string {
	t.Helper()
	keys := testFillKeys(t)
	p := &fillProject{dir: serviceFolder(t), keys: keys}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	service := fingerprintService()
	p.write(t, "service.yaml", service)
	p.write(t, "authz/schema.zed", runtimeSchema(service))
	p.write(t, "proto/todo.proto", touchProto)
	p.write(t, "SIGNERS", keys.signers)
	p.write(t, "fills/touch-todo/fill.yaml", "kind: fill\nname: touch-todo\nimplements: command.command\n")
	p.write(t, "fills/touch-todo/fill.go", touchFill)
	p.write(t, "fills/touch-todo/fill_test.go", "package touch_todo\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds against its contract.\nfunc TestBuilds(t *testing.T) {\n\tif New() == nil {\n\t\tt.Fatal(\"no fill\")\n\t}\n}\n")
	p.must(t, "no-key", "test")
	p.must(t, "listed-ssh", "fill", "sign", "touch-todo")
	p.must(t, "no-key", "apply")
	return p.dir
}

// runServiceCheck writes the check files of generatedServiceFixture into out/servicecheck,
// builds the service with the pinned Go against the runtime module of this checkout, and runs the check test in its
// module once against the local PostgreSQL server of localtest and a local SpiceDB server. It gives the output of
// the check run. The check run and each process it starts are in a process group of their own, which the cleanup
// stops. The check run's -timeout is the time to the outer go test's deadline less a minute, so it ends and reports
// first; with less than a minute of that left, the test fails and says so, and does not start a check run that times
// out at once (run 49766277731 gave one 1.24 seconds) or, with no time left, a -timeout of zero or less, which go
// test takes as no timeout.
func runServiceCheck(t *testing.T, project, test string, files ...string) (string, error) {
	t.Helper()
	postgres := "STEGO_TEST_POSTGRES_DSN=" + localtest.PostgresDSN(t)
	for _, name := range files {
		check, err := os.ReadFile(filepath.Join(generatedServiceFixture, name))
		if err != nil {
			t.Fatal(err)
		}
		putFile(t, project, "out/servicecheck/"+name, string(check))
	}
	goBinary := pinnedGo(t)
	path := "PATH=" + filepath.Dir(goBinary) + string(os.PathListSeparator) + os.Getenv("PATH")
	workspace := localtest.RuntimeWorkspace(t, project)
	binary := filepath.Join(project, "bin", "service")
	build := exec.Command(goBinary, "build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
	build.Dir, build.Env = project, localtest.GoEnv(path, workspace)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build of the generated service: %v\n%s", err, output)
	}
	endpoint, key, running := localtest.RunningSpiceDB(t)
	if !running {
		suffix := make([]byte, 4)
		_, _ = rand.Read(suffix)
		key = "service-" + hex.EncodeToString(suffix)
		endpoint = localtest.SpiceDB(t, "serve", "--grpc-preshared-key", key, "--datastore-engine", "memory")
	}
	timeout := 10 * time.Minute
	if deadline, ok := t.Deadline(); ok {
		timeout = time.Until(deadline) - time.Minute
		if timeout < time.Minute {
			t.Fatalf("the outer go test has %s left before its deadline, too little for the check %s of the generated service: its package runs more tests than its -timeout holds", time.Until(deadline).Round(time.Second), test)
		}
	}
	check := exec.Command(goBinary, "test", "-trimpath", "-count=1", "-timeout="+timeout.String(), "-v", "-run", "^"+test+"$", "./out/servicecheck")
	check.Dir = project
	check.Env = localtest.GoEnv(path, workspace, postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_SERVICE_BINARY="+binary)
	check.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	t.Cleanup(func() {
		if check.Process != nil {
			_ = syscall.Kill(-check.Process.Pid, syscall.SIGKILL)
		}
	})
	output, err := check.CombinedOutput()
	return string(output), err
}

// TestFingerprint generates the service of fingerprintService, builds it with the pinned Go SDK, and runs the
// fingerprint checks of testdata/generated_service/check against it over HTTP (ST-DECL-UC07-R04). With them it runs
// TestRoles, two checks of the service at the same time on one PostgreSQL server (ST-STD-LOCAL-R01-T05). A missing
// server fails the test: a missing result is not a pass.
func TestFingerprint(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := fingerprintProject(t)
	output, runErr := runServiceCheck(t, project, "(TestFingerprint|TestRoles)", "fingerprint_test.go")
	t.Run(fingerprintReplay, func(t *testing.T) { checkPassed(t, output, runErr, "TestFingerprint", fingerprintReplay) })
	t.Run(fingerprintBody, func(t *testing.T) { checkPassed(t, output, runErr, "TestFingerprint", fingerprintBody) })
	t.Run(fingerprintPath, func(t *testing.T) { checkPassed(t, output, runErr, "TestFingerprint", fingerprintPath) })
	t.Run(fingerprintMethod, func(t *testing.T) { checkPassed(t, output, runErr, "TestFingerprint", fingerprintMethod) })
	t.Run(rolesOverlap, func(t *testing.T) { checkPassed(t, output, runErr, "TestRoles", rolesOverlap) })
}

// listService is ST-DECL-TD02 on the runtime data path, where Todo has the default expected cardinality, large, with
// the entity Note of expected cardinality small and its collection notes.
var listService = onRuntimePath(strings.Replace(td02Plain, "collections:\n", `  - name: Note
    resource_type: note
    expected_cardinality: small
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: edit, upsert: edit}
    public_reasons: {create: a new note has no resource to decide on before it exists}
    fields:
      - {name: body, type: string, min_length: 1, max_length: 255}
collections:
  notes:
    entity: Note
    operations: [create, read, list]
`, 1))

// TestList generates the service of listService, builds it with the pinned Go SDK, and runs the list checks of
// testdata/generated_service/check against it over HTTP, with a proxy in front of SpiceDB that counts the resource
// searches and the batch evaluations (ST-SUP-RC29-OC04). A missing server fails the test: a missing result is not a
// pass.
func TestList(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := td02Project(t, listService)
	putFile(t, project, "authz/schema.zed", runtimeSchema(listService))
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	// The helpers of the checks are in fingerprint_test.go, which the list check takes too.
	output, runErr := runServiceCheck(t, project, "TestList", "fingerprint_test.go", "list_test.go")
	t.Run(listLargePages, func(t *testing.T) { checkPassed(t, output, runErr, "TestList", listLargePages) })
	t.Run(otherSpiceDB, func(t *testing.T) { checkPassed(t, output, runErr, "TestList", otherSpiceDB) })
	t.Run(listEmptyFiltered, func(t *testing.T) { checkPassed(t, output, runErr, "TestList", listEmptyFiltered) })
}
