package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

const rpcProto = `syntax="proto3";package sample.v1;message Request{string text=1;}message Response{string text=1;}service Records{rpc Echo(Request)returns(Response);rpc Watch(Request)returns(stream Response);}`

const rpcDeclaration = `kind: service
name: records
archetype: rpc-service
language: go
overrides:
  jwt-auth:
    mode: verifier
  grpc-processes:
    processes: [{name: records, factory_package: factory}]
    proto_files: [{path: api.proto, import_path: sample/v1/records.proto}]
`

// rpcFactory returns the process factory that rpcDeclaration names.
func rpcFactory(t *testing.T) []byte {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	factory, err := os.ReadFile(filepath.Join(filepath.Dir(source), "../../internal/generator/grpcapplication/testdata/process_factory.go"))
	if err != nil {
		t.Fatal(err)
	}
	// The archetype uses the registry namespace. The generator fixture renames it.
	return bytes.ReplaceAll(factory, []byte("example.com/grpc-test/out/telemetry"), []byte("example.com/grpc-test/out/tracing"))
}

func TestRPCProcessCommandsWithoutStorage(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-RC08-OC01-T02 An RPC process service with no data component builds standalone and emits no storage contract", func(t *testing.T) {
		// An RPC process service has no data access: its archetype in the registry copy holds otel-tracing and
		// grpc-processes, and no data component (ST-SUP-Q101).
		registry := shippedRegistryCopy(t)
		archetype := filepath.Join(registry, "archetypes", "rpc-service", "archetype.yaml")
		data, err := os.ReadFile(archetype)
		if err != nil {
			t.Fatal(err)
		}
		text := regexp.MustCompile(`(?s)components:\n(  - [a-z-]+\n)+`).ReplaceAllString(string(data), "components:\n  - otel-tracing\n  - grpc-processes\n")
		text = strings.Replace(text, "  storage-adapter: postgres-adapter\n", "  application-grpc-processes: grpc-processes\n", 1)
		if err := os.WriteFile(archetype, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		factory := rpcFactory(t)
		// The commands run with the stego binary in the project folder, with the settings of the project, so the test
		// changes neither the working directory nor the environment of the process and runs in parallel.
		project := t.TempDir()
		env := []string{"STEGO_REGISTRY=" + registry, "STEGO_MODULE=example.com/grpc-test", "STEGO_GO_VERSION=1.26.12", "GOWORK=off"}
		write := func(name string, data []byte) {
			t.Helper()
			name = filepath.Join(project, name)
			if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		write("factory/rpc.go", factory)
		write("api.proto", []byte(rpcProto))
		write("service.yaml", []byte(rpcDeclaration))
		for _, command := range []string{"validate", "apply", "deps", "apply", "drift"} {
			if _, err := pmRun(t, project, env, command); err != nil {
				t.Fatal(err)
			}
		}
		build := exec.Command("go", "build", "-mod=readonly", "./...")
		build.Dir = project
		// The process and the jwt-auth telemetry import the telemetry runtime of the runtime library
		// (registry/runtime/tracing), which the build takes from this checkout, as the other project builds do.
		build.Env = localtest.GoEnv(localtest.RuntimeWorkspace(t, project))
		if data, err := build.CombinedOutput(); err != nil {
			t.Fatalf("standalone project build: %v\n%s", err, data)
		}
		if _, err := os.Stat(filepath.Join(project, "out/grpcapi/processes/records/main.go")); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(project, "out/contracts/storage")); !os.IsNotExist(err) {
			t.Fatal("standalone RPC created storage")
		}
		snapshot := map[string][]byte{}
		for _, root := range []string{"out", ".stego"} {
			if err := filepath.WalkDir(filepath.Join(project, root), func(name string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if !entry.IsDir() {
					data, err := os.ReadFile(name)
					if err != nil {
						return err
					}
					snapshot[name] = data
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		write("factory/rpc.go", []byte("package factory\nfunc Open(){}\n"))
		for _, command := range []string{"validate", "plan", "apply"} {
			if _, err := pmRun(t, project, env, command); err == nil {
				t.Fatal("invalid process factory accepted")
			}
		}
		for name, want := range snapshot {
			got, err := os.ReadFile(name)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("invalid factory changed output", name, err)
			}
		}
	})
}
