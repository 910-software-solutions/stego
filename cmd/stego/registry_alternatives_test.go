package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The namespace rule of ST-SUP-UC01-R02 inside one registry, as decided on ST-SUP-Q247 (a): two components of one
// registry may claim overlapping output namespaces only when each names the other in alternative_to, and a service
// composes at most one of two alternatives.

// alternativeAuthA is the component auth-a of ST-SUP-TD01 with the namespace internal/store and the given
// alternative_to line (none when it is empty).
func alternativeAuthA(alternatives string) string {
	text := strings.Replace(commonRegistryFiles()["components/auth-a/component.yaml"], "output_namespace: internal/auth", "output_namespace: internal/store", 1)
	if alternatives != "" {
		text = strings.Replace(text, "output_namespace: internal/store\n", "output_namespace: internal/store\nalternative_to: "+alternatives+"\n", 1)
	}
	return text
}

// alternativeStoreA is the component store-a of ST-SUP-TD01 with the given alternative_to line.
func alternativeStoreA(alternatives string) string {
	return strings.Replace(commonRegistryFiles()["components/store-a/component.yaml"], "output_namespace: internal/store\n", "output_namespace: internal/store\nalternative_to: "+alternatives+"\n", 1)
}

// shippedAlternativeCopy is a copy of the shipped registry in which the component.yaml of each named component has
// its alternative_to line removed.
func shippedAlternativeCopy(t *testing.T, without ...string) string {
	t.Helper()
	copied := shippedRegistryCopy(t)
	for _, component := range without {
		file := filepath.Join(copied, "components", component, "component.yaml")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, line := range strings.SplitAfter(string(data), "\n") {
			if !strings.HasPrefix(line, "alternative_to:") {
				kept = append(kept, line)
			}
		}
		if len(kept) == len(strings.SplitAfter(string(data), "\n")) {
			t.Fatalf("the shipped component %s states no alternative_to", component)
		}
		if err := os.WriteFile(file, []byte(strings.Join(kept, "")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return copied
}

func TestRegistryAlternatives(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC01-R02-T04 Two components of one registry that claim one namespace and are not alternatives of each other are refused, naming both", func(t *testing.T) {
		for _, variant := range []struct {
			name   string
			files  map[string]string
			naming []string
		}{
			{"no alternative_to", map[string]string{"components/auth-a/component.yaml": alternativeAuthA("")}, []string{"auth-a", "store-a", "output namespace internal/store", "alternative_to"}},
			{"only one names the other", map[string]string{"components/auth-a/component.yaml": alternativeAuthA("[store-a]")}, []string{"auth-a", "store-a", "output namespace internal/store", "alternative_to"}},
			{"an alternative the registry does not hold", map[string]string{"components/auth-a/component.yaml": alternativeAuthA("[store-a, ghost-a]"), "components/store-a/component.yaml": alternativeStoreA("[auth-a]")}, []string{"auth-a", "ghost-a", "does not hold"}},
			{"the component itself", map[string]string{"components/auth-a/component.yaml": alternativeAuthA("[auth-a, store-a]"), "components/store-a/component.yaml": alternativeStoreA("[auth-a]")}, []string{"auth-a", "names the component itself"}},
		} {
			f := newSupplyingFixture(t)
			f.commonSHA = commitRegistry(t, f.common, variant.files)
			registryProject(t, f.project, "", pinned(f.common, f.commonSHA), pinned(f.local, f.localSHA))
			run := f.compose(t)
			if run.err == nil {
				t.Fatalf("%s: compose accepted the registry", variant.name)
			}
			run.refused(t, variant.naming...)
		}
	})
	t.Run("ST-SUP-UC01-R02-T05 Two components of one registry that each name the other in alternative_to may claim one namespace, and the shipped registry loads", func(t *testing.T) {
		f := newSupplyingFixture(t)
		f.commonSHA = commitRegistry(t, f.common, map[string]string{"components/auth-a/component.yaml": alternativeAuthA("[store-a]"), "components/store-a/component.yaml": alternativeStoreA("[auth-a]")})
		registryProject(t, f.project, "", pinned(f.common, f.commonSHA), pinned(f.local, f.localSHA))
		f.compose(t).accepted(t)
		// The shipped registry: the auth providers share internal/auth and the gRPC components share grpcapi, each
		// naming the others in alternative_to.
		for _, component := range []string{"grpc-application", "grpc-processes", "jwt-auth", "oidc-auth", "rh-sso-auth"} {
			f.runStegoIn(t, t.TempDir(), []string{"STEGO_REGISTRY=" + shippedRegistryCopy(t)}, "registry", "inspect", component).accepted(t)
		}
		// Without the statement of one side, the shipped registry is refused, naming both components.
		for _, pair := range [][2]string{{"grpc-application", "grpc-processes"}, {"rh-sso-auth", "jwt-auth"}} {
			copied := shippedAlternativeCopy(t, pair[0])
			f.runStegoIn(t, t.TempDir(), []string{"STEGO_REGISTRY=" + copied}, "registry", "inspect", pair[1]).refused(t, pair[0], pair[1], "alternative_to")
		}
	})
	t.Run("ST-SUP-UC01-R02-T06 A service that composes two components that are alternatives of each other is refused, naming both, also when one has another namespace", func(t *testing.T) {
		f := newSupplyingFixture(t)
		project := t.TempDir()
		for name, data := range map[string]string{
			"service.yaml": rpcDeclaration + "  application-grpc-processes: grpc-processes\ncomponent_namespaces:\n  grpc-processes: internal/grpcprocesses\n",
			"api.proto":    rpcProto,
		} {
			if err := os.WriteFile(filepath.Join(project, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		env := []string{"STEGO_REGISTRY=" + shippedRegistryCopy(t), "STEGO_MODULE=example.com/grpc-test", "STEGO_GO_VERSION=1.26.12"}
		run := f.runStegoIn(t, project, env, "validate")
		if run.err == nil {
			t.Fatalf("validate accepted a service with grpc-application and grpc-processes:\n%s", run.stdout)
		}
		output := run.stdout + run.stderr
		for _, word := range []string{`"grpc-application" and "grpc-processes" are alternatives`, "composes at most one"} {
			if !strings.Contains(output, word) {
				t.Fatalf("validate does not name %q:\n%s", word, output)
			}
		}
		// One side only: grpc-processes states no alternative_to and has a namespace of its own, so the registry
		// loads, and grpc-application still names it; validate refuses the service that composes both (sec-82 G3).
		oneSided := shippedAlternativeCopy(t, "grpc-processes")
		file := filepath.Join(oneSided, "components", "grpc-processes", "component.yaml")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(strings.Replace(string(data), "output_namespace: grpcapi\n", "output_namespace: grpcprocesses\n", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "service.yaml"), []byte(rpcDeclaration+"  application-grpc-processes: grpc-processes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		oneSidedEnv := []string{"STEGO_REGISTRY=" + oneSided, "STEGO_MODULE=example.com/grpc-test", "STEGO_GO_VERSION=1.26.12"}
		run = f.runStegoIn(t, project, oneSidedEnv, "validate")
		if output = run.stdout + run.stderr; run.err == nil || !strings.Contains(output, `"grpc-application" and "grpc-processes" are alternatives`) {
			t.Fatalf("validate does not refuse grpc-application and grpc-processes when only grpc-application names the other:\n%s", output)
		}
	})
}
