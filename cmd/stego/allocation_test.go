package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
)

// Use the registry schema and normal compiler path, not only the generator.
func TestAllocationCompilation(t *testing.T) {
	t.Parallel()
	project := t.TempDir()
	registry := filepath.Join(project, "registry")
	if err := os.CopyFS(registry, os.DirFS(shippedRegistry(t))); err != nil {
		t.Fatal(err)
	}
	archetype := filepath.Join(registry, "archetypes/rest-crud/archetype.yaml")
	data, err := os.ReadFile(archetype)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), "components:\n", "components:\n  - controller\n  - kubernetes-client\n  - kubernetes-service\n", 1))
	data = []byte(strings.Replace(string(data), "  - rest-api", "  - http-application", 1))
	data = []byte(strings.Replace(string(data), "bindings:\n", "bindings:\n  application-http: http-application\n  health-endpoint: health-check\n", 1))
	if err := os.WriteFile(archetype, data, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, "internal/worker"), 0755); err != nil {
		t.Fatal(err)
	}
	worker := `package worker
import("context"; runtime "github.com/910-software-solutions/stego/registry/runtime/controller")
func Run(ctx context.Context, metrics *runtime.Metrics) error { <-ctx.Done(); return nil }
`
	if err := os.WriteFile(filepath.Join(project, "internal/worker/worker.go"), []byte(worker), 0644); err != nil {
		t.Fatal(err)
	}
	declaration := `kind: service
name: widget
archetype: rest-crud
language: go
experimental_acceptances:
  - {component: namespace-allocation, accepted_until: 2027-06-30, reason: the service hands out tenant namespaces}
overrides:
  namespace-allocator: namespace-allocation
  jwt-auth: {mode: verifier}
  http-application: {factory_package: internal/worker}
  controller: {}
  kubernetes-client: {}
  namespace-allocation:
    allocator: allocator
    allocation_roles:
      - name: data
        scope: namespace
        rules: [{api_group: "", resources: [secrets], verbs: [get]}]
    allocation_profiles:
      - name: tenant
        namespace_prefix: tenant-
        suffix_length: 8
        owner_label: example.test/owner
        manager: widget
        quota:
          - {resource: pods, value: "1"}
          - {resource: limits.cpu, value: "1"}
          - {resource: limits.memory, value: 256Mi}
          - {resource: limits.ephemeral-storage, value: 128Mi}
          - {resource: requests.storage, value: 1Gi}
        bindings:
          - {role: data, service_account: operator, namespace: external, external_namespace: operator-system}
  kubernetes-service:
    source_directories: [internal]
    workers:
      - name: allocator
        package: internal/worker
        function: Run
        kubernetes_api: true
        external_endpoints: [kubernetes]
      - name: data
        package: internal/worker
        function: Run
        network_peers:
          - {direction: egress, allocation_profile: tenant, pod_label: app, pod_value: database, port: 5432, protocol: TCP}
`
	input := compiler.ReconcilerInput{ProjectDir: project, RegistryDir: registry, GoVersion: "1.26.12", ModuleName: "example.com/widget", Generators: defaultGenerators()}
	for name, source := range map[string]string{
		"valid":                      declaration,
		"both selectors":             strings.Replace(declaration, "allocation_profile: tenant,", "allocation_profile: tenant, namespace: self,", 1),
		"unknown profile":            strings.Replace(declaration, "allocation_profile: tenant,", "allocation_profile: absent,", 1),
		"missing external namespace": strings.Replace(declaration, ", external_namespace: operator-system", "", 1),
	} {
		t.Run("ST-SUP-RC26-OC01-T06 A network peer compiles only with a declared allocation profile: "+name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(project, "service.yaml"), []byte(source), 0644); err != nil {
				t.Fatal(err)
			}
			plan, err := compiler.Reconcile(input)
			if name != "valid" {
				if err == nil || plan != nil {
					t.Fatal("invalid allocation declaration reached generation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			found := map[string]bool{}
			for _, f := range plan.Files {
				for _, want := range []string{"deploy/render/worker-data.json.tmpl", "deploy/allocation_render.go", "allocation/allocation.go"} {
					if strings.HasSuffix(f.Path, want) {
						found[want] = true
					}
				}
			}
			if len(found) != 3 {
				t.Fatalf("the allocation worker manifest, the render extension or the allocator is missing: %v", found)
			}
		})
	}
}
