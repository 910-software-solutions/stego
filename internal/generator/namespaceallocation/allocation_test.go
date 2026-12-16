package namespaceallocation

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesclient"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesservice"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// serviceContext and workerContext are the kubernetes-service contexts of the base tests, which the allocation tests
// extend with their settings.
func serviceContext() gen.Context {
	return gen.Context{ModuleName: "example.com/widget", GoVersion: "1.26.12", ServiceName: "widget", OutDirName: "out", OutputNamespace: "deploy", PeerNamespaces: map[string]string{"rest-api": "api", "health-check": "health"}, ComponentConfig: map[string]any{"source_directories": []any{"internal"}, "network_peers": []any{map[string]any{"direction": "ingress", "namespace": "self", "pod_label": "app.kubernetes.io/name", "pod_value": "client", "port": 8443, "protocol": "TCP"}}}}
}

func workerContext() gen.Context {
	c := serviceContext()
	c.PeerNamespaces["controller"] = "controller"
	c.ComponentConfig["workers"] = []any{map[string]any{"name": "queue", "package": "internal/task", "function": "Run"}}
	c.Inputs = map[string][]byte{"internal/task/worker.go": []byte(`package task
import("context"; engine "github.com/910-software-solutions/stego/registry/runtime/controller")
func Run(ctx context.Context, metrics *engine.Metrics) error { return nil }
`)}
	return c
}

// split moves the allocation settings of a test context, which the tests write in the shape allocationConfig reads,
// to the namespace-allocation component: its roles, profiles and allocator worker. A context with no allocation
// settings stays as it is. A worker flag that is not true, or a second allocator, stays on the worker, so that the base
// refuses it as an unknown setting.
func split(c gen.Context) gen.Context {
	settings := map[string]any{}
	config := map[string]any{}
	for key, value := range c.ComponentConfig {
		if key == "allocation_roles" || key == "allocation_profiles" {
			settings[key] = value
			continue
		}
		config[key] = value
	}
	if workers, ok := config["workers"].([]any); ok {
		copies := make([]any, len(workers))
		for i, entry := range workers {
			copies[i] = entry
			w, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			if flag, exists := w["namespace_allocator"]; exists && flag == true && settings["allocator"] == nil {
				copy := map[string]any{}
				for key, value := range w {
					if key != "namespace_allocator" {
						copy[key] = value
					}
				}
				copies[i] = copy
				settings["allocator"], _ = w["name"].(string)
			}
		}
		config["workers"] = copies
	}
	if len(settings) == 0 {
		return c
	}
	result := c
	result.ComponentConfig = config
	result.PeerNamespaces = map[string]string{}
	for key, value := range c.PeerNamespaces {
		result.PeerNamespaces[key] = value
	}
	result.PeerNamespaces["namespace-allocation"] = "allocation"
	result.PeerConfigs = map[string]map[string]any{}
	for key, value := range c.PeerConfigs {
		result.PeerConfigs[key] = value
	}
	result.PeerConfigs["namespace-allocation"] = settings
	return result
}

// component returns the namespace-allocation context of the kubernetes-service context c, as the compiler gives it.
func component(c gen.Context) gen.Context {
	result := c
	result.OutputNamespace = c.PeerNamespaces["namespace-allocation"]
	result.ComponentConfig = c.PeerConfigs["namespace-allocation"]
	result.PeerConfigs = map[string]map[string]any{"kubernetes-service": c.ComponentConfig}
	for key, value := range c.PeerConfigs {
		if key != "namespace-allocation" {
			result.PeerConfigs[key] = value
		}
	}
	result.PeerNamespaces = map[string]string{"kubernetes-service": c.OutputNamespace}
	for key, value := range c.PeerNamespaces {
		result.PeerNamespaces[key] = value
	}
	return result
}

// generate runs the kubernetes-service base with the allocation extension and, when the context declares
// allocation, the namespace-allocation generator, as the compiler does, and returns the files of both.
func generate(c gen.Context) ([]gen.File, *gen.Wiring, error) {
	c = split(c)
	files, wiring, err := (&kubernetesservice.Generator{Allocation: Extension{}}).Generate(c)
	if err != nil || c.PeerNamespaces["namespace-allocation"] == "" {
		return files, wiring, err
	}
	allocated, _, err := new(Generator).Generate(component(c))
	if err != nil {
		return nil, nil, err
	}
	return append(files, allocated...), wiring, nil
}

// generatedAllocator returns the allocator files of a test context in the shape allocationConfig reads.
func generatedAllocator(c gen.Context) ([]gen.File, error) {
	config, err := allocationConfig(c)
	if err != nil {
		return nil, err
	}
	return allocationFiles(component(split(c)), config)
}

func allocationContext() gen.Context {
	c := workerContext()
	c.PeerNamespaces["kubernetes-client"] = "kubernetes"
	c.PeerNamespaces["http-application"] = "application"
	w := c.ComponentConfig["workers"].([]any)[0].(map[string]any)
	w["namespace_allocator"] = true
	w["kubernetes_api"] = true
	w["external_endpoints"] = []any{"kubernetes"}
	c.ComponentConfig["allocation_roles"] = []any{
		object{"name": "data", "scope": "namespace", "rules": []any{object{"api_group": "", "resources": []any{"secrets"}, "verbs": []any{"get"}}}},
		object{"name": "review", "scope": "cluster", "rules": []any{object{"api_group": "authentication.k8s.io", "resources": []any{"tokenreviews"}, "verbs": []any{"create"}}}},
	}
	quota := []any{}
	for _, pair := range [][2]string{{"pods", "1"}, {"limits.cpu", "1"}, {"limits.memory", "256Mi"}, {"limits.ephemeral-storage", "128Mi"}, {"requests.storage", "1Gi"}} {
		quota = append(quota, object{"resource": pair[0], "value": pair[1]})
	}
	c.ComponentConfig["allocation_profiles"] = []any{object{"identity_config_map": "key-identity", "identity_labels": []any{object{"field": "linked_id", "key": "example.test/linked-id"}}, "identity_annotations": []any{object{"field": "fingerprint", "key": "example.test/fingerprint"}}, "name": "tenant", "namespace_prefix": "tenant-", "suffix_length": 8, "owner_label": "example.test/owner", "manager": "widget", "quota": quota, "bindings": []any{object{"role": "data", "service_account": "widget-data", "namespace": "control"}, object{"role": "review", "service_account": "gateway", "namespace": "allocated"}}}}
	return c
}
func TestAllocationValidation(t *testing.T) {
	cases := map[string]func(*gen.Context, object, object){
		"no profiles": func(c *gen.Context, p, w object) {
			delete(c.ComponentConfig, "allocation_profiles")
			delete(c.ComponentConfig, "allocation_roles")
		},
		"network string":              func(c *gen.Context, p, w object) { p["network_isolation"] = "true" },
		"network null":                func(c *gen.Context, p, w object) { p["network_isolation"] = nil },
		"no worker":                   func(c *gen.Context, p, w object) { delete(w, "namespace_allocator") },
		"no client":                   func(c *gen.Context, p, w object) { delete(c.PeerNamespaces, "kubernetes-client") },
		"no identity":                 func(c *gen.Context, p, w object) { delete(w, "kubernetes_api") },
		"extra allocator permissions": func(c *gen.Context, p, w object) { w["kubernetes_permissions"] = []any{} },
		"template prefix":             func(c *gen.Context, p, w object) { p["namespace_prefix"] = "{{.Namespace}}" },
		"short prefix":                func(c *gen.Context, p, w object) { p["namespace_prefix"] = "-" },
		"invalid suffix":              func(c *gen.Context, p, w object) { p["suffix_length"] = 0 },
		"large suffix":                func(c *gen.Context, p, w object) { p["suffix_length"] = 64 },
		"identity without source":     func(c *gen.Context, p, w object) { delete(p, "identity_config_map") },
		"identity reserved label": func(c *gen.Context, p, w object) {
			p["identity_labels"].([]any)[0].(object)["key"] = "stego.jsell-rh.github.io/allocator"
		},
		"identity repeated field": func(c *gen.Context, p, w object) {
			p["identity_annotations"].([]any)[0].(object)["field"] = "linked_id"
		},
		"identity owner overwrite": func(c *gen.Context, p, w object) {
			p["identity_labels"].([]any)[0].(object)["key"] = "example.test/owner"
		},
		"identity no fields": func(c *gen.Context, p, w object) { delete(p, "identity_labels"); delete(p, "identity_annotations") },
		"owner exceeds client limit": func(c *gen.Context, p, w object) {
			p["owner_label"] = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + "/id"
		},
		"reserved owner":             func(c *gen.Context, p, w object) { p["owner_label"] = "stego.jsell-rh.github.io/allocator" },
		"security owner":             func(c *gen.Context, p, w object) { p["owner_label"] = "pod-security.kubernetes.io/warn" },
		"missing bounds":             func(c *gen.Context, p, w object) { p["quota"] = []any{} },
		"negative bound":             func(c *gen.Context, p, w object) { p["quota"].([]any)[0].(object)["value"] = "-1" },
		"repeated bound":             func(c *gen.Context, p, w object) { p["quota"].([]any)[1] = p["quota"].([]any)[0] },
		"wrong role":                 func(c *gen.Context, p, w object) { p["bindings"].([]any)[0].(object)["role"] = "unknown" },
		"wrong namespace":            func(c *gen.Context, p, w object) { p["bindings"].([]any)[0].(object)["namespace"] = "other" },
		"external missing namespace": func(c *gen.Context, p, w object) { p["bindings"].([]any)[0].(object)["namespace"] = "external" },
		"external namespace on control": func(c *gen.Context, p, w object) {
			p["bindings"].([]any)[0].(object)["external_namespace"] = "operator-system"
		},
		"external templated namespace": func(c *gen.Context, p, w object) {
			b := p["bindings"].([]any)[0].(object)
			b["namespace"] = "external"
			b["external_namespace"] = "{{.Namespace}}"
		},
		"external cluster access": func(c *gen.Context, p, w object) {
			b := p["bindings"].([]any)[1].(object)
			b["namespace"] = "external"
			b["external_namespace"] = "operator-system"
		},
		"external allocator alias": func(c *gen.Context, p, w object) {
			b := p["bindings"].([]any)[0].(object)
			b["namespace"] = "external"
			b["external_namespace"] = "operator-system"
			b["service_account"] = "widget-queue"
		},
		"both role types": func(c *gen.Context, p, w object) { p["bindings"].([]any)[0].(object)["external_role"] = "external" },
		"allocator data access": func(c *gen.Context, p, w object) {
			p["bindings"].([]any)[0].(object)["service_account"] = "widget-queue"
		},
		"reserved role": func(c *gen.Context, p, w object) {
			c.ComponentConfig["allocation_roles"].([]any)[0].(object)["name"] = "proof"
		},
		"CPU byte units":          func(c *gen.Context, p, w object) { p["quota"].([]any)[1].(object)["value"] = "1Gi" },
		"memory fractional bytes": func(c *gen.Context, p, w object) { p["quota"].([]any)[2].(object)["value"] = "1m" },
		"global data access": func(c *gen.Context, p, w object) {
			c.ComponentConfig["allocation_roles"].([]any)[0].(object)["scope"] = "cluster"
		},
		"global control subject": func(c *gen.Context, p, w object) { p["bindings"].([]any)[1].(object)["namespace"] = "control" },
		"escalation": func(c *gen.Context, p, w object) {
			c.ComponentConfig["allocation_roles"].([]any)[0].(object)["rules"].([]any)[0].(object)["verbs"] = []any{"escalate"}
		},
		"overlap": func(c *gen.Context, p, w object) {
			other := object{}
			for k, v := range p {
				other[k] = v
			}
			other["name"] = "other"
			other["namespace_prefix"] = "tenant-a" + "-"
			other["suffix_length"] = 6
			c.ComponentConfig["allocation_profiles"] = append(c.ComponentConfig["allocation_profiles"].([]any), other)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := allocationContext()
			p := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
			w := c.ComponentConfig["workers"].([]any)[0].(object)
			mutate(&c, p, w)
			if _, _, err := generate(c); err == nil {
				t.Fatal("invalid allocation accepted")
			}
		})
	}
}

func TestAllocationManifests(t *testing.T) { testAllocationManifests(t, allocationContext()) }
func testAllocationManifests(t *testing.T, c gen.Context) {
	t.Helper()
	managedAccounts := os.Getenv("STEGO_ALLOCATION_SERVICE_ACCOUNTS") == "1"
	if managedAccounts {
		c.ComponentConfig["allocation_profiles"].([]any)[0].(object)["service_accounts"] = []any{"gateway"}
	}
	if prefix := os.Getenv("STEGO_ALLOCATION_PREFIX"); prefix != "" {
		c.ComponentConfig["allocation_profiles"].([]any)[0].(object)["namespace_prefix"] = prefix
	}
	if os.Getenv("STEGO_ALLOCATION_NETWORK") == "1" {
		c.ComponentConfig["allocation_profiles"].([]any)[0].(object)["network_isolation"] = true
	}
	if os.Getenv("STEGO_ALLOCATION_NETWORK_PEERS") == "1" {
		p := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
		p["network_isolation"] = true
		p["network_peers"] = []any{
			object{"direction": "ingress", "namespace": "control", "pod_label": "app", "pod_value": "controller", "port": 8080, "protocol": "TCP"},
			object{"direction": "egress", "namespace": "allocated", "pod_label": "app", "pod_value": "database", "port": 5432, "protocol": "TCP"},
			object{"direction": "egress", "namespace": "external", "external_namespace": "cluster-dns", "pod_label": "app", "pod_value": "dns", "port": 53, "protocol": "UDP"},
		}
	}
	if os.Getenv("STEGO_ALLOCATION_NEXT") == "1" {
		p := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
		if peers, ok := p["network_peers"].([]any); ok {
			peers[0].(object)["port"] = 8081
			p["network_peers"] = []any{peers[0], peers[2]}
		}
		p["bindings"] = p["bindings"].([]any)[:1]
		p["bindings"].([]any)[0].(object)["service_account"] = "replacement"
	}
	files, _, err := generate(c)
	if err != nil {
		t.Fatal(err)
	}
	repeat, _, err := generate(c)
	if err != nil {
		t.Fatal(err)
	}
	ns := os.Getenv("STEGO_ALLOCATION_NAMESPACE")
	if ns == "" {
		ns = "allocation-check"
	}
	digest := sha256.Sum256([]byte(ns + ".widget-queue"))
	marker := hex.EncodeToString(digest[:16])
	found := false
	for i, f := range files {
		if f.Path != repeat[i].Path || !bytes.Equal(f.Content, repeat[i].Content) {
			t.Fatal("unstable allocation output")
		}
		if f.Path != "deploy/render/worker-queue.json.tmpl" {
			continue
		}
		found = true
		tmpl, err := template.New("manifest").Funcs(template.FuncMap{"allocationID": func(namespace, service string) string {
			if namespace != ns || service != "widget-queue" {
				t.Fatal("wrong allocation identity")
			}
			return marker
		}}).Parse(string(f.Content))
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := tmpl.Execute(&b, struct {
			Namespace, Image string
			FSGroup          int
		}{ns, "registry.test/widget@sha256:" + strings.Repeat("a", 64), 10001}); err != nil {
			t.Fatal(err)
		}
		var doc struct{ Items []object }
		if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		policies, bindings := 0, 0
		for _, item := range doc.Items {
			switch item["kind"] {
			case "ValidatingAdmissionPolicy":
				policies++
				if item["spec"].(object)["failurePolicy"] != "Fail" {
					t.Fatal("admission fails open")
				}
			case "ClusterRoleBinding":
				bindings++
				if item["roleRef"].(object)["name"] != ns+".widget-queue" {
					t.Fatal("data role bound globally")
				}
			}
		}
		expectedPolicies := 4
		for _, raw := range c.ComponentConfig["allocation_profiles"].([]any) {
			p := raw.(object)
			if p["pod_runtime_class"] != nil || p["pod_service_account"] != nil {
				expectedPolicies++
			}
		}
		if managedAccounts {
			expectedPolicies += 3
		}
		if policies != expectedPolicies || bindings != 1 {
			t.Fatal("wrong allocation guards")
		}
		if dir := os.Getenv("STEGO_ALLOCATION_ARTIFACTS"); dir != "" {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found {
		t.Fatal("allocator deployment missing")
	}
}

//go:embed testdata/allocation_test.go
var allocationRuntimeTests []byte

//go:embed testdata/allocation_uid_test.go
var allocationUIDTests []byte

//go:embed testdata/allocation_network_deny_test.go
var allocationNetworkDenyTests []byte

//go:embed testdata/allocation_network_peers_test.go
var allocationNetworkPeersTests []byte

//go:embed testdata/allocation_service_accounts_test.go
var allocationServiceAccountTests []byte

func TestGeneratedAllocationRuntime(t *testing.T) { testGeneratedAllocationRuntime(t, "") }
func TestGeneratedAllocationServiceAccountRuntime(t *testing.T) {
	testGeneratedAllocationRuntime(t, "^TestAllocationServiceAccount")
}
func TestGeneratedAllocationNetworkRuntime(t *testing.T) {
	testGeneratedAllocationRuntime(t, "^TestAllocationNetwork")
}
func testGeneratedAllocationRuntime(t *testing.T, filter string) {
	t.Helper()
	c := allocationContext()
	if filter == "^TestIsolatedAllocation" {
		c = isolatedAllocationContext()
	}
	if filter == "^TestAllocationEndpoint" {
		p := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
		p["network_isolation"] = true
		p["network_endpoints"] = []any{"kubernetes", "provider"}
	}
	files, err := generatedAllocator(c)
	if err != nil {
		t.Fatal(err)
	}
	c.OutputNamespace = "kubernetes"
	kube, _, err := new(kubernetesclient.Generator).Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, kube...)
	files = append(files, gen.File{Path: "allocation/allocation_test.go", Content: allocationRuntimeTests})
	files = append(files, gen.File{Path: "allocation/allocation_uid_test.go", Content: allocationUIDTests})
	if filter == "^TestIsolatedAllocation" {
		files = append(files, gen.File{Path: "allocation/allocation_isolated_test.go", Content: allocationIsolatedTests})
	}
	files = append(files, gen.File{Path: "allocation/allocation_network_deny_test.go", Content: allocationNetworkDenyTests})
	files = append(files, gen.File{Path: "allocation/allocation_network_peers_test.go", Content: allocationNetworkPeersTests})
	files = append(files, gen.File{Path: "allocation/allocation_service_accounts_test.go", Content: allocationServiceAccountTests})
	if filter == "^TestAllocationEndpoint" {
		files = append(files, gen.File{Path: "allocation/allocation_endpoint_runtime_test.go", Content: allocationEndpointRuntimeTests})
	}
	dir := t.TempDir()
	for _, f := range files {
		name := filepath.Join(dir, "out", f.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, f.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// The emitted Kubernetes client imports the HTTPS client of this checkout's runtime library.
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/widget\ngo 1.26.12\n"+localtest.RuntimeRequirement(t)), 0644); err != nil {
		t.Fatal(err)
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir = dir
	tidy.Env = localtest.GoEnv()
	if output, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("allocation dependencies: %v\n%s", err, output)
	}
	localtest.CheckSums(t, dir)
	args := []string{"test", "-p=1", "-v", "-race", "-count=1", "-timeout=3m"}
	if filter != "" {
		args = append(args, "-run", filter)
	}
	command := exec.Command("go", append(args, "./...")...)
	command.Dir = dir
	command.Env = localtest.GoEnv()
	output, err := command.CombinedOutput()
	if dir := os.Getenv("STEGO_ALLOCATION_ARTIFACTS"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "runtime.log"), output, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatalf("generated allocation: %v\n%s", err, output)
	}
}

func TestAllocationCanDenyPodsAndStorage(t *testing.T) {
	c := allocationContext()
	p := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
	for _, raw := range p["quota"].([]any) {
		q := raw.(object)
		if q["resource"] == "pods" || q["resource"] == "requests.storage" {
			q["value"] = "0"
		}
	}
	files, _, err := generate(c)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range files {
		if strings.HasSuffix(file.Path, "allocation.go") && bytes.Contains(file.Bytes(), []byte(`\"pods\":\"0\"`)) && bytes.Contains(file.Bytes(), []byte(`\"requests.storage\":\"0\"`)) {
			found = true
		}
	}
	if !found {
		t.Fatal("generated allocation lost zero resource bounds")
	}
}

// allocationPackage type-checks the emitted allocation package and the Kubernetes client package it imports.
func allocationPackage(t *testing.T) (*types.Package, string) {
	t.Helper()
	c := allocationContext()
	files, err := generatedAllocator(c)
	if err != nil {
		t.Fatal(err)
	}
	// The allocation package imports the Kubernetes client of the runtime library (ST-SUP-RP24): its sources in this
	// checkout, but its tests.
	folder := filepath.Join("..", "..", "..", "registry", "runtime", "kubernetes")
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	var kubeFiles []gen.File
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(folder, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		kubeFiles = append(kubeFiles, gen.File{Path: "kubernetes/" + entry.Name(), Content: data})
	}
	kubePath := gen.KubernetesRuntimePackage
	fset := token.NewFileSet()
	parse := func(files []gen.File, dir string) []*ast.File {
		var result []*ast.File
		for _, f := range files {
			if filepath.Dir(f.Path) != dir || !strings.HasSuffix(f.Path, ".go") || strings.HasSuffix(f.Path, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(fset, f.Path, f.Bytes(), 0)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, parsed)
		}
		if len(result) == 0 {
			t.Fatalf("no Go file in %s", dir)
		}
		return result
	}
	std := importer.Default()
	// The client package imports other packages of the runtime library. Their types do not matter here: the check
	// keeps going past them, and the allocation package below must still type-check without an error.
	kube, _ := (&types.Config{Importer: std, Error: func(error) {}}).Check(kubePath, fset, parse(kubeFiles, "kubernetes"), nil)
	if kube == nil || kube.Scope().Lookup("Client") == nil || kube.Scope().Lookup("Object") == nil {
		t.Fatal("the Kubernetes client package has no Client or Object")
	}
	imports := importerFunc(func(path string) (*types.Package, error) {
		if path == kubePath {
			return kube, nil
		}
		return std.Import(path)
	})
	allocation, err := (&types.Config{Importer: imports}).Check("allocation", fset, parse(files, "allocation"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return allocation, kubePath
}

type importerFunc func(string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

func TestAllocationCallerInputs(t *testing.T) {
	t.Run("ST-SUP-RC26-OC01-T03 The allocator takes only a profile name, a namespace name and an owner from its caller", func(t *testing.T) {
		allocation, kubePath := allocationPackage(t)
		var signatures []*types.Signature
		var names []string
		scope := allocation.Scope()
		for _, name := range scope.Names() {
			object := scope.Lookup(name)
			if !object.Exported() {
				continue
			}
			if function, ok := object.(*types.Func); ok {
				signatures = append(signatures, function.Type().(*types.Signature))
				names = append(names, name)
			}
			if named, ok := object.Type().(*types.Named); ok {
				if _, ok := object.(*types.TypeName); ok {
					methods := types.NewMethodSet(types.NewPointer(named))
					for i := 0; i < methods.Len(); i++ {
						if method := methods.At(i).Obj(); method.Exported() {
							signatures = append(signatures, method.Type().(*types.Signature))
							names = append(names, name+"."+method.Name())
						}
					}
				}
			}
		}
		if len(signatures) < 3 {
			t.Fatalf("too few exported functions and methods: %v", names)
		}
		forbidden := []string{"rule", "role", "verb", "permission", "binding", "quota", "network", "polic"}
		for i, signature := range signatures {
			params := signature.Params()
			for j := 0; j < params.Len(); j++ {
				param := params.At(j)
				kind := types.TypeString(param.Type(), nil)
				switch {
				case kind == "string", kind == "context.Context":
				case kind == "*"+kubePath+".Client" && names[i] == "New":
					// The constructor takes the projected client of the allocator worker, not a Kubernetes object.
				default:
					t.Errorf("%s takes %s of type %s", names[i], param.Name(), kind)
				}
				for _, word := range forbidden {
					if strings.Contains(strings.ToLower(param.Name()), word) {
						t.Errorf("%s takes %s, a %s from its caller", names[i], param.Name(), word)
					}
				}
			}
		}
		var ensure string
		for i, name := range names {
			if name == "Allocator.Ensure" {
				ensure = fmt.Sprint(signatures[i].Params())
			}
		}
		if ensure != "(ctx context.Context, profileName string, name string, ownerID string)" {
			t.Fatalf("Ensure takes %s", ensure)
		}
	})
}

// boundAllocatorRules gives the rules that allocatorRules finds, in the JSON
// form of derivedAllocatorRules.
func boundAllocatorRules(t *testing.T, c gen.Context) []any {
	t.Helper()
	result := []any{}
	for _, rule := range allocatorRules(t, c) {
		result = append(result, rule)
	}
	return result
}

// derivedAllocatorRules is the rule set that the declared roles and profiles
// of c derive for the allocator worker, in JSON form.
func derivedAllocatorRules(c gen.Context, ns string) []any {
	base := ns + ".widget-queue"
	bind := []string{base + ".proof"}
	for _, raw := range c.ComponentConfig["allocation_roles"].([]any) {
		bind = append(bind, base+"."+raw.(object)["name"].(string))
	}
	sort.Strings(bind)
	accounts, network, identity := false, false, false
	for _, raw := range c.ComponentConfig["allocation_profiles"].([]any) {
		p := raw.(object)
		accounts = accounts || p["service_accounts"] != nil
		network = network || p["network_isolation"] == true
		identity = identity || p["identity_config_map"] != nil
	}
	namespaceVerbs := []string{"get", "list", "create", "delete"}
	if identity {
		namespaceVerbs = []string{"get", "list", "create", "patch", "delete"}
	}
	rules := []any{
		object{"apiGroups": []string{""}, "resources": []string{"namespaces"}, "verbs": namespaceVerbs},
		object{"apiGroups": []string{""}, "resources": []string{"resourcequotas"}, "verbs": []string{"get", "create", "patch"}},
		object{"apiGroups": []string{"rbac.authorization.k8s.io"}, "resources": []string{"rolebindings", "clusterrolebindings"}, "verbs": []string{"get", "list", "create", "patch", "delete"}},
		object{"apiGroups": []string{"rbac.authorization.k8s.io"}, "resources": []string{"clusterroles"}, "resourceNames": bind, "verbs": []string{"bind"}},
	}
	if accounts {
		rules = append(rules, object{"apiGroups": []string{""}, "resources": []string{"serviceaccounts"}, "verbs": []string{"get", "create", "patch"}}, object{"nonResourceURLs": []string{allocationNamespaceCapability}, "verbs": []string{"get"}})
	}
	if network {
		rules = append(rules, object{"apiGroups": []string{"networking.k8s.io"}, "resources": []string{"networkpolicies"}, "verbs": []string{"get", "patch"}, "resourceNames": []string{"stego-allocation"}}, object{"apiGroups": []string{"networking.k8s.io"}, "resources": []string{"networkpolicies"}, "verbs": []string{"create", "list"}})
	}
	encoded, _ := json.Marshal(rules)
	var result []any
	_ = json.Unmarshal(encoded, &result)
	return result
}

func TestAllocationAllocatorPermissions(t *testing.T) {
	t.Run("ST-SUP-RC26-OC07-T01 The allocator worker's permissions are exactly those the roles and profiles derive", func(t *testing.T) {
		const ns = "allocation-check"
		plain := allocationContext()
		first := boundAllocatorRules(t, plain)
		if want := derivedAllocatorRules(plain, ns); !reflect.DeepEqual(first, want) {
			t.Fatalf("allocator rules\n%v\nwant\n%v", first, want)
		}
		more := allocationContext()
		more.ComponentConfig["allocation_roles"] = append(more.ComponentConfig["allocation_roles"].([]any),
			object{"name": "extra", "scope": "namespace", "rules": []any{object{"api_group": "", "resources": []any{"configmaps"}, "verbs": []any{"get"}}}})
		profile := object{}
		for key, value := range more.ComponentConfig["allocation_profiles"].([]any)[0].(object) {
			profile[key] = value
		}
		for _, key := range []string{"identity_config_map", "identity_labels", "identity_annotations"} {
			delete(profile, key)
		}
		profile["name"] = "other"
		profile["namespace_prefix"] = "other-"
		profile["bindings"] = []any{object{"role": "extra", "service_account": "widget-data", "namespace": "control"}}
		more.ComponentConfig["allocation_profiles"] = append(more.ComponentConfig["allocation_profiles"].([]any), profile)
		second := boundAllocatorRules(t, more)
		if want := derivedAllocatorRules(more, ns); !reflect.DeepEqual(second, want) {
			t.Fatalf("allocator rules with one more role and profile\n%v\nwant\n%v", second, want)
		}
		// Only the bind rule may differ, by the ClusterRole of the added role.
		if len(first) != len(second) {
			t.Fatalf("rule count %d, then %d", len(first), len(second))
		}
		for i := range first {
			if reflect.DeepEqual(first[i], second[i]) {
				continue
			}
			names := second[i].(map[string]any)["resourceNames"].([]any)
			kept := []any{}
			for _, name := range names {
				if name != ns+".widget-queue.extra" {
					kept = append(kept, name)
				}
			}
			changed := map[string]any{}
			for key, value := range second[i].(map[string]any) {
				changed[key] = value
			}
			changed["resourceNames"] = kept
			if len(kept) != len(names)-1 || !reflect.DeepEqual(changed, first[i]) {
				t.Fatalf("rule %d changed by more than the added role: %v, then %v", i, first[i], second[i])
			}
		}
	})
	t.Run("ST-SUP-RC26-OC07-T02 A declaration that adds Kubernetes permissions to the allocator worker is refused", func(t *testing.T) {
		c := allocationContext()
		c.ComponentConfig["workers"].([]any)[0].(map[string]any)["kubernetes_permissions"] = []any{}
		files, _, err := generate(c)
		if err == nil || !strings.Contains(err.Error(), "queue") || !strings.Contains(err.Error(), "kubernetes_permissions") || len(files) != 0 {
			t.Fatalf("err %v and %d files, want a refusal that names the allocator worker and kubernetes_permissions, and no files", err, len(files))
		}
	})
	t.Run("ST-SUP-RC26-OC07-T03 An allocator without profiles is refused", func(t *testing.T) {
		c := allocationContext()
		delete(c.ComponentConfig, "allocation_profiles")
		files, _, err := generate(c)
		if err == nil || !strings.Contains(err.Error(), "allocation_profiles") || len(files) != 0 {
			t.Fatalf("err %v and %d files, want a refusal that names the missing allocation_profiles, and no files", err, len(files))
		}
	})
}

// minimalProfilesContext is allocationContext with n profiles of the
// smallest policy size: no identity fields and one binding each.
func minimalProfilesContext(n int) gen.Context {
	c := allocationContext()
	first := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
	profiles := []any{}
	for i := 0; i < n; i++ {
		p := object{}
		for key, value := range first {
			p[key] = value
		}
		delete(p, "identity_config_map")
		delete(p, "identity_labels")
		delete(p, "identity_annotations")
		p["name"] = fmt.Sprintf("tenant%c", 'a'+i)
		p["namespace_prefix"] = fmt.Sprintf("t%c-", 'a'+i)
		p["bindings"] = []any{object{"role": "data", "service_account": "widget-data", "namespace": "control"}}
		profiles = append(profiles, p)
	}
	c.ComponentConfig["allocation_profiles"] = profiles
	return c
}

func TestAllocationDeclarationLimits(t *testing.T) {
	t.Run("ST-SUP-RC26-OC08-T02 A declaration with thirteen profiles is refused, and twelve is accepted", func(t *testing.T) {
		if _, _, err := generate(minimalProfilesContext(12)); err != nil {
			t.Fatalf("twelve profiles: %v", err)
		}
		files, _, err := generate(minimalProfilesContext(13))
		if err == nil || !strings.Contains(err.Error(), "profile limit is 12") || files != nil {
			t.Fatalf("thirteen profiles: err %v, want a refusal that names the profile limit of 12, and no files", err)
		}
	})
	t.Run("ST-SUP-RC26-OC08-T02 A declaration within the counts whose policy exceeds 200000 bytes is refused", func(t *testing.T) {
		// Twelve profiles, 32 bindings and sixteen wide roles make a policy
		// of about 250000 bytes, so the size check refuses it and not a count check.
		c := minimalProfilesContext(12)
		for j, p := range c.ComponentConfig["allocation_profiles"].([]any) {
			n := 2
			if j < 8 {
				n = 3
			}
			bindings := []any{}
			for i := 0; i < n; i++ {
				bindings = append(bindings, object{"role": "data", "service_account": fmt.Sprintf("widget-data-%d", i), "namespace": "control"})
			}
			p.(object)["bindings"] = bindings
		}
		roles := c.ComponentConfig["allocation_roles"].([]any)
		for i := len(roles); i < 16; i++ {
			roles = append(roles, object{"name": fmt.Sprintf("extra%d", i), "scope": "namespace", "rules": []any{object{"api_group": "", "resources": []any{"configmaps", "secrets", "services", "endpoints", "events"}, "verbs": []any{"get", "list", "watch"}}}})
		}
		c.ComponentConfig["allocation_roles"] = roles
		files, _, err := generate(c)
		if err == nil || !strings.Contains(err.Error(), "200000 bytes") || files != nil {
			t.Fatalf("err %v and %d files, want a refusal that names the 200000-byte size limit, and no files", err, len(files))
		}
	})
	t.Run("ST-SUP-RC26-OC08-T01 A declaration with seventeen roles is refused, and sixteen is accepted", func(t *testing.T) {
		withRoles := func(n int) gen.Context {
			c := allocationContext()
			roles := c.ComponentConfig["allocation_roles"].([]any)
			for i := len(roles); i < n; i++ {
				roles = append(roles, object{"name": fmt.Sprintf("extra%d", i), "scope": "namespace", "rules": []any{object{"api_group": "", "resources": []any{"configmaps"}, "verbs": []any{"get"}}}})
			}
			c.ComponentConfig["allocation_roles"] = roles
			return c
		}
		if _, _, err := generate(withRoles(16)); err != nil {
			t.Fatalf("sixteen roles: %v", err)
		}
		files, _, err := generate(withRoles(17))
		if err == nil || !strings.Contains(err.Error(), "role limit") || files != nil {
			t.Fatalf("seventeen roles: err %v, want a refusal that names the role limit", err)
		}
	})
}
