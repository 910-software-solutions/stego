package kubernetesservice

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestMain fills and verifies the checked module cache before a test runs an inner go command (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func serviceContext() gen.Context {
	return gen.Context{ModuleName: "example.com/widget", GoVersion: "1.26.12", ServiceName: "widget", OutDirName: "out", OutputNamespace: "deploy", PeerNamespaces: map[string]string{"rest-api": "api", "health-check": "health"}, ComponentConfig: map[string]any{"source_directories": []any{"internal"}, "network_peers": []any{map[string]any{"direction": "ingress", "namespace": "self", "pod_label": "app.kubernetes.io/name", "pod_value": "client", "port": 8443, "protocol": "TCP"}}}}
}

func TestDeploymentValidation(t *testing.T) {
	tests := map[string]func(*gen.Context){
		"service name":     func(c *gen.Context) { c.ServiceName = "../bad" },
		"output":           func(c *gen.Context) { c.OutDirName = "foo/bar" },
		"Go target":        func(c *gen.Context) { c.GoVersion = "1.27.0" },
		"missing HTTP":     func(c *gen.Context) { delete(c.PeerNamespaces, "rest-api") },
		"missing probes":   func(c *gen.Context) { delete(c.PeerNamespaces, "health-check") },
		"source traversal": func(c *gen.Context) { c.ComponentConfig["source_directories"] = []any{"../secret"} },
		"source wildcard":  func(c *gen.Context) { c.ComponentConfig["source_directories"] = []any{"*"} },
		"source duplicate": func(c *gen.Context) { c.ComponentConfig["source_directories"] = []any{"out"} },
		"source type":      func(c *gen.Context) { c.ComponentConfig["source_directories"] = []any{42} },
		"external type":    func(c *gen.Context) { c.ComponentConfig["external_endpoints"] = []any{42} },
		"external name":    func(c *gen.Context) { c.ComponentConfig["external_endpoints"] = []any{"../api"} },
		"external repeat":  func(c *gen.Context) { c.ComponentConfig["external_endpoints"] = []any{"api", "api"} },
		"external count":   func(c *gen.Context) { c.ComponentConfig["external_endpoints"] = make([]any, 33) },
		"unknown":          func(c *gen.Context) { c.ComponentConfig["privileged"] = true },
		"secret":           func(c *gen.Context) { c.ComponentConfig["files_secret"] = "bad\nvalue" },
		"dns":              func(c *gen.Context) { c.ComponentConfig["dns_port"] = 0 },
		"peer extra":       func(c *gen.Context) { c.ComponentConfig["network_peers"].([]any)[0].(map[string]any)["extra"] = true },
		"invalid label prefix": func(c *gen.Context) {
			c.ComponentConfig["network_peers"].([]any)[0].(map[string]any)["pod_label"] = "Bad..prefix/name"
		},
		"invalid label path": func(c *gen.Context) {
			c.ComponentConfig["network_peers"].([]any)[0].(map[string]any)["pod_label"] = "example.test/name/extra"
		},
		"peer wildcard": func(c *gen.Context) {
			c.ComponentConfig["network_peers"].([]any)[0].(map[string]any)["pod_value"] = "*"
		},
		"peer disabled port": func(c *gen.Context) { c.ComponentConfig["network_peers"].([]any)[0].(map[string]any)["port"] = 9090 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := serviceContext()
			mutate(&ctx)
			if _, _, err := (&Generator{}).Generate(ctx); err == nil {
				t.Fatal("invalid deployment accepted")
			}
		})
	}
}

//go:embed testdata/render_contracts_test.go
var renderContractTests []byte

// externalRendererTests is the test of the external egress rules that runs in the generated renderer module
// (ST-SUP-RC15-OC08-T01).
//
//go:embed testdata/external_render_test.go
var externalRendererTests []byte

// renderContractRecords are the records that testdata/render_contracts_test.go proves in the generated module, each
// by its own subtest of TestRenderedContracts.
var renderContractRecords = []string{"ST-SUP-RC15-OC01-T03", "ST-SUP-RC15-OC02-T01", "ST-SUP-RC15-OC05-T01", "ST-SUP-RC15-OC05-T02", "ST-SUP-RC15-OC06-T01",
	"ST-SUP-RC15-OC07-T01", "ST-SUP-RC15-OC37-T01", "ST-SUP-RC15-OC37-T02", "ST-SUP-RC15-OC39-T01", "ST-SUP-RC15-OC39-T02", "ST-SUP-RC15-OC39-T03"}

// testEvent is one event of go test -json.
type testEvent struct {
	Action, Test, Output string
}

func TestGeneratedDeploymentRenderer(t *testing.T) {
	ctx := rpcContext()
	// The declared resolver, which ST-SUP-RC15-OC07-T01 reads in the rendered policies.
	ctx.ComponentConfig["dns_namespace"] = "openshift-dns"
	ctx.ComponentConfig["dns_port"] = 5353
	ctx.ComponentConfig["optional_external_endpoints"] = []any{"service-probe"}
	ctx.ComponentConfig["rpc_processes"].([]any)[0].(map[string]any)["optional_external_endpoints"] = []any{"rpc-probe"}
	ctx.ComponentConfig["workers"] = append(ctx.ComponentConfig["workers"].([]any), map[string]any{"name": "remote", "package": "internal/task", "function": "Run", "external_endpoints": []any{"provider"}, "optional_external_endpoints": []any{"worker-probe"}})
	files, _, err := (&Generator{}).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repeat, _, err := (&Generator{}).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for i, file := range files {
		if file.Path != repeat[i].Path || !bytes.Equal(file.Content, repeat[i].Content) {
			t.Fatal("unstable deployment")
		}
		name := filepath.Join(dir, "out", file.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "Containerfile") && strings.Contains(string(file.Content), "COPY . ") {
			t.Fatal("unbounded build context")
		}
	}
	for name, source := range ctx.Inputs {
		target := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, source, 0644); err != nil {
			t.Fatal(err)
		}
	}
	runtimePath := filepath.Join(dir, "out/controller")
	if err := os.MkdirAll(runtimePath, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimePath, "process.go"), []byte("package controller\nimport (\"context\"; stegocontroller \"github.com/910-software-solutions/stego/registry/runtime/controller\")\nfunc Main(func(context.Context,*stegocontroller.Metrics)error){}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// A stub of the runtime library's controller package, whose Metrics the worker functions take.
	if err := os.MkdirAll(filepath.Join(dir, "stub-runtime", "controller"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stub-runtime", "go.mod"), []byte("module github.com/910-software-solutions/stego/registry/runtime\n\ngo 1.26.12\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stub-runtime", "controller", "metrics.go"), []byte("package controller\ntype Metrics struct{}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// The renderer of the runtime library's package deploy, which the generated resources.go calls, as it is in this
	// checkout: it imports only the standard library.
	if err := os.MkdirAll(filepath.Join(dir, "stub-runtime", "deploy"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"doc.go", "render.go"} {
		source, err := os.ReadFile(filepath.Join("..", "..", "..", "registry", "runtime", "deploy", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stub-runtime", "deploy", name), source, 0644); err != nil {
			t.Fatal(err)
		}
	}
	check := `package main
import("bytes";"encoding/json";"strings";"testing")
func TestRenderedPolicy(t *testing.T){
 args:=[]string{"--image","registry.example.test/team/widget@sha256:"+strings.Repeat("a",64),"--namespace","test","--fs-group","10001"}
 var output bytes.Buffer;if err:=render(args,&output);err!=nil{t.Fatal(err)}
 var doc struct{Items []map[string]any};if err:=json.Unmarshal(output.Bytes(),&doc);err!=nil{t.Fatal(err)};if len(doc.Items)!=4{t.Fatal("resource set differs")}
 var deployment map[string]any;for _,item:=range doc.Items{if item["kind"]=="Deployment"{deployment=item}}
 if doc.Items[1]["kind"]!="NetworkPolicy"{t.Fatal("policy must precede deployment")}
 spec:=deployment["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
 if spec["automountServiceAccountToken"]!=false{t.Fatal("token mounted")};security:=spec["securityContext"].(map[string]any);if security["runAsNonRoot"]!=true||security["fsGroup"]!=float64(10001){t.Fatal("pod security differs")}
 c:=spec["containers"].([]any)[0].(map[string]any);if c["securityContext"].(map[string]any)["readOnlyRootFilesystem"]!=true{t.Fatal("writable root")}
 for _,name:=range []string{"startupProbe","livenessProbe","readinessProbe"}{if c[name].(map[string]any)["httpGet"].(map[string]any)["scheme"]!="HTTPS"{t.Fatal("plaintext probe")}}
 output.Reset();if err:=render(append(args,"--worker","queue"),&output);err!=nil{t.Fatal(err)}
 if err:=json.Unmarshal(output.Bytes(),&doc);err!=nil{t.Fatal(err)};if len(doc.Items)!=3{t.Fatal("worker resource set differs")}
 for _,item:=range doc.Items{switch item["kind"]{
 case "Deployment":
  spec:=item["spec"].(map[string]any);if spec["replicas"]!=float64(1)||spec["strategy"].(map[string]any)["type"]!="Recreate"{t.Fatal("worker overlap")}
  pod:=spec["template"].(map[string]any)["spec"].(map[string]any);if pod["automountServiceAccountToken"]!=false{t.Fatal("worker token mount")}
  c:=pod["containers"].([]any)[0].(map[string]any);if _,exists:=c["ports"];exists{t.Fatal("worker has an ingress port")}
  command:=c["readinessProbe"].(map[string]any)["exec"].(map[string]any)["command"].([]any);if len(command)!=2||command[0]!="/worker"||command[1]!="--stego-probe=ready"{t.Fatal("wrong worker probe")}
 case "NetworkPolicy":if len(item["spec"].(map[string]any)["ingress"].([]any))!=0{t.Fatal("worker ingress permitted")}
 }}
 output.Reset();if err:=render(append(args,"--rpc-process","records"),&output);err!=nil{t.Fatal(err)}
 if err:=json.Unmarshal(output.Bytes(),&doc);err!=nil{t.Fatal(err)}
 for _,item:=range doc.Items{switch item["kind"]{
 case "Deployment":pod:=item["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any);c:=pod["containers"].([]any)[0].(map[string]any)
 command:=c["readinessProbe"].(map[string]any)["exec"].(map[string]any)["command"].([]any);if command[0]!="/rpc"||command[1]!="--stego-probe=ready"{t.Fatal("wrong RPC probe")}
 if pod["serviceAccountName"]!="widget-records"{t.Fatal("shared RPC identity")}
 case "Service":ports:=item["spec"].(map[string]any)["ports"].([]any);if len(ports)!=1||ports[0].(map[string]any)["port"]!=float64(9090){t.Fatal("RPC service exposes a wrong port")}
 }}
 for _,args:=range [][]string{append(args,"--rpc-process","missing"),append(args,"--rpc-process","../records"),append(args,"--rpc-process","records","--worker","queue"),append(args,"--worker","missing"),append(args,"--worker","../queue"),nil,{"--image","widget:latest","--namespace","test"},{"--image","registry.test/widget@sha256:"+strings.Repeat("a",64),"--namespace","../bad"},{"--image","registry.test/widget@sha256:"+strings.Repeat("a",64),"--namespace","test","--fs-group","0"}}{output.Reset();if err:=render(args,&output);err==nil||output.Len()!=0{t.Fatal("invalid input emitted output")}}
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/widget\n\ngo 1.26.12\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.0.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => ./stub-runtime\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out/deploy/render/main_test.go"), []byte(check+optionalExternalRendererTests), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out/deploy/render/external_test.go"), externalRendererTests, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out/deploy/render/contracts_test.go"), renderContractTests, 0644); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("go", "test", "-json", "-race", "-mod=readonly", "-timeout=20s", "./...")
	command.Dir = dir
	command.Env = localtest.GoEnv()
	// One run of the generated module holds the checks of every record below.
	output, err := command.CombinedOutput()
	passed, ran := map[string]bool{}, map[string]bool{}
	var text strings.Builder
	decoder := json.NewDecoder(bytes.NewReader(output))
	for decoder.More() {
		var event testEvent
		if decoder.Decode(&event) != nil {
			text.Write(output)
			break
		}
		text.WriteString(event.Output)
		if event.Test != "" {
			ran[event.Test] = true
			if event.Action == "pass" {
				passed[event.Test] = true
			}
		}
	}
	output = []byte(text.String())
	// Each record of the rendered contracts passes only by its own subtest, never by a subtest under it
	// (ST-STD-CODE-R07).
	for _, id := range renderContractRecords {
		t.Run(id+" passes in the generated module", func(t *testing.T) {
			own := ""
			for name := range ran {
				if strings.HasPrefix(name, "TestRenderedContracts/"+id+"_") && (own == "" || len(name) < len(own)) {
					own = name
				}
			}
			if own == "" || !passed[own] {
				t.Fatalf("the subtest of %s did not pass in the generated module (%q):\n%s", id, own, output)
			}
		})
	}
	t.Run("ST-SUP-RC15-OC01-T01 The rendered service Pod runs as non-root with a read-only root filesystem", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC03-T01 The rendered service and worker Pods mount no service-account token", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC04-T01 The rendered service probes use HTTPS", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC08-T01 The rendered external egress rules stay narrow", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC09-T01 An incomplete or wrong endpoint binding gives no rendered manifest", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC11-T01 The rendered worker has no Service, container port or ingress rule", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC12-T01 The rendered worker uses one replica and Recreate", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC13-T01 The rendered RPC Service exposes only port 9090", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC15-OC15-T01 An invalid image, namespace or file group gives no rendered output", func(t *testing.T) {
		if err != nil {
			t.Fatalf("generated deployment: %v\n%s", err, output)
		}
	})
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

func TestWorkerValidation(t *testing.T) {
	cases := map[string]func(*gen.Context, map[string]any){
		"missing source":    func(c *gen.Context, w map[string]any) { c.Inputs = nil },
		"missing component": func(c *gen.Context, w map[string]any) { delete(c.PeerNamespaces, "controller") },
		"name collision":    func(c *gen.Context, w map[string]any) { c.ComponentConfig["workers"] = []any{w, w} },
		"long name":         func(c *gen.Context, w map[string]any) { w["name"] = strings.Repeat("a", 50) },
		"traversal":         func(c *gen.Context, w map[string]any) { w["package"] = "internal/../escape" },
		"generated source":  func(c *gen.Context, w map[string]any) { w["package"] = "out/source" },
		"undeclared source": func(c *gen.Context, w map[string]any) { w["package"] = "outside/task" },
		"unexported":        func(c *gen.Context, w map[string]any) { w["function"] = "run" },
		"missing function":  func(c *gen.Context, w map[string]any) { w["function"] = "Missing" },
		"wrong metrics": func(c *gen.Context, w map[string]any) {
			c.Inputs["internal/task/worker.go"] = []byte(strings.Replace(string(c.Inputs["internal/task/worker.go"]), "*engine.Metrics", "string", 1))
		},
		"wrong package": func(c *gen.Context, w map[string]any) {
			c.Inputs["internal/task/worker.go"] = []byte(strings.Replace(string(c.Inputs["internal/task/worker.go"]), "package task", "package main", 1))
		},
		"build constraint": func(c *gen.Context, w map[string]any) {
			c.Inputs["internal/task/worker.go"] = append([]byte("//go:build ignore\n\n"), c.Inputs["internal/task/worker.go"]...)
		},
		"unknown field":  func(c *gen.Context, w map[string]any) { w["command"] = "unsafe" },
		"invalid secret": func(c *gen.Context, w map[string]any) { w["files_secret"] = "../outside" },
		"ingress":        func(c *gen.Context, w map[string]any) { w["network_peers"] = c.ComponentConfig["network_peers"] },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := workerContext()
			w := c.ComponentConfig["workers"].([]any)[0].(map[string]any)
			mutate(&c, w)
			if _, _, err := new(Generator).Generate(c); err == nil {
				t.Fatal("invalid worker accepted")
			}
		})
	}
	c := workerContext()
	names, err := new(Generator).InputFiles(c.ComponentConfig)
	if err != nil || len(names) != 1 || names[0] != (gen.InputFile{Path: "internal/task/worker.go", MaxBytes: gen.DefaultInputBytes}) {
		t.Fatal("wrong compiler input", names, err)
	}
}

// Browser services use the same TLS listener and health routes as API services.
// Their deployment must retain all API isolation and resource limits.
func TestBrowserDeployment(t *testing.T) {
	api := serviceContext()
	apiFiles, _, err := new(Generator).Generate(api)
	if err != nil {
		t.Fatal(err)
	}
	browser := serviceContext()
	delete(browser.PeerNamespaces, "rest-api")
	browser.PeerNamespaces["browser-backend"] = "browser"
	browserFiles, _, err := new(Generator).Generate(browser)
	if err != nil {
		t.Fatal(err)
	}
	// Browser sessions do not require a gRPC listener.
	browser.ComponentConfig["network_peers"].([]any)[0].(map[string]any)["port"] = 9090
	t.Run("ST-SUP-RC15-OC34-T01 A browser deployment matches the API deployment byte for byte", func(t *testing.T) {
		if len(apiFiles) != len(browserFiles) {
			t.Fatal("browser deployment file set differs")
		}
		for i, file := range apiFiles {
			if file.Path != browserFiles[i].Path || !bytes.Equal(file.Bytes(), browserFiles[i].Bytes()) {
				t.Fatalf("browser deployment differs from the restricted API deployment: %s", file.Path)
			}
		}
		if _, _, err := new(Generator).Generate(browser); err == nil {
			t.Fatal("browser gRPC ingress accepted")
		}
	})
	t.Run("ST-SUP-RC15-OC10-T01 A browser deployment refuses a gRPC ingress peer", func(t *testing.T) {
		if _, _, err := new(Generator).Generate(browser); err == nil {
			t.Fatal("browser gRPC ingress accepted")
		}
	})
}

// TestBaseCarriesNoAllocation renders every workload of a service that does not declare namespace-allocation with
// the generated renderer, and reads every file the base emits for it (ST-SUP-RC15-OC38).
func TestBaseCarriesNoAllocation(t *testing.T) {
	files, _, err := new(Generator).Generate(rpcContext())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, file := range files {
		path := filepath.Join(dir, "out", file.Path)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, file.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/widget\ngo 1.26.12\n"+localtest.RuntimeRequirement(t)), 0600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-mod=readonly", "-ldflags=-w", "-o", filepath.Join(dir, "render"), "./out/deploy/render")
	build.Dir = dir
	build.Env = localtest.GoEnv()
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the generated renderer: %v\n%s", err, output)
	}
	workloads := map[string][]string{"service": nil, "worker queue": {"--worker", "queue"}, "RPC process records": {"--rpc-process", "records"}}
	t.Run("ST-SUP-RC15-OC38-T01 The base manifest carries no admission policy and no allocation quota", func(t *testing.T) {
		deployments := 0
		for name, selection := range workloads {
			render := exec.Command(filepath.Join(dir, "render"), append([]string{"--image", "registry.test/widget@sha256:" + strings.Repeat("a", 64), "--namespace", "widget"}, selection...)...)
			output, err := render.Output()
			if err != nil {
				t.Fatalf("%s: the generated renderer failed: %v", name, err)
			}
			var document struct {
				Items []struct{ Kind string }
			}
			if err := json.Unmarshal(output, &document); err != nil || len(document.Items) == 0 {
				t.Fatalf("%s: the generated renderer gave no resource list: %v", name, err)
			}
			for _, item := range document.Items {
				switch item.Kind {
				case "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "ResourceQuota":
					t.Fatalf("%s: the base manifest holds a %s", name, item.Kind)
				case "Deployment":
					deployments++
				}
			}
		}
		if deployments != len(workloads) {
			t.Fatalf("the renders hold %d Deployments, want one for each of the %d workloads", deployments, len(workloads))
		}
	})
	t.Run("ST-SUP-RC15-OC38-T02 The base emits no namespace allocator", func(t *testing.T) {
		code := 0
		for _, file := range files {
			if strings.Contains(strings.ToLower(file.Path), "allocat") {
				t.Fatalf("the base emits the allocation file %s", file.Path)
			}
			if strings.Contains(strings.ToLower(string(file.Content)), "allocat") {
				t.Fatalf("%s holds a namespace allocator symbol", file.Path)
			}
			if strings.HasSuffix(file.Path, ".go") {
				code++
			}
		}
		if code == 0 {
			t.Fatal("the base emits no code, so the test reads nothing")
		}
	})
}
