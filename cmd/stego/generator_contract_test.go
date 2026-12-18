package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/registry"
	"gopkg.in/yaml.v3"
)

// generatorUse is one use of a package, or of a name in it, in generator code.
type generatorUse struct {
	file, use string
}

// generatorUses returns every import and every package-qualified name in the
// generator source, without tests and test data.
func generatorUses(t *testing.T) []generatorUse {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(source), "../../internal/generator")
	var uses []generatorUse
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && entry.Name() == "testdata" {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(root, path)
		local := map[string]string{}
		for _, spec := range file.Imports {
			imported, _ := strconv.Unquote(spec.Path.Value)
			uses = append(uses, generatorUse{name, imported})
			alias := imported[strings.LastIndex(imported, "/")+1:]
			if strings.HasPrefix(alias, "v") && strings.Contains(imported, "/") {
				if _, err := strconv.Atoi(alias[1:]); err == nil {
					trimmed := strings.TrimSuffix(imported, "/"+alias)
					alias = trimmed[strings.LastIndex(trimmed, "/")+1:]
				}
			}
			if spec.Name != nil {
				alias = spec.Name.Name
			}
			local[alias] = imported
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				if ident, ok := selector.X.(*ast.Ident); ok && local[ident.Name] != "" {
					uses = append(uses, generatorUse{name, local[ident.Name] + "." + selector.Sel.Name})
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) == 0 {
		t.Fatal("no generator source was read")
	}
	return uses
}

func forbiddenGeneratorUses(t *testing.T, forbidden []string, allowed map[generatorUse]string) {
	t.Helper()
	for _, use := range generatorUses(t) {
		if !slices.Contains(forbidden, use.use) {
			continue
		}
		if allowed[use] == "" {
			t.Errorf("%s uses %s", use.file, use.use)
		}
		delete(allowed, use)
	}
	for use := range allowed {
		t.Errorf("the allowed use of %s in %s is gone; remove it from the list", use.use, use.file)
	}
}

func TestGeneratorsDoNoIO(t *testing.T) {
	t.Run("ST-STD-GEN-R01-T01 No generator source imports a package for files, processes or the network, or calls an HTTP client or server", func(t *testing.T) {
		forbiddenGeneratorUses(t, []string{
			"os", "os/exec", "os/signal", "io/ioutil", "syscall", "net", "plugin",
			"net/http.Get", "net/http.Head", "net/http.Post", "net/http.PostForm",
			"net/http.Client", "net/http.DefaultClient", "net/http.Transport", "net/http.DefaultTransport",
			"net/http.ListenAndServe", "net/http.ListenAndServeTLS", "net/http.Serve", "net/http.ServeTLS",
			"net/http.Server", "net/http.FileServer", "net/http.Dir",
		}, map[generatorUse]string{})
	})
}

func TestGeneratorsReadNoClockOrRandomness(t *testing.T) {
	t.Run("ST-STD-GEN-R02-T01 No generator source reads the clock, a timer, the environment or a source of randomness", func(t *testing.T) {
		forbiddenGeneratorUses(t, []string{
			"math/rand", "math/rand/v2", "crypto/rand",
			"os.Getenv", "os.LookupEnv", "os.Environ", "os.Hostname",
			"time.Now", "time.Since", "time.Until", "time.Sleep", "time.After", "time.AfterFunc",
			"time.Tick", "time.NewTimer", "time.NewTicker",
			"context.WithTimeout", "context.WithDeadline", "context.WithTimeoutCause", "context.WithDeadlineCause",
		}, map[generatorUse]string{})
	})
}

// contractFixture is the fixture.yaml of a project in testdata/generator-contract: the built-in archetype that the
// project uses, its module, and the changes to that archetype in a copy of the shipped registry. The changes add the
// components that no built-in archetype holds and that no declared setting or mixin selects.
type contractFixture struct {
	Archetype  string            `yaml:"archetype"`
	Module     string            `yaml:"module"`
	Components []string          `yaml:"components"`
	Replace    map[string]string `yaml:"replace"`
	Bindings   map[string]string `yaml:"bindings"`
}

// contractFixtures gives the names of the projects in testdata/generator-contract.
func contractFixtures(t *testing.T) []string {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(source), "testdata/generator-contract"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		t.Fatal("testdata/generator-contract holds no project")
	}
	return names
}

// contractProject makes the project of testdata/generator-contract/name in a new folder, with a copy of the shipped
// registry whose archetype has the changes of the fixture. It gives the folder and the settings of the stego
// commands for it: STEGO_REGISTRY, STEGO_MODULE and STEGO_GO_VERSION.
func contractProject(t *testing.T, name string) (string, map[string]string) {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(source), "testdata/generator-contract", name)
	data, err := os.ReadFile(filepath.Join(dir, "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture contractFixture
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatalf("%s/fixture.yaml: %v", name, err)
	}
	if fixture.Archetype == "" || fixture.Module == "" {
		t.Fatalf("%s/fixture.yaml gives no archetype or no module", name)
	}
	registryDir := shippedRegistryCopy(t)
	archetype := filepath.Join(registryDir, "archetypes", fixture.Archetype, "archetype.yaml")
	raw, err := os.ReadFile(archetype)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	change := func(old, replacement string) {
		if !strings.Contains(text, old) {
			t.Fatalf("%s: the archetype %s has no %q to change", name, fixture.Archetype, old)
		}
		text = strings.Replace(text, old, replacement, 1)
	}
	for _, old := range slices.Sorted(maps.Keys(fixture.Replace)) {
		change("\n  - "+old+"\n", "\n  - "+fixture.Replace[old]+"\n")
	}
	for _, component := range fixture.Components {
		change("\ncomponents:\n", "\ncomponents:\n  - "+component+"\n")
	}
	for _, port := range slices.Sorted(maps.Keys(fixture.Bindings)) {
		change("\nbindings:\n", "\nbindings:\n  "+port+": "+fixture.Bindings[port]+"\n")
	}
	if err := os.WriteFile(archetype, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	project := serviceFolder(t)
	if err := os.CopyFS(project, os.DirFS(filepath.Join(dir, "project"))); err != nil {
		t.Fatal(err)
	}
	declaration, err := os.ReadFile(filepath.Join(project, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	withRuntimeSchema(t, project, "service.yaml", string(declaration))
	return project, map[string]string{"STEGO_REGISTRY": registryDir, "STEGO_MODULE": fixture.Module, "STEGO_GO_VERSION": "1.26.12"}
}

// unplannedComponents are the components that no plan can reach, with the reason. The test reaches their generator
// only through the contrast declarations of the release check.
var unplannedComponents = map[string]string{
	"ledger": "the compiler refuses an entity of kind ledger at generation until the service wiring of the ledger lands (ST-SUP-RC31-OC14)",
}

// generation is the output of one run of a generator.
type generation struct {
	files  []gen.File
	wiring *gen.Wiring
}

// contrastGenerations runs the generator of each component of the shipped registry ten times on each of the two
// contrast declarations of the release check (registry.ContrastContexts), with new contexts for each run. It gives
// the runs by component and declaration.
func contrastGenerations(t *testing.T) map[string][]generation {
	t.Helper()
	reg, err := registry.LoadDirectories(shippedRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	generators := productGenerators()
	runs := map[string][]generation{}
	for _, name := range slices.Sorted(maps.Keys(generators)) {
		component := reg.Component(name)
		if component == nil {
			t.Fatalf("the generator table holds %s, which the shipped registry does not hold", name)
		}
		for range 10 {
			for i, ctx := range registry.ContrastContexts(reg, component, reg.ComponentTemplates(name)) {
				files, wiring, err := generators[name].Generate(ctx)
				if err != nil {
					t.Fatalf("the generator of %s refuses the contrast declaration %d: %v", name, i, err)
				}
				key := name + " (contrast declaration " + strconv.Itoa(i) + ")"
				runs[key] = append(runs[key], generation{files, wiring})
			}
		}
	}
	return runs
}

// TestGenerationIgnoresMapOrder plans each built-in archetype, and each project of testdata/generator-contract, ten
// times in one process. Go starts each map iteration at a random place, so a generator or the assembler that depends
// on map order gives different files. The projects of testdata/generator-contract reach the components that the
// built-in archetypes do not, so that together the projects reach the generator of every component that a plan can
// reach. It also runs the generator of every component ten times on each contrast declaration of the release check.
func TestGenerationIgnoresMapOrder(t *testing.T) {
	// The projects are planned in process with explicit settings (reconcilerInputWith), in their own folders, so
	// the test changes neither the working directory nor the environment and runs in parallel.
	t.Parallel()
	generating := func(t *testing.T, declaration string) (string, map[string]string) {
		t.Helper()
		return pmProject(t, declaration), map[string]string{"STEGO_REGISTRY": shippedRegistry(t), "STEGO_MODULE": "example.com/generating", "STEGO_GO_VERSION": "1.26.12"}
	}
	projects := map[string]func(t *testing.T) (string, map[string]string){
		"rest-crud": func(t *testing.T) (string, map[string]string) { return generating(t, generatingDeclaration) },
		"rpc-service": func(t *testing.T) (string, map[string]string) {
			// The service of the compiler's gRPC test on the runtime data path (ST-SUP-RC07-OC19).
			_, source, _, _ := runtime.Caller(0)
			fixture := filepath.Join(filepath.Dir(source), "../../internal/compiler/testdata/runtime_grpc/project")
			dir, settings := generating(t, "")
			settings["STEGO_MODULE"] = "example.com/shop"
			for _, name := range []string{"service.yaml", "authz"} {
				if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.CopyFS(dir, os.DirFS(fixture)); err != nil {
				t.Fatal(err)
			}
			return dir, settings
		},
		"browser-service": func(t *testing.T) (string, map[string]string) {
			dir, settings := generating(t, browserDeclaration)
			pmWrite(t, dir, "ui/index.html", "<html><head></head><body>Private application</body></html>")
			return dir, settings
		},
	}
	for _, name := range contractFixtures(t) {
		projects["generator-contract/"+name] = func(t *testing.T) (string, map[string]string) { return contractProject(t, name) }
	}
	plans := map[string][][]gen.File{}
	covered := map[string]bool{}
	// The projects are planned at the same time, each in its own goroutine; t.Run returns when its subtest ends.
	var mu sync.Mutex
	var group sync.WaitGroup
	for _, archetype := range slices.Sorted(maps.Keys(projects)) {
		group.Go(func() {
			t.Run(archetype, func(t *testing.T) {
				dir, settings := projects[archetype](t)
				getenv := func(key string) string { return settings[key] }
				var components []string
				for range 10 {
					input, err := reconcilerInputWith(dir, getenv)
					if err != nil {
						t.Fatal(err)
					}
					// The test holds generation to the map order; the fixture's fills are not qualified, and the
					// qualification of fills is proved elsewhere (ST-GEN-INV10).
					input.QualifyFills = nil
					plan, err := compiler.Reconcile(input)
					if err != nil {
						t.Fatal(err)
					}
					mu.Lock()
					plans[archetype] = append(plans[archetype], plan.GeneratedFiles)
					for component := range plan.NewState.LastApplied.Components {
						covered[component] = true
					}
					mu.Unlock()
					components = slices.Sorted(maps.Keys(plan.NewState.LastApplied.Components))
				}
				t.Logf("components: %v", components)
			})
		})
	}
	group.Wait()
	if len(plans) != len(projects) {
		t.Fatal("an archetype could not be planned")
	}
	t.Logf("components covered: %v", slices.Sorted(maps.Keys(covered)))
	generations := contrastGenerations(t)
	// reached holds the plans to the generator of every component of the shipped registry, but the components that
	// no plan can reach (unplannedComponents): a component that no plan reaches is not proved. The contrast
	// declarations reach every generator.
	reached := func(t *testing.T) {
		t.Helper()
		for _, component := range slices.Sorted(maps.Keys(productGenerators())) {
			_, unplanned := unplannedComponents[component]
			if !covered[component] && !unplanned {
				t.Errorf("no project of the test reaches the generator of %s; add a project to testdata/generator-contract", component)
			}
			if covered[component] && unplanned {
				t.Errorf("a project of the test reaches the generator of %s; remove it from unplannedComponents", component)
			}
			if len(generations[component+" (contrast declaration 0)"]) != 10 || len(generations[component+" (contrast declaration 1)"]) != 10 {
				t.Errorf("the generator of %s did not run ten times on each contrast declaration", component)
			}
		}
	}
	// sameGenerations holds each generator to the same files, in the same order, with the same content, and the same
	// wiring in each run on the same contrast declaration.
	sameGenerations := func(t *testing.T) {
		t.Helper()
		for _, key := range slices.Sorted(maps.Keys(generations)) {
			runs := generations[key]
			for _, run := range runs[1:] {
				if len(run.files) != len(runs[0].files) {
					t.Fatalf("%s: one run gives %d files and another %d", key, len(runs[0].files), len(run.files))
				}
				for i := range run.files {
					if run.files[i].Path != runs[0].files[i].Path || !bytes.Equal(run.files[i].Content, runs[0].files[i].Content) {
						t.Fatalf("%s: file %d differs between two runs: %s and %s", key, i, runs[0].files[i].Path, run.files[i].Path)
					}
				}
				if !reflect.DeepEqual(run.wiring, runs[0].wiring) {
					t.Fatalf("%s: the wiring differs between two runs:\n%+v\n%+v", key, runs[0].wiring, run.wiring)
				}
			}
		}
	}
	assembled := func(file gen.File) bool { return file.Path == "main.go" || file.Path == "go.mod" }
	same := func(t *testing.T, keep func(gen.File) bool) {
		t.Helper()
		for archetype, runs := range plans {
			first := slices.DeleteFunc(slices.Clone(runs[0]), func(file gen.File) bool { return !keep(file) })
			if len(first) == 0 {
				t.Fatalf("%s: no file to compare", archetype)
			}
			for _, run := range runs[1:] {
				files := slices.DeleteFunc(slices.Clone(run), func(file gen.File) bool { return !keep(file) })
				if len(files) != len(first) {
					t.Fatalf("%s: one plan has %d files and another %d", archetype, len(first), len(files))
				}
				for i := range files {
					if files[i].Path != first[i].Path || !bytes.Equal(files[i].Content, first[i].Content) {
						t.Fatalf("%s: file %d differs between two plans: %s and %s", archetype, i, first[i].Path, files[i].Path)
					}
				}
			}
		}
	}
	t.Run("ST-GEN-DS02-T01 Each component generator returns the same files for the same inputs", func(t *testing.T) {
		reached(t)
		same(t, func(file gen.File) bool { return !assembled(file) })
		sameGenerations(t)
	})
	t.Run("ST-GEN-DS03-T01 The assembler writes the same main.go and go.mod for the same wirings", func(t *testing.T) {
		same(t, assembled)
	})
	t.Run("ST-STD-GEN-R03-T01 Planning each built-in archetype ten times gives the same files in the same order", func(t *testing.T) {
		reached(t)
		same(t, func(gen.File) bool { return true })
		sameGenerations(t)
	})
}
