package registry

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
)

// The unit tests of the release record and the bypass marks of the registry authoring commands (ST-SUP-UC01), for
// the cases of the review sec-78 that the tests through the stego binary do not reach.

func TestReleaseRecordVersionRule(t *testing.T) {
	t.Run("ST-SUP-UC01-R03-T07 A release record whose versions are not major.minor.patch, held twice or out of order is refused when it loads", func(t *testing.T) {
		record := func(versions ...string) string {
			text := "kind: releases\ncomponent: store-a\nreleases:\n"
			for _, version := range versions {
				text += "  - version: " + version + "\n    emitted:\n      first:internal/store/store.go: sha256:00\n"
			}
			return text
		}
		if parsed, err := parseReleaseRecord([]byte(record("1.0.0", "1.0.5", "1.1.0")), "releases.yaml", "store-a"); err != nil || len(parsed.Releases) != 3 {
			t.Fatalf("an ordered record is refused: %v", err)
		}
		for _, bad := range []struct {
			versions []string
			word     string
		}{
			{[]string{"1.0.0-rc1"}, "1.0.0-rc1"},
			{[]string{"1.0.0+b"}, "1.0.0+b"},
			{[]string{"1.0"}, "1.0"},
			{[]string{"01.0.0"}, "01.0.0"},
			{[]string{"1.0.0", "1.0.0"}, "1.0.0 after 1.0.0"},
			{[]string{"1.1.0", "1.0.5"}, "1.0.5 after 1.1.0"},
		} {
			_, err := parseReleaseRecord([]byte(record(bad.versions...)), "releases.yaml", "store-a")
			if err == nil || !strings.Contains(err.Error(), bad.word) {
				t.Fatalf("the record of %v is not refused naming %q: %v", bad.versions, bad.word, err)
			}
		}
		for _, version := range []string{"1.0.0-rc1", "1.0.0+b", "1.0", "v1.0.0"} {
			if ReleaseVersion(version) {
				t.Fatalf("the version rule takes %s", version)
			}
		}
	})
}

func TestBypassMarksOfContracts(t *testing.T) {
	t.Run("ST-SUP-UC01-R07-T04 The bypass mark of a slot input is found in each form of a contract, and a contract that does not parse is refused", func(t *testing.T) {
		long := "// " + strings.Repeat("x", 70*1024) + "\n"
		component := &Component{Name: "bypass-a", Slots: []SlotDefinition{{Name: "check"}}}
		for _, form := range []struct{ name, contract string }{
			{"an outer field after a nested message", "syntax = \"proto3\";\nmessage A {\n  message B {\n    int32 inner = 1;\n  }\n  bool skip_check = 2; // stego:bypass\n}\n"},
			{"a block comment", "syntax = \"proto3\";\nmessage A {\n  /* stego:bypass */\n  bool skip_check = 1;\n}\n"},
			{"a brace on the next line", "syntax = \"proto3\";\nmessage A\n{\n  bool skip_check = 1; // stego:bypass\n}\n"},
			{"a message on one line", "syntax = \"proto3\";\nmessage A { bool skip_check = 1; /* stego:bypass */ }\n"},
			{"a field after a line longer than 64 KiB", "syntax = \"proto3\";\n" + long + "message A {\n  bool skip_check = 1; // stego:bypass\n}\n"},
			{"a map field", "syntax = \"proto3\";\nmessage A {\n  // stego:bypass\n  map<string, bool> skip_check = 1;\n}\n"},
		} {
			marks, unread := BypassMarks(component, map[string][]byte{"check": []byte(form.contract)})
			if !slices.Equal(marks, []string{"the input skip_check of the slot check"}) || len(unread) != 0 {
				t.Fatalf("%s: marks %q, faults %q", form.name, marks, unread)
			}
		}
		marks, unread := BypassMarks(component, map[string][]byte{"check": []byte("syntax = \"proto3\";\nmessage A {\n  bool skip_check = 1;\n  string entity = 2;\n}\n")})
		if len(marks) != 0 || len(unread) != 0 {
			t.Fatalf("an unmarked contract gives marks %q, faults %q", marks, unread)
		}
		for _, contract := range []map[string][]byte{{"check": []byte("message A { bool = ; }\n")}, {}} {
			_, unread := BypassMarks(component, contract)
			if len(unread) != 1 || !strings.Contains(unread[0], "the slot check") {
				t.Fatalf("a contract that cannot be read gives no fault naming the slot: %q", unread)
			}
		}
	})
}

func TestWriteReleaseStaysInTheCheckout(t *testing.T) {
	t.Run("ST-SUP-UC01-R03-T08 The release record is written inside the component's folder of the checked snapshot, keeping the file mode", func(t *testing.T) {
		record := &ReleaseRecord{Kind: "releases", Component: "store-a", Releases: []Release{{Version: "1.0.0", Emitted: map[string]string{"first:internal/store/store.go": "sha256:00"}}}}
		root := writeRegistryFolder(t, inv01CommonFiles())
		reg, err := LoadDirectories(root)
		if err != nil {
			t.Fatal(err)
		}
		declaration := filepath.Join(root, "components", "store-a", "component.yaml")
		if err := os.Chmod(declaration, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := WriteRelease(reg, root, record); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(declaration); err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("the mode of component.yaml is not kept: %v %v", info.Mode(), err)
		}
		if _, err := os.Stat(filepath.Join(root, "components", "store-a", ReleaseFile)); err != nil {
			t.Fatalf("no release record written: %v", err)
		}
		// A component.yaml that changed after the check is refused, and nothing is written.
		changed := writeRegistryFolder(t, inv01CommonFiles())
		reg, err = LoadDirectories(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(changed, "components", "store-a", "component.yaml"), []byte(inv01CommonFiles()["components/store-a/component.yaml"]+"# edited\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteRelease(reg, changed, record); err == nil || !strings.Contains(err.Error(), "changed after it was checked") {
			t.Fatalf("a changed component.yaml is not refused: %v", err)
		}
		if _, err := os.Stat(filepath.Join(changed, "components", "store-a", ReleaseFile)); err == nil {
			t.Fatal("a release record is written for a changed component.yaml")
		}
		// A component folder that is a link out of the checkout is refused, and nothing is written outside.
		linked := writeRegistryFolder(t, inv01CommonFiles())
		reg, err = LoadDirectories(linked)
		if err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "component.yaml"), []byte(inv01CommonFiles()["components/store-a/component.yaml"]), 0o600); err != nil {
			t.Fatal(err)
		}
		folder := filepath.Join(linked, "components", "store-a")
		if err := os.RemoveAll(folder); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, folder); err != nil {
			t.Fatal(err)
		}
		if err := WriteRelease(reg, linked, record); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("a linked component folder is not refused: %v", err)
		}
		if entries, _ := os.ReadDir(outside); len(entries) != 1 {
			t.Fatalf("the refused write left files outside the checkout: %v", entries)
		}
	})
}

// fixtureGenerator is the generator code of a fixture component of ST-SUP-INV12-T: it gives each file of files at
// its path in the component's output namespace, with the text that the function gives for the context of a
// declaration, and it declares that it reads the setting greeting.
type fixtureGenerator struct {
	files map[string]func(ctx gen.Context) string
}

func (g fixtureGenerator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	var files []gen.File
	for _, name := range slices.Sorted(maps.Keys(g.files)) {
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, name), Content: []byte(g.files[name](ctx))})
	}
	return files, &gen.Wiring{}, nil
}

func (g fixtureGenerator) Reads(map[string][]byte) (gen.Reads, error) {
	return gen.Reads{Settings: []string{"greeting"}}, nil
}

// fixtureComponent is the declaration of a fixture component with the setting greeting and one provided port.
func fixtureComponent(name, namespace string) string {
	return "kind: component\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    " + name +
		"-port: inbound\nname: " + name + "\nversion: 1.0.0\nstage: ga\noutput_namespace: " + namespace +
		"\nconfig:\n  greeting:\n    type: string\nrequires: []\nprovides: [" + name + "-port]\nslots: []\n"
}

// runtimeFixture is a registry folder with the runtime library folder and its package authz, the archetype svc-arch
// that pins the runtime library at v0.1.0, and the components of files.
func runtimeFixture(t *testing.T, files map[string]string) *Registry {
	t.Helper()
	all := map[string]string{
		"common/types.proto":                 "syntax = \"proto3\";\n\npackage stego.common;\n",
		"runtime/go.mod":                     "module " + RuntimeModule + "\n\ngo 1.26\n",
		"runtime/authz/authz.go":             "package authz\n",
		"runtime/internal/wall/wall.go":      "package wall\n",
		"runtime/empty/doc_test.go":          "package empty\n",
		"archetypes/svc-arch/archetype.yaml": "kind: archetype\nruntime: {module: " + RuntimeModule + ", version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}\ngo_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}\nname: svc-arch\nlanguage: go\nversion: 1.0.0\ncomponents: []\n",
	}
	maps.Copy(all, files)
	reg, err := Load(writeRegistryFolder(t, all))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// providerComponent is fixtureComponent with the runtime provider provider.
func providerComponent(name, namespace, provider string) string {
	return fixtureComponent(name, namespace) + "runtime_provider: " + provider + "\n"
}

// The unit tests of the runtime provider checks (ST-SUP-UC11-R01, R02, R04) for the cases that the system tests of
// their test records in cmd/stego/registry_authoring_test.go do not reach: each refusal of a runtime provider at
// load, and a requirement of another STEGO module or an import of another major version of the runtime library.
func TestRuntimeProvider(t *testing.T) {
	t.Run("A component names the runtime package of its provider, and the registry refuses one that is not a package of the runtime library", func(t *testing.T) {
		reg := runtimeFixture(t, map[string]string{"components/authz-b/component.yaml": providerComponent("authz-b", "internal/authz", RuntimeModule+"/authz")})
		if got := reg.Component("authz-b").RuntimeProvider; got != RuntimeModule+"/authz" {
			t.Fatalf("the runtime provider of authz-b is %q, want %s/authz", got, RuntimeModule)
		}
		for _, refused := range []struct {
			name, component string
			words           []string
		}{
			{"another module", providerComponent("authz-b", "internal/authz", "example.com/runtime/authz"), []string{"authz-b", "not a package of the runtime library"}},
			{"the module root", providerComponent("authz-b", "internal/authz", RuntimeModule), []string{"authz-b", "not a package of the runtime library"}},
			{"an internal package", providerComponent("authz-b", "internal/authz", RuntimeModule+"/internal/wall"), []string{"authz-b", "internal package"}},
			{"no such package", providerComponent("authz-b", "internal/authz", RuntimeModule+"/spicedb"), []string{"authz-b", RuntimeModule + "/spicedb", "not a package of the runtime library in the registry"}},
			{"a folder with only tests", providerComponent("authz-b", "internal/authz", RuntimeModule+"/empty"), []string{"authz-b", "holds no Go file"}},
			{"no provided port", strings.NewReplacer("provides: [authz-b-port]", "provides: []", "  ports:\n    authz-b-port: inbound\n", "  ports: {}\n").Replace(providerComponent("authz-b", "internal/authz", RuntimeModule+"/authz")), []string{"authz-b", "provides no port"}},
		} {
			folder := writeRegistryFolder(t, map[string]string{
				"common/types.proto":                "syntax = \"proto3\";\n\npackage stego.common;\n",
				"runtime/go.mod":                    "module " + RuntimeModule + "\n\ngo 1.26\n",
				"runtime/authz/authz.go":            "package authz\n",
				"runtime/internal/wall/wall.go":     "package wall\n",
				"runtime/empty/doc_test.go":         "package empty\n",
				"components/authz-b/component.yaml": refused.component,
			})
			_, err := Load(folder)
			if err == nil {
				t.Errorf("%s: the registry loads", refused.name)
				continue
			}
			for _, word := range refused.words {
				if !strings.Contains(err.Error(), word) {
					t.Errorf("%s: the refusal does not name %q: %v", refused.name, word, err)
				}
			}
		}
	})
}

func TestRuntimeProviderRefusals(t *testing.T) {
	t.Run("A static file of a component with a runtime provider is refused, naming the file and the runtime package", func(t *testing.T) {
		reg := runtimeFixture(t, map[string]string{"components/authz-copy/component.yaml": providerComponent("authz-copy", "internal/authz", RuntimeModule+"/authz")})
		generators := map[string]gen.Generator{"authz-copy": fixtureGenerator{files: map[string]func(gen.Context) string{
			"provider.go": func(gen.Context) string { return "package authz\n\nfunc Check() bool { return true }\n" },
			"greeting.go": func(ctx gen.Context) string {
				return fmt.Sprintf("package %s\n\nconst Greeting = %q\n", ctx.ServiceName, ctx.ComponentConfig["greeting"])
			},
		}}}
		record, _, err := CheckAdd(reg, "authz-copy", generators)
		var refused *AuthoringError
		if record != nil || !errors.As(err, &refused) {
			t.Fatalf("authz-copy: record %v, error %v; want a refusal", record, err)
		}
		if len(refused.Faults) != 1 {
			t.Fatalf("authz-copy: %d faults, want the one static file:\n%s", len(refused.Faults), strings.Join(refused.Faults, "\n"))
		}
		for _, word := range []string{"authz-copy", "internal/authz/provider.go", "runtime package " + RuntimeModule + "/authz"} {
			if !strings.Contains(refused.Faults[0], word) {
				t.Errorf("the refusal of authz-copy does not name %q: %s", word, refused.Faults[0])
			}
		}
	})
	greeting := func(imported string) func(gen.Context) string {
		return func(ctx gen.Context) string {
			return fmt.Sprintf("package %s\n\nimport _ %q\n\nconst Greeting = %q\n", ctx.ServiceName, imported, ctx.ComponentConfig["greeting"])
		}
	}
	t.Run("A component that imports the provider at another runtime library version is refused, naming both versions", func(t *testing.T) {
		reg := runtimeFixture(t, map[string]string{"components/authz-b/component.yaml": providerComponent("authz-b", "internal/authz", RuntimeModule+"/authz")})
		for _, c := range []struct {
			name      string
			generator gen.Generator
			words     []string
		}{
			{"a module requirement at another version", requiringGenerator{fixtureGenerator{files: map[string]func(gen.Context) string{"authz.go": greeting(RuntimeModule + "/authz")}}, map[string]string{RuntimeModule: "v0.2.0"}},
				[]string{"authz-b", "at v0.2.0", "svc-arch pins " + RuntimeModule + " v0.1.0"}},
			{"an import of another major version", fixtureGenerator{files: map[string]func(gen.Context) string{"authz.go": greeting(RuntimeModule + "/v2/authz")}},
				[]string{"authz-b", "internal/authz/authz.go", RuntimeModule + "/v2/authz", "major version v2", "svc-arch pins " + RuntimeModule + " v0.1.0"}},
			{"a requirement of another STEGO module", requiringGenerator{fixtureGenerator{files: map[string]func(gen.Context) string{"authz.go": greeting(RuntimeModule + "/authz")}}, map[string]string{"github.com/910-software-solutions/stego": "v1.0.0"}},
				[]string{"authz-b", "github.com/910-software-solutions/stego v1.0.0", "not the runtime library"}},
		} {
			record, _, err := CheckAdd(reg, "authz-b", map[string]gen.Generator{"authz-b": c.generator})
			var refused *AuthoringError
			if record != nil || !errors.As(err, &refused) {
				t.Errorf("%s: record %v, error %v; want a refusal", c.name, record, err)
				continue
			}
			if len(refused.Faults) != 1 {
				t.Errorf("%s: %d faults, want one:\n%s", c.name, len(refused.Faults), strings.Join(refused.Faults, "\n"))
			}
			for _, word := range c.words {
				if !strings.Contains(strings.Join(refused.Faults, "\n"), word) {
					t.Errorf("%s: the refusal does not name %q:\n%s", c.name, word, strings.Join(refused.Faults, "\n"))
				}
			}
		}
		// The provider imported at the pinned version, with or without a requirement of it, is accepted.
		for _, accepted := range []gen.Generator{
			fixtureGenerator{files: map[string]func(gen.Context) string{"authz.go": greeting(RuntimeModule + "/authz")}},
			requiringGenerator{fixtureGenerator{files: map[string]func(gen.Context) string{"authz.go": greeting(RuntimeModule + "/authz")}}, map[string]string{RuntimeModule: "v0.1.0"}},
		} {
			if record, _, err := CheckAdd(reg, "authz-b", map[string]gen.Generator{"authz-b": accepted}); err != nil || record == nil {
				t.Errorf("authz-b at the pinned version: record %v, error %v; want it accepted", record, err)
			}
		}
	})
}

// requiringGenerator renders as its fixtureGenerator does and requires the modules of requires.
type requiringGenerator struct {
	fixtureGenerator
	requires map[string]string
}

func (g requiringGenerator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	files, _, err := g.fixtureGenerator.Generate(ctx)
	return files, &gen.Wiring{GoModRequires: maps.Clone(g.requires)}, err
}

func TestComponentEmitsNoStaticFile(t *testing.T) {
	t.Run("ST-SUP-INV12-T A component that emits a file that is the same for two contrasting declarations is refused, and one whose every file varies is accepted", func(t *testing.T) {
		folder := writeRegistryFolder(t, map[string]string{
			"common/types.proto":                    "syntax = \"proto3\";\n\npackage stego.common;\n",
			"components/static-gen/component.yaml":  fixtureComponent("static-gen", "internal/static"),
			"components/varying-gen/component.yaml": fixtureComponent("varying-gen", "internal/varying"),
		})
		reg, err := Load(folder)
		if err != nil {
			t.Fatal(err)
		}
		greeting := func(ctx gen.Context) string {
			return fmt.Sprintf("package %s\n\nconst Greeting = %q\n", ctx.ServiceName, ctx.ComponentConfig["greeting"])
		}
		generators := map[string]gen.Generator{
			"static-gen": fixtureGenerator{files: map[string]func(gen.Context) string{
				// Fixed text: the same for every declaration.
				"util.go": func(gen.Context) string { return "package util\n\nfunc Max(a, b int) int { return max(a, b) }\n" },
				// Only the module path and the package name change, which the comparison normalises.
				"mod.go": func(ctx gen.Context) string {
					return fmt.Sprintf("package %s\n\nimport _ \"%s/internal/store\"\n", ctx.ServiceName, ctx.ModuleName)
				},
				// A file that varies with a setting is not named.
				"greeting.go": greeting,
			}},
			"varying-gen": fixtureGenerator{files: map[string]func(gen.Context) string{
				"greeting.go": greeting,
				// A file whose package is not the service and that carries the declared service name varies with
				// the declaration: the comparison normalises the package name, not the service name (01a2797e).
				"service.go": func(ctx gen.Context) string {
					return fmt.Sprintf("package varying\n\nconst Service = %q\n", ctx.ServiceName)
				},
				"entities.go": func(ctx gen.Context) string {
					names := []string{}
					for _, entity := range ctx.Entities {
						names = append(names, entity.Name)
					}
					return fmt.Sprintf("package %s\n\n// %s %v\n", ctx.ServiceName, strings.Join(names, " "), ctx.ComponentConfig["greeting"])
				},
			}},
		}
		record, _, err := CheckAdd(reg, "static-gen", generators)
		var refused *AuthoringError
		if record != nil || !errors.As(err, &refused) {
			t.Fatalf("static-gen: record %v, error %v; want a refusal", record, err)
		}
		named := strings.Join(refused.Faults, "\n")
		for _, file := range []string{"internal/static/util.go", "internal/static/mod.go"} {
			if !strings.Contains(named, "the component static-gen emits the static file "+file) {
				t.Errorf("the refusal of static-gen does not name the static file %s:\n%s", file, named)
			}
		}
		if len(refused.Faults) != 2 || !strings.Contains(named, "runtime library") || strings.Contains(named, "greeting.go") {
			t.Errorf("the refusal of static-gen: %d faults, want the two static files, each sent to the runtime library, and not greeting.go:\n%s", len(refused.Faults), named)
		}
		record, _, err = CheckAdd(reg, "varying-gen", generators)
		if err != nil || record == nil || record.Component != "varying-gen" || len(record.Releases) != 1 {
			t.Fatalf("varying-gen: record %+v, error %v; want it accepted with a first release", record, err)
		}
	})
}

// TestComponentEmitsNoCode proves the emits_no_code statement of a component (01a2797e, ST-SUP-UC01-R01,
// ST-DLV-Q13): a component with no generator is accepted only when it states the decision record that decides it
// emits no code; one that does not state it is refused as before; and one that states it and has a generator, an
// output namespace or a slot is refused. No component is exempt by its name.
func TestComponentEmitsNoCode(t *testing.T) {
	t.Run("ST-SUP-UC01-R01 A component with no generator is accepted only when it states that it emits no code, naming the decision record", func(t *testing.T) {
		noCode := func(name, extra string) string {
			return "kind: component\nname: " + name + "\nversion: 0.1.0\nstage: ga\n" + extra + "config: {}\nrequires: []\nprovides: []\nslots: []\n" +
				"architecture:\n  layer: outside call\n  flow: Runs the CI of the service.\n  ports: {}\nenvironment: []\n"
		}
		folder := writeRegistryFolder(t, map[string]string{
			"common/types.proto":                            "syntax = \"proto3\";\n\npackage stego.common;\n",
			"components/ci-pipeline/component.yaml":         noCode("ci-pipeline", "emits_no_code: ST-DLV-Q13\n"),
			"components/undeclared/component.yaml":          noCode("undeclared", ""),
			"components/declared-gen/component.yaml":        noCode("declared-gen", "emits_no_code: ST-DLV-Q13\n"),
			"components/not-a-record/component.yaml":        noCode("not-a-record", "emits_no_code: because\n"),
			"components/no-code-slot/component.yaml":        strings.Replace(noCode("no-code-slot", "emits_no_code: ST-DLV-Q13\noutput_namespace: internal/nocode\n"), "slots: []", "slots:\n  - name: after_run\n    proto: stego.slot.AfterRun\n    phase: after_store\n    operations: [create]", 1),
			"components/no-code-slot/slots/after_run.proto": "syntax = \"proto3\";\n\npackage stego.slot;\n\nservice AfterRun {}\n",
		})
		reg, err := Load(folder)
		if err != nil {
			t.Fatal(err)
		}
		generators := map[string]gen.Generator{"declared-gen": fixtureGenerator{files: map[string]func(gen.Context) string{
			"x.go": func(ctx gen.Context) string { return "package x\n" },
		}}}
		record, _, err := CheckAdd(reg, "ci-pipeline", generators)
		if err != nil || record == nil || len(record.Releases) != 1 || record.Releases[0].Version != "0.1.0" || len(record.Releases[0].Emitted) != 0 {
			t.Fatalf("ci-pipeline: record %+v, error %v; want it accepted at 0.1.0 with no emitted file", record, err)
		}
		for name, want := range map[string][]string{
			"undeclared":   {"this stego binary holds no generator for the component undeclared"},
			"declared-gen": {"the component declared-gen states that it emits no code (ST-DLV-Q13), and this stego binary holds a generator for it"},
			"not-a-record": {"which is not the ID of a decision record"},
			"no-code-slot": {"claims the output namespace internal/nocode", "declares the slot after_run"},
		} {
			record, _, err := CheckAdd(reg, name, generators)
			var refused *AuthoringError
			if record != nil || !errors.As(err, &refused) {
				t.Fatalf("%s: record %v, error %v; want a refusal", name, record, err)
			}
			if len(refused.Faults) != len(want) {
				t.Errorf("%s: faults %q, want %d", name, refused.Faults, len(want))
			}
			for i, fault := range want {
				if i >= len(refused.Faults) || !strings.Contains(refused.Faults[i], fault) {
					t.Errorf("%s: faults %q, want one with %q", name, refused.Faults, fault)
				}
			}
		}
	})
}

// generatorReads gives the keys of the settings that the Go sources of a generator package read from the settings of
// its component (gen.Context.ComponentConfig), and each read whose key the sources do not name. A read by a key that
// is not a string literal, a pass of the whole settings to other code, a use in a template or an InputFiles method
// (which takes the settings) is such a read. len of the settings reads no setting.
func generatorReads(t *testing.T, folder string) (keys, unnamed []string) {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		file := filepath.Join(folder, name)
		if strings.HasSuffix(name, ".tmpl") {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "ComponentConfig") {
				unnamed = append(unnamed, name+": a template reads the settings")
			}
			continue
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fileSet, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var stack []ast.Node
		ast.Inspect(parsed, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return false
			}
			if function, ok := node.(*ast.FuncDecl); ok && function.Recv != nil && function.Name.Name == "InputFiles" {
				unnamed = append(unnamed, fileSet.Position(function.Pos()).String()+": InputFiles takes the settings")
			}
			if selector, ok := node.(*ast.SelectorExpr); ok && selector.Sel.Name == "ComponentConfig" && len(stack) > 0 {
				switch parent := stack[len(stack)-1].(type) {
				case *ast.IndexExpr:
					if key, ok := parent.Index.(*ast.BasicLit); ok && key.Kind == token.STRING && parent.X == selector {
						value, err := strconv.Unquote(key.Value)
						if err != nil {
							t.Fatal(err)
						}
						keys = append(keys, value)
						break
					}
					unnamed = append(unnamed, fileSet.Position(selector.Pos()).String()+": a read by a key that is not a string literal")
				case *ast.CallExpr:
					if function, ok := parent.Fun.(*ast.Ident); ok && function.Name == "len" {
						break
					}
					unnamed = append(unnamed, fileSet.Position(selector.Pos()).String()+": the settings are passed to a call")
				default:
					unnamed = append(unnamed, fileSet.Position(selector.Pos()).String()+": the settings are used other than by a key")
				}
			}
			stack = append(stack, node)
			return true
		})
	}
	slices.Sort(keys)
	return slices.Compact(keys), unnamed
}

func TestShippedConfigSchemas(t *testing.T) {
	t.Run("ST-SUP-UC01-R01-T06 Each shipped component declares a config schema, and the schemas of controller, kubernetes-client, kubernetes-workload and postgres-client hold exactly the settings their generators read", func(t *testing.T) {
		reg, err := Load(filepath.Join("..", "..", "registry"))
		if err != nil {
			t.Fatal(err)
		}
		components := reg.Components()
		if len(components) < 30 {
			t.Fatalf("the shipped registry holds %d components, want each shipped component", len(components))
		}
		for name, component := range components {
			if component.Config == nil {
				t.Errorf("the shipped component %s declares no config schema (config)", name)
			}
		}
		// The generators that do not declare their reads (gen.ReadsDeclarer), so that stego registry add cannot
		// compare them with the schema: the folder of each generator package, by component.
		for name, folder := range map[string]string{
			"controller":          "controller",
			"kubernetes-client":   "kubernetesclient",
			"kubernetes-workload": "kubernetesworkload",
			"postgres-client":     "postgresclient",
		} {
			component, ok := components[name]
			if !ok {
				t.Errorf("the shipped registry holds no component %s", name)
				continue
			}
			reads, unnamed := generatorReads(t, filepath.Join("..", "generator", folder))
			for _, read := range unnamed {
				t.Errorf("the generator of %s reads a setting that this test cannot name: %s", name, read)
			}
			declared := slices.Sorted(maps.Keys(component.Config))
			if !slices.Equal(declared, reads) {
				t.Errorf("the config schema of %s declares the settings %v, but its generator reads %v; the schema holds exactly the settings that the generator reads", name, declared, reads)
			}
		}
	})
}
