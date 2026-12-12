package compiler

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"golang.org/x/mod/modfile"
)

func TestModuleRequirementsUseHighestVersion(t *testing.T) {
	t.Run("ST-GEN-DS03-T04 The assembler merges the module requirements of the wirings into go.mod and keeps the application's own module choices", func(t *testing.T) {
		for _, versions := range [][]string{{"v1.12.0", "v1.9.0"}, {"v1.9.0", "v1.12.0"}} {
			var wirings []ComponentWiring
			for _, version := range versions {
				wirings = append(wirings, ComponentWiring{Name: version, Wiring: &gen.Wiring{
					GoModRequires: map[string]string{"example.com/dependency": version},
				}})
			}
			result, err := moduleRequirements(wirings, nil)
			if err != nil || result["example.com/dependency"] != "v1.12.0" {
				t.Fatalf("requirements = %v, error = %v", result, err)
			}
		}
	})
}

func TestModuleRequirementsRejectInvalidInput(t *testing.T) {
	t.Run("ST-GEN-DS03-T04 The assembler merges the module requirements of the wirings into go.mod and keeps the application's own module choices", func(t *testing.T) {
		for _, requirement := range []struct{ path, version string }{
			{"example.com/mod", "latest"},
			{"example.com/mod", "v1.2"},
			{"example.com/mod", "v2.0.0"},
			{"example.com/mod\nreplace x => y", "v1.0.0"},
			{"example.com/mod", "v1.0.0\nreplace x => y"},
		} {
			_, err := Assemble(AssemblerInput{
				ModuleName: "example.com/service", GoVersion: "1.26.12",
				Wirings: []ComponentWiring{{Name: "invalid", Wiring: &gen.Wiring{
					GoModRequires: map[string]string{requirement.path: requirement.version},
				}}},
			})
			if err == nil {
				t.Errorf("accepted requirement %+v", requirement)
			}
		}
	})
}

func TestModuleMergePreservesApplicationChoices(t *testing.T) {
	t.Run("ST-GEN-DS03-T04 The assembler merges the module requirements of the wirings into go.mod and keeps the application's own module choices", func(t *testing.T) {
		project := t.TempDir()
		original := []byte(`module example.com/service

go 1.26.12

toolchain go1.26.12

// Application dependencies.
require (
	example.com/shared v1.12.0
	example.com/business v1.0.0
)

replace example.com/business => ./business
exclude example.com/shared v1.8.0
`)
		if err := os.WriteFile(filepath.Join(project, "go.mod"), original, 0644); err != nil {
			t.Fatal(err)
		}
		request := gen.File{Path: "go.mod", Content: []byte("module example.com/service\ngo 1.22\nrequire example.com/shared v1.9.0\n")}
		result, err := mergeProjectModule(project, request)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(result.Bytes(), original) {
			t.Fatalf("module changed with no unmet requirement:\n%s", result.Bytes())
		}
		request.Content = []byte("module example.com/service\ngo 1.26.12\nrequire (\nexample.com/shared v1.13.0\nexample.com/new v0.1.0\n)\n")
		result, err = mergeProjectModule(project, request)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := modfile.Parse("go.mod", result.Bytes(), nil)
		if err != nil {
			t.Fatal(err)
		}
		versions := map[string]string{}
		for _, req := range parsed.Require {
			versions[req.Mod.Path] = req.Mod.Version
		}
		if versions["example.com/shared"] != "v1.13.0" || versions["example.com/business"] != "v1.0.0" || versions["example.com/new"] != "v0.1.0" {
			t.Fatalf("lost or incorrect dependency: %v", versions)
		}
		if len(parsed.Replace) != 1 || len(parsed.Exclude) != 1 || parsed.Toolchain.Name != "go1.26.12" || !strings.Contains(string(result.Bytes()), "// Application dependencies.") {
			t.Fatalf("application settings were lost:\n%s", result.Bytes())
		}
		onDisk, err := os.ReadFile(filepath.Join(project, "go.mod"))
		if err != nil || !bytes.Equal(onDisk, original) {
			t.Fatalf("planning changed the module: %v", err)
		}
	})
}

func TestModuleMergeRejectsInvalidProject(t *testing.T) {
	t.Run("ST-GEN-DS03-T04 The assembler merges the module requirements of the wirings into go.mod and keeps the application's own module choices", func(t *testing.T) {
		for _, data := range []string{
			"module example.com/other\ngo 1.26.12\n",
			"go 1.26.12\n",
			"module example.com/service\ninvalid directive\n",
			"module example.com/service\nrequire (\nexample.com/dep v1.0.0\nexample.com/dep v1.1.0\n)\n",
		} {
			project := t.TempDir()
			if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(data), 0644); err != nil {
				t.Fatal(err)
			}
			_, err := mergeProjectModule(project, gen.File{Path: "go.mod", Content: []byte("module example.com/service\ngo 1.26.12\n")})
			if err == nil {
				t.Errorf("accepted invalid project module %q", data)
			}
		}
	})
}

func TestProjectModuleSettings(t *testing.T) {
	t.Run("ST-GEN-DS03-T04 The assembler merges the module requirements of the wirings into go.mod and keeps the application's own module choices", func(t *testing.T) {
		project := t.TempDir()
		if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte("module example.com/actual\ngo 1.26.12\n"), 0644); err != nil {
			t.Fatal(err)
		}
		name, version, err := ProjectModuleSettings(project, "", "")
		if err != nil || name != "example.com/actual" || version != "1.26.12" {
			t.Fatalf("settings = %q, %q, %v", name, version, err)
		}
		if _, _, err := ProjectModuleSettings(project, "example.com/wrong", ""); err == nil {
			t.Fatal("accepted a conflicting module setting")
		}
	})
}

func TestReconcileRetainsApplicationModuleAcrossApplies(t *testing.T) {
	t.Run("ST-GEN-DS03-T04 The assembler merges the module requirements of the wirings into go.mod and keeps the application's own module choices", func(t *testing.T) {
		project, registry := setupTestProject(t)
		input := ReconcilerInput{ProjectDir: project, RegistryDir: registry, ModuleName: "example.com/service", GoVersion: "1.26.12",
			Generators: map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		}
		plan, err := Reconcile(input)
		if err != nil {
			t.Fatal(err)
		}
		if err := Apply(plan, project, ""); err != nil {
			t.Fatal(err)
		}
		module := []byte("module example.com/service\ngo 1.26.12\nrequire example.com/domain v1.0.0\n// Maintained by the application.\n")
		if err := os.WriteFile(filepath.Join(project, "go.mod"), module, 0644); err != nil {
			t.Fatal(err)
		}
		plan, err = Reconcile(input)
		if err != nil {
			t.Fatal(err)
		}
		if plan.hasOutputChanges() || !plan.StateChanged {
			t.Fatalf("application dependency edit did not update only input state: %s", FormatPlan(plan))
		}
		if err := Apply(plan, project, ""); err != nil {
			t.Fatal(err)
		}
		actual, err := os.ReadFile(filepath.Join(project, "go.mod"))
		if err != nil || !bytes.Equal(actual, module) {
			t.Fatalf("apply replaced application dependencies: %v\n%s", err, actual)
		}
		if _, tracked := plan.NewState.LastApplied.Files["go.mod"]; tracked {
			t.Fatal("go.mod is still tracked as generated output")
		}
	})
}

func TestRuntimeDependenciesRequirePatchedUnicodeNormalization(t *testing.T) {
	for _, dependency := range []struct{ path, version string }{
		{"github.com/jackc/pgx/v5", "v5.11.0"},
		{"google.golang.org/grpc", "v1.82.1"}, {"golang.org/x/text", "v0.36.0"},
	} {
		for _, newer := range []bool{false, true} {
			requirements := map[string]string{dependency.path: dependency.version}
			want := "v0.40.0"
			if newer {
				requirements["golang.org/x/text"] = "v0.41.0"
				want = "v0.41.0"
			}
			result, err := moduleRequirements([]ComponentWiring{{Name: "runtime", Wiring: &gen.Wiring{GoModRequires: requirements}}}, nil)
			if err != nil || result["golang.org/x/text"] != want {
				t.Fatalf("runtime minimum for %s: %v %v", dependency.path, result, err)
			}
		}
	}
	result, err := moduleRequirements([]ComponentWiring{{Name: "independent", Wiring: &gen.Wiring{GoModRequires: map[string]string{"example.com/module": "v1.0.0"}}}}, nil)
	if err != nil || result["golang.org/x/text"] != "" {
		t.Fatal("unrelated service acquired a runtime dependency", result, err)
	}
}

func TestRuntimeTransitiveSecurityMinimums(t *testing.T) {
	for _, tc := range []struct{ parent, parentVersion, path, minimum, below, above string }{
		{"google.golang.org/grpc", "v1.82.1", "golang.org/x/net", "v0.64.0", "v0.0.1", "v1.99.0"},
		{"google.golang.org/grpc", "v1.82.1", "golang.org/x/sys", "v0.48.0", "v0.0.1", "v1.99.0"},
		{"github.com/go-sql-driver/mysql", "v1.8.1", "filippo.io/edwards25519", "v1.1.1", "v0.0.1", "v1.99.0"},
		{"github.com/coreos/go-oidc/v3", "v3.21.0", "github.com/go-jose/go-jose/v4", "v4.1.6", "v4.1.4", "v4.99.0"},
	} {
		for _, selected := range []string{tc.below, tc.above} {
			want := tc.minimum
			if selected == tc.above {
				want = selected
			}
			result, err := moduleRequirements([]ComponentWiring{{Name: "runtime", Wiring: &gen.Wiring{GoModRequires: map[string]string{tc.parent: tc.parentVersion, tc.path: selected}}}}, nil)
			if err != nil || result[tc.path] != want {
				t.Fatalf("minimum %s: %v %v", tc.path, result, err)
			}
		}
	}
}
