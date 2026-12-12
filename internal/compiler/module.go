package compiler

import (
	"errors"
	"fmt"
	"go/version"
	"io"
	"os"
	"slices"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/registry"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// moduleRequirements uses Go's minimum version selection order. A component
// cannot lower the version required by another component.
//
// runtime is the archetype's runtime pin when generated code imports the runtime library, and nil otherwise; the
// requirements then hold it, and a component may require no STEGO module at another version (ST-GEN-INV13).
func moduleRequirements(wirings []ComponentWiring, runtime *registry.RuntimePin) (map[string]string, error) {
	requires := make(map[string]string)
	if runtime != nil {
		requires[runtime.Module] = runtime.Version
	}
	for _, component := range wirings {
		if component.Wiring == nil {
			continue
		}
		for _, path := range sortedKeys(component.Wiring.GoModRequires) {
			v := component.Wiring.GoModRequires[path]
			if err := module.Check(path, v); err != nil {
				return nil, fmt.Errorf("component %q has an invalid module requirement: %w", component.Name, err)
			}
			if module.CanonicalVersion(v) != v {
				return nil, fmt.Errorf("component %q requires a canonical version for %s: %q", component.Name, path, v)
			}
			if err := runtimeRequirement(component.Name, path, v, runtime); err != nil {
				return nil, err
			}
			if semver.Compare(v, requires[path]) > 0 {
				requires[path] = v
			}
		}
	}
	_, hasDB := computeConsumedConstructors(AssemblerInput{Wirings: wirings}, hasAnyRoutes(AssemblerInput{Wirings: wirings}))
	if hasDB && semver.Compare("v5.11.0", requires["github.com/jackc/pgx/v5"]) > 0 {
		requires["github.com/jackc/pgx/v5"] = "v5.11.0"
	}
	// These runtime dependencies can select an affected unicode/norm version.
	// Keep a direct minimum so module resolution cannot restore GO-2026-5970.
	for _, dependency := range []string{"github.com/jackc/pgx/v5", "google.golang.org/grpc", "golang.org/x/text"} {
		if requires[dependency] != "" && semver.Compare(requires["golang.org/x/text"], "v0.40.0") < 0 {
			requires["golang.org/x/text"] = "v0.40.0"
		}
	}

	// These minimums also remove known defects outside the current call graph.
	// Keep them with the runtime requirements so new generated paths do not
	// inherit affected transitive versions.
	for _, minimum := range []struct{ parent, path, version string }{
		{"google.golang.org/grpc", "golang.org/x/net", "v0.64.0"},
		{"google.golang.org/grpc", "golang.org/x/sys", "v0.48.0"},
		{"github.com/go-sql-driver/mysql", "filippo.io/edwards25519", "v1.1.1"},
		{"github.com/coreos/go-oidc/v3", "github.com/go-jose/go-jose/v4", "v4.1.6"},
	} {
		if requires[minimum.parent] != "" && semver.Compare(requires[minimum.path], minimum.version) < 0 {
			requires[minimum.path] = minimum.version
		}
	}
	return requires, nil
}

// mergeProjectModule preserves application dependencies, replacements, tools,
// and comments. It changes only unmet compiler requirements. It does not resolve
// dependencies or use the network.
func mergeProjectModule(projectDir string, required gen.File) (gen.File, error) {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return gen.File{}, err
	}
	defer root.Close()
	if err := checkFileTarget(root, "go.mod"); err != nil {
		return gen.File{}, err
	}
	data, err := readModule(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return gen.File{}, fmt.Errorf("reading project module: %w", err)
	}
	return mergeCapturedModule(data, !errors.Is(err, os.ErrNotExist), required)
}

// mergeCapturedModule uses the same immutable bytes as the input manifest.
func mergeCapturedModule(data []byte, exists bool, required gen.File) (gen.File, error) {
	want, err := modfile.Parse("generated go.mod", required.Content, nil)
	if err != nil {
		return gen.File{}, fmt.Errorf("invalid generated module: %w", err)
	}
	if !exists {
		return required, nil
	}
	current, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return gen.File{}, err
	}
	if current.Module == nil || current.Module.Mod.Path != want.Module.Mod.Path {
		return gen.File{}, fmt.Errorf("project module must match %q; check STEGO_MODULE", want.Module.Mod.Path)
	}
	changed := false
	if current.Go == nil || version.Compare("go"+current.Go.Version, "go"+want.Go.Version) < 0 {
		if err := current.AddGoStmt(want.Go.Version); err != nil {
			return gen.File{}, err
		}
		changed = true
	}
	existing := make(map[string]string)
	for _, req := range current.Require {
		if _, found := existing[req.Mod.Path]; found {
			return gen.File{}, fmt.Errorf("duplicate module requirement %q", req.Mod.Path)
		}
		existing[req.Mod.Path] = req.Mod.Version
	}
	for _, req := range want.Require {
		// The runtime library is required at exactly the archetype's pin,
		// never at a higher version (ST-GEN-INV13).
		exact := registry.IsStegoModule(req.Mod.Path)
		if (exact && existing[req.Mod.Path] == req.Mod.Version) || (!exact && semver.Compare(existing[req.Mod.Path], req.Mod.Version) >= 0) {
			continue
		}
		if err := current.AddRequire(req.Mod.Path, req.Mod.Version); err != nil {
			return gen.File{}, err
		}
		changed = true
	}
	if changed {
		data, err = current.Format()
		if err != nil {
			return gen.File{}, err
		}
	}
	return gen.File{Path: "go.mod", Content: data}, nil
}

func readModule(root *os.Root) ([]byte, error) {
	if err := checkFileTarget(root, "go.mod"); err != nil {
		return nil, err
	}
	f, err := root.Open("go.mod")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, parser.MaxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > parser.MaxDocumentBytes {
		return nil, fmt.Errorf("go.mod exceeds the %d-byte limit", parser.MaxDocumentBytes)
	}
	return data, nil
}

// ProjectModuleSettings gives the module of the project's go.mod, which stego init writes, and refuses a given
// name that differs from it before generation. Only a project with no go.mod takes the given name or the default.
func ProjectModuleSettings(projectDir, name, goVersion string) (string, string, error) {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	data, err := readModule(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	if err == nil {
		file, err := modfile.Parse("go.mod", data, nil)
		if err != nil {
			return "", "", err
		}
		if file.Module == nil {
			return "", "", fmt.Errorf("go.mod has no module directive")
		}
		if name != "" && name != file.Module.Mod.Path {
			return "", "", fmt.Errorf("the module %q (--module of stego init, or STEGO_MODULE) conflicts with the module %q of go.mod, which is the source of the module", name, file.Module.Mod.Path)
		}
		name = file.Module.Mod.Path
		if goVersion == "" && file.Go != nil {
			goVersion = file.Go.Version
		}
	}
	if name == "" {
		name = "github.com/example/service"
	}
	if goVersion == "" {
		goVersion = "1.26.12"
	}
	if err := validateBuildTarget(name, goVersion); err != nil {
		return "", "", err
	}

	return name, goVersion, nil
}

// localModuleReplacements gives each path that go.mod replaces a module with (a replace directive with no version),
// as go.mod gives it, once and in order, so that the offline Containerfile copies the folders of the project that
// the source snapshot of stego build holds (ST-DLV-INV07). Go reads the replace directives of the main module only.
// Delivering decides which of them it copies.
func localModuleReplacements(data []byte) ([]string, error) {
	if data == nil {
		return nil, nil
	}
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, replace := range file.Replace {
		if replace.New.Version == "" && !slices.Contains(paths, replace.New.Path) {
			paths = append(paths, replace.New.Path)
		}
	}
	slices.Sort(paths)
	return paths, nil
}
