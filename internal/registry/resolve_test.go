package registry_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/registry"
	"gopkg.in/yaml.v3"
)

// noMaintenance stops the automatic maintenance of git in the test repositories (as in cmd/stego): from git 2.4x a
// commit can start a maintenance in the background, which makes and removes .git/objects/maintenance.lock while a
// test reads or copies the repository, and which can outlive the test (ST-STD-LOCAL-R05-T11).
var noMaintenance = []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}

func TestResolveRegistryEnvOverride(t *testing.T) {
	tmp := t.TempDir()
	registryDir := filepath.Join(tmp, "my-registry")
	if err := os.MkdirAll(registryDir, 0755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("STEGO_REGISTRY", registryDir)

	var stderr bytes.Buffer
	result, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: tmp,
		Stderr:     &stderr,
	})
	if err != nil {
		t.Fatalf("ResolveRegistry() error: %v", err)
	}

	if result.Dir != registryDir {
		t.Errorf("Dir = %q, want %q", result.Dir, registryDir)
	}
	if !result.EnvOverride {
		t.Error("expected EnvOverride = true")
	}
	if result.Ref != "env-override" {
		t.Errorf("Ref = %q, want %q", result.Ref, "env-override")
	}

	// Verify warning was printed to stderr.
	warning := stderr.String()
	if !strings.Contains(warning, "WARNING") {
		t.Errorf("expected WARNING in stderr, got: %q", warning)
	}
	if !strings.Contains(warning, registryDir) {
		t.Errorf("expected registry dir in warning, got: %q", warning)
	}
	if !strings.Contains(warning, "config.yaml registry settings ignored") {
		t.Errorf("expected 'config.yaml registry settings ignored' in warning, got: %q", warning)
	}
}

func TestResolveRegistryLocalPath(t *testing.T) {
	tmp := t.TempDir()

	// Create a local registry directory.
	registryDir := filepath.Join(tmp, "local-registry")
	if err := os.MkdirAll(registryDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Write config.yaml pointing to the local directory.
	writeConfig(t, tmp, registry.RegistryConfig{
		Registry: []registry.RegistrySource{
			{URL: registryDir, Ref: "local"},
		},
	})

	// Ensure STEGO_REGISTRY is not set.
	t.Setenv("STEGO_REGISTRY", "")

	var stderr bytes.Buffer
	result, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: tmp,
		Stderr:     &stderr,
	})
	if err != nil {
		t.Fatalf("ResolveRegistry() error: %v", err)
	}

	if result.Dir != registryDir {
		t.Errorf("Dir = %q, want %q", result.Dir, registryDir)
	}
	if result.Ref != "local" {
		t.Errorf("Ref = %q, want %q", result.Ref, "local")
	}
	if result.EnvOverride {
		t.Error("expected EnvOverride = false")
	}
	if stderr.Len() != 0 {
		t.Errorf("expected no warnings for local path, got: %q", stderr.String())
	}
}

func TestResolveRegistryMissingConfig(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("STEGO_REGISTRY", "")

	_, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: tmp,
	})
	if err == nil {
		t.Fatal("expected error for missing config.yaml")
	}
	if !strings.Contains(err.Error(), "resolving registry") {
		t.Errorf("expected 'resolving registry' in error, got: %v", err)
	}
}

func TestResolveRegistryMultipleSources(t *testing.T) {
	tmp := t.TempDir()

	// Create two local directories.
	reg1 := filepath.Join(tmp, "reg1")
	reg2 := filepath.Join(tmp, "reg2")
	if err := os.MkdirAll(reg1, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(reg2, 0755); err != nil {
		t.Fatal(err)
	}

	writeConfig(t, tmp, registry.RegistryConfig{
		Registry: []registry.RegistrySource{
			{URL: reg1, Ref: "local"},
			{URL: reg2, Ref: "local"},
		},
	})

	t.Setenv("STEGO_REGISTRY", "")

	var stderr bytes.Buffer
	result, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: tmp,
		Stderr:     &stderr,
	})
	if err != nil {
		t.Fatalf("ResolveRegistry() error: %v", err)
	}

	if len(result.Dirs) != 2 || result.Dirs[0] != reg1 || result.Dirs[1] != reg2 || len(result.Ref) != 64 {
		t.Fatal("registry sources were not retained")
	}
	if stderr.Len() != 0 {
		t.Fatal("composition produced an obsolete warning")
	}

}

func TestResolveRegistryEnvOverrideSkipsConfig(t *testing.T) {
	tmp := t.TempDir()

	regDir := filepath.Join(tmp, "env-registry")
	if err := os.MkdirAll(regDir, 0755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("STEGO_REGISTRY", regDir)

	// No config.yaml exists — env override should succeed regardless.
	var stderr bytes.Buffer
	result, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: tmp,
		Stderr:     &stderr,
	})
	if err != nil {
		t.Fatalf("ResolveRegistry() error: %v", err)
	}
	if result.Dir != regDir {
		t.Errorf("Dir = %q, want %q", result.Dir, regDir)
	}
}

func TestResolveRegistryGitCloneAndCache(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available, skipping integration test")
	}

	tmp := t.TempDir()

	// Create a bare git repo with a registry tree.
	bareRepo := filepath.Join(tmp, "bare-registry.git")
	workTree := filepath.Join(tmp, "work")

	initBareRepo(t, bareRepo)
	cloneAndPopulate(t, bareRepo, workTree)

	// Get the commit SHA.
	commitSHA := getHeadSHA(t, workTree)

	// Set up project with config pointing to the bare repo via file:// URL.
	repoURL := "file://" + bareRepo
	projectDir := filepath.Join(tmp, "project")
	writeConfig(t, projectDir, registry.RegistryConfig{
		Registry: []registry.RegistrySource{
			{URL: repoURL, Ref: commitSHA},
		},
	})

	cacheDir := filepath.Join(tmp, "cache")

	t.Setenv("STEGO_REGISTRY", "")

	// First resolve: should clone.
	result, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: projectDir,
		CacheDir:   cacheDir,
	})
	if err != nil {
		t.Fatalf("ResolveRegistry() first call error: %v", err)
	}
	if result.Ref != commitSHA {
		t.Errorf("Ref = %q, want %q", result.Ref, commitSHA)
	}
	if result.EnvOverride {
		t.Error("expected EnvOverride = false")
	}

	// Verify the cached checkout has the expected content.
	archPath := filepath.Join(result.Dir, "archetypes", "test-arch", "archetype.yaml")
	if _, err := os.Stat(archPath); err != nil {
		t.Errorf("expected archetype.yaml at cached checkout: %v", err)
	}

	// Verify registry loads successfully from the cached checkout.
	reg, err := registry.Load(result.Dir)
	if err != nil {
		t.Fatalf("Load() from cached checkout error: %v", err)
	}
	if a := reg.Archetype("test-arch"); a == nil {
		t.Error("expected test-arch archetype in loaded registry")
	}

	// Second resolve: should reuse cache (no git operations).
	result2, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: projectDir,
		CacheDir:   cacheDir,
	})
	if err != nil {
		t.Fatalf("ResolveRegistry() second call error: %v", err)
	}
	if result2.Dir != result.Dir {
		t.Errorf("cached Dir changed: %q vs %q", result2.Dir, result.Dir)
	}
}

func TestResolveRegistryUserCache(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG cache selection is checked on Linux")
	}
	t.Setenv("STEGO_REGISTRY", "")
	cache := filepath.Join(t.TempDir(), "user-cache")
	t.Setenv("XDG_CACHE_HOME", cache)
	remote := filepath.Join(t.TempDir(), "registry.git")
	work := filepath.Join(t.TempDir(), "work")
	initBareRepo(t, remote)
	cloneAndPopulate(t, remote, work)
	revision := getHeadSHA(t, work)
	project := t.TempDir()
	writeConfig(t, project, registry.RegistryConfig{Registry: []registry.RegistrySource{{URL: "file://" + remote, Ref: revision}}})
	for _, explicit := range []bool{false, true} {
		opts := registry.ResolveOptions{ProjectDir: project}
		want := filepath.Join(cache, "stego", "registries")
		if explicit {
			opts.CacheDir = filepath.Join(t.TempDir(), "explicit-cache")
			want = opts.CacheDir
			// An explicit cache must not depend on the user cache setting.
			t.Setenv("XDG_CACHE_HOME", "relative-cache")
		}
		result, err := registry.ResolveRegistry(opts)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(filepath.Dir(result.Dir)) != want || getHeadSHA(t, result.Dir) != revision {
			t.Fatalf("wrong cache or revision: %+v", result)
		}
		if err := os.Rename(remote, remote+".offline"); err != nil {
			t.Fatal(err)
		}
		cached, err := registry.ResolveRegistry(opts)
		if err != nil || cached.Dir != result.Dir {
			t.Fatalf("cannot use the pinned cache without the source: %v", err)
		}
		if err := os.Rename(remote+".offline", remote); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project}); err == nil || !strings.Contains(err.Error(), "determining cache directory") {
		t.Fatalf("relative user cache must fail before checkout: %v", err)
	}
}

func TestResolveRegistryGitBadURL(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available, skipping integration test")
	}

	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "project")

	writeConfig(t, projectDir, registry.RegistryConfig{
		Registry: []registry.RegistrySource{
			{URL: "file:///nonexistent/no-such-repo.git", Ref: strings.Repeat("a", 40)},
		},
	})

	t.Setenv("STEGO_REGISTRY", "")

	_, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: projectDir,
		CacheDir:   filepath.Join(tmp, "cache"),
	})
	if err == nil {
		t.Fatal("expected error for bad git URL")
	}
	if !strings.Contains(err.Error(), "git clone") {
		t.Errorf("expected 'git clone' in error, got: %v", err)
	}
}

func TestResolveRegistryGitBadRef(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available, skipping integration test")
	}

	tmp := t.TempDir()

	// Create a bare repo with a valid commit.
	bareRepo := filepath.Join(tmp, "bare-registry.git")
	workTree := filepath.Join(tmp, "work")
	initBareRepo(t, bareRepo)
	cloneAndPopulate(t, bareRepo, workTree)

	// Use a ref that doesn't exist, via file:// URL.
	repoURL := "file://" + bareRepo
	projectDir := filepath.Join(tmp, "project")
	writeConfig(t, projectDir, registry.RegistryConfig{
		Registry: []registry.RegistrySource{
			{URL: repoURL, Ref: "0000000000000000000000000000000000000000"},
		},
	})

	t.Setenv("STEGO_REGISTRY", "")

	_, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: projectDir,
		CacheDir:   filepath.Join(tmp, "cache"),
	})
	if err == nil {
		t.Fatal("expected error for bad ref")
	}
	if !strings.Contains(err.Error(), "git checkout") {
		t.Errorf("expected 'git checkout' in error, got: %v", err)
	}
}

func TestResolveRegistryCacheIsolation(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available, skipping integration test")
	}

	tmp := t.TempDir()

	// Create a bare repo with two commits.
	bareRepo := filepath.Join(tmp, "bare-registry.git")
	workTree := filepath.Join(tmp, "work")
	initBareRepo(t, bareRepo)
	cloneAndPopulate(t, bareRepo, workTree)
	sha1 := getHeadSHA(t, workTree)

	// Add a second commit.
	compDir := filepath.Join(workTree, "components", "extra-comp")
	if err := os.MkdirAll(compDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(compDir, "component.yaml"), []byte("kind: component\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports: {}\nname: extra-comp\nversion: 1.0.0\nstage: ga\n"), 0644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, workTree, "add", ".")
	gitCmd(t, workTree, "commit", "-m", "add extra component")
	gitCmd(t, workTree, "push")
	sha2 := getHeadSHA(t, workTree)

	if sha1 == sha2 {
		t.Fatal("expected different SHAs for the two commits")
	}

	cacheDir := filepath.Join(tmp, "cache")
	repoURL := "file://" + bareRepo
	t.Setenv("STEGO_REGISTRY", "")

	// Resolve with SHA1.
	projDir1 := filepath.Join(tmp, "proj1")
	writeConfig(t, projDir1, registry.RegistryConfig{
		Registry: []registry.RegistrySource{{URL: repoURL, Ref: sha1}},
	})
	result1, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: projDir1,
		CacheDir:   cacheDir,
	})
	if err != nil {
		t.Fatalf("resolve sha1: %v", err)
	}

	// Resolve with SHA2.
	projDir2 := filepath.Join(tmp, "proj2")
	writeConfig(t, projDir2, registry.RegistryConfig{
		Registry: []registry.RegistrySource{{URL: repoURL, Ref: sha2}},
	})
	result2, err := registry.ResolveRegistry(registry.ResolveOptions{
		ProjectDir: projDir2,
		CacheDir:   cacheDir,
	})
	if err != nil {
		t.Fatalf("resolve sha2: %v", err)
	}

	// Different refs should produce different cache directories.
	if result1.Dir == result2.Dir {
		t.Errorf("expected different cache dirs for different refs, got same: %q", result1.Dir)
	}

	// SHA2 checkout should have the extra component.
	extraPath := filepath.Join(result2.Dir, "components", "extra-comp", "component.yaml")
	if _, err := os.Stat(extraPath); err != nil {
		t.Errorf("SHA2 checkout should have extra-comp: %v", err)
	}

	// SHA1 checkout should NOT have the extra component.
	extraPath1 := filepath.Join(result1.Dir, "components", "extra-comp", "component.yaml")
	if _, err := os.Stat(extraPath1); !os.IsNotExist(err) {
		t.Errorf("SHA1 checkout should not have extra-comp")
	}
}

// --- Test helpers ---

func writeConfig(t *testing.T, projectDir string, cfg registry.RegistryConfig) {
	t.Helper()
	stegoDir := filepath.Join(projectDir, ".stego")
	if err := os.MkdirAll(stegoDir, 0755); err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stegoDir, "config.yaml"), data, 0644); err != nil {
		t.Fatal(err)
	}
}

func initBareRepo(t *testing.T, path string) {
	t.Helper()
	gitCmd(t, "", "init", "--bare", path)
}

func cloneAndPopulate(t *testing.T, bareRepo, workTree string) {
	t.Helper()
	gitCmd(t, "", "clone", bareRepo, workTree)

	// Configure git user in the clone for commits.
	gitCmd(t, workTree, "config", "user.email", "test@test.com")
	gitCmd(t, workTree, "config", "user.name", "Test")

	// Create a minimal registry tree.
	archDir := filepath.Join(workTree, "archetypes", "test-arch")
	if err := os.MkdirAll(archDir, 0755); err != nil {
		t.Fatal(err)
	}
	archYAML := "kind: archetype\nruntime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}\ngo_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}\nname: test-arch\nversion: 1.0.0\nlanguage: go\n"
	if err := os.WriteFile(filepath.Join(archDir, "archetype.yaml"), []byte(archYAML), 0644); err != nil {
		t.Fatal(err)
	}

	gitCmd(t, workTree, "add", ".")
	gitCmd(t, workTree, "commit", "-m", "initial registry")
	gitCmd(t, workTree, "push")
}

func getHeadSHA(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("git", slices.Concat(noMaintenance, []string{"rev-parse", "HEAD"})...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func gitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", slices.Concat(noMaintenance, args)...)
	if dir != "" {
		cmd.Dir = dir
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func TestRegistrySourcePathIsRelativeAndCannotEscape(t *testing.T) {
	project := t.TempDir()
	base := filepath.Join(project, "common")
	nested := filepath.Join(base, "registry")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEGO_REGISTRY", "")
	for _, path := range []string{"registry", "../outside", "/outside", "registry/../registry", "missing", "linked"} {
		if path == "linked" {
			if err := os.Symlink(t.TempDir(), filepath.Join(base, "linked")); err != nil {
				t.Fatal(err)
			}
		}
		writeConfig(t, project, registry.RegistryConfig{Registry: []registry.RegistrySource{{URL: "common", Ref: "local", Path: path}}})
		result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project})
		if path == "registry" {
			if err != nil || result.Dir != nested || len(result.Dirs) != 1 {
				t.Fatal("project-relative source path failed", err)
			}
		} else if err == nil {
			t.Fatalf("unsafe or missing path %q accepted", path)
		}
	}
}

func TestVendoredRegistryUsesPinnedCheckoutWithoutNetwork(t *testing.T) {
	project := t.TempDir()
	remote := filepath.Join(t.TempDir(), "remote.git")
	vendor := filepath.Join(project, "vendor", "common")
	initBareRepo(t, remote)
	if err := os.MkdirAll(filepath.Dir(vendor), 0700); err != nil {
		t.Fatal(err)
	}
	cloneAndPopulate(t, remote, vendor)
	revision := getHeadSHA(t, vendor)
	t.Setenv("STEGO_REGISTRY", "")
	writeConfig(t, project, registry.RegistryConfig{Registry: []registry.RegistrySource{{URL: "https://unreachable.invalid/common.git", Ref: revision, Vendor: "vendor/common"}}})
	result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project, CacheDir: filepath.Join(t.TempDir(), "unused")})
	if err != nil || result.Dir != vendor {
		t.Fatal("pinned offline registry failed", err)
	}
	if _, err := registry.LoadDirectories(result.Dirs...); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendor, "injected.yaml"), []byte("untracked"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project}); err == nil {
		t.Fatal("changed offline checkout accepted")
	}
}

func TestResolveRegistryRejectsUnsupportedComponentPins(t *testing.T) {
	project := t.TempDir()
	t.Setenv("STEGO_REGISTRY", "")
	for _, ref := range []string{"", "main", strings.Repeat("a", 40)} {
		writeConfig(t, project, registry.RegistryConfig{
			Registry: []registry.RegistrySource{{URL: "https://unreachable.invalid/common.git", Ref: strings.Repeat("b", 40)}},
			Pins:     map[string]string{"postgres-adapter": ref},
		})
		_, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project, CacheDir: t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "per-component pins are not supported") {
			t.Fatal("unsupported pin was not rejected before source access", err)
		}
	}
}

func TestResolveRegistryCapturedConfiguration(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	project := t.TempDir()
	directory := filepath.Join(project, "registry")
	if err := os.Mkdir(directory, 0755); err != nil {
		t.Fatal(err)
	}
	captured := []byte("registry:\n  - url: ./registry\n    ref: local\n")
	writeConfig(t, project, registry.RegistryConfig{Registry: []registry.RegistrySource{{URL: "./absent", Ref: "local"}}})
	resolved, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project, ConfigData: captured})
	if err != nil || len(resolved.Dirs) != 1 || resolved.Dirs[0] != directory {
		t.Fatalf("captured config was not used: %+v, %v", resolved, err)
	}
	if _, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project}); err == nil {
		t.Fatal("disk configuration should fail")
	}
	for _, invalid := range [][]byte{{}, []byte("registry: []\n"), []byte("unknown: true\n")} {
		if _, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project, ConfigData: invalid}); err == nil {
			t.Fatal("invalid captured configuration accepted")
		}
	}
}

func TestResolveRegistryOverrideOfConfiguredFolder(t *testing.T) {
	t.Run("ST-SUP-UC02-R05-T05 An override that names the one configured registry folder gives no warning, and any other override is warned of", func(t *testing.T) {
		project := t.TempDir()
		configured := filepath.Join(project, "registry")
		other := filepath.Join(project, "other-registry")
		for _, dir := range []string{configured, other, filepath.Join(project, ".stego")} {
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
		}
		link := filepath.Join(project, "registry-link")
		if err := os.Symlink(configured, link); err != nil {
			t.Fatal(err)
		}
		resolve := func(config, override string) string {
			t.Helper()
			if err := os.WriteFile(filepath.Join(project, ".stego", "config.yaml"), []byte(config), 0644); err != nil {
				t.Fatal(err)
			}
			t.Setenv("STEGO_REGISTRY", override)
			var stderr bytes.Buffer
			result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: project, Stderr: &stderr})
			if err != nil {
				t.Fatalf("ResolveRegistry() error: %v", err)
			}
			if result.Dir != override || !result.EnvOverride {
				t.Fatalf("the override %s resolved to %s (override %v)", override, result.Dir, result.EnvOverride)
			}
			return stderr.String()
		}
		one := "registry:\n  - url: " + configured + "\n    ref: local\n"
		relative := "registry:\n  - url: registry\n    ref: local\n"
		for name, c := range map[string]struct{ config, override string }{
			"the configured folder":              {one, configured},
			"the configured folder, relative":    {relative, configured},
			"a link to the configured folder":    {one, link},
			"the configured folder with a slash": {one, configured + "/"},
		} {
			if warning := resolve(c.config, c.override); warning != "" {
				t.Errorf("%s: an override that replaces nothing was warned of: %q", name, warning)
			}
		}
		for name, c := range map[string]struct{ config, override string }{
			"another folder":     {one, other},
			"a second source":    {one + "  - url: " + other + "\n    ref: local\n", configured},
			"a subfolder":        {"registry:\n  - url: " + project + "\n    ref: local\n    path: registry\n", configured},
			"a config with none": {"registry: []\n", configured},
		} {
			if warning := resolve(c.config, c.override); !strings.Contains(warning, "configured registry sources are not used") {
				t.Errorf("%s: the override was not warned of: %q", name, warning)
			}
		}
	})
}
