package compiler

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
	"gopkg.in/yaml.v3"
)

func initTestFile(t *testing.T, project, name, content string) {
	t.Helper()
	path := filepath.Join(project, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func initTestRegistry(t *testing.T, project, directory, archetype string) {
	t.Helper()
	initTestFile(t, project, directory+"/archetypes/"+archetype+"/archetype.yaml", "kind: archetype\nruntime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}\ngo_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}\nname: "+archetype+"\nlanguage: go\nversion: 1.0.0\ncomponents: []\n")
}

// initDefaultRegistry puts a registry with the archetype in the default local registry folder of a new home
// folder of the test.
func initDefaultRegistry(t *testing.T, archetype string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	initTestRegistry(t, home, ".config/stego/registry", archetype)
}

func assertInitService(t *testing.T, project, archetype string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(project, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var declaration types.ServiceDeclaration
	if err := parser.DecodeStrict(data, "service.yaml", &declaration); err != nil {
		t.Fatal(err)
	}
	if declaration.Name != filepath.Base(project) || declaration.Kind != "service" || declaration.Archetype != archetype || declaration.Language != "go" {
		t.Fatalf("unexpected declaration: %+v", declaration)
	}
	if info, err := os.Stat(filepath.Join(project, "fills")); err != nil || !info.IsDir() {
		t.Fatalf("fills is not a directory: %v", err)
	}
}

func TestInitializeComposedRegistry(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	for _, archetype := range []string{"common", "application"} {
		t.Run(archetype, func(t *testing.T) {
			project := serviceFolder(t)
			initTestRegistry(t, project, "common-registry", "common")
			initTestRegistry(t, project, "application-registry", "application")
			config := "# Keep the operator's configuration.\nregistry:\n  - url: ./common-registry\n    ref: local\n  - url: ./application-registry\n    ref: application\n"
			initTestFile(t, project, ".stego/config.yaml", config)
			initTestFile(t, project, "fills/custom.go", "human source")
			result, err := Initialize(InitOptions{ProjectDir: project, Archetype: archetype})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Created) != 3 || result.Created[0] != ".stego/.gitignore" || result.Created[1] != "go.mod" || result.Created[2] != "service.yaml" {
				t.Fatalf("unexpected created files: %v", result.Created)
			}
			assertInitService(t, project, archetype)
			for name, want := range map[string]string{".stego/config.yaml": config, "fills/custom.go": "human source"} {
				data, err := os.ReadFile(filepath.Join(project, name))
				if err != nil || string(data) != want {
					t.Fatalf("%s changed: %q, %v", name, data, err)
				}
			}
		})
	}
}

func TestInitializeDefaultRegistry(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	project := serviceFolder(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	initTestRegistry(t, home, ".config/stego/registry", "example")
	result, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Created) != 5 {
		t.Fatalf("unexpected created files: %v", result.Created)
	}
	assertInitService(t, project, "example")
	data, err := os.ReadFile(filepath.Join(project, ".stego/config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var config registry.RegistryConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Registry) != 1 || config.Registry[0].URL != filepath.Join(home, ".config", "stego", "registry") || config.Registry[0].Ref != "local" {
		t.Fatalf("unexpected registry config: %+v", config)
	}
}

func TestInitializeRejectsInvalidConfiguration(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	for _, config := range []string{"", "registry: [", "registry: []\n", "registry:\n  - url: ./registry\n    ref: local\nunknown: true\n", strings.Repeat(" ", parser.MaxDocumentBytes+1)} {
		t.Run("invalid", func(t *testing.T) {
			project := serviceFolder(t)
			initTestRegistry(t, project, "registry", "example")
			initTestFile(t, project, ".stego/config.yaml", config)
			if _, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"}); err == nil {
				t.Fatal("invalid config accepted")
			}
			for _, name := range []string{"service.yaml", "fills", ".stego/apply.lock"} {
				if _, err := os.Lstat(filepath.Join(project, name)); !os.IsNotExist(err) {
					t.Fatalf("initialization wrote %s: %v", name, err)
				}
			}
			data, err := os.ReadFile(filepath.Join(project, ".stego/config.yaml"))
			if err != nil || string(data) != config {
				t.Fatalf("configuration changed: %v", err)
			}
		})
	}
}

func TestInitializeRejectsRegistryReplacement(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	project := serviceFolder(t)
	for _, directory := range []string{"common", "application"} {
		initTestRegistry(t, project, directory, "example")
	}
	initTestFile(t, project, ".stego/config.yaml", "registry:\n  - url: ./common\n    ref: local\n  - url: ./application\n    ref: local\n")
	if _, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"}); err == nil || !strings.Contains(err.Error(), "more than one source") {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(project, "service.yaml")); !os.IsNotExist(err) {
		t.Fatalf("service was written: %v", err)
	}
}

func TestInitializeRejectsExistingPaths(t *testing.T) {
	t.Run("ST-DECL-UC01-R02-T01 A scaffold refuses to overwrite an existing path", func(t *testing.T) {
		t.Setenv("STEGO_REGISTRY", "")
		for _, name := range []string{"service.yaml", ".stego/config.yaml", ".stego", "fills"} {
			for _, kind := range []string{"file", "directory", "link", "dangling-link"} {
				if (name == ".stego/config.yaml" && kind == "file") || ((name == ".stego" || name == "fills") && kind == "directory") {
					continue
				}
				t.Run(name+"/"+kind, func(t *testing.T) {
					project, outside := serviceFolder(t), t.TempDir()
					initTestRegistry(t, project, "registry", "example")
					initTestFile(t, outside, "protected", "human source")
					path := filepath.Join(project, name)
					if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
						t.Fatal(err)
					}
					switch kind {
					case "file":
						initTestFile(t, project, name, "human source")
					case "directory":
						if err := os.Mkdir(path, 0755); err != nil {
							t.Fatal(err)
						}
					default:
						target := outside
						if kind == "dangling-link" {
							target = filepath.Join(outside, "missing")
						}
						if err := os.Symlink(target, path); err != nil {
							t.Fatal(err)
						}
					}
					if _, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"}); err == nil {
						t.Fatal("existing path accepted")
					}
					entries, err := os.ReadDir(outside)
					if err != nil || len(entries) != 1 {
						t.Fatalf("outside files changed: %v, %v", entries, err)
					}
					data, err := os.ReadFile(filepath.Join(outside, "protected"))
					if err != nil || string(data) != "human source" {
						t.Fatalf("outside content changed: %q, %v", data, err)
					}
					if kind == "file" {
						data, err := os.ReadFile(path)
						if err != nil || string(data) != "human source" {
							t.Fatalf("existing file changed: %q, %v", data, err)
						}
					}
				})
			}
		}
	})
}

func TestInitializeConcurrent(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	project := serviceFolder(t)
	initDefaultRegistry(t, "example")
	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example", Stderr: io.Discard})
			results <- err
		}()
	}
	close(start)
	workers.Wait()
	close(results)
	passed := 0
	for err := range results {
		if err == nil {
			passed++
		}
	}
	if passed != 1 {
		t.Fatalf("expected one successful initializer, got %d", passed)
	}
	assertInitService(t, project, "example")
	for _, directory := range []string{".", ".stego"} {
		entries, err := os.ReadDir(filepath.Join(project, directory))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".stego-write-") {
				t.Fatalf("staging file remains: %s", entry.Name())
			}
		}
	}
}

func TestInitializeUsesProjectLock(t *testing.T) {
	t.Setenv("STEGO_REGISTRY", "")
	project := serviceFolder(t)
	initDefaultRegistry(t, "example")
	root, err := os.OpenRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := lockProject(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"}); err == nil || !strings.Contains(err.Error(), "cannot lock project") {
		t.Fatalf("project lock ignored: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(project, "service.yaml")); !os.IsNotExist(err) {
		t.Fatalf("service was written: %v", err)
	}
}

func TestRootCreateDoesNotReplaceFiles(t *testing.T) {
	project := serviceFolder(t)
	root, err := os.OpenRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	original := bytes.Repeat([]byte("complete content\n"), 100)
	if err := createRootFile(root, "nested/config.yaml", original); err != nil {
		t.Fatal(err)
	}
	if err := createRootFile(root, "nested/config.yaml", []byte("replacement")); err == nil {
		t.Fatal("existing file replaced")
	}
	data, err := root.ReadFile("nested/config.yaml")
	if err != nil || !bytes.Equal(data, original) {
		t.Fatalf("original content changed: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(project, "nested"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("staging file remains: %v, %v", entries, err)
	}
}

// serviceFolder makes an empty project folder whose name is a service name: the folder of t.TempDir is a number,
// which a service name may not be (ST-DECL-INV86, ST-DECL-Q43).
func serviceFolder(t *testing.T) string {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "service")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	return folder
}

func TestInitializeRemovesPartlyWrittenFile(t *testing.T) {
	t.Run("ST-DECL-UC01-R02-T03 A write that fails after its file is there removes the file, and keeps a file the project held before", func(t *testing.T) {
		t.Setenv("STEGO_REGISTRY", "")
		// tree lists each path under the project, with the text of each file; the apply lock stays after each
		// refused scaffold that took it, so it and its folder are left out.
		tree := func(project string) map[string]string {
			t.Helper()
			found := map[string]string{}
			err := filepath.WalkDir(project, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				name, _ := filepath.Rel(project, path)
				name = filepath.ToSlash(name)
				if name == "." || name == ".stego" || name == ".stego/apply.lock" {
					return nil
				}
				if entry.IsDir() {
					found[name] = "folder"
					return nil
				}
				data, err := os.ReadFile(path)
				found[name] = string(data)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			return found
		}
		for _, failing := range []string{".stego/config.yaml", localStateIgnorePath, "go.mod", "service.yaml"} {
			for _, held := range []bool{false, true} {
				t.Run(failing+fmt.Sprintf("/ignore-file-held-%t", held), func(t *testing.T) {
					project := serviceFolder(t)
					initDefaultRegistry(t, "example")
					if held {
						initTestFile(t, project, localStateIgnorePath, "author's own ignore lines\n")
					}
					before := tree(project)
					publishedFault = func(name string) error {
						if name == failing {
							return errors.New("the temporary file cannot be removed")
						}
						return nil
					}
					t.Cleanup(func() { publishedFault = nil })
					_, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"})
					if held && failing == localStateIgnorePath {
						// The project holds the ignore file, so it is not written and its write does not fail.
						if err != nil {
							t.Fatalf("stego init: %v", err)
						}
						if data, err := os.ReadFile(filepath.Join(project, localStateIgnorePath)); err != nil || string(data) != "author's own ignore lines\n" {
							t.Fatalf("the author's ignore file changed: %q, %v", data, err)
						}
						return
					}
					if err == nil || !strings.Contains(err.Error(), "the temporary file cannot be removed") {
						t.Fatalf("want the failed write of %s, got %v", failing, err)
					}
					if after := tree(project); !reflect.DeepEqual(before, after) {
						t.Fatalf("the failed scaffold left files: before %v, after %v", before, after)
					}
				})
			}
		}
	})
}

func TestInitializeKeepsFileOfAnotherProcess(t *testing.T) {
	t.Run("ST-DECL-UC01-R02-T04 A scaffold whose file another process makes first fails, and keeps that file", func(t *testing.T) {
		t.Setenv("STEGO_REGISTRY", "")
		for _, racing := range []string{localStateIgnorePath, "service.yaml"} {
			t.Run(racing, func(t *testing.T) {
				project := serviceFolder(t)
				initDefaultRegistry(t, "example")
				const other = "written by another process\n"
				publishingFault = func(name string) {
					if name == racing {
						initTestFile(t, project, racing, other)
					}
				}
				t.Cleanup(func() { publishingFault = nil })
				_, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"})
				if racing == localStateIgnorePath {
					// An ignore file that is there is kept as written, so the scaffold goes on.
					if err != nil {
						t.Fatalf("stego init: %v", err)
					}
				} else if err == nil || !errors.Is(err, os.ErrExist) {
					t.Fatalf("want the refused write of %s, got %v", racing, err)
				}
				if data, err := os.ReadFile(filepath.Join(project, racing)); err != nil || string(data) != other {
					t.Fatalf("the file of the other process at %s is gone or changed: %q, %v", racing, data, err)
				}
			})
		}
	})
}

func TestInitializeKeepsFileRenamedOverItsOwn(t *testing.T) {
	t.Run("ST-DECL-UC01-R02-T05 A failed scaffold keeps a file that another process renamed over a file of the scaffold", func(t *testing.T) {
		t.Setenv("STEGO_REGISTRY", "")
		project := serviceFolder(t)
		initDefaultRegistry(t, "example")
		const other = "renamed here by another process\n"
		publishedFault = func(name string) error {
			if name != "service.yaml" {
				return nil
			}
			// The other process writes its own file and renames it over the ignore file that the scaffold wrote.
			initTestFile(t, project, "other.tmp", other)
			if err := os.Rename(filepath.Join(project, "other.tmp"), filepath.Join(project, localStateIgnorePath)); err != nil {
				t.Fatal(err)
			}
			return errors.New("the temporary file cannot be removed")
		}
		t.Cleanup(func() { publishedFault = nil })
		_, err := Initialize(InitOptions{ProjectDir: project, Archetype: "example"})
		if err == nil || !strings.Contains(err.Error(), "the temporary file cannot be removed") {
			t.Fatalf("want the failed write of service.yaml, got %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(project, localStateIgnorePath)); err != nil || string(data) != other {
			t.Fatalf("the file that the other process renamed over the ignore file is gone or changed: %q, %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(project, "service.yaml")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the failed scaffold left its own service.yaml: %v", err)
		}
	})
}
