package appbuild

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/buildidentity"
	"github.com/910-software-solutions/stego/internal/compiler"
	"gopkg.in/yaml.v3"
)

func put(t *testing.T, root, name, value string) {
	t.Helper()
	full := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestInventoryTracksFilesAndRejectsLinks(t *testing.T) {
	t.Run("ST-VO48-C01-T The SDK inventory digest follows the contents and refuses links", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "b", "second")
		put(t, root, "a", "first")
		first, files, err := inventory(root, 2, 11)
		if err != nil || first.Files != 2 || first.Bytes != 11 || files[0].Path != "a" {
			t.Fatal(first, files, err)
		}
		if err := os.Chmod(filepath.Join(root, "a"), 0700); err != nil {
			t.Fatal(err)
		}
		second, _, err := inventory(root, 2, 11)
		if err != nil || first.SHA256 == second.SHA256 {
			t.Fatal("executable change was not recorded", err)
		}
		if _, _, err = inventory(root, 1, 11); err == nil {
			t.Fatal("file limit was ignored")
		}
		if _, _, err = inventory(root, 2, 10); err == nil {
			t.Fatal("byte limit was ignored")
		}
		if err := os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		if _, _, err = inventory(root, 3, 100); err == nil {
			t.Fatal("link was accepted")
		}
		// A folder whose contents differ from a pin is refused, naming both digests.
		if err := os.Remove(filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		if _, err := checkSDK(root, Inventory{first.SHA256, 2, 11}); err == nil || !strings.Contains(err.Error(), first.SHA256) || !strings.Contains(err.Error(), second.SHA256) {
			t.Fatalf("an SDK whose contents differ from the pin was not refused with both digests: %v", err)
		}
		if found, err := checkSDK(root, second); err != nil || found != second {
			t.Fatalf("an SDK whose contents equal the pin was refused: %v", err)
		}
		// The official release, which scripts/prepare-compiler-toolchain.py extracts from the archive that the release
		// checksum names, has the inventory that an archetype's pin must name.
		if pinned := os.Getenv("STEGO_TEST_PINNED_GO"); pinned != "" {
			official, _, err := inventory(filepath.Dir(filepath.Dir(pinned)), sdkIdentity.Files, sdkIdentity.Bytes)
			if err != nil || official != sdkIdentity {
				t.Fatalf("the official release has the inventory %v (%v), not %v", official, err, sdkIdentity)
			}
		} else if os.Getenv("STEGO_REQUIRE_PINNED_GO") == "1" {
			t.Fatal("STEGO_TEST_PINNED_GO is not set (STEGO_REQUIRE_PINNED_GO=1): the official release must be checked")
		}
	})
}

func TestInventoryRetainsOfficialSDKASCIIEncoding(t *testing.T) {
	data, err := inventoryJSON([][]any{{"Þfoo.go", "<&>", false}, {"😀.go", "hash", true}})
	want := `[["\u00defoo.go","<&>",false],["\ud83d\ude00.go","hash",true]]`
	if err != nil || string(data) != want {
		t.Fatalf("inventory encoding differs: %s; %v", data, err)
	}
	root := t.TempDir()
	put(t, root, "Þfoo.go", "hello")
	result, _, err := inventory(root, 1, 5)
	if err != nil || result.SHA256 != "c54115d622b96c6dd2b897ffc44eb9a74c77c79ee11cc293381efd9f329d873f" {
		t.Fatal("inventory differs from the existing compiler format", result, err)
	}
}

func TestArchiveRejectsUnsafeEntries(t *testing.T) {
	for _, header := range []*tar.Header{
		{Name: "../escape", Typeflag: tar.TypeReg},
		{Name: "/absolute", Typeflag: tar.TypeReg},
		{Name: "a/../escape", Typeflag: tar.TypeReg},
		{Name: "a\\b", Typeflag: tar.TypeReg},
		{Name: ".git/config", Typeflag: tar.TypeReg},
		{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/outside"},
		{Name: "hard", Typeflag: tar.TypeLink, Linkname: "other"},
		{Name: "fifo", Typeflag: tar.TypeFifo},
	} {
		t.Run(header.Name, func(t *testing.T) {
			var data bytes.Buffer
			writer := tar.NewWriter(&data)
			if err := writer.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if err := unpack(&data, t.TempDir()); err == nil {
				t.Fatal("unsafe entry was accepted")
			}
		})
	}
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	for i := 0; i < 2; i++ {
		if err := writer.WriteHeader(&tar.Header{Name: "duplicate", Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unpack(&data, t.TempDir()); err == nil {
		t.Fatal("duplicate was accepted")
	}
}

func TestArchiveCopiesOnlyDeclaredBytes(t *testing.T) {
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	if err := writer.WriteHeader(&tar.Header{Name: "nested/file", Typeflag: tar.TypeReg, Size: 5, Mode: 0755}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := unpack(&data, root); err != nil {
		t.Fatal(err)
	}
	_, files, err := inventory(root, 1, 5)
	if err != nil || len(files) != 1 || !files[0].Executable || files[0].SHA256 != digest([]byte("hello")) {
		t.Fatal(files, err)
	}
}

func TestLocalReplacementCannotEscapeSource(t *testing.T) {
	root := t.TempDir()
	for _, replacement := range []string{"../../outside", "/etc", "../bad:volume", "../bad\\path"} {
		put(t, root, "app/go.mod", "module example.test/app\ngo 1.26.12\nreplace example.test/common => "+replacement+"\n")
		if err := checkModules(root, filepath.Join(root, "app"), map[string]bool{}); err == nil {
			t.Fatal("accepted replacement", replacement)
		}
	}
	put(t, root, "app/go.mod", "module example.test/app\ngo 1.26.12\nreplace example.test/common => ../common\n")
	put(t, root, "common/go.mod", "module example.test/common\ngo 1.25.0\n")
	if err := checkModules(root, filepath.Join(root, "app"), map[string]bool{}); err != nil {
		t.Fatal(err)
	}
}

func TestModuleInventoryRecordsReplacementsWithoutHostPaths(t *testing.T) {
	t.Run("ST-BLD-UC03-R04-T02 The module inventory names each module once with no host path", func(t *testing.T) {
		root := t.TempDir()
		sum := "h1:" + strings.Repeat("A", 43) + "="
		values := []goModule{
			{Path: "example.test/app", Main: true, Dir: filepath.Join(root, "app")},
			{Path: "example.test/common", Version: "v1.0.0", Replace: &goModule{Path: "../common", Dir: filepath.Join(root, "common")}},
			{Path: "example.test/remote", Version: "v1.0.0", Sum: sum, GoModSum: sum},
		}
		var data bytes.Buffer
		for _, value := range values {
			if err := json.NewEncoder(&data).Encode(value); err != nil {
				t.Fatal(err)
			}
		}
		modules, err := moduleInventory(data.Bytes(), root)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(modules)
		if bytes.Contains(encoded, []byte(root)) || modules[1].Replacement.LocalPath != "common" {
			t.Fatal("host path leaked", modules)
		}
		if _, err := moduleInventory(append(data.Bytes(), data.Bytes()...), root); err == nil {
			t.Fatal("repeated modules accepted")
		}
		values[2].Sum = "h1:wrong"
		raw, _ := json.Marshal(values[2])
		if _, err := moduleInventory(raw, root); err == nil {
			t.Fatal("bad checksum accepted")
		}
	})
}

func TestEnvironmentExcludesAmbientBuildAndCredentialSettings(t *testing.T) {
	t.Run("The build environment drops ambient settings and sets GOPROXY off", func(t *testing.T) {
		for _, key := range []string{"GOFLAGS", "GOWORK", "GOENV", "GOCACHEPROG", "LD_PRELOAD", "GH_TOKEN", "HTTPS_PROXY"} {
			t.Setenv(key, "unexpected-private-value")
		}
		env := environment("/work", "/sdk", true)
		for _, value := range env {
			if strings.Contains(value, "unexpected-private-value") {
				t.Fatal("ambient setting was inherited")
			}
		}
		if !strings.Contains(strings.Join(env, "\n"), "GOPROXY=off\n") {
			t.Fatal("build can fetch dependencies")
		}
	})
}

func fixtureRecord() Record {
	compiler := buildidentity.Record{GoVersion: GoVersion, GOOS: "linux", GOARCH: "amd64", ModuleVersion: "(devel)", VCS: "git", Revision: strings.Repeat("a", 40), SourceState: "clean"}
	inputs := []File{{".stego/state.yaml", strings.Repeat("b", 64), false}, {"out/main.go", strings.Repeat("c", 64), false}}
	data, _ := json.Marshal([][]any{{inputs[0].Path, inputs[0].SHA256, false}, {inputs[1].Path, inputs[1].SHA256, false}})
	return Record{Format: 1, SourceRevision: strings.Repeat("a", 40), Source: Inventory{digest(data), 2, 100}, Inputs: inputs, Module: ".", Target: "out", GenerationStateSHA256: strings.Repeat("b", 64), GenerationCompiler: compiler, BuildCompiler: compiler, BuildCompilerArtifact: Artifact{strings.Repeat("d", 64), 100}, Toolchain: sdkIdentity, GoVersion: GoVersion, GitSHA256: strings.Repeat("e", 64), Environment: buildEnvironmentRecord(), DependencyProxy: "https://proxy.golang.org", GoTelemetry: "off", BuildFlags: []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-pgo=off", "-p=2", "-o", "<artifact>", "./out"}, Modules: []Module{{Path: "example.test/app", LocalPath: "."}}, Artifact: Artifact{strings.Repeat("f", 64), 100}, SBOMs: recordSBOMs(), IndependentBuilds: 2}
}

func fixtureOfflineRecord() Record {
	record := fixtureRecord()
	record.DependencyProxy = "off"
	cache := Inventory{strings.Repeat("9", 64), 12, 3456}
	record.ModuleCache = &cache
	return record
}

func TestRecordRejectsChangedBuildPolicyAndInputs(t *testing.T) {
	valid := fixtureRecord()
	if err := validateRecord(&valid); err != nil {
		t.Fatal(err)
	}
	offline := fixtureOfflineRecord()
	if err := validateRecord(&offline); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Record){
		"one build":       func(r *Record) { r.IndependentBuilds = 1 },
		"toolchain":       func(r *Record) { r.Toolchain.SHA256 = strings.Repeat("0", 64) },
		"ambient flags":   func(r *Record) { r.Environment["GOFLAGS"] = "-race" },
		"target escape":   func(r *Record) { r.Target = "../outside" },
		"file change":     func(r *Record) { r.Inputs[0].SHA256 = strings.Repeat("0", 64) },
		"file order":      func(r *Record) { r.Inputs[0], r.Inputs[1] = r.Inputs[1], r.Inputs[0] },
		"missing modules": func(r *Record) { r.Modules = nil },
		"bad replacement": func(r *Record) { r.Modules[0].LocalPath = "../outside" },
		"build flags":     func(r *Record) { r.BuildFlags = append(r.BuildFlags, "-race") },
	} {
		t.Run(name, func(t *testing.T) {
			record := fixtureRecord()
			change(&record)
			if err := validateRecord(&record); err == nil {
				t.Fatal("changed record accepted")
			}
		})
	}
	offlineCases := map[string]func(*Record){
		"proxy changed":           func(r *Record) { r.DependencyProxy = "https://example.test" },
		"cache with online proxy": func(r *Record) { r.DependencyProxy = "https://proxy.golang.org" },
		"missing cache inventory": func(r *Record) { r.ModuleCache = nil },
		"cache file count":        func(r *Record) { r.ModuleCache.Files = 0 },
	}
	for name, change := range offlineCases {
		t.Run(name, func(t *testing.T) {
			record := fixtureOfflineRecord()
			change(&record)
			if err := validateRecord(&record); err == nil {
				t.Fatal("changed record accepted")
			}
		})
	}
	onlineCases := map[string]func(*Record){
		"online record with cache": func(r *Record) { r.ModuleCache = &Inventory{strings.Repeat("9", 64), 12, 3456} },
	}
	for name, change := range onlineCases {
		t.Run(name, func(t *testing.T) {
			record := fixtureRecord()
			change(&record)
			if err := validateRecord(&record); err == nil {
				t.Fatal("changed record accepted")
			}
		})
	}
	refused := func(t *testing.T, record Record, change func(*Record)) {
		t.Helper()
		change(&record)
		if err := validateRecord(&record); err == nil {
			t.Fatal("changed record accepted")
		}
	}
	t.Run("ST-BLD-UC03-R03-T01 A record of one build is refused", func(t *testing.T) {
		refused(t, fixtureRecord(), func(r *Record) { r.IndependentBuilds = 1 })
	})
	// ST-BLD-UC03-R02-T01 runs this check through stego build verify in cmd/stego.
	t.Run("A record whose SDK digest differs is refused", func(t *testing.T) {
		refused(t, fixtureRecord(), func(r *Record) { r.Toolchain.SHA256 = strings.Repeat("0", 64) })
	})
	t.Run("ST-BLD-UC03-R04-T01 A record whose inputs, modules or build settings changed is refused", func(t *testing.T) {
		for name, change := range map[string]func(*Record){
			"ambient flags":   func(r *Record) { r.Environment["GOFLAGS"] = "-race" },
			"target escape":   func(r *Record) { r.Target = "../outside" },
			"file change":     func(r *Record) { r.Inputs[0].SHA256 = strings.Repeat("0", 64) },
			"file order":      func(r *Record) { r.Inputs[0], r.Inputs[1] = r.Inputs[1], r.Inputs[0] },
			"missing modules": func(r *Record) { r.Modules = nil },
			"bad replacement": func(r *Record) { r.Modules[0].LocalPath = "../outside" },
			"build flags":     func(r *Record) { r.BuildFlags = append(r.BuildFlags, "-race") },
		} {
			t.Run(name, func(t *testing.T) { refused(t, fixtureRecord(), change) })
		}
	})
	t.Run("An offline record names a cache and no proxy, and an online record names no cache", func(t *testing.T) {
		for name, change := range offlineCases {
			t.Run(name, func(t *testing.T) { refused(t, fixtureOfflineRecord(), change) })
		}
		for name, change := range onlineCases {
			t.Run(name, func(t *testing.T) { refused(t, fixtureRecord(), change) })
		}
	})
}

func TestRecordVerificationRequiresTrustedCanonicalBytes(t *testing.T) {
	t.Run("ST-BLD-SP01-T A record whose canonical bytes do not hash to the trusted digest is refused", func(t *testing.T) {
		r := fixtureRecord()
		data, _ := json.MarshalIndent(r, "", "  ")
		data = append(data, '\n')
		root := t.TempDir()
		name := filepath.Join(root, "build.json")
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(name, "missing", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatal("changed record digest accepted", err)
		}
		duplicate := bytes.Replace(data, []byte("  \"format\": 1,"), []byte("  \"format\": 1,\n  \"format\": 1,"), 1)
		if err := os.WriteFile(name, duplicate, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(name, "missing", digest(duplicate)); err == nil || !strings.Contains(err.Error(), "canonical") {
			t.Fatal("duplicate field accepted", err)
		}
	})
}

// sdkSource commits the generation state of the user-management example, which records the Go SDK pin of its
// archetype, into a new Git repository, after change edits it, and gives the repository and the commit.
func sdkSource(t *testing.T, change func(*compiler.State)) (string, string) {
	t.Helper()
	state, err := compiler.LoadState(filepath.Join("..", "..", "examples", "user-management", ".stego", "state.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if state.LastApplied == nil || state.LastApplied.Archetype == nil || state.LastApplied.Archetype.GoSDK == nil {
		t.Fatal("the example state records no Go SDK pin of its archetype")
	}
	change(state)
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".stego"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(repo, ".stego", "state.yaml")
	if state.FormatVersion == compiler.StateFormatVersion {
		err = compiler.SaveState(path, state)
	} else {
		// SaveState writes only the current format version, so a record of an earlier compiler is written as it is.
		var data []byte
		if data, err = yaml.Marshal(state); err == nil {
			err = os.WriteFile(path, data, 0o600)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := func(args ...string) string {
		cmd := exec.CommandContext(ctx, "/usr/bin/git", slices.Concat(noMaintenance, args)...)
		cmd.Dir = repo
		cmd.Env = []string{"HOME=" + repo, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal("Git source fixture failed", err)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--quiet", "--object-format=sha1")
	run("add", "-A")
	run("commit", "--quiet", "-m", "state")
	return repo, run("rev-parse", "HEAD")
}

func TestBuildPathValidationProtectsExistingDirectories(t *testing.T) {
	t.Run("ST-BLD-INV05-T A build refuses an SDK that is not the archetype's pin, and a pin that is missing or not the official release", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "sdk/bin/go", "not executed")
		put(t, root, "sdk/VERSION", GoVersion+"\n")
		fake, _, err := inventory(filepath.Join(root, "sdk"), 2, 100)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(root, "cache"), 0700); err != nil {
			t.Fatal(err)
		}
		source, revision := sdkSource(t, func(*compiler.State) {})
		base := Options{Source: source, Revision: revision, Module: ".", Target: "out", Go: filepath.Join(root, "sdk/bin/go"), Work: filepath.Join(root, "work"), Output: filepath.Join(root, "output"), ModuleCache: filepath.Join(root, "cache")}
		if _, err := prepare(base); err != nil {
			t.Fatal(err)
		}
		bad := base
		bad.Output = base.Source
		if _, err := prepare(bad); err == nil {
			t.Fatal("existing output accepted")
		}
		bad = base
		bad.Work = filepath.Join(base.Source, "work")
		if _, err := prepare(bad); err == nil {
			t.Fatal("source overlap accepted")
		}
		// An SDK of the pinned version whose contents differ is refused before any go command runs, and the
		// refusal names the digest it found and the digest of the archetype's pin.
		_, err = Build(context.Background(), base)
		if err == nil {
			t.Fatal("unverified SDK accepted")
		}
		for _, digest := range []string{fake.SHA256, sdkIdentity.SHA256} {
			if !strings.Contains(err.Error(), digest) {
				t.Fatalf("the refusal does not name the digest %s: %v", digest, err)
			}
		}
		if _, err := os.Stat(base.Work); !os.IsNotExist(err) {
			t.Fatal("unverified SDK caused a work directory write", err)
		}
		// The pin comes from the archetype in the generation state: a state that names no archetype, an archetype
		// without a pin, a pin of another release and a pin whose digest is not the official release's are each
		// refused before the SDK is read.
		for name, testCase := range map[string]struct {
			change func(*compiler.State)
			words  []string
		}{
			"no archetype": {func(s *compiler.State) { s.LastApplied.Archetype = nil }, []string{"names no archetype"}},
			// Format version 2 is the last one before the record of the archetype.
			"no archetype, from an earlier compiler": {func(s *compiler.State) { s.FormatVersion, s.LastApplied.Archetype = 2, nil },
				[]string{".stego/state.yaml", "names no archetype", "no Go SDK pin"}},
			"no pin":          {func(s *compiler.State) { s.LastApplied.Archetype.GoSDK = nil }, []string{"records no Go SDK pin", "rest-crud"}},
			"another release": {func(s *compiler.State) { s.LastApplied.Archetype.GoSDK.Version = "go1.26.11" }, []string{"go1.26.11", "builds only with the official release " + GoVersion}},
			"another digest": {func(s *compiler.State) { s.LastApplied.Archetype.GoSDK.SHA256 = strings.Repeat("0", 64) },
				[]string{strings.Repeat("0", 64), sdkIdentity.SHA256, "not the official release"}},
		} {
			t.Run(name, func(t *testing.T) {
				options := base
				options.Source, options.Revision = sdkSource(t, testCase.change)
				options.Work = filepath.Join(t.TempDir(), "work")
				_, err := Build(context.Background(), options)
				if err == nil {
					t.Fatal("a build with no valid Go SDK pin was accepted")
				}
				for _, word := range testCase.words {
					if !strings.Contains(err.Error(), word) {
						t.Fatalf("the refusal does not name %q: %v", word, err)
					}
				}
				if _, err := os.Stat(options.Work); !os.IsNotExist(err) {
					t.Fatal("a refused pin caused a work directory write", err)
				}
			})
		}
		// The pinned official SDK passes the check against the archetype's pin.
		if pinned := os.Getenv("STEGO_TEST_PINNED_GO"); pinned != "" {
			pin, err := archetypeSDK(context.Background(), source, revision, ".")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := checkSDK(filepath.Dir(filepath.Dir(pinned)), pin); err != nil {
				t.Fatalf("the pinned SDK is refused: %v", err)
			}
		} else if os.Getenv("STEGO_REQUIRE_PINNED_GO") == "1" {
			t.Fatal("STEGO_TEST_PINNED_GO is not set (STEGO_REQUIRE_PINNED_GO=1): the pinned SDK must be checked")
		}
	})
}

func TestBuildFoldersAreNewAndAPartialResultIsRemoved(t *testing.T) {
	t.Run("ST-BLD-INV15-T A build starts in new folders outside the source, and a failed save leaves no result", func(t *testing.T) {
		root := t.TempDir()
		put(t, root, "sdk/bin/go", "not executed")
		put(t, root, "source/keep", "source")
		put(t, root, "cache/keep", "cache")
		put(t, root, "interrupted/keep", "an interrupted build")
		base := Options{Source: filepath.Join(root, "source"), Revision: strings.Repeat("a", 40), Module: ".", Target: "out", Go: filepath.Join(root, "sdk/bin/go"), Work: filepath.Join(root, "work"), Output: filepath.Join(root, "output"), ModuleCache: filepath.Join(root, "cache")}
		if _, err := prepare(base); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*Options){
			"an existing work folder":       func(o *Options) { o.Work = filepath.Join(root, "interrupted") },
			"an existing result folder":     func(o *Options) { o.Output = filepath.Join(root, "interrupted") },
			"a work folder in the source":   func(o *Options) { o.Work = filepath.Join(root, "source", "work") },
			"a result folder in the source": func(o *Options) { o.Output = filepath.Join(root, "source", "output") },
			"a result folder in the work":   func(o *Options) { o.Output = filepath.Join(root, "work", "output") },
		} {
			options := base
			change(&options)
			if _, err := prepare(options); err == nil {
				t.Errorf("a build with %s was accepted", name)
			}
		}
		for _, name := range []string{"source/keep", "interrupted/keep"} {
			if _, err := os.Stat(filepath.Join(root, name)); err != nil {
				t.Fatalf("a refused build changed %s: %v", name, err)
			}
		}
		// A save that fails after the result folder exists removes it.
		record := fixtureRecord()
		output := filepath.Join(root, "output")
		if err := saveResult(context.Background(), output, filepath.Join(root, "missing-binary"), &record); err == nil {
			t.Fatal("a save without an executable succeeded")
		}
		put(t, root, "binary", "not the recorded executable")
		if err := saveResult(context.Background(), output, filepath.Join(root, "binary"), &record); err == nil {
			t.Fatal("a save of an executable that differs from the record succeeded")
		}
		if _, err := os.Lstat(output); !os.IsNotExist(err) {
			t.Fatalf("a failed save left a result folder: %v", err)
		}
	})
}

func TestAResultFolderIsWrittenOnce(t *testing.T) {
	t.Run("ST-BLD-A3-SR01-T01 A build, download or image run creates its result folder once, refuses one that exists, and removes it when it fails before its record", func(t *testing.T) {
		root := t.TempDir()
		// existing is a folder an earlier run left: each run refuses it and leaves it as it is.
		existing := filepath.Join(root, "existing")
		put(t, root, "existing/keep", "an earlier result")
		kept := func(t *testing.T, run string) {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(existing, "keep"))
			if err != nil || string(data) != "an earlier result" {
				t.Fatalf("a %s run changed an existing result folder: %q, %v", run, data, err)
			}
		}
		gone := func(t *testing.T, run, folder string) {
			t.Helper()
			if _, err := os.Lstat(folder); !os.IsNotExist(err) {
				t.Fatalf("a failed %s run left its result folder %s: %v", run, folder, err)
			}
		}
		record := fixtureRecord()
		put(t, root, "binary", "not the recorded executable")
		// The build.
		if err := saveResult(context.Background(), existing, filepath.Join(root, "binary"), &record); err == nil {
			t.Fatal("a build saved into an existing result folder")
		}
		kept(t, "build")
		output := filepath.Join(root, "build-output")
		if err := saveResult(context.Background(), output, filepath.Join(root, "binary"), &record); err == nil {
			t.Fatal("a build saved an executable that differs from its record")
		}
		gone(t, "build", output)
		// The download.
		put(t, root, "download/cache/download/keep", "a cache")
		put(t, root, "download/module-cache.json", "{}")
		if err := publishCache(filepath.Join(root, "download"), existing); err == nil {
			t.Fatal("a download published into an existing result folder")
		}
		kept(t, "download")
		output = filepath.Join(root, "download-output")
		if err := publishCache(filepath.Join(root, "no-download"), output); err == nil {
			t.Fatal("a download published a cache that is not there")
		}
		gone(t, "download", output)
		// The image.
		options := ImageOptions{BuildRecord: filepath.Join(root, "missing-build.json"), BuildRecordSHA256: strings.Repeat("a", 64), Application: filepath.Join(root, "binary"),
			TrustStore: filepath.Join(root, "missing-ca.pem"), TrustStoreSHA256: strings.Repeat("b", 64), Entrypoint: "service", Output: existing}
		if _, err := BuildImage(context.Background(), options); err == nil {
			t.Fatal("an image run wrote into an existing result folder")
		}
		kept(t, "image")
		options.Output = filepath.Join(root, "image-output")
		if _, err := BuildImage(context.Background(), options); err == nil {
			t.Fatal("an image run of a build record that is not there succeeded")
		}
		gone(t, "image", options.Output)
	})
}

func TestCommandRejectsOutputLimitAndCancellation(t *testing.T) {
	var output bytes.Buffer
	if err := command(context.Background(), t.TempDir(), []string{"PATH=/usr/bin:/bin"}, &output, 4, "/bin/sh", "-c", "printf 12345678"); err == nil {
		t.Fatal("output limit ignored")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := command(ctx, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, &output, 100, "/bin/sh", "-c", "sleep 10 & wait")
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatal("process group was not canceled", err)
	}
	if reflect.DeepEqual(environment("/one", "/sdk", true), environment("/two", "/sdk", true)) {
		t.Fatal("independent cache paths did not change")
	}
}

func TestCheckLocationCanonicalPaths(t *testing.T) {
	t.Run("ST-BLD-UC02-R04-T04 A file:// source and a ./ module are cleaned to the same path as their plain forms", func(t *testing.T) {
		revision := strings.Repeat("a", 40)
		for _, pair := range [][2][2]string{
			{{"file:///a/../b", "./m"}, {"/b", "m"}},
			{{"file:///a/./b/", "./m/n"}, {"/a/b", "m/n"}},
			{{"/a//b/../c", "."}, {"/a/c", "./"}},
		} {
			source, module, _, err := checkLocation(pair[0][0], revision, pair[0][1], "cmd/tiny")
			if err != nil {
				t.Fatalf("checkLocation(%q, %q): %v", pair[0][0], pair[0][1], err)
			}
			wantSource, wantModule, _, err := checkLocation(pair[1][0], revision, pair[1][1], "cmd/tiny")
			if err != nil {
				t.Fatalf("checkLocation(%q, %q): %v", pair[1][0], pair[1][1], err)
			}
			if source != wantSource || module != wantModule || source != filepath.Clean(source) {
				t.Errorf("%q with module %q gives %q and %q; %q with module %q gives %q and %q", pair[0][0], pair[0][1], source, module,
					pair[1][0], pair[1][1], wantSource, wantModule)
			}
		}
	})
}
