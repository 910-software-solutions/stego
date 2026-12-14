package kubernetesservice

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
)

// noMaintenance stops the automatic maintenance of git in the test repositories (as in cmd/stego): from git 2.4x a
// commit can start a maintenance in the background, which makes and removes .git/objects/maintenance.lock while a
// test reads or copies the repository, and which can outlive the test (ST-STD-LOCAL-R05-T11).
var noMaintenance = []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}

func workloadFiles(t *testing.T) []gen.File {
	t.Helper()
	files, _, err := (&Generator{}).Generate(rpcContext())
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The contracts of the rendered manifests (OC01, OC02, OC05, OC06, OC07, OC37, OC39) are tested on the output of the
// generated render command, in testdata/render_contracts_test.go, which TestGeneratedDeploymentRenderer runs.

// ignored tells whether a build context path is left out by the patterns of a .dockerignore file, as Docker reads
// them: each pattern in order, the last one that matches decides, and ! admits again. A pattern matches the path or
// a folder that holds it; ** matches any number of path elements, * any run of characters other than /, and ? one.
// moby/patternmatcher, which BuildKit uses, is not a dependency of STEGO: adding it moves other modules of go.mod,
// so TestIgnoreMatcher holds this matcher to the cases of the Docker documentation instead.
func ignored(t *testing.T, patterns []string, name string) bool {
	t.Helper()
	excluded := false
	for _, pattern := range patterns {
		admit := strings.HasPrefix(pattern, "!")
		pattern = strings.TrimSuffix(strings.TrimPrefix(pattern, "!"), "/")
		expression := "^" + strings.NewReplacer(`\*\*/`, `(.*/)?`, `\*\*`, `.*`, `\*`, `[^/]*`, `\?`, `[^/]`).Replace(regexp.QuoteMeta(pattern)) + "(/.*)?$"
		matcher, err := regexp.Compile(expression)
		if err != nil {
			t.Fatalf("the pattern %q: %v", pattern, err)
		}
		if matcher.MatchString(name) {
			excluded = !admit
		}
	}
	return excluded
}

func TestIgnoreMatcher(t *testing.T) {
	t.Run("ST-SUP-RC15-OC31-T02 The build context admits only the module files and the declared source directories", func(t *testing.T) {
		// The cases of the .dockerignore rules in the Docker documentation, and of the patterns this component emits.
		for _, tc := range []struct {
			patterns []string
			name     string
			excluded bool
		}{
			{[]string{"*/temp*"}, "somedir/temporary.txt", true},
			{[]string{"*/temp*"}, "temp", false},
			{[]string{"*/*/temp*"}, "somedir/subdir/temporary.txt", true},
			{[]string{"temp?"}, "tempa", true},
			{[]string{"temp?"}, "tempab", false},
			{[]string{"**/*.go"}, "a/b/c.go", true},
			{[]string{"**/*.go"}, "c.go", true},
			{[]string{"*.md", "!README*.md"}, "README-secret.md", false},
			{[]string{"*.md", "!README*.md", "README-secret.md"}, "README-secret.md", true},
			{[]string{"**", "!internal/", "!internal/**"}, "internal/a/b.go", false},
			{[]string{"**", "!internal/", "!internal/**"}, "internals/a.go", true},
			{[]string{"**", "!internal/**", "**/.*"}, "internal/.env", true},
		} {
			if got := ignored(t, tc.patterns, tc.name); got != tc.excluded {
				t.Fatalf("%v and %s: excluded %v, want %v", tc.patterns, tc.name, got, tc.excluded)
			}
		}
	})
}

func TestImageContracts(t *testing.T) {
	files := workloadFiles(t)
	images := map[string]string{}
	ignores := map[string][]string{}
	for _, file := range files {
		switch path.Base(file.Path) {
		case "Containerfile":
			images[file.Path] = string(file.Content)
		case "Containerfile.dockerignore":
			ignores[file.Path] = strings.Fields(string(file.Content))
		}
	}
	if len(images) != 3 || len(ignores) != 3 {
		t.Fatalf("want the Containerfile and the ignore file of the service, the worker and the RPC process, got %d and %d", len(images), len(ignores))
	}
	stages := func(text string) []string { return regexp.MustCompile(`(?m)^FROM .*$`).FindAllString(text, -1) }

	t.Run("ST-SUP-RC15-OC31-T01 The build context ignore file excludes everything first", func(t *testing.T) {
		for name, patterns := range ignores {
			if patterns[0] != "**" && patterns[0] != "*" {
				t.Fatalf("%s starts with %q, not a pattern that excludes the whole context", name, patterns[0])
			}
		}
	})

	t.Run("ST-SUP-RC15-OC31-T02 The build context admits only the module files and the declared source directories", func(t *testing.T) {
		// The declared source directory of the test context is internal; the generated code is under out.
		for name, patterns := range ignores {
			for path, want := range map[string]bool{"go.mod": false, "go.sum": false, "internal/a.go": false, "out/x.go": false, "cmd/x/main.go": true, "docs/a.md": true, "Makefile": true} {
				if ignored(t, patterns, path) != want {
					t.Fatalf("%s: %s excluded is %v, want %v", name, path, !want, want)
				}
			}
		}
	})

	t.Run("ST-SUP-RC15-OC31-T03 Hidden files and private-key files stay out of the build context", func(t *testing.T) {
		for name, patterns := range ignores {
			for _, path := range []string{"internal/.env", "internal/.git/config", "out/.hidden", "internal/tls.key", "internal/server.pem", "internal/id.p12", "out/k.pfx",
				"internal/k.p8", "internal/id_rsa", "out/id_ed25519", "internal/id_ecdsa", "internal/key.der", "internal/store.jks", "internal/java.keystore", "internal/putty.ppk"} {
				if !ignored(t, patterns, path) {
					t.Fatalf("%s admits %s", name, path)
				}
			}
		}
	})

	t.Run("ST-SUP-RC15-OC32-T01 The Containerfile builds with CGO disabled", func(t *testing.T) {
		for name, text := range images {
			build := text[:strings.Index(text, stages(text)[1])]
			// The last setting of CGO_ENABLED before the go build is 0: an ENV or an inline setting after it, or a
			// later one of 1, fails the test.
			goBuild := regexp.MustCompile(`(?m)^RUN .*\bgo build\b`).FindStringIndex(build)
			if goBuild == nil {
				t.Fatalf("%s: the builder stage runs no go build", name)
			}
			settings := regexp.MustCompile(`\bCGO_ENABLED=(\S+)`).FindAllStringSubmatchIndex(build, -1)
			last := ""
			for _, setting := range settings {
				if setting[0] < goBuild[1] {
					last = build[setting[2]:setting[3]]
				} else {
					t.Fatalf("%s: CGO_ENABLED is set after the go build:\n%s", name, build)
				}
			}
			if last != "0" {
				t.Fatalf("%s: the go build runs with CGO_ENABLED %q, want 0:\n%s", name, last, build)
			}
		}
	})

	t.Run("ST-SUP-RC15-OC32-T02 The builder image is pinned by digest", func(t *testing.T) {
		for name, text := range images {
			if !regexp.MustCompile(`^FROM \S+@sha256:[0-9a-f]{64} AS build$`).MatchString(stages(text)[0]) {
				t.Fatalf("%s: the builder stage %q is not pinned by digest", name, stages(text)[0])
			}
		}
	})

	t.Run("ST-SUP-RC15-OC32-T03 The runtime stage is scratch", func(t *testing.T) {
		for name, text := range images {
			if all := stages(text); len(all) != 2 || all[1] != "FROM scratch" {
				t.Fatalf("%s: the stages are %v, want the builder and FROM scratch", name, all)
			}
		}
	})

	t.Run("ST-SUP-RC15-OC32-T04 The image runs as user 65532:65532", func(t *testing.T) {
		for name, text := range images {
			runtime := text[strings.Index(text, "FROM scratch"):]
			if users := regexp.MustCompile(`(?m)^USER .*$`).FindAllString(runtime, -1); len(users) != 1 || users[0] != "USER 65532:65532" {
				t.Fatalf("%s: the runtime stage sets the users %v", name, users)
			}
		}
	})

	t.Run("ST-SUP-RC15-OC32-T05 The container starts an executable named explicitly", func(t *testing.T) {
		for name, text := range images {
			entry := regexp.MustCompile(`(?m)^ENTRYPOINT (.*)$`).FindAllStringSubmatch(text, -1)
			var form []string
			if len(entry) != 1 || json.Unmarshal([]byte(entry[0][1]), &form) != nil || len(form) != 1 || !strings.HasPrefix(form[0], "/") ||
				!strings.Contains(text, "--chmod=0555 "+form[0]+" "+form[0]+"\n") {
				t.Fatalf("%s: the ENTRYPOINT %v is not one absolute executable in exec form that the image holds", name, entry)
			}
		}
	})
}
