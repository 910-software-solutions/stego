package migrationidentity_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/appbuild"
	"github.com/910-software-solutions/stego/internal/delivery"
	"github.com/910-software-solutions/stego/internal/migrationidentity"
)

// An external test package: the migration identity does not import the packages of the build (appbuild,
// delivery).
func TestBuildTargetIsTheBuild(t *testing.T) {
	t.Run("ST-DLV-DS03-T04 The tags of the build are those of the Go of the builder image", func(t *testing.T) {
		// One Go release for the build: a change of the builder that leaves the identity's tags as they were
		// fails here (security review sec-103, D1).
		version := migrationidentity.BuildGoVersion
		if appbuild.GoVersion != version {
			t.Errorf("appbuild.GoVersion is %s, and the migration identity reads build tags of %s: derive its tags again from go list of %s", appbuild.GoVersion, version, appbuild.GoVersion)
		}
		if image := "golang:" + strings.TrimPrefix(version, "go") + "-"; !strings.Contains(delivery.BuilderImage, image) {
			t.Errorf("delivery.BuilderImage %s is not of %s, the Go of the build tags of the migration identity", delivery.BuilderImage, version)
		}
		// The settings of the build that the tags hold: those of the application build, with which the
		// Containerfile of delivery builds.
		settings := appbuild.BuildEnvironment()
		for key, value := range map[string]string{"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOAMD64": "v1", "GOEXPERIMENT": ""} {
			if got, ok := settings[key]; !ok || got != value {
				t.Errorf("the build sets %s=%q (set: %v), and the migration identity reads the tags of %s=%q", key, got, ok, key, value)
			}
		}
		toolTags, releaseTags := migrationidentity.BuildTags()
		want := fmt.Sprint(toolTags) + " " + fmt.Sprint(releaseTags)
		goTool, err := exec.LookPath("go")
		if err != nil {
			t.Skipf("no go command to compare the tags %s with: %v", want, err)
		}
		out, err := exec.Command(goTool, "env", "GOVERSION").Output()
		if err != nil {
			t.Fatalf("go env GOVERSION: %v", err)
		}
		if got := strings.TrimSpace(string(out)); got != version {
			t.Skipf("the go command is %s, not %s: the tags are compared in CI, which pins %s", got, version, version)
		}
		list := exec.Command(goTool, "list", "-f", "{{context.ToolTags}} {{context.ReleaseTags}}", "unsafe")
		list.Env = os.Environ()
		for key, value := range settings {
			list.Env = append(list.Env, key+"="+value)
		}
		out, err = list.CombinedOutput()
		if err != nil {
			t.Fatalf("go list: %v\n%s", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("go list of the build gives the tags\n%s\nand the migration identity reads\n%s", got, want)
		}
	})
}
