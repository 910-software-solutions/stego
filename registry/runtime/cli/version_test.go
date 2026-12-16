package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/buildidentity"
)

func TestVersionWithoutConfiguration(t *testing.T) {
	t.Run("ST-SUP-RC04-OC29-T01 The runtime version command works without configuration", func(t *testing.T) {
		t.Setenv("VERSION_TEST_CONFIG", "/missing/config.json")
		app := Application{ConfigEnv: "VERSION_TEST_CONFIG", ConfigName: "version-test", VersionCommand: true}
		// The generated main program gives the build record of the compiler as JSON.
		record, err := json.Marshal(buildidentity.Current())
		if err != nil {
			t.Fatal(err)
		}
		options := Options{CompilerBuild: string(record)}
		var out bytes.Buffer
		if err := RunWith(context.Background(), app, []string{"version"}, &out, options); err != nil {
			t.Fatal(err)
		}
		var report map[string]json.RawMessage
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report) != 2 || report["compiler"] == nil || report["application"] == nil {
			t.Fatal(out.String(), err)
		}
		if compiler, err := CompilerBuild(options); err != nil || compiler != buildidentity.Current() {
			t.Fatal(compiler, err)
		}
		out.Reset()
		if err := RunWith(context.Background(), app, []string{"version", "extra"}, &out, options); err == nil || out.Len() != 0 {
			t.Fatal("invalid arguments accepted")
		}
		// With no compiler build record, as from Run, the version command fails and writes nothing.
		if err := Run(context.Background(), app, []string{"version"}, &out); err == nil || out.Len() != 0 {
			t.Fatal("a version with no compiler build record was reported")
		}
		app.Commands = []Command{{Name: []string{"version"}, Method: "GET", Path: "/version", Success: []int{200}}}
		if validate(app) == nil {
			t.Fatal("reserved command accepted")
		}
		app.VersionCommand = false
		if err := validate(app); err != nil {
			t.Fatal("custom version command rejected", err)
		}
	})
}
