package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckAppliedStart(t *testing.T) {
	t.Run("ST-GEN-INV49-T Apply gives the reason of a service that would stop at its start, and one line when the check of the start did not run", func(t *testing.T) {
		project := t.TempDir()
		start := "package main\n\nimport \"os\"\n\nfunc main() {\n\tif len(os.Args) == 2 && os.Args[1] == \"check\" {\n"
		for _, c := range []struct{ name, main, fault, line string }{
			{"a sound service", start + "\t\treturn\n\t}\n\tos.Exit(1)\n}\n", "", ""},
			{"a service that stops", start + "\t\tos.Stderr.WriteString(`{\"event.name\":\"service.failed\",\"attributes\":{\"stego.stage\":\"process.init\",\"stego.reason\":\"the statement holds VALUES\"}}`)\n\t\tos.Exit(1)\n\t}\n}\n",
				"the generated code is written, but the service would stop at its start, at the stage process.init: the statement holds VALUES", ""},
			{"a service that does not build", start + "\t\tundefined()\n\t}\n}\n", "", "NOTE: the check of the start of the service did not run: the service cannot be built here offline: out/main.go:7:3: undefined: undefined. The build of the Containerfile runs it. --check-start-unconfined runs it here with all rights of your user.\n"},
		} {
			writeProjectFile(t, filepath.Join(project, "go.mod"), "module example.com/x\n\ngo 1.26\n")
			writeProjectFile(t, filepath.Join(project, "out", "main.go"), c.main)
			var out strings.Builder
			fault := ""
			// The plan holds the output folder as an absolute path.
			if err := checkAppliedStart(project, filepath.Join(project, "out"), true, &out); err != nil {
				fault = err.Error()
			}
			if fault != c.fault || out.String() != c.line {
				t.Errorf("%s gave the fault %q and the line %q, want %q and %q", c.name, fault, out.String(), c.fault, c.line)
			}
		}
	})
}
