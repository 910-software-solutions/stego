package compiler

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

//go:embed testdata/database_config_test.go
var databaseConfigTests []byte

func TestGeneratedDatabaseConfiguration(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-INV16-T the emitted database settings run with their stage test, which names a refused setting by its variable and no value", func(t *testing.T) {
		project := t.TempDir()
		files := map[string][]byte{
			"go.mod": []byte("module example.com/databaseconfig\ngo 1.26.12\n"),
			"config.go": []byte("package main\nimport(\"os\";\"errors\";\"path/filepath\";\"syscall\";\"io\";\"strings\";\"net\")\n" + databaseConfigSource + `
// The readers of a cause, which the failure source of main gives (serviceFailureSource).
func stegoSQLState(error) string { return "" }
func stegoCauseClass(error) string { return "" }
`),
			"config_test.go": databaseConfigTests,
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(project, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		command := exec.Command("go", "test", "-race", "-count=1", "-timeout=30s", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("database configuration: %v %s", err, output)
		}
	})
}
