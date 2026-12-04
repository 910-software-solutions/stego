package command

import (
	"regexp"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
	"gopkg.in/yaml.v3"
)

func TestCommandWaitsForOwnWrites(t *testing.T) {
	t.Run("ST-SUP-RC32-OC32-T01 A command that declares waits_for_own_writes gets WaitsForOwnWrites in its CommandSpec, and one that does not gets the same code as before", func(t *testing.T) {
		// The key of the declaration, as a service writes it (ST-DECL-EN18, decision ST-SUP-Q256 (a)).
		var declared types.Command
		if err := yaml.Unmarshal([]byte("name: reserve-and-charge\nwaits_for_own_writes: true\n"), &declared); err != nil {
			t.Fatal(err)
		}
		if !declared.WaitsForOwnWrites {
			t.Fatal("the declaration key waits_for_own_writes: true does not set WaitsForOwnWrites")
		}
		plain := generated(t, commandContext(t, declaration(t), commandSlot))
		svc := declaration(t)
		svc.Commands[0].WaitsForOwnWrites = declared.WaitsForOwnWrites
		waits := generated(t, commandContext(t, svc, commandSlot))
		handlers := string(waits["commands/handlers/handlers.go"])
		if n := strings.Count(handlers, "WaitsForOwnWrites: true,"); n != 1 {
			t.Fatalf("the handlers hold WaitsForOwnWrites %d times, want once:\n%s", n, handlers)
		}
		// The field is in the spec of reserve-and-charge, and of no other command.
		spec := handlers[strings.Index(handlers, "var reserveAndChargeCommand = "):]
		spec, _, _ = strings.Cut(spec, "}))\n")
		if !strings.Contains(spec, "WaitsForOwnWrites: true,") {
			t.Fatalf("the CommandSpec of reserve-and-charge does not hold WaitsForOwnWrites:\n%s", spec)
		}
		if strings.Contains(string(plain["commands/handlers/handlers.go"]), "WaitsForOwnWrites") {
			t.Fatal("a command with no waits_for_own_writes names WaitsForOwnWrites")
		}
		// Only the one line differs: every other file is byte for byte the same.
		for name, body := range plain {
			if name == "commands/handlers/handlers.go" {
				// gofmt aligns the values of the literal, so the blanks are compared as one.
				squash := func(s string) string { return regexp.MustCompile(`[ \t]+`).ReplaceAllString(s, " ") }
				if got := strings.Replace(squash(handlers), " WaitsForOwnWrites: true,\n", "", 1); got != squash(string(body)) {
					t.Errorf("the handlers differ in more than the line WaitsForOwnWrites")
				}
				continue
			}
			if string(waits[name]) != string(body) {
				t.Errorf("the file %s changed with waits_for_own_writes", name)
			}
		}
	})
}
