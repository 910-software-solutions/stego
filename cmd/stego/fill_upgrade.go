package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/910-software-solutions/stego/internal/fill"
)

// fillUpgradeBeforeWrite runs before the write of each temporary file of stego fill upgrade. It is nil in the
// product build. The test build of stego (the build tag stegotesthook) sets it in fill_upgrade_hook.go, so that a test
// can fail the write of one fill's temporary file (ST-EXT-UC04-R05-T03).
var fillUpgradeBeforeWrite func(fill string) error

// runFillUpgrade implements `stego fill upgrade` (ST-EXT-CLI05), which takes no flag: it removes the old fields
// qualified_by and qualified_at from each fill manifest under fills/ through fill.UpgradeManifests (ST-EXT-CMD04),
// prints each fill it changed and the next steps stego test and stego fill sign, and prints that nothing changed when
// no manifest holds them. It exits non-zero, and changes no manifest, when one cannot be read.
func runFillUpgrade(args []string) error {
	fs := flag.NewFlagSet("fill upgrade", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("fill upgrade takes no arguments")
	}
	projectDir, err := os.Getwd()
	if err != nil {
		return err
	}
	upgrades, err := fill.UpgradeManifests(projectDir, fillUpgradeBeforeWrite)
	for _, upgrade := range upgrades {
		fmt.Printf("Upgraded fill %s: removed %s.\n", upgrade.Fill, strings.Join(upgrade.Removed, " and "))
	}
	if err != nil {
		return err
	}
	if len(upgrades) == 0 {
		fmt.Println("No fill manifest holds qualified_by or qualified_at; nothing changed.")
		return nil
	}
	fmt.Println("Each upgraded fill has no evidence and no sign-off. Run stego test to record its evidence, then stego fill sign <fill> to sign it.")
	return nil
}
