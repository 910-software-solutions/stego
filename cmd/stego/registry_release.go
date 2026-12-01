package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryRelease implements `stego registry release <component> --version <version>` (ST-SUP-CLI08) in the
// registry checkout that is the working folder. It loads the checkout, calls registry.CheckRelease
// (ST-SUP-CMD02-H), which renders the component with the generator of this binary, compares its emitted code with
// its release record and runs the checks of add again, prints each warning to stderr, and on acceptance writes the new release into the record,
// sets the version of component.yaml and prints both. A refused release leaves the checkout unchanged.
func runRegistryRelease(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry release", flag.ContinueOnError)
	flags.SetOutput(stderr)
	version := flags.String("version", "", "the new version of the component (required)")
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		args = append(args[1:], args[0])
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || *version == "" {
		return fmt.Errorf("usage: stego registry release <component> --version <version>")
	}
	name := flags.Arg(0)
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry release refuses the component %s at version %s: %w", name, *version, err)
	}
	record, unchanged, warnings, err := registry.CheckRelease(reg, name, *version, defaultGenerators())
	for _, warning := range warnings {
		fmt.Fprintln(stderr, warning)
	}
	if err != nil {
		return err
	}
	if unchanged {
		fmt.Fprintf(stdout, "The component %s is released at %s already, with the same emitted code; nothing changed\n", name, *version)
		return nil
	}
	if err := registry.WriteRelease(reg, root, record); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Released the component %s at version %s\n", name, *version)
	return nil
}
