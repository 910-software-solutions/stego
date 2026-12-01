package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryAdd implements `stego registry add <component folder>` (ST-SUP-CLI07). The folder is
// components/<name> of a registry checkout; it holds the component's declaration, its template data and its
// contracts, and its generator code is in this binary, selected by the component's name. It loads the checkout,
// so that the registry's own checks run, calls registry.CheckAdd (ST-SUP-CMD01-H), prints each warning (such as a
// generator whose reads were not checked) to stderr, and on acceptance writes the
// release record of the component's first version into its folder and prints the component and its version. A
// refused component leaves the checkout unchanged.
func runRegistryAdd(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry add", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("usage: stego registry add <component folder>")
	}
	folder, err := filepath.Abs(flags.Arg(0))
	if err != nil {
		return err
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		return fmt.Errorf("the component folder %s is not a folder", flags.Arg(0))
	}
	if filepath.Base(filepath.Dir(folder)) != "components" {
		return fmt.Errorf("the component folder %s is not a folder components/<name> of a registry checkout", flags.Arg(0))
	}
	root, name := filepath.Dir(filepath.Dir(folder)), filepath.Base(folder)
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry add refuses the component %s: %w", name, err)
	}
	record, warnings, err := registry.CheckAdd(reg, name, defaultGenerators())
	for _, warning := range warnings {
		fmt.Fprintln(stderr, warning)
	}
	if err != nil {
		return err
	}
	if err := registry.WriteRelease(reg, root, record); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Accepted the component %s at version %s; its release record is %s\n", name, record.Releases[0].Version, filepath.Join("components", name, registry.ReleaseFile))
	return nil
}
