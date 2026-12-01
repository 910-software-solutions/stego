package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryGraduate implements `stego registry graduate <component>` (ST-SUP-CLI11) in the registry checkout that
// is the working folder. It loads the checkout, takes the component's current digest with compiler.ComponentDigest
// (ST-GEN-DS01), calls registry.Graduate (ST-SUP-CMD05-H), and on acceptance sets the new stage in component.yaml
// with registry.WriteStage, which removes the sunset date at ga, loads the checkout again and checks that the
// component's digest did not move, and prints the new stage only then (sec-80 F7). A refusal names each missing piece
// of the quality bar and leaves the checkout unchanged.
func runRegistryGraduate(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry graduate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("usage: stego registry graduate <component>")
	}
	name := flags.Arg(0)
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry graduate refuses the component %s: %w", name, err)
	}
	if reg.Component(name) == nil {
		return fmt.Errorf("the registry checkout holds no component %s", name)
	}
	digest, err := compiler.ComponentDigest(reg.InputFiles(), name)
	if err != nil {
		return err
	}
	stage, err := registry.Graduate(reg, name, digest)
	if err != nil {
		return err
	}
	unmoved := func(written *registry.Registry) error {
		after, err := compiler.ComponentDigest(written.InputFiles(), name)
		if err == nil && after != digest {
			err = fmt.Errorf("the digest of %s moved from %s to %s", name, digest, after)
		}
		return err
	}
	if err := registry.WriteStage(reg, root, name, stage, unmoved); err != nil {
		return fmt.Errorf("stego registry graduate refuses the component %s: %w", name, err)
	}
	fmt.Fprintf(stdout, "Graduated the component %s to %s\n", name, stage)
	return nil
}
