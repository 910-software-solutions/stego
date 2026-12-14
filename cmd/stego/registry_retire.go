package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryRetire implements `stego registry retire <component> [<checkout>...]` (ST-SUP-CLI12) in the registry
// checkout that is the working folder. It loads the checkout, builds the component consumers value from the
// committed records of each service checkout given (registry.ComponentConsumers, ST-SUP-RM03), calls
// registry.Withdraw (ST-SUP-CMD06-H), removes the component's folder with registry.WriteWithdrawal, and prints that
// the component is retired and every recorded service that uses it, so that each consumer is told
// (ST-SUP-UC12-R01). It makes no commit: the removal is a change the platform team reviews. A refusal leaves the
// checkout as it was.
func runRegistryRetire(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry retire", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() < 1 {
		return fmt.Errorf("usage: stego registry retire <component> [<checkout>...]")
	}
	name, checkouts := flags.Arg(0), flags.Args()[1:]
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry retire refuses the component %s: %w", name, err)
	}
	consumers, err := registry.ComponentConsumers(checkouts)
	if err != nil {
		return fmt.Errorf("stego registry retire refuses the component %s: %w", name, err)
	}
	withdrawal, err := registry.Withdraw(reg, name, consumers)
	if err != nil {
		return fmt.Errorf("stego registry retire refuses the component %s: %w", name, err)
	}
	if err := registry.WriteWithdrawal(root, withdrawal); err != nil {
		return fmt.Errorf("stego registry retire refuses the component %s: %w", name, err)
	}
	fmt.Fprintf(stdout, "Retired the component %s (%s, sunset %s); it is no longer in this registry checkout\n", name, withdrawal.Stage, withdrawal.Sunset)
	switch {
	case len(checkouts) == 0:
		fmt.Fprintf(stdout, "No service checkout was given, so no recorded service that uses %s is named.\n", name)
	case len(withdrawal.Consumers) == 0:
		fmt.Fprintf(stdout, "No recorded service of the %d checkouts uses %s.\n", len(checkouts), name)
	default:
		fmt.Fprintf(stdout, "Recorded services that use %s, to be told:\n", name)
		for _, use := range withdrawal.Consumers {
			fmt.Fprintf(stdout, "  %s %s (%s)\n", use.Service, use.Version, use.Checkout)
		}
	}
	return nil
}
