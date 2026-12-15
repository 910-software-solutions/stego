package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryDeclareSlot implements `stego registry declare-slot <component> <slot> --contract <contract file>`
// (ST-SUP-CLI16) in the registry checkout of the working folder. The component's component.yaml states the slot's
// entry and its template data invokes the slot; registry.DeclareSlot (ST-SUP-CMD10-H) puts the contract at
// slots/<slot>.proto of the component's folder, which Registry.checkSlots wants, and refuses a contract with no
// service and a slot the component's generator never invokes. It names the slot with the file or the component, and
// a refused slot leaves the checkout unchanged.
func runRegistryDeclareSlot(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry declare-slot", flag.ContinueOnError)
	flags.SetOutput(stderr)
	contractFile := flags.String("contract", "", "the contract file that a fill implements (required)")
	// The two positionals come first in the usage; the flag package stops at the first positional, so they are moved
	// after the flags.
	var positionals []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positionals = append(positionals, args[0])
		args = args[1:]
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	positionals = append(positionals, flags.Args()...)
	if len(positionals) != 2 || *contractFile == "" {
		return fmt.Errorf("usage: stego registry declare-slot <component> <slot> --contract <contract file>")
	}
	component, slot := positionals[0], positionals[1]
	contract, err := os.ReadFile(*contractFile)
	if err != nil {
		return &registry.SlotError{Component: component, Slot: slot, Reason: fmt.Sprintf("the contract file %s is missing or cannot be read: %v", *contractFile, err)}
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	declared, err := registry.DeclareSlot(root, component, slot, contract, defaultGenerators())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Declared the slot %s of the component %s: contract %s, service %s, phase %s, operations %s\n",
		declared.Slot.Name, declared.Component, declared.Contract, declared.Slot.Proto, declared.Slot.Phase, strings.Join(declared.Slot.Operations, ", "))
	return nil
}
