package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryDefinePort implements `stego registry define-port <port folder>` (ST-SUP-CLI15) in the registry checkout
// that is the working folder. The port folder holds the port's definition, port.yaml: its name, what a provider
// undertakes to supply, the meaning of each field and the folder of its conformance suite in the checkout. It loads
// the checkout, calls registry.DefinePort (ST-SUP-CMD09-H), and on acceptance writes the definition to
// ports/<name>/port.yaml and prints the port. A refused port leaves the checkout unchanged.
func runRegistryDefinePort(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry define-port", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("usage: stego registry define-port <port folder>")
	}
	file := filepath.Join(flags.Arg(0), registry.PortFile)
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("the port folder %s holds no %s: %w", flags.Arg(0), registry.PortFile, err)
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry define-port cannot load the registry checkout %s: %w", root, err)
	}
	port, err := registry.DefinePort(reg, data, file)
	if err != nil {
		return err
	}
	if name := filepath.Base(filepath.Clean(flags.Arg(0))); name != port.Name {
		return fmt.Errorf("the port folder %s defines the port %s; a port folder is named as its port", flags.Arg(0), port.Name)
	}
	folder := filepath.Join(root, "ports", port.Name)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(folder, registry.PortFile), data, 0o644); err != nil {
		return err
	}
	fields := make([]string, len(port.Fields))
	for i, field := range port.Fields {
		fields[i] = field.Name
	}
	fmt.Fprintf(stdout, "Defined the port %s in ports/%s: a provider undertakes: %s\nFields: %s\nConformance suite: %s\n", port.Name, port.Name, port.Undertakes, strings.Join(fields, ", "), port.Conformance)
	return nil
}
