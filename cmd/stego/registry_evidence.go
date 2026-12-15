package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryEvidence implements `stego registry evidence <component> --kind <kind> --file <evidence file>`
// (ST-SUP-CLI17) in the registry checkout that is the working folder. It loads the checkout, takes the component's
// current digest with compiler.ComponentDigest (ST-GEN-DS01), calls registry.RecordEvidence (ST-SUP-CMD11-H), and on
// acceptance writes the evidence record to evidence/<component>.yaml with registry.WriteEvidence and prints the
// piece with its digest, for a conformance pass the result, the suite and the port, and for a benchmark each figure
// that regressed from the previous version. A refusal names the reason and leaves the checkout unchanged.
func runRegistryEvidence(args []string, stdout, stderr io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("registry evidence", flag.ContinueOnError)
	flags.SetOutput(stderr)
	kindFlag := flags.String("kind", "", "the kind of evidence: security-review, benchmark, design-review, reference-comparison or conformance (required)")
	fileFlag := flags.String("file", "", "the evidence file (required)")
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		args = append(args[1:], args[0])
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || *kindFlag == "" || *fileFlag == "" {
		return fmt.Errorf("usage: stego registry evidence <component> --kind <kind> --file <evidence file>")
	}
	kind, err := registry.ParseEvidenceKind(*kindFlag)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*fileFlag)
	if err != nil {
		return err
	}
	name := flags.Arg(0)
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry evidence refuses the evidence of %s: %w", name, err)
	}
	if reg.Component(name) == nil {
		return fmt.Errorf("the registry checkout holds no component %s", name)
	}
	digest, err := compiler.ComponentDigest(reg.InputFiles(), name)
	if err != nil {
		return err
	}
	record, regressed, err := registry.RecordEvidence(reg, name, kind, data, filepath.Base(*fileFlag), digest, now.UTC().Format(time.RFC3339))
	if err != nil {
		return err
	}
	if err := registry.WriteEvidence(root, record); err != nil {
		return err
	}
	piece := record.Records[len(record.Records)-1]
	at := "the digest " + piece.ComponentDigest
	if kind == registry.EvidenceReferenceComparison {
		at = "the contract set digest " + piece.ContractSetDigest
	}
	fmt.Fprintf(stdout, "Recorded the %s of the component %s %s at %s\n", kind, name, piece.Version, at)
	if kind == registry.EvidenceConformance {
		// The quality bar counts a port conformance pass at the component's current digest (ST-SUP-UC11-R03).
		fmt.Fprintf(stdout, "Port conformance: %s of the suite %s of the port %s at the digest %s\n", piece.Result, piece.Suite, piece.Port, piece.ComponentDigest)
	}
	for _, line := range regressed {
		fmt.Fprintf(stdout, "Regressed: %s\n", line)
	}
	return nil
}
