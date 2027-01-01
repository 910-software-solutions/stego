package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/types"
)

// headGeneration is what a new generation of the head gives to stego compat: the plan, or the fixed cause class of
// the failure, registry or generation, and never the error text, which can hold the URL of the registry with its
// credentials (security review of PR #482, L2).
type headGeneration struct {
	outDir string
	plan   *compiler.Plan
	cause  string
}

// generateHead generates the head in memory and writes nothing.
func generateHead() headGeneration {
	input, err := buildReconcilerInput()
	if err != nil {
		return headGeneration{cause: "registry"}
	}
	plan, err := compiler.Reconcile(input)
	if err != nil {
		if validateCause(err) == "registry" {
			return headGeneration{cause: "registry"}
		}
		return headGeneration{cause: "generation"}
	}
	return headGeneration{outDir: input.OutDir, plan: plan}
}

// readBaseAPI reads the API of the release at the base from its commit (compiler.ReadBaseAPI).
func readBaseAPI(base compiler.BaseSource) (*compiler.ServiceAPI, []compiler.BaseFault, error) {
	prefix, err := compatGit("rev-parse", "--show-prefix")
	if err != nil {
		return nil, nil, err
	}
	folder := string(bytes.TrimSpace(prefix))
	return compiler.ReadBaseAPI(base, func(name string, limit int64) ([]byte, bool, error) {
		return readBaseFileUpTo(base.Commit, folder+name, limit)
	})
}

// compatAPIFaults holds the API of the head against the API of the base for stego compat (ST-GEN-INV46). It takes the
// OpenAPI documents of a new generation of the head. When the head does not generate here, such as with no registry,
// it takes the committed documents, but only those of the declaration in the working folder with the digests that the
// record of the head lists. With none of these, a registry that does not resolve, which comes from outside the
// declaration, is a note, as it is for the declaration checks (declarationFaults), and each other cause is an exitStatus
// of compatUsage, so compat never says No fault for an API that it did not compare. A head that has a fault and does not
// generate keeps its faults alone.
func compatAPIFaults(check compiler.BaseCheck, base compiler.BaseSource, head *types.ServiceDeclaration, recorded *compiler.AppliedState, generated headGeneration) ([]compiler.BaseFault, error) {
	if !check.Released || (generated.plan == nil && check.HasFaults()) {
		return nil, nil
	}
	before, faults, err := readBaseAPI(base)
	if err != nil || before == nil {
		return faults, err
	}
	var documents map[string][]byte
	if generated.plan != nil {
		documents = compiler.APIDocuments(generated.plan.GeneratedFiles)
	} else if documents, err = committedDocuments(recorded); err != nil {
		if generated.cause == "registry" {
			fmt.Fprintf(os.Stderr, "note: compat did not compare the API with the base (cause: registry), as %v; run stego plan, which compares it.\n", err)
			return nil, nil
		}
		return nil, exitStatus{compatUsage, fmt.Sprintf("compat could not compare the API with the base: the head does not generate here (cause: %s), and %v; run stego plan to see the cause", generated.cause, err)}
	}
	after, err := compiler.HeadAPI(".", head, documents)
	if err != nil {
		return nil, err
	}
	faults, notes, err := compiler.APIFaults(before, after, time.Now())
	printNotes(os.Stderr, notes)
	return faults, err
}

// printNotes prints each accepted break of the API with its reason.
func printNotes(out io.Writer, notes []string) {
	for _, note := range notes {
		fmt.Fprintf(out, "WARNING: %s\n", note)
	}
}

// committedDocuments gives the OpenAPI documents in the out folder that the record of the head lists.
func committedDocuments(recorded *compiler.AppliedState) (map[string][]byte, error) {
	declared, err := os.ReadFile("service.yaml")
	if err != nil {
		return nil, err
	}
	if recorded == nil || compiler.HashBytes(declared) != recorded.ServiceHash {
		return nil, fmt.Errorf("stego apply did not run on the declaration of the head")
	}
	documents := map[string][]byte{}
	for name, digest := range recorded.Files {
		if !compiler.IsAPIDocument(name) {
			continue
		}
		content, err := os.ReadFile(filepath.Join("out", filepath.FromSlash(name)))
		if err != nil || compiler.HashBytes(content) != digest {
			return nil, fmt.Errorf("out/%s is not the file that the record of the head lists", name)
		}
		documents[name] = content
	}
	return documents, nil
}

// refuseBrokenAPI refuses a plan whose API takes something from a client of the release at the base (ST-GEN-INV46),
// for plan and apply before anything is written. A gate that checked no base refuses nothing.
func refuseBrokenAPI(gate baseGate, plan *compiler.Plan, projectDir string, stdout io.Writer) error {
	if !gate.checked || plan == nil {
		return nil
	}
	before, faults, err := readBaseAPI(gate.base)
	if err != nil {
		return err
	}
	if before != nil {
		after, err := compiler.HeadAPI(projectDir, gate.head, compiler.APIDocuments(plan.GeneratedFiles))
		if err != nil {
			return err
		}
		var notes []string
		if faults, notes, err = compiler.APIFaults(before, after, time.Now()); err != nil {
			return err
		}
		printNotes(stdout, notes)
	}
	if len(faults) == 0 {
		return nil
	}
	fmt.Fprint(stdout, formatBaseCheck(compiler.BaseCheck{BaseRef: gate.ref, BaseCommit: gate.base.Commit, Released: true, Faults: faults}))
	return fmt.Errorf("the check against the base ref %s refuses %d change(s) of the API, so nothing is written: a client of the version that runs would stop working", gate.ref, len(faults))
}
