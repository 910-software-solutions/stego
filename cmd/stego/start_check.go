package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/910-software-solutions/stego/internal/fill"
	"github.com/910-software-solutions/stego/internal/startcheck"
)

// checkAppliedStart builds the service that apply wrote, from the module cache of the host and with no network, and runs
// the check of its start: a declaration that stops the service at its start fails here, not in the cluster. The generated
// code stays written, since the correction is a new apply. Where the service cannot be built, one line on out says that
// the check did not run. outDir is the output folder as the plan has it, in the folder project.
func checkAppliedStart(project, outDir string, out io.Writer) error {
	target, err := filepath.Rel(project, outDir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	answer, err := startcheck.Project(ctx, project, target, fill.GoCommand)
	if err != nil {
		return fmt.Errorf("the generated code is written, but %w", err)
	}
	if answer.Skipped != "" {
		fmt.Fprintf(out, "NOTE: the check of the start of the service did not run: %s. stego build and the CI of the service run it.\n", answer.Skipped)
	}
	noteOpenCheck(out, answer)
	return nil
}

// noteOpenCheck writes one line on out when the check of the start ran the service with the network of the host.
func noteOpenCheck(out io.Writer, answer startcheck.Answer) {
	if answer.Open != "" {
		fmt.Fprintf(out, "NOTE: the check of the start ran the service with the network of this host, because the host cannot take it away: %s.\n", answer.Open)
	}
}
