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
func checkAppliedStart(project, outDir string, unconfined bool, out io.Writer) error {
	target, err := filepath.Rel(project, outDir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	answer, err := startcheck.Project(ctx, project, target, fill.GoCommand, unconfined)
	if err != nil {
		return fmt.Errorf("the generated code is written, but %w", err)
	}
	noteCheck(out, "service", answer)
	return nil
}

// unconfinedFlag is the argument of stego apply and stego build that lets the check of the start run on a host that cannot
// shut the program of the service in, and unconfinedHelp its help.
const (
	unconfinedFlag = "check-start-unconfined"
	unconfinedHelp = "where this host cannot shut the program of the service in, run the check of its start all the same: the fills and each Go module of the service then run with all rights of your user, so they can read, change and delete your files, use your keys, your agents and the network, and read the environment of stego; the check is skipped there without this argument"
)

// noteCheck writes one line on out when the check of the start of checked did not run, with the reason and where it runs,
// and when the program of the service ran with all rights of the user.
func noteCheck(out io.Writer, checked string, answer startcheck.Answer) {
	if answer.Skipped != "" {
		leave := ""
		if answer.NeedsLeave {
			leave = fmt.Sprintf(" To run it here all the same, with all rights of your user, give --%s.", unconfinedFlag)
		}
		fmt.Fprintf(out, "NOTE: the check of the start of the %s did not run: %s. The build of the Containerfile runs it.%s\n", checked, answer.Skipped, leave)
	}
	if answer.Unconfined {
		fmt.Fprintf(out, "NOTE: the check of the start ran with all rights of your user, as --%s allows: the code of the service and of each of its modules could read and change your files, use the network and read the environment of stego.\n", unconfinedFlag)
	}
}
