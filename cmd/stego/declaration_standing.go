package main

import (
	"fmt"
	"io"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/lifecycle"
)

// checkDeclarationStanding holds ST-GEN-UC10-R03 in stego plan and stego apply, after the plan is made and before
// anything is written: it reads the lifecycle records at the head of the service's common registry, as
// checkPinStanding does, and refuses the run when the declaration version that the plan's record states is
// superseded past its fail date, or withdrawn past it, naming the version, its successor and the date. A declaration
// version that is superseded and not yet past its fail date is printed, and the run goes on. Records that cannot be
// read refuse the run, so an unread registry is never a pass.
func checkDeclarationStanding(input compiler.ReconcilerInput, plan *compiler.Plan, out io.Writer) error {
	version := ""
	if plan != nil && plan.NewState != nil && plan.NewState.LastApplied != nil {
		version = plan.NewState.LastApplied.DeclarationVersion
	}
	if version == "" {
		version = compiler.DeclarationVersion(nil)
	}
	subject := lifecycle.Subject{Kind: lifecycle.DeclarationPackage, Name: lifecycle.DeclarationName, Digest: version}
	lifecycles, err := headLifecycles(input.ProjectDir)
	states := lifecycle.PinStanding(lifecycle.NewStandingReader(lifecycle.Project([]lifecycle.Subject{subject}, lifecycles, err, time.Now())))
	for _, state := range states {
		switch {
		case state.Unchecked:
			return fmt.Errorf("could not check the standing of declaration version %s: %s", version, state.Cause)
		case state.PastFailDate && state.Supersession != nil:
			return fmt.Errorf("declaration version %s is superseded by version %s and is past its fail date %s; run stego fix to rewrite the declaration to version %s, then run stego plan again",
				version, state.Supersession.Successor.Digest, lifecycle.FormatDate(state.Supersession.FailsAfter), state.Supersession.Successor.Digest)
		case state.PastFailDate && state.Withdrawal != nil:
			return fmt.Errorf("declaration version %s is withdrawn (%s) and is past its fail date %s", version, state.Withdrawal.Reason, lifecycle.FormatDate(state.Withdrawal.FailsAfter))
		case state.Supersession != nil:
			fmt.Fprintf(out, "Declaration version %s is superseded by version %s and fails after %s; run stego fix before then.\n",
				version, state.Supersession.Successor.Digest, lifecycle.FormatDate(state.Supersession.FailsAfter))
		}
	}
	return nil
}
