package files

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// RemoveShare is the largest share of the files, in percent, that one run of a search may remove because it finds no row
// or no record of them, when the deployment sets no other one. RemoveFew files may always go beside others that stay.
const (
	RemoveShare = 10
	RemoveFew   = 10
)

// Guard stops a search that would remove files because it does not see what names them (ST-SUP-RP31-LC02). Such a search
// takes a database that hides its rows, such as after a policy was dropped by mistake, for one with no rows.
type Guard struct {
	// Check gives a *manifest.Mismatch when the tables of the files and of their rows, their policies or the rights of the
	// role are not as the schema states. With nil only the share counts.
	Check func(ctx context.Context) error
	// Share is the largest share in percent, or zero for RemoveShare. With 100 a run may remove each file.
	Share int
}

// StoppedError is the reason for which a search removed nothing. An operator must look at it.
type StoppedError struct{ Reason string }

func (e *StoppedError) Error() string { return e.Reason }

// allow gives nil when a search may remove gone of the all things that it saw, such as files whose row is gone. Else it
// gives a *StoppedError, which it logs, or the error of a check that could not run.
func (g Guard) allow(ctx context.Context, what string, gone, all int64) error {
	if gone == 0 {
		return nil
	}
	if err := g.right(ctx); err != nil {
		return err
	}
	share := int64(g.Share)
	if share <= 0 {
		share = RemoveShare
	}
	if gone*100 <= all*share || gone <= RemoveFew && (gone < all || all == 1) {
		return nil
	}
	return stopped(ctx, fmt.Sprintf("%d of %d %s, and one run may remove %d percent: if this is right, set a larger share", gone, all, what, share), nil)
}

// stopped logs why a search removed nothing and gives its error. faults go to the log only, because the health signal
// answers network callers.
func stopped(ctx context.Context, reason string, faults []string) error {
	slog.ErrorContext(ctx, "a search for files to remove stopped and removed none", otel.SlogEventKey, "files.removal.stopped", "reason", reason, "faults", strings.Join(faults, "; "))
	return &StoppedError{reason}
}

// right gives nil when the database is as the schema states, and a *StoppedError when it is not.
func (g Guard) right(ctx context.Context) error {
	if g.Check == nil {
		return nil
	}
	err := g.Check(ctx)
	var mismatch *manifest.Mismatch
	if !errors.As(err, &mismatch) {
		return err
	}
	return stopped(ctx, "the database is not as the schema states, so rows can be hidden: the log names each fault", mismatch.Faults[:min(len(mismatch.Faults), 10)])
}
