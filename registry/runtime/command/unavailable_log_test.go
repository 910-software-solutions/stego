package command

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// unavailableState is an error of the driver with a SQLSTATE and a message, as pgconn.PgError gives them.
type unavailableState struct{ code, message string }

func (e unavailableState) Error() string    { return e.message }
func (e unavailableState) SQLState() string { return e.code }

func TestUnavailableLogClass(t *testing.T) {
	t.Run("ST-SUP-RP10-LC43-T06 The warn line of a database that cannot serve now names the SQLSTATE class only", func(t *testing.T) {
		// Security review of PR #499, L1: class 53 (53100 disk full, 53200 out of memory) is 503, and the warn line
		// gave no class, so a full disk looked like an outage.
		var logs bytes.Buffer
		previous, held := slog.Default(), unavailableLog
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		unavailableLog = authz.NewCauseLog(func() time.Time { return tick })
		t.Cleanup(func() { slog.SetDefault(previous); unavailableLog = held })
		const secret = "MARKED-DATABASE-TEXT"
		for i, c := range []struct {
			err   error
			class string
		}{
			{fmt.Errorf("begin: %w", unavailableState{"53100", "could not extend file: " + secret}), "53"},
			{unavailableState{"53200", "out of memory " + secret}, "53"},
			{unavailableState{"57P01", "terminating connection " + secret}, "57"},
			{unavailableState{"08006", secret}, "08"},
			{unavailableState{"5", secret}, "none"},
			{unavailableState{"a!300", secret}, "xx"},
			{errors.Join(errors.New(secret), syscall.ECONNREFUSED), "none"},
		} {
			logs.Reset()
			logUnavailable(context.Background(), fmt.Sprintf("action-%d", i), "begin", c.err)
			line := logs.String()
			if !strings.Contains(line, "command.database.unavailable") || !strings.Contains(line, "sqlstate_class="+c.class+" ") {
				t.Fatalf("the error %v gave the line %q, want the class %s", c.err, line, c.class)
			}
			if strings.Contains(line, secret) || (len(c.class) == 2 && c.class != "xx" && strings.Contains(line, unavailableCode(c.err))) {
				t.Fatalf("the line %q holds the text or the whole SQLSTATE of the error", line)
			}
		}
	})
}

func TestUnavailableLogHeldBack(t *testing.T) {
	t.Run("ST-SUP-RP10-LC43-T07 The warn lines of a step outside Run that the database cannot serve now are held back to one in each LogEvery", func(t *testing.T) {
		// Security review of PR #25, T1 (M8): the tenant gate logs each 503 through LogUnavailable, and with no hold-back
		// an outage logs a line for each call (CWE-779).
		var logs bytes.Buffer
		previous, held := slog.Default(), unavailableLog
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		t.Cleanup(func() { slog.SetDefault(previous); unavailableLog = held })
		now := tick
		clock := func() time.Time { return now }
		refused := errors.Join(errors.New("dial"), syscall.ECONNREFUSED)
		lines := func() []string {
			defer logs.Reset()
			return slices.DeleteFunc(strings.Split(logs.String(), "\n"), func(l string) bool { return !strings.Contains(l, "command.database.unavailable") })
		}
		for name, log := range map[string]*authz.CauseLog{"a log of the caller": authz.NewCauseLog(clock), "a nil log": nil} {
			unavailableLog = authz.NewCauseLog(clock)
			LogUnavailable(context.Background(), log, "gate", "http", refused)
			LogUnavailable(context.Background(), log, "gate", "http", refused)
			if got := lines(); len(got) != 1 || !strings.Contains(got[0], "held_back=0") {
				t.Fatalf("%s: two 503s in one LogEvery gave the lines %q, want one with held_back=0", name, got)
			}
			LogUnavailable(context.Background(), log, "gate", "grpc", refused)
			if got := lines(); len(got) != 1 || !strings.Contains(got[0], "step=grpc") {
				t.Fatalf("%s: the 503 of another step gave the lines %q, want its own line", name, got)
			}
			now = now.Add(authz.LogEvery)
			LogUnavailable(context.Background(), log, "gate", "http", refused)
			if got := lines(); len(got) != 1 || !strings.Contains(got[0], "held_back=1") {
				t.Fatalf("%s: the 503 after LogEvery gave the lines %q, want one with held_back=1", name, got)
			}
			// Security review of PR #25, N3 (M8c): the lines of a log of the caller are held in that log, not in the log of
			// the package, so the package log still lets the same action and step through.
			if ok, _ := unavailableLog.Allow("gate/http"); log != nil && !ok {
				t.Fatalf("%s: the package log holds back gate/http, want the lines held in the log of the caller only", name)
			}
		}
	})
}

// unavailableCode gives the whole SQLSTATE of err, or a text no line holds.
func unavailableCode(err error) string {
	var state unavailableState
	if errors.As(err, &state) && len(state.code) > 2 {
		return state.code
	}
	return "no-code"
}
