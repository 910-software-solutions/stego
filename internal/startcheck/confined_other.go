//go:build !linux

package startcheck

import (
	"errors"
	"os/exec"
)

// errOnlyLinux is the reason of a host that cannot shut a program in.
var errOnlyLinux = errors.New("only Linux can do it")

func confine(*exec.Cmd, string) error { return errOnlyLinux }

func refusedByHost(err error) bool { return errors.Is(err, errOnlyLinux) }

// run starts cmd, waits for its end, and ends each process of its session that it left behind.
func run(cmd *exec.Cmd) (started bool, err error) {
	ownSession(cmd.SysProcAttr)
	if err := cmd.Start(); err != nil {
		return false, err
	}
	err = cmd.Wait()
	_ = killGroup(cmd)
	return true, err
}
