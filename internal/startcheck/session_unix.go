//go:build unix && !linux

package startcheck

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// ownSession gives the program a session of its own, which has no terminal.
func ownSession(attributes *syscall.SysProcAttr) { attributes.Setsid = true }

// killGroup ends the process group of cmd.
func killGroup(cmd *exec.Cmd) error {
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return os.ErrProcessDone
}
