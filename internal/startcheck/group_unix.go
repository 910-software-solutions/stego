//go:build unix

package startcheck

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// grouped puts cmd in a process group of its own, and gives the function that ends each process of the group, such as one
// that a constructor of a fill started. The function works also after the end of cmd.
func grouped(cmd *exec.Cmd) func() error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return func() error {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); !errors.Is(err, syscall.ESRCH) {
			return err
		}
		return os.ErrProcessDone
	}
}
