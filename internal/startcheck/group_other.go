//go:build !unix

package startcheck

import (
	"os/exec"
	"syscall"
)

// grouped gives the function that ends cmd: this platform has no process groups.
func grouped(cmd *exec.Cmd) func() error {
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	return func() error { return cmd.Process.Kill() }
}
