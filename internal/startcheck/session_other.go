//go:build !unix

package startcheck

import (
	"os/exec"
	"syscall"
)

func ownSession(*syscall.SysProcAttr) {}

// killGroup ends cmd: this platform has no process groups.
func killGroup(cmd *exec.Cmd) error { return cmd.Process.Kill() }
