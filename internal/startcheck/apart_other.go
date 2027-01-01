//go:build !linux

package startcheck

import "os/exec"

// apart gives false: only Linux can start a process with no network.
func apart(*exec.Cmd) bool { return false }
