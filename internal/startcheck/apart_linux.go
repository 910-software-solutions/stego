package startcheck

import (
	"os"
	"os/exec"
	"syscall"
)

// apart puts cmd in a user, a network and a process namespace of its own, so the program of the service, whose code no
// review of stego saw, reaches no network and no other process of the host by a signal. In a network namespace of its
// own a process has only a loopback device that is down. The user keeps its number, so the program has the same rights on
// files as the caller. The end of the first process of a process namespace ends each process in it, also one that left the
// process group.
func apart(cmd *exec.Cmd) bool {
	user, group := os.Getuid(), os.Getgid()
	cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID
	cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: user, HostID: user, Size: 1}}
	cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: group, HostID: group, Size: 1}}
	return true
}
