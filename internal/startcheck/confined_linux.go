package startcheck

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// nobody is the number of the user and the group of the program in its namespace. It is not 0, so the program loses each
// capability when it starts, also when root runs stego, and cannot leave its root folder.
const nobody = 65532

// confine shuts the program of cmd in: the folder root is its root folder, and it has a user, a network, a process and an
// IPC namespace of its own. So it sees no file, no socket file and no process of the host and no network but a loopback
// device that is down. The end of its first process ends each process that it started.
func confine(cmd *exec.Cmd, root string) error {
	cmd.SysProcAttr.Chroot = root
	cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC
	cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: nobody, HostID: os.Getuid(), Size: 1}}
	cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: nobody, HostID: os.Getgid(), Size: 1}}
	return nil
}

// refusedByHost tells whether err of a start is the answer of a host that gives no such namespace, as a container and an
// account with restricted user namespaces do, or that starts no program of the temporary folder (noexec).
func refusedByHost(err error) bool {
	for _, refusal := range []error{syscall.EPERM, syscall.EACCES, syscall.ENOSPC, syscall.EINVAL, syscall.ENOSYS, syscall.EUSERS} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

// run starts cmd in a session of its own, which has no terminal, waits for its end, and ends each process that it left
// behind. The program gets no open file of stego and no key of the keyring of the session. It ends when stego ends.
func run(cmd *exec.Cmd) (started bool, err error) {
	if err := closeInherited(); err != nil {
		return false, err
	}
	// The end of a process namespace ends each process in it. With none, a process that leaves its group and whose parent
	// ends comes to stego, and not to the first process of the host, so stego can end it.
	open := cmd.SysProcAttr.Cloneflags&syscall.CLONE_NEWPID == 0
	before := map[int]bool{}
	if open {
		before = children()
		_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, setChildSubreaper, 1, 0)
		defer func() { _, _, _ = syscall.Syscall(syscall.SYS_PRCTL, setChildSubreaper, 0, 0) }()
	}
	type result struct {
		started bool
		err     error
	}
	done := make(chan result)
	go func() {
		// The keyring and the signal at the end of the parent belong to one thread. The goroutine never unlocks it, so the
		// thread ends with it and no other part of stego runs on it.
		runtime.LockOSThread()
		_, _, _ = syscall.Syscall(syscall.SYS_KEYCTL, joinSessionKeyring, 0, 0)
		cmd.SysProcAttr.Setsid, cmd.SysProcAttr.Pdeathsig = true, syscall.SIGKILL
		if err := cmd.Start(); err != nil {
			done <- result{false, err}
			return
		}
		done <- result{true, cmd.Wait()}
	}()
	r := <-done
	if r.started {
		_ = killGroup(cmd)
		if open {
			reap(before)
		}
	}
	return r.started, r.err
}

const (
	joinSessionKeyring = 1  // KEYCTL_JOIN_SESSION_KEYRING
	setChildSubreaper  = 36 // PR_SET_CHILD_SUBREAPER
)

// killGroup ends the process group of cmd.
func killGroup(cmd *exec.Cmd) error {
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return os.ErrProcessDone
}

// reap ends each child of stego that is not in before: a process that the program started in a session of its own, which
// the process group does not hold. Each one that ends gives its own children to stego, so reap goes on until none is left.
func reap(before map[int]bool) {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		left := false
		for pid := range children() {
			if !before[pid] {
				left = true
				_ = syscall.Kill(pid, syscall.SIGKILL)
				_, _ = syscall.Wait4(pid, nil, 0, nil)
			}
		}
		if !left {
			return
		}
	}
}

// children gives the processes whose parent is stego.
func children() map[int]bool {
	found := map[int]bool{}
	names, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		// The name of the program is in parentheses and can hold each character. The state and the parent come after it.
		_, rest, _ := strings.Cut(string(data[strings.LastIndexByte(string(data), ')')+1:]), " ")
		fields := strings.Fields(rest)
		pid, err := strconv.Atoi(filepath.Base(filepath.Dir(name)))
		if err == nil && len(fields) > 1 && fields[1] == strconv.Itoa(os.Getpid()) {
			found[pid] = true
		}
	}
	return found
}

// closeInherited keeps each file that the caller of stego left open from the programs that stego starts. Go marks the
// files that stego opens itself.
func closeInherited() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if fd, err := strconv.Atoi(entry.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	return nil
}
