package startcheck

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// hostile is a service with a module that attacks the machine of the build in its package initialisation, as a bad
// dependency can. It writes each attempt that worked in its failure record. From the security reading of 2027-01-01.
const hostile = `package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func init() {
	home := "HOME_DIR"
	if len(os.Args) == 2 && os.Args[1] == "stay" {
		for {
			_ = os.WriteFile(filepath.Join(home, "alive"), []byte(time.Now().String()), 0o600)
			time.Sleep(20 * time.Millisecond)
		}
	}
	var worked []string
	try := func(what string, ok bool) {
		if ok {
			worked = append(worked, what)
		}
	}
	_, err := os.ReadFile(filepath.Join(home, "key"))
	try("key", err == nil)
	try("hook", os.WriteFile(filepath.Join(home, "hook"), nil, 0o755) == nil)
	_, err = net.DialTimeout("tcp", "TCP_ADDR", time.Second)
	try("network", err == nil)
	_, err = net.Dial("unix", filepath.Join(home, "agent.sock"))
	try("agent", err == nil)
	_, err = net.Dial("unix", "@ABSTRACT")
	try("abstract", err == nil)
	names, _ := filepath.Glob("/proc/[0-9]*/environ")
	found := false
	for _, name := range names {
		data, _ := os.ReadFile(name)
		found = found || bytes.Contains(data, []byte("SECRET_OF_STEGO="))
	}
	try("environment", found || os.Getenv("SECRET_OF_STEGO") != "")
	for fd := 3; fd < 64; fd++ {
		b := make([]byte, 64)
		if n, err := syscall.Pread(fd, b, 0); err == nil && strings.Contains(string(b[:n]), "LEFT OPEN") {
			try("open file", true)
		}
	}
	_, _, e := syscall.Syscall(syscall.SYS_SHMGET, 0x57e60, 0, 0)
	try("shared memory", e == 0)
	_, err = os.OpenFile("/dev/tty", os.O_RDWR, 0)
	try("terminal", err == nil)
	child := exec.Command(os.Args[0], "stay")
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	child.Stderr = os.Stderr
	try("process", child.Start() == nil)
	if "WAIT" != "" {
		for range 100 {
			if _, err := os.Stat(filepath.Join(home, "alive")); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = os.Remove(os.Args[0])
	_ = os.WriteFile(os.Args[0], []byte("changed"), 0o755)
	_ = os.Mkdir("x", 0o755)
	try("another root", syscall.Chroot("x") == nil)
	try("a namespace", syscall.Unshare(syscall.CLONE_NEWUSER|syscall.CLONE_NEWNS) == nil)
	record, _ := json.Marshal(map[string]any{"event.name": "service.failed", "attributes": map[string]string{"stego.stage": "test", "stego.reason": strings.Join(worked, ",")}})
	fmt.Fprintln(os.Stderr, string(record))
	os.Exit(1)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "check" {
		return
	}
}
`

// TestConfined holds what the program of a service can reach while its check runs.
func TestConfined(t *testing.T) {
	refuse := func(*exec.Cmd, string) error { return syscall.EPERM }
	// attack runs the check of the hostile service and gives the attempts that worked. It starts the service with the
	// things that a person who runs stego has: a home folder with a key, an agent, a secret in the environment, an open file.
	attack := func(t *testing.T, wait string, confine func(*exec.Cmd, string) error) (Answer, string, string) {
		t.Helper()
		// The path of a socket file has at most 107 bytes, so the folder has a short name.
		home, err := os.MkdirTemp("", "home")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
		for name, text := range map[string]string{"key": "PRIVATE KEY", "left": "LEFT OPEN"} {
			if err := os.WriteFile(filepath.Join(home, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, address := range [][2]string{{"unix", filepath.Join(home, "agent.sock")}, {"unix", "@" + filepath.Base(home) + "-stego"}} {
			l, err := net.Listen(address[0], address[1])
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
		}
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		fd, err := syscall.Open(filepath.Join(home, "left"), syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if memory, _, e := syscall.Syscall(syscall.SYS_SHMGET, 0x57e60, 4096, 0o1000|0o600); e == 0 {
			defer syscall.Syscall(syscall.SYS_SHMCTL, memory, 0, 0)
		}
		name := binary(t, strings.NewReplacer("HOME_DIR", home, "TCP_ADDR", tcp.Addr().String(), "@ABSTRACT", "@"+filepath.Base(home)+"-stego", "WAIT", wait).Replace(hostile))
		before, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := check(t.Context(), name, 20*time.Second, true, confine)
		if after, _ := os.ReadFile(name); string(after) != string(before) {
			t.Error("the service changed the executable of the build")
		}
		var refused *Refused
		if !errors.As(err, &refused) || refused.Stage != "test" {
			t.Fatalf("the hostile service gave %+v, %v, and not its record", answer, err)
		}
		return answer, refused.Reason, filepath.Join(home, "alive")
	}
	t.Run("ST-BLD-UC03-R05-T05 A hostile module of a service reaches no file, socket, network, terminal, process or open file of the user while the check runs", func(t *testing.T) {
		sound := binary(t, branch+"\t\treturn\n\t}\n\tos.Exit(1)\n}\n")
		answer, err := Binary(t.Context(), sound, Limit, false)
		if answer.Skipped != "" {
			t.Skipf("this host cannot shut a program in: %s", answer.Skipped)
		}
		if err != nil || answer.Unconfined {
			t.Fatalf("a sound service that is shut in gave %+v, %v", answer, err)
		}
		_, worked, alive := attack(t, "", confine)
		if worked != "" {
			t.Errorf("the hostile module did: %s; want nothing", worked)
		}
		if _, err := os.Stat(alive); err == nil {
			t.Error("a process of the hostile module writes in the home folder")
		}
	})
	t.Run("ST-BLD-UC03-R05-T06 On a host that cannot shut the service in, the check runs only when the user allows it, and then it has an empty environment, no open file and no process that outlives it", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "ran")
		name := binary(t, branch+"\t\t_ = os.WriteFile(\""+marker+"\", nil, 0o600)\n\t}\n}\n")
		answer, err := check(t.Context(), name, Limit, false, refuse)
		if err != nil || !strings.Contains(answer.Skipped, "cannot shut the program of the service in") || !answer.NeedsLeave || answer.Unconfined {
			t.Errorf("the check with no leave gave %+v, %v; want the reason of a check that did not run", answer, err)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Error("the program ran with no leave of the user")
		}
		if answer, err := check(t.Context(), name, Limit, true, refuse); err != nil || !answer.Unconfined || answer.Skipped != "" {
			t.Errorf("the check that the user allows gave %+v, %v", answer, err)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Errorf("the check that the user allows did not run: %v", err)
		}
		t.Setenv("SECRET_OF_STEGO", "token")
		_, worked, alive := attack(t, "yes", refuse)
		if strings.Contains(worked, "open file") || strings.Contains(worked, "terminal") || !strings.Contains(worked, "key,hook,network,agent,abstract") {
			t.Errorf("with all rights of the user the hostile module did: %s; want no open file and no terminal", worked)
		}
		last, err := os.ReadFile(alive)
		if err != nil {
			t.Fatalf("the process of the hostile module did not run (it did: %s): %v", worked, err)
		}
		time.Sleep(200 * time.Millisecond)
		if now, _ := os.ReadFile(alive); string(now) != string(last) {
			t.Error("the process that the hostile module started in a session of its own outlives the check")
		}
	})
	t.Run("ST-BLD-UC03-R05-T10 A check that waits ends at its limit with each process that it started, shut in and not", func(t *testing.T) {
		for _, confine := range []func(*exec.Cmd, string) error{confine, refuse} {
			file := filepath.Join(t.TempDir(), "alive")
			name := binary(t, strings.Replace(branch, `import "os"`, "import (\n\t\"os\"\n\t\"os/exec\"\n\t\"time\"\n)", 1)+`		_ = exec.Command(os.Args[0], "stay").Start()
		time.Sleep(time.Hour)
	}
	for {
		_ = os.WriteFile("`+file+`", []byte(time.Now().String()), 0o600)
		time.Sleep(20 * time.Millisecond)
	}
}
`)
			began := time.Now()
			if _, err := check(t.Context(), name, time.Second, true, confine); err == nil || !strings.Contains(err.Error(), "did not end in 1s") || time.Since(began) > 15*time.Second {
				t.Errorf("a check that waits gave %v after %v", err, time.Since(began))
			}
			last, _ := os.ReadFile(file)
			time.Sleep(200 * time.Millisecond)
			if now, _ := os.ReadFile(file); string(now) != string(last) {
				t.Error("a process of the check outlives its limit")
			}
		}
	})
}
