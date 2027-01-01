package startcheck

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// branch is the start of a generated main.go that takes the argument check.
const branch = "package main\n\nimport \"os\"\n\nfunc main() {\n\tif len(os.Args) == 2 && os.Args[1] == \"check\" {\n"

// module writes a Go module with the main package in the folder out, and gives its folder.
func module(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files["go.mod"] = "module example.com/checked\n\ngo 1.26\n" + files["go.mod"]
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// binary builds the main package of source for the platform env, or for this host.
func binary(t *testing.T, source string, env ...string) string {
	t.Helper()
	root := module(t, map[string]string{"out/main.go": source})
	name := filepath.Join(t.TempDir(), "service")
	cmd := exec.Command("go", "build", "-o", name, "./out")
	cmd.Dir, cmd.Env = root, append(append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=-mod=readonly"), env...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	return name
}

func TestBinary(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://setting-of-the-host")
	t.Run("ST-BLD-UC03-R05-T01 The check of a built binary gives the stage, the fault, the object, the reason and the remedy of its failure record, and the binary sees no setting of the caller", func(t *testing.T) {
		name := binary(t, branch+`		if len(os.Environ()) != 0 || len(os.Args) != 2 {
			os.Stderr.WriteString(os.Getenv("DATABASE_URL"))
			os.Exit(3)
		}
		if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
			os.Exit(4)
		}
		os.Stderr.WriteString("{\"event.name\":\"telemetry.runtime.started\"}\n")
		os.Stderr.WriteString("{\"event.name\":\"service.failed\",\"attributes\":{\"stego.stage\":\"service.run\",\"stego.fault\":\"declaration.destinations\",\"stego.object\":\"outbox_worker\",\"stego.remedy\":\"declare fewer\\u001b destinations\",\"stego.reason\":\"at most 32\"}}\n")
		os.Exit(1)
	}
}
`)
		answer, err := Binary(t.Context(), name, Limit)
		var refused *Refused
		if answer.Skipped != "" || !errors.As(err, &refused) {
			t.Fatalf("the check gave %q, %v; want a refusal", answer.Skipped, err)
		}
		if want := (Refused{Stage: "service.run", Fault: "declaration.destinations", Object: "outbox_worker", Reason: "at most 32", Remedy: "declare fewer? destinations"}); *refused != want {
			t.Errorf("the refusal is %+v, want %+v", *refused, want)
		}
		if want := "the service would stop at its start, at the stage service.run, with the fault declaration.destinations of outbox_worker: at most 32: declare fewer? destinations"; err.Error() != want {
			t.Errorf("the refusal reads %q, want %q", err, want)
		}
	})
	t.Run("ST-BLD-UC03-R05-T02 A panic that no part of the start takes, an end with no record and a check that waits each give an error with no Go stack", func(t *testing.T) {
		for _, c := range []struct{ name, source, want string }{
			{"a panic of the package initialisation", branch + "\t\treturn\n\t}\n}\n\nvar _ = func() int { panic(\"the fill has no table\") }()\n", "panic: the fill has no table"},
			{"no record", branch + "\t\tos.Stderr.WriteString(\"no record\")\n\t\tos.Exit(7)\n\t}\n}\n", "exit status 7 and wrote no failure record"},
			{"a wait", branch + "\t\tselect {\n\t\tcase <-time.After(time.Hour):\n\t\t}\n\t}\n}\n", "did not end in 300ms"},
		} {
			source := c.source
			if strings.Contains(source, "time.") {
				source = strings.Replace(source, `import "os"`, "import (\n\t\"os\"\n\t\"time\"\n)", 1)
			}
			limit := Limit
			if c.name == "a wait" {
				limit = 300 * time.Millisecond
			}
			answer, err := Binary(t.Context(), binary(t, source), limit)
			if answer.Skipped != "" || err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "goroutine") {
				t.Errorf("%s gave %q, %v; want an error with %q", c.name, answer.Skipped, err, c.want)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := Binary(ctx, binary(t, branch+"\t}\n}\n"), Limit); !errors.Is(err, context.Canceled) {
			t.Errorf("a stopped caller gave %v", err)
		}
	})
	t.Run("ST-BLD-UC03-R05-T03 A sound service passes, and a binary of another platform is not run and gives the reason", func(t *testing.T) {
		if answer, err := Binary(t.Context(), binary(t, branch+"\t\treturn\n\t}\n\tos.Exit(1)\n}\n"), Limit); answer.Skipped != "" || err != nil {
			t.Errorf("a sound service gave %q, %v", answer.Skipped, err)
		}
		other := "arm64"
		if runtime.GOARCH == other {
			other = "amd64"
		}
		answer, err := Binary(t.Context(), binary(t, branch+"\t\tos.Exit(1)\n\t}\n}\n", "GOARCH="+other), Limit)
		if want := "the binary is built for " + runtime.GOOS + "/" + other + " and this host is " + runtime.GOOS + "/" + runtime.GOARCH; err != nil || answer.Skipped != want {
			t.Errorf("a binary of another platform gave %q, %v; want %q", answer.Skipped, err, want)
		}
	})
}

// TestApart holds what the program of a service can reach while its check runs.
func TestApart(t *testing.T) {
	host, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	dial := binary(t, strings.Replace(branch, `import "os"`, "import (\n\t\"net\"\n\t\"os\"\n)", 1)+`		if _, err := net.Dial("tcp", "`+host.Addr().String()+`"); err != nil {
			os.Exit(5)
		}
		return
	}
}
`)
	open := func(*exec.Cmd) bool { return false }
	t.Run("ST-BLD-UC03-R05-T05 The program of the service reaches no network while its check runs, and a host that cannot take the network away is told in the answer", func(t *testing.T) {
		if answer, err := check(t.Context(), dial, Limit, open); err != nil || answer.Open == "" || answer.Skipped != "" {
			t.Errorf("with the network of the host the program gave %+v, %v; want a sound service and the reason of the open network", answer, err)
		}
		answer, err := Binary(t.Context(), dial, Limit)
		if answer.Open != "" {
			t.Skipf("this host starts no process with no network: %s", answer.Open)
		}
		if err == nil || !strings.Contains(err.Error(), "exit status 5") {
			t.Errorf("the program of the service reached the port of the host: %+v, %v", answer, err)
		}
	})
	t.Run("ST-BLD-UC03-R05-T06 A process that the program starts ends with the check, when the check passes and at the time limit", func(t *testing.T) {
		for _, c := range []struct {
			name, session, end string
			apart              func(*exec.Cmd) bool
		}{
			{"a check that passes", "", "return", open},
			{"a check at its limit", "", "select {\n\t\tcase <-time.After(time.Hour):\n\t\t}", open},
			{"a check that passes, and a process with a session of its own", "child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}", "return", apart},
		} {
			file := filepath.Join(t.TempDir(), "alive")
			name := binary(t, `package main

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

var _ = syscall.SIGTERM

func main() {
	if len(os.Args) == 2 && os.Args[1] == "check" {
		child := exec.Command("/proc/self/exe", "stay")
		child.Stderr = os.Stderr
		`+c.session+`
		if err := child.Start(); err != nil {
			os.Exit(6)
		}
		for range 100 {
			if _, err := os.Stat("`+file+`"); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		`+c.end+`
	}
	for {
		_ = os.WriteFile("`+file+`", []byte(time.Now().String()), 0o600)
		time.Sleep(20 * time.Millisecond)
	}
}
`)
			answer, err := check(t.Context(), name, 3*time.Second, c.apart)
			if c.session != "" && answer.Open != "" {
				t.Skipf("this host gives no process namespace: %s", answer.Open)
			}
			if limited := strings.Contains(c.end, "select"); limited != (err != nil) {
				t.Errorf("%s gave %+v, %v", c.name, answer, err)
			}
			before, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("%s: the process of the program did not run: %v", c.name, err)
			}
			time.Sleep(200 * time.Millisecond)
			if after, _ := os.ReadFile(file); string(after) != string(before) {
				t.Errorf("%s: the process that the program started still runs", c.name)
			}
		}
	})
}

func TestProject(t *testing.T) {
	refusing := branch + "\t\tos.Exit(1)\n\t}\n}\n"
	t.Run("ST-BLD-UC03-R05-T04 The check of a project builds its service offline, writes nothing in the project and refuses a service that stops", func(t *testing.T) {
		root := module(t, map[string]string{"out/main.go": refusing})
		before := names(t, root)
		answer, err := Project(t.Context(), root, "out", "")
		if answer.Skipped != "" || err == nil || !strings.Contains(err.Error(), "would stop at its start") {
			t.Errorf("a service that stops gave %q, %v", answer.Skipped, err)
		}
		if after := names(t, root); after != before {
			t.Errorf("the check changed the files of the project:\n%s\nwant\n%s", after, before)
		}
	})
	t.Run("ST-BLD-UC03-R05-T07 The check of a project keeps its compiled packages in the build cache of the user for the next check, and writes nothing in the home folder", func(t *testing.T) {
		home, cache := t.TempDir(), t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("XDG_CACHE_HOME", "")
		t.Setenv("GOENV", "")
		t.Setenv("GOPATH", t.TempDir())
		t.Setenv("GOCACHE", cache)
		root := module(t, map[string]string{"out/main.go": branch + "\t\treturn\n\t}\n}\n"})
		if answer, err := Project(t.Context(), root, "out", ""); answer.Skipped != "" || err != nil {
			t.Fatalf("a sound service gave %q, %v", answer.Skipped, err)
		}
		again := exec.Command("go", "build", "-x", "-trimpath", "-buildvcs=false", "-ldflags=-w", "-o", filepath.Join(t.TempDir(), "service"), "./out")
		again.Dir, again.Env = root, goEnvironment(t.TempDir())
		if output, err := again.CombinedOutput(); err != nil || strings.Contains(string(output), "/compile ") {
			t.Errorf("a second build compiles a package that the cache holds: %v\n%s", err, output)
		}
		if files := names(t, home); files != "" {
			t.Errorf("the check wrote in the home folder:\n%s", files)
		}
	})
	t.Run("ST-BLD-UC03-R05-T08 A project that cannot be built offline, or whose main package takes no argument check, is not checked and gives the reason", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			files map[string]string
			tool  string
			want  string
		}{
			{"a module that the cache does not hold", map[string]string{"go.mod": "\nrequire example.com/absent v1.0.0\n",
				"out/main.go": strings.Replace(refusing, `import "os"`, "import (\n\t\"os\"\n\n\t_ \"example.com/absent\"\n)", 1)}, "", "cannot be built here offline, because this machine does not hold each Go module of it (stego deps resolves them, and go mod download loads them): "},
			{"code that does not compile", map[string]string{"out/main.go": refusing + "\nvar x int = \"\"\n"}, "", "cannot be built here offline: out/main.go:"},
			{"no go command", map[string]string{"out/main.go": refusing}, "stego-has-no-such-go-command", "executable file not found"},
			{"another program", map[string]string{"out/main.go": "package main\n\nimport \"os\"\n\nfunc main() { os.Exit(1) }\n"}, "", "holds no check of the start"},
			{"no main package", map[string]string{"other/main.go": refusing}, "", "holds no check of the start"},
		} {
			answer, err := Project(t.Context(), module(t, c.files), "out", c.tool)
			if err != nil || !strings.Contains(answer.Skipped, c.want) {
				t.Errorf("%s gave %q, %v; want the reason %q", c.name, answer.Skipped, err, c.want)
			}
		}
	})
}

// names lists each file below root with its content.
func names(t *testing.T, root string) string {
	t.Helper()
	var out strings.Builder
	if err := filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(name)
		out.WriteString(name + "\n" + string(content) + "\n")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
