// Package startcheck runs the check of the start of a service: its binary with the one argument check, which makes each
// part of the start that needs no setting and ends (service.Check of the runtime library). A service that would stop at
// its start is refused when it is built or generated, not in the cluster. The check follows the configuration test of
// servers, such as nginx -t: the program itself reads its configuration, answers with its exit status and serves nothing.
package startcheck

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
)

// Limit is the time limit of the check. It opens no connection and waits for nothing, so it ends in less than a second;
// a check that is still running then has a package initialisation, or a constructor of a fill, that waits.
const Limit = time.Minute

// buildLimit is the time limit of the build of the check of a project, whose first build compiles each module.
const buildLimit = 5 * time.Minute

// outputLimit bounds what is kept of the output of the check, and textLimit each text of its record.
const (
	outputLimit = 1 << 20
	textLimit   = 1024
)

// Refused is the answer of a service that would stop at its start: the parts of its failure record.
type Refused struct{ Stage, Fault, Object, Reason, Remedy string }

func (r *Refused) Error() string {
	text := "the service would stop at its start, at the stage " + r.Stage
	if r.Fault != "" {
		text += ", with the fault " + r.Fault
	}
	if r.Object != "" {
		text += " of " + r.Object
	}
	for _, part := range []string{r.Reason, r.Remedy} {
		if part != "" {
			text += ": " + part
		}
	}
	return text
}

// Answer is what a caller tells its user of a check that gave no error. Skipped is the reason of a check that did not run,
// else empty, and NeedsLeave tells that it did not run because this host cannot shut the program in and the user did not
// allow it to run there all the same. Unconfined tells that the program ran with all rights of the user, as the user
// allowed it.
type Answer struct {
	Skipped    string
	NeedsLeave bool
	Unconfined bool
}

// Binary runs the check of the binary name with an empty environment and the time limit limit. The binary holds code that
// stego does not know, such as a fill and each module of the service, so it runs shut in (confine): its root folder is a
// new one that holds the program alone, and it has no network, no terminal and no process or open file of the host. Where
// the host cannot do that, the check does not run, and Skipped of the answer gives the reason; with unconfined, which only
// the user can choose, it runs there with all rights of the user. Skipped also tells that the binary is for another
// platform. The error tells that the service would stop at its start. No process of the check outlives it on Linux.
func Binary(ctx context.Context, name string, limit time.Duration, unconfined bool) (Answer, error) {
	return check(ctx, name, limit, unconfined, confine)
}

// check is Binary with the function that shuts the program in, which a test gives.
func check(ctx context.Context, name string, limit time.Duration, unconfined bool, confine func(*exec.Cmd, string) error) (answer Answer, err error) {
	info, err := buildinfo.ReadFile(name)
	if err != nil {
		return answer, fmt.Errorf("the check of the start cannot read the build record of the binary: %w", err)
	}
	platform := map[string]string{}
	for _, setting := range info.Settings {
		platform[setting.Key] = setting.Value
	}
	if platform["GOOS"] != runtime.GOOS || platform["GOARCH"] != runtime.GOARCH {
		answer.Skipped = fmt.Sprintf("the binary is built for %s/%s and this host is %s/%s", platform["GOOS"], platform["GOARCH"], runtime.GOOS, runtime.GOARCH)
		return answer, nil
	}
	root, err := os.MkdirTemp("", "stego-start-check-")
	if err != nil {
		return answer, err
	}
	defer os.RemoveAll(root)
	// The binary of a service is a static one, so a copy of it is all that its root folder needs. The program can change
	// the copy and never the binary itself.
	if err := copyProgram(filepath.Join(root, "service"), name); err != nil {
		return answer, err
	}
	if err := os.Mkdir(filepath.Join(root, "empty"), 0o700); err != nil {
		return answer, err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var output *bounded
	// start runs the check, shut in or not, and waits for its end.
	start := func(shut bool) (started bool, err error) {
		output = &bounded{left: outputLimit}
		program, folder := filepath.Join(root, "service"), filepath.Join(root, "empty")
		if shut {
			program, folder = "/service", "/empty"
		}
		cmd := exec.CommandContext(ctx, program, "check")
		// An empty environment, not a nil one, which would be the environment of this process with its secrets.
		cmd.Dir, cmd.Env = folder, []string{}
		cmd.Stdout, cmd.Stderr = io.Discard, output
		cmd.WaitDelay = 2 * time.Second
		cmd.SysProcAttr = &syscall.SysProcAttr{}
		cmd.Cancel = func() error { return killGroup(cmd) }
		if shut {
			if err := confine(cmd, root); err != nil {
				return false, err
			}
		}
		started, err = run(cmd)
		if errors.Is(err, exec.ErrWaitDelay) {
			// The check passed, and only a process that it left behind held its output open.
			err = nil
		}
		return started, err
	}
	started, err := start(true)
	if !started && refusedByHost(err) && ctx.Err() == nil {
		if !unconfined {
			answer.NeedsLeave = true
			answer.Skipped = "this host cannot shut the program of the service in, and the program holds the code of each module of the service: " + printable(err.Error())
			return answer, nil
		}
		answer.Unconfined = true
		started, err = start(false)
	}
	var exit *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return Answer{}, fmt.Errorf("the check of the start did not end in %s: a package initialisation or a constructor of a fill waits; it must not wait, open a connection or read a file", limit)
	case ctx.Err() != nil:
		return Answer{}, ctx.Err()
	case !started, err != nil && !errors.As(err, &exit):
		return Answer{}, fmt.Errorf("the check of the start cannot run the binary: %w", err)
	case err == nil:
		return answer, nil
	}
	return Answer{}, refusal(output.kept.Bytes(), exit)
}

// copyProgram copies the program from into the new file to.
func copyProgram(to, from string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	file, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o500)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, source)
	return errors.Join(err, file.Close())
}

// refusal gives the error of a check that ended with exit: the last failure record of its output, or, when it wrote none,
// as for a panic in the package initialisation of a fill, the first line of the panic. The environment of the check is
// empty, so no text of it holds a setting.
func refusal(output []byte, exit *exec.ExitError) error {
	var refused *Refused
	panicked := ""
	for _, line := range bytes.Split(output, []byte("\n")) {
		var record struct {
			Event      string         `json:"event.name"`
			Attributes map[string]any `json:"attributes"`
		}
		if json.Unmarshal(line, &record) == nil && record.Event == "service.failed" {
			text := func(key string) string {
				value, _ := record.Attributes[key].(string)
				return printable(value)
			}
			refused = &Refused{Stage: text("stego.stage"), Fault: text("stego.fault"), Object: text("stego.object"), Reason: text("stego.reason"), Remedy: text("stego.remedy")}
		}
		if panicked == "" && (bytes.HasPrefix(line, []byte("panic: ")) || bytes.HasPrefix(line, []byte("fatal error: "))) {
			panicked = printable(string(line))
		}
	}
	if refused != nil {
		return refused
	}
	if panicked != "" {
		return fmt.Errorf("the service would stop at its start with a panic that no part of it takes, such as one in the package initialisation of a fill: %s", panicked)
	}
	return fmt.Errorf("the service would stop at its start: the check ended with %s and wrote no failure record", exit)
}

// Project builds the service whose main package is the folder target of the module folder module, and runs its check. It
// uses goCommand, or the go command of PATH when it is empty, and the module cache of the host, offline. It writes nothing
// in the project. The build goes to the build cache of the user, as each go command does, so the next check compiles only
// what changed. Skipped of the answer tells why the check cannot run: the generated main.go holds no check, or the
// service cannot be built here, such as before stego deps has loaded its modules. unconfined is that of Binary.
func Project(ctx context.Context, module, target, goCommand string, unconfined bool) (answer Answer, err error) {
	if !Holds(filepath.Join(module, target)) {
		return Answer{Skipped: "the generated main.go holds no check of the start"}, nil
	}
	if goCommand == "" {
		goCommand = "go"
	}
	dir, err := os.MkdirTemp("", "stego-start-build-")
	if err != nil {
		return answer, err
	}
	defer os.RemoveAll(dir)
	binary := filepath.Join(dir, "service")
	building, cancel := context.WithTimeout(ctx, buildLimit)
	defer cancel()
	output := bounded{left: outputLimit}
	cmd := exec.CommandContext(building, goCommand, "build", "-trimpath", "-buildvcs=false", "-ldflags=-w", "-o", binary, "./"+filepath.ToSlash(filepath.Clean(target)))
	cmd.Dir, cmd.Env = module, goEnvironment(dir)
	cmd.Stdout, cmd.Stderr = io.Discard, &output
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return answer, ctx.Err()
		}
		if building.Err() != nil {
			return Answer{Skipped: fmt.Sprintf("the service was not built in %s", buildLimit)}, nil
		}
		reason, fault := "the service cannot be built here offline", firstFault(output.kept.String(), err)
		if strings.Contains(fault, "GOPROXY=off") || strings.Contains(fault, "go.sum") || strings.Contains(fault, "updates to go.mod") {
			reason += ", because this machine does not hold each Go module of it (stego deps resolves them, and go mod download loads them)"
		}
		return Answer{Skipped: reason + ": " + fault}, nil
	}
	return Binary(ctx, binary, Limit, unconfined)
}

// goEnvironment gives the environment of the go command of the check. The build is offline, for this host, and changes no
// module file. The go command keeps its own counters in the new folder dir and not in the home folder, since a check
// writes nothing that its caller did not ask for; the environment file of the user stays in force.
func goEnvironment(dir string) []string {
	env := append(os.Environ(), "GOPROXY=off", "GOVCS=*:off", "GOFLAGS=-mod=readonly", "GOWORK=off", "GOTOOLCHAIN=local", "GOCACHEPROG=",
		"GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "XDG_CONFIG_HOME="+dir)
	if config, err := os.UserConfigDir(); err == nil && os.Getenv("GOENV") == "" {
		env = append(env, "GOENV="+filepath.Join(config, "go", "env"))
	}
	return env
}

// Holds tells whether the main package in the folder dir is a generated one whose binary takes the argument check. Any
// other program would start with it.
func Holds(dir string) bool {
	main, err := os.ReadFile(filepath.Join(dir, "main.go"))
	return err == nil && compiler.HoldsStartCheck(main)
}

// firstFault gives the first line of the output of go build that names a fault.
func firstFault(output string, err error) string {
	for _, line := range strings.Split(output, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "go: downloading ") {
			// The command that go names on the next line is not part of the reason.
			line, _, _ = strings.Cut(line, "; to add it")
			line, _, _ = strings.Cut(line, "; to update it")
			return printable(line)
		}
	}
	return printable(err.Error())
}

// printable gives text on one line, at most textLimit bytes, with a question mark for each control character.
func printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	if len(text) > textLimit {
		text = strings.ToValidUTF8(text[:textLimit], "") + "..."
	}
	return text
}

// bounded keeps the first bytes of an output, and takes and drops the rest.
type bounded struct {
	// kept is no embedded field: its method ReadFrom would take the whole output.
	kept bytes.Buffer
	left int
}

func (b *bounded) Write(data []byte) (int, error) {
	n := min(len(data), b.left)
	b.left -= n
	b.kept.Write(data[:n])
	return len(data), nil
}
