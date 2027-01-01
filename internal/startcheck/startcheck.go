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

// Binary runs the check of the binary name in a new empty folder, with an empty environment and the time limit limit. It
// gives a reason in skipped when the binary cannot run on this host, and an error when the service would stop at its
// start.
func Binary(ctx context.Context, name string, limit time.Duration) (skipped string, err error) {
	name, err = filepath.Abs(name)
	if err != nil {
		return "", err
	}
	info, err := buildinfo.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("the check of the start cannot read the build record of the binary: %w", err)
	}
	platform := map[string]string{}
	for _, setting := range info.Settings {
		platform[setting.Key] = setting.Value
	}
	if platform["GOOS"] != runtime.GOOS || platform["GOARCH"] != runtime.GOARCH {
		return fmt.Sprintf("the binary is built for %s/%s and this host is %s/%s", platform["GOOS"], platform["GOARCH"], runtime.GOOS, runtime.GOARCH), nil
	}
	dir, err := os.MkdirTemp("", "stego-start-check-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	output := bounded{left: outputLimit}
	cmd := exec.CommandContext(ctx, name, "check")
	// An empty environment, not a nil one, which would be the environment of this process with its secrets.
	cmd.Dir, cmd.Env = dir, []string{}
	cmd.Stdout, cmd.Stderr = io.Discard, &output
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return "", fmt.Errorf("the check of the start did not end in %s: a package initialisation or a constructor of a fill waits; it must not wait, open a connection or read a file", limit)
	case ctx.Err() != nil:
		return "", ctx.Err()
	case err == nil:
		return "", nil
	case !errors.As(err, &exit):
		return "", fmt.Errorf("the check of the start cannot run the binary: %w", err)
	}
	return "", refusal(output.kept.Bytes(), exit)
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
// uses goCommand, or the go command of PATH when it is empty, and the module cache of the host, offline, and writes
// nothing in the project, in the home folder or in the build cache. It gives a reason in skipped when the check cannot run: the generated main.go holds no check, or
// the service cannot be built here, such as before stego deps has loaded its modules.
func Project(ctx context.Context, module, target, goCommand string) (skipped string, err error) {
	if !Holds(filepath.Join(module, target)) {
		return "the generated main.go holds no check of the start", nil
	}
	if goCommand == "" {
		goCommand = "go"
	}
	dir, err := os.MkdirTemp("", "stego-start-build-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	binary := filepath.Join(dir, "service")
	building, cancel := context.WithTimeout(ctx, buildLimit)
	defer cancel()
	env := goEnvironment(dir)
	query := exec.CommandContext(building, goCommand, "env", "GOCACHE")
	query.Dir, query.Env = module, env
	cache, err := query.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "the go command gives no build cache: " + printable(err.Error()), nil
	}
	view, err := cacheView(strings.TrimSpace(string(cache)), filepath.Join(dir, "cache"))
	if err != nil {
		return "", err
	}
	output := bounded{left: outputLimit}
	cmd := exec.CommandContext(building, goCommand, "build", "-trimpath", "-buildvcs=false", "-ldflags=-w", "-o", binary, "./"+filepath.ToSlash(filepath.Clean(target)))
	cmd.Dir, cmd.Env = module, append(env, "GOCACHE="+view)
	cmd.Stdout, cmd.Stderr = io.Discard, &output
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if building.Err() != nil {
			return fmt.Sprintf("the service was not built in %s", buildLimit), nil
		}
		return "the service cannot be built here offline: " + firstFault(output.kept.String(), err), nil
	}
	return Binary(ctx, binary, Limit)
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

// cacheView makes the new folder view a view of the build cache cache of the user: it holds each entry, so a package that
// the user has compiled is not compiled again, and it takes what the build adds, so the build changes nothing in cache. An
// entry of an action, which a build can write again, is a copy, and an output, whose name is its content, is a link. An
// entry that cannot be read is left out, and its package is compiled. The view of no cache is empty.
func cacheView(cache, view string) (string, error) {
	if err := os.Mkdir(view, 0o700); err != nil {
		return "", err
	}
	folders, err := os.ReadDir(cache)
	if err != nil {
		return view, nil
	}
	for _, folder := range folders {
		if !folder.IsDir() || len(folder.Name()) != 2 {
			continue
		}
		if err := os.Mkdir(filepath.Join(view, folder.Name()), 0o700); err != nil {
			return "", err
		}
		entries, err := os.ReadDir(filepath.Join(cache, folder.Name()))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			from, to := filepath.Join(cache, folder.Name(), entry.Name()), filepath.Join(view, folder.Name(), entry.Name())
			if strings.HasSuffix(entry.Name(), "-d") {
				_ = os.Symlink(from, to)
			} else if data, err := os.ReadFile(from); strings.HasSuffix(entry.Name(), "-a") && err == nil {
				if err := os.WriteFile(to, data, 0o600); err != nil {
					return "", err
				}
			}
		}
	}
	return view, nil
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
