package proxytest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"
)

// The proofs that Start takes from one go mod download -json only what the go command checked for each module
// (security review of PR #16, L2 and L3). A wrapper of the go command changes its output or the module cache after
// the go command checked it, as a go command of a source that is not whole can. The test binary is the wrapper: run
// through a link named go, it reads its mode and the real go command from the file wrapperConfig beside the link,
// runs the real go command and changes its result, and runs no test. The name, not the environment, tells it: Start
// runs the go command also with an environment that is not the one of the source.

const (
	wrapperConfig = "wrapper.json"
	// wrappedModule is the module whose result the wrapper changes; wrappedOther is the module that it leaves.
	wrappedModule = "example.com/stand/a"
	wrappedOther  = "example.com/stand/b"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "go" {
		var config struct{ Mode, Go string }
		data, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[0]), wrapperConfig))
		if err == nil {
			err = json.Unmarshal(data, &config)
		}
		if err != nil || config.Mode == "" || config.Go == "" {
			os.Stderr.WriteString("wrapper: no mode and go command beside the link\n")
			os.Exit(3)
		}
		os.Exit(wrapGo(config.Mode, config.Go, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// wrapGo runs the go command goTool with args and gives its exit status. For go mod download, it changes the output
// or the cache as mode tells, and writes the output that it changed.
func wrapGo(mode, goTool string, args []string) int {
	command := exec.Command(goTool, args...)
	command.Stdin, command.Stderr = os.Stdin, os.Stderr
	if len(args) < 2 || args[0] != "mod" || args[1] != "download" {
		command.Stdout = os.Stdout
		return exitStatus(command.Run())
	}
	output, err := command.Output()
	status := exitStatus(err)
	var results []map[string]any
	decoder := json.NewDecoder(bytes.NewReader(output))
	for decoder.More() {
		var result map[string]any
		if err := decoder.Decode(&result); err != nil {
			os.Stderr.WriteString("wrapper: " + err.Error() + "\n")
			return 3
		}
		results = append(results, result)
	}
	wrapped := func(change func(map[string]any)) {
		for _, result := range results {
			if result["Path"] == wrappedModule {
				change(result)
			}
		}
	}
	const wrongSum = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	suffix := ""
	switch mode {
	case "change-go-mod":
		// The go command checked the go.mod; the wrapper changes it in the cache before Start reads it.
		var failure error
		wrapped(func(result map[string]any) {
			name, _ := result["GoMod"].(string)
			if failure = os.Chmod(name, 0o644); failure == nil {
				failure = appendTo(name, "// planted\n")
			}
		})
		if failure != nil {
			os.Stderr.WriteString("wrapper: " + failure.Error() + "\n")
			return 3
		}
	case "fail-with-no-error":
		status = 1
	case "cut-output", "add-partial-result":
	case "error-of-one":
		wrapped(func(result map[string]any) { result["Error"] = "planted error" })
		status = 1
	case "error-of-one-with-no-go-mod":
		wrapped(func(result map[string]any) {
			result["Error"] = "planted error"
			delete(result, "GoMod")
		})
		status = 1
	case "drop-one":
		var kept []map[string]any
		for _, result := range results {
			if result["Path"] != wrappedModule {
				kept = append(kept, result)
			}
		}
		results = kept
	case "swap-paths":
		for _, result := range results {
			if result["Path"] == wrappedModule {
				result["Path"] = wrappedOther
			} else {
				result["Path"] = wrappedModule
			}
		}
	case "wrong-zip-sum":
		wrapped(func(result map[string]any) { result["Sum"] = wrongSum })
	case "wrong-go-mod-sum":
		wrapped(func(result map[string]any) { result["GoModSum"] = wrongSum })
	default:
		os.Stderr.WriteString("wrapper: unknown mode " + mode + "\n")
		return 3
	}
	var out bytes.Buffer
	for _, result := range results {
		data, err := json.MarshalIndent(result, "", "\t")
		if err != nil {
			return 3
		}
		out.Write(append(data, '\n'))
	}
	written := out.Bytes()
	switch mode {
	case "cut-output":
		written = written[:len(written)*3/4]
	case "add-partial-result":
		suffix = `{"Path": "` + wrappedModule + `"`
	}
	os.Stdout.Write(written)
	os.Stdout.WriteString(suffix)
	return status
}

func exitStatus(err error) int {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	default:
		os.Stderr.WriteString("wrapper: " + err.Error() + "\n")
		return 3
	}
}

func appendTo(name, text string) error {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(file, text); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// startWrapped runs Start for wrappedModule and wrappedOther with the test binary as the go command, which changes the
// result of the real go command as mode tells. It gives the failure of Start, or "" and the servers.
func startWrapped(t *testing.T, mode string) (string, *Servers, *upstream) {
	t.Helper()
	u := newUpstreamOf(t, map[string]bool{wrappedModule: true, wrappedOther: true})
	from := u.source(t)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	wrapper := filepath.Join(folder, "go")
	if err := os.Symlink(binary, wrapper); err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]string{"Mode": mode, "Go": testGo()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, wrapperConfig), config, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &fatalRecorder{TB: t}
	var servers *Servers
	done := make(chan struct{})
	go func() {
		defer close(done)
		servers = Start(r, wrapper, from, wrappedModule+"@"+upstreamVersion, wrappedOther+"@"+upstreamVersion)
	}()
	<-done
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.message, servers, u
}

func TestStartTakesOnlyCheckedResults(t *testing.T) {
	a := module.Version{Path: wrappedModule, Version: upstreamVersion}
	b := module.Version{Path: wrappedOther, Version: upstreamVersion}
	t.Run("ST-STD-LOCAL-R03-T22 Start refuses a go.mod of the cache whose hash is not the hash that the go command checked", func(t *testing.T) {
		// The go command hashes go.mod again on each read and checks it against the sum database, so a go.mod that
		// changes before Start runs it is refused by the go command itself. Only a change after its check and before
		// Start reads the file reaches the check of Start.
		failure, _, u := startWrapped(t, "change-go-mod")
		want := "the go.mod of " + a.String() + " in the cache has the hash "
		if !strings.Contains(failure, want) || !strings.Contains(failure, "not the checked hash "+u.sums[wrappedModule][1]) {
			t.Fatalf("Start served a go.mod that changed after the check; its failure is %q, want %q", failure, want)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T23 Start refuses a go mod download whose output or exit status does not give each module whole or with its error", func(t *testing.T) {
		for _, refused := range []struct{ mode, want string }{
			{"fail-with-no-error", "and no module gives an error"},
			{"drop-one", "download " + a.String() + ": the go command gave no result for it"},
			{"error-of-one-with-no-go-mod", "download " + a.String() + ": planted error"},
			{"cut-output", "proxytest: download "},
			{"add-partial-result", "proxytest: download "},
			{"swap-paths", "not the file "},
			{"wrong-zip-sum", "not the checked hash "},
			{"wrong-go-mod-sum", "not the checked hash "},
		} {
			failure, _, _ := startWrapped(t, refused.mode)
			if !strings.Contains(failure, refused.want) {
				t.Errorf("%s: the failure of Start is %q, want one that holds %q", refused.mode, failure, refused.want)
			}
		}
		// A module with an error gets its checked go.mod alone; the other module of the run stays whole.
		failure, servers, u := startWrapped(t, "error-of-one")
		if failure != "" {
			t.Fatalf("error-of-one: Start refused: %s", failure)
		}
		if record := string(servers.records[a]); record != a.Path+" "+a.Version+"/go.mod "+u.sums[a.Path][1]+"\n" {
			t.Errorf("error-of-one: the record of %s is %q, want the go.mod line alone", a, record)
		}
		if _, err := os.Stat(servers.ZipPath(t, a.Path, a.Version)); !os.IsNotExist(err) {
			t.Errorf("error-of-one: Start serves a zip of %s, whose result has an error: %v", a, err)
		}
		if record := string(servers.records[b]); record != b.Path+" "+b.Version+" "+u.sums[b.Path][0]+"\n"+b.Path+" "+b.Version+"/go.mod "+u.sums[b.Path][1]+"\n" {
			t.Errorf("error-of-one: the record of %s is %q, want its zip and go.mod lines", b, record)
		}
	})
	t.Run("ST-STD-LOCAL-R03-T24 Start gives each version of one module, and each path with upper-case letters, its own record and zip", func(t *testing.T) {
		mods := []module.Version{
			{Path: "example.com/stand/in", Version: "v1.0.0"},
			{Path: "example.com/stand/in", Version: "v1.1.0"},
			{Path: "example.com/Stand/In", Version: "v1.0.0"},
			{Path: "example.com/Stand/In", Version: "v1.1.0-RC.1"},
		}
		versions := map[module.Version]bool{}
		var args []string
		for _, m := range mods {
			versions[m] = true
			args = append(args, m.String())
		}
		u := newUpstreamOfVersions(t, versions)
		failure, servers := startFails(t, u.source(t), args...)
		if failure != "" {
			t.Fatalf("Start refused the modules of a checked source: %s", failure)
		}
		for _, m := range mods {
			sums := u.versionSums[m]
			want := m.Path + " " + m.Version + " " + sums[0] + "\n" + m.Path + " " + m.Version + "/go.mod " + sums[1] + "\n"
			if record := string(servers.records[m]); record != want {
				t.Errorf("the record of %s is %q, want %q", m, record, want)
			}
			data, err := os.ReadFile(servers.ZipPath(t, m.Path, m.Version))
			if err != nil {
				t.Errorf("Start serves no zip of %s: %v", m, err)
				continue
			}
			escapedPath, _ := module.EscapePath(m.Path)
			escapedVersion, _ := module.EscapeVersion(m.Version)
			upstreamZip, err := os.ReadFile(filepath.Join(u.folder, filepath.FromSlash(escapedPath), "@v", escapedVersion+".zip"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, upstreamZip) {
				t.Errorf("the zip that Start serves for %s is not the zip of %s upstream", m, m)
			}
		}
	})
}

// The texts of the go command for each failure that retryTransport tells apart. streamError is the error of
// go-test-stego-build in batch-1122 (batch-test run 49913707468): a transport fault of sum.golang.org that the go
// command prints after "verifying go.mod:".
const (
	streamError     = "github.com/jackc/pgx/v5@v5.11.0: verifying go.mod: using key sum.golang.org+c987407f: github.com/jackc/pgx/v5@v5.11.0/go.mod: reading https://sum.golang.org/lookup/github.com/jackc/pgx/v5@v5.11.0: stream error: stream ID 159; INTERNAL_ERROR; received from peer"
	connectionReset = "example.com/stand/a@v1.0.0: Get \"https://proxy.golang.org/example.com/stand/a/@v/v1.0.0.mod\": read tcp 10.1.0.4:48122->142.250.74.17:443: read: connection reset by peer"
	timeoutError    = "example.com/stand/a@v1.0.0: verifying module: using key sum.golang.org+c987407f: example.com/stand/a@v1.0.0: reading https://sum.golang.org/tile/8/0/x116/819: net/http: TLS handshake timeout"
	badGateway      = "example.com/stand/a@v1.0.0: reading https://proxy.golang.org/example.com/stand/a/@v/v1.0.0.zip: 502 Bad Gateway"
	mismatchGoSum   = "verifying example.com/stand/a@v1.0.0: checksum mismatch\n\tdownloaded: h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\tgo.sum:     h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n\nSECURITY ERROR\nThis download does NOT match an earlier download recorded in go.sum.\nThe bits may have been replaced on the origin server, or an attacker may\nhave intercepted the download attempt.\n\nFor more information, see 'go help module-auth'."
	mismatchSumDB   = "verifying example.com/stand/a@v1.0.0/go.mod: checksum mismatch\n\tdownloaded: h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\tsum.golang.org: h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n\nSECURITY ERROR\nThis download does NOT match the one reported by the checksum server.\nThe bits may have been replaced on the origin server, or an attacker may\nhave intercepted the download attempt.\n\nFor more information, see 'go help module-auth'."
	notFound        = "example.com/stand/a@v1.0.0: verifying go.mod: example.com/stand/a@v1.0.0/go.mod: reading https://sum.golang.org/lookup/example.com/stand/a@v1.0.0: 404 Not Found\n\tserver response: not found: example.com/stand/a@v1.0.0: invalid version: unknown revision v1.0.0"
	gone            = "example.com/stand/a@v1.0.0: reading https://proxy.golang.org/example.com/stand/a/@v/v1.0.0.info: 410 Gone\n\tserver response: not found: example.com/stand/a@v1.0.0: invalid version: unknown revision v1.0.0"
)

// fakeDownload is a fake runner of go mod download -json: run i gives, as the go command does, the result of module a
// with the Error errs[i] (none for "") and an exit status 1 when it has one. The run after the last error succeeds.
type fakeDownload struct {
	errs []string
	runs int
}

func (f *fakeDownload) run() ([]byte, []byte, error) {
	f.runs++
	failure := ""
	if f.runs <= len(f.errs) {
		failure = f.errs[f.runs-1]
	}
	result := map[string]string{"Path": wrappedModule, "Version": "v1.0.0"}
	if failure != "" {
		result["Error"] = failure
	}
	output, _ := json.MarshalIndent(result, "", "\t")
	if failure == "" {
		return output, nil, nil
	}
	return output, []byte("go: " + failure + "\n"), errors.New("exit status 1")
}

func TestDownloadRetriesOnlyTransportFaults(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T32 The go mod download of Start runs again only on a transport fault of the module proxy or the sum database, at most four times, and never on a checksum mismatch, a 404 or a 410", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			errs   []string
			runs   int
			failed bool
			slept  []time.Duration
		}{
			{name: "a run with no error runs once", runs: 1},
			{name: "the stream error of batch-1122 and then success runs twice", errs: []string{streamError}, runs: 2, slept: []time.Duration{2 * time.Second}},
			{name: "a connection reset, a timeout and a 502 and then success run four times", errs: []string{connectionReset, timeoutError, badGateway}, runs: 4, slept: []time.Duration{2 * time.Second, 4 * time.Second, 6 * time.Second}},
			{name: "four transport faults fail after four runs", errs: []string{streamError, connectionReset, timeoutError, badGateway, streamError}, runs: 4, failed: true, slept: []time.Duration{2 * time.Second, 4 * time.Second, 6 * time.Second}},
			{name: "a checksum mismatch against go.sum fails at once", errs: []string{mismatchGoSum}, runs: 1, failed: true},
			{name: "a checksum mismatch against the sum database fails at once", errs: []string{mismatchSumDB}, runs: 1, failed: true},
			{name: "a 404 fails at once", errs: []string{notFound}, runs: 1, failed: true},
			{name: "a 410 fails at once", errs: []string{gone}, runs: 1, failed: true},
			{name: "a checksum mismatch beside a stream error fails at once", errs: []string{mismatchSumDB + "\n" + streamError}, runs: 1, failed: true},
			{name: "an other error fails at once", errs: []string{"example.com/stand/a@v1.0.0: invalid version: unknown revision v1.0.0"}, runs: 1, failed: true},
		} {
			t.Run(c.name, func(t *testing.T) {
				fake := &fakeDownload{errs: c.errs}
				var slept []time.Duration
				output, _, err, runs := retryTransport(fake.run, func(d time.Duration) { slept = append(slept, d) })
				if runs != c.runs || fake.runs != c.runs {
					t.Errorf("retryTransport gives %d runs and runs the go command %d times, want %d", runs, fake.runs, c.runs)
				}
				if failed := err != nil || bytes.Contains(output, []byte(`"Error"`)); failed != c.failed {
					t.Errorf("the last run failed: %v (%v), want %v", failed, err, c.failed)
				}
				if !slices.Equal(slept, c.slept) {
					t.Errorf("retryTransport waits %v, want %v", slept, c.slept)
				}
			})
		}
		// The text is the errors, not the paths of the modules: a module whose path holds "timeout" does not make an
		// other error a transport fault.
		runs := 0
		_, _, _, tries := retryTransport(func() ([]byte, []byte, error) {
			runs++
			return []byte(`{"Path": "example.com/timeout", "Version": "v1.0.0", "Error": "example.com/timeout@v1.0.0: invalid version: unknown revision v1.0.0"}`), nil, errors.New("exit status 1")
		}, func(time.Duration) { t.Error("retryTransport waits for an error that is not a transport fault") })
		if tries != 1 || runs != 1 {
			t.Errorf("a module path with timeout and an other error gives %d runs (%d), want 1", tries, runs)
		}
	})
}
