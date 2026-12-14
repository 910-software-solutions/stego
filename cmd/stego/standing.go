package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/lifecycle"
	"github.com/910-software-solutions/stego/internal/registry"
)

// pinReport is the standing of each pin of one run, as validate, plan and apply show it (ST-DIS-QRY03), with the
// pins that do not stand.
type pinReport struct {
	states []lifecycle.PinState
	// held tells, for each pin, whether the record already holds it.
	held map[lifecycle.Subject]bool
}

// readPinStanding gives the standing of the pins that the run takes, read from the lifecycle records at the head of
// the service's common registry, not from the snapshot the service pins (ST-DIS-UC05). The pins are the components
// of the plan with their component digests and, after them, the runtime library version that the archetype pins: a
// third kind of pin, recorded in the same way (ST-DIS-UC04-R05). A pin is held when the record already names it.
func readPinStanding(input compiler.ReconcilerInput, plan *compiler.Plan, now time.Time) pinReport {
	report := pinReport{held: map[lifecycle.Subject]bool{}}
	var pins []lifecycle.Subject
	if plan != nil && plan.NewState != nil {
		pins = recordPins(plan.NewState.LastApplied)
	}
	if state, err := compiler.LoadState(filepath.Join(input.ProjectDir, ".stego", "state.yaml")); err == nil &&
		state.FormatVersion >= 2 {
		for _, pin := range recordPins(state.LastApplied) {
			report.held[pin] = true
		}
	}
	lifecycles, err := headLifecycles(input.ProjectDir)
	report.states = lifecycle.PinStanding(lifecycle.NewStandingReader(lifecycle.Project(pins, lifecycles, err, now)))
	return report
}

// recordPins gives the pins of one record: each component with its component digest, in the order of the names, and
// then the runtime library version of the archetype, when the record pins one.
func recordPins(applied *compiler.AppliedState) []lifecycle.Subject {
	if applied == nil {
		return nil
	}
	var pins []lifecycle.Subject
	for name, pin := range applied.Components {
		pins = append(pins, lifecycle.Subject{Kind: lifecycle.ComponentPackage, Name: name, Digest: pin.SHA})
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i].Name < pins[j].Name })
	if archetype := applied.Archetype; archetype != nil && archetype.Runtime != nil && archetype.Runtime.Version != "" {
		pins = append(pins, lifecycle.Subject{Kind: lifecycle.RuntimePackage, Name: archetype.Runtime.Module, Digest: archetype.Runtime.Version})
	}
	return pins
}

// problems are the pins that do not stand: past the fail date, a new pin to a withdrawn digest, or a standing
// that could not be read.
func (r pinReport) problems() []string {
	var problems []string
	for _, state := range r.states {
		switch {
		case state.Unchecked:
			return []string{"could not check the standing of the pins: " + state.Cause}
		case state.PastFailDate:
			problems = append(problems, describePin(state)+" is past its fail date")
		case state.Withdrawn && !r.held[state.Pin]:
			problems = append(problems, describePin(state)+" is a new pin to a withdrawn digest")
		}
	}
	return problems
}

// pinStandingRule is the rule that a pin fault in the structured output of validate names.
const pinStandingRule = "pin-standing"

// faults are the pins that do not stand as faults of the structured output of validate: one fault for each pin,
// with the pin found and the reason, or one fault when the standing could not be read.
func (r pinReport) faults() []declaration.ValidationError {
	var faults []declaration.ValidationError
	for _, state := range r.states {
		fault := declaration.ValidationError{Rule: pinStandingRule, Path: ".stego/state.yaml", Found: state.Pin.Name + " " + state.Pin.Digest}
		switch {
		case state.Unchecked:
			return []declaration.ValidationError{{Rule: pinStandingRule, Path: ".stego/state.yaml", Message: "could not check the standing of the pins: " + state.Cause}}
		case state.PastFailDate:
			fault.Message = describePin(state) + " is past its fail date"
		case state.Withdrawn && !r.held[state.Pin]:
			fault.Message = describePin(state) + " is a new pin to a withdrawn digest"
		default:
			continue
		}
		faults = append(faults, fault)
	}
	return faults
}

func describePin(state lifecycle.PinState) string {
	text := state.Pin.Name + " " + state.Pin.Digest
	if s := state.Supersession; s != nil {
		text += " (superseded by " + s.Successor.Digest + ", fails after " + lifecycle.FormatDate(s.FailsAfter) + ")"
	}
	if w := state.Withdrawal; w != nil {
		text += " (withdrawn: " + w.Reason + "; fails after " + lifecycle.FormatDate(w.FailsAfter) + ")"
	}
	return text
}

// write prints the standing of each pin. When the standing could not be read, it says so, names the cause and
// reports no pin as current.
func (r pinReport) write(out io.Writer) {
	fmt.Fprintln(out, "Pin standing:")
	for _, state := range r.states {
		if state.Unchecked {
			fmt.Fprintf(out, "  Could not check the standing of the pins: %s. No pin is reported as current.\n", state.Cause)
			return
		}
	}
	for _, state := range r.states {
		pin := state.Pin.Name + " " + state.Pin.Digest
		if state.Current() {
			fmt.Fprintf(out, "  current %s\n", pin)
			continue
		}
		past := ""
		if state.PastFailDate {
			past = " PAST ITS FAIL DATE"
		}
		if s := state.Supersession; s != nil {
			line := fmt.Sprintf("  superseded%s %s by %s, fails after %s", past, pin, s.Successor.Digest, lifecycle.FormatDate(s.FailsAfter))
			if s.Successor.Name != state.Pin.Name {
				line += " (successor component " + s.Successor.Name + ")"
			}
			if s.NeedsDeclarationChange {
				line += "; taking it needs a declaration change"
			}
			if s.NeedsFillChange {
				line += "; taking it needs a fill change"
			}
			fmt.Fprintln(out, line)
		}
		if w := state.Withdrawal; w != nil {
			fmt.Fprintf(out, "  withdrawn%s %s: %s; fails after %s\n", past, pin, w.Reason, lifecycle.FormatDate(w.FailsAfter))
		}
	}
}

// headLifecycles reads the lifecycle records of the service's common registry at its current head: the folder
// itself for a local registry or the STEGO_REGISTRY override, and the tip of the repository's HEAD, fetched with
// git, for a pinned Git registry.
func headLifecycles(projectDir string) ([]lifecycle.Lifecycle, error) {
	if dir := os.Getenv("STEGO_REGISTRY"); dir != "" {
		return lifecycle.NewStore(dir).All()
	}
	config, err := registry.LoadConfig(filepath.Join(projectDir, ".stego", "config.yaml"))
	if err != nil {
		return nil, err
	}
	if len(config.Registry) == 0 {
		return nil, errors.New("the project names no registry")
	}
	source := config.Registry[0]
	if source.Vendor == "" && !strings.Contains(source.URL, "://") && !strings.HasPrefix(source.URL, "git@") {
		dir := source.URL
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(projectDir, dir)
		}
		if source.Path != "" {
			dir = filepath.Join(dir, filepath.FromSlash(source.Path))
		}
		return lifecycle.NewStore(dir).All()
	}
	if source.Vendor != "" {
		return nil, errors.New("a vendored registry has no head to read the lifecycle records from")
	}
	return gitHeadLifecycles(source.URL, source.Path)
}

// gitTimeoutVariable names the environment variable that sets the deadline of each git call of the standing read,
// as a Go duration such as 5m; defaultGitTimeout applies when it is not set.
const (
	gitTimeoutVariable = "STEGO_GIT_TIMEOUT"
	defaultGitTimeout  = 2 * time.Minute
	// gitTries is the most tries of one git call that a transport fault or a kill stops.
	gitTries = 3
	// gitReadDeadlines is the time limit of the whole standing read, in deadlines of one git call: one network call
	// may use all its tries and the rest of the read gets one deadline more (security review sec-79, F3).
	gitReadDeadlines = gitTries + 1
	// maxGitTimeout is the longest deadline of one git call that STEGO_GIT_TIMEOUT may set; with it the limit of the
	// whole read, gitReadDeadlines deadlines, cannot overflow a time.Duration (delta review sec-79b, D2).
	maxGitTimeout = 24 * time.Hour
)

// errGitTimeoutTooLong is the refusal of a STEGO_GIT_TIMEOUT longer than maxGitTimeout.
var errGitTimeoutTooLong = fmt.Errorf("the deadline of a git call may be at most %s", maxGitTimeout)

// gitRetryPause is the pause before the second try of a git call; the pause before each later try grows by it.
var gitRetryPause = 2 * time.Second

// gitTimeout is the deadline of each git call: the value of STEGO_GIT_TIMEOUT, or two minutes when it is not set.
func gitTimeout() (time.Duration, error) {
	text := os.Getenv(gitTimeoutVariable)
	if text == "" {
		return defaultGitTimeout, nil
	}
	timeout, err := time.ParseDuration(text)
	if err != nil || timeout <= 0 {
		return 0, fmt.Errorf("%s is %q, which is not a positive duration such as 5m", gitTimeoutVariable, text)
	}
	if timeout > maxGitTimeout {
		return 0, fmt.Errorf("%s is %q: %w", gitTimeoutVariable, text, errGitTimeoutTooLong)
	}
	return timeout, nil
}

// gitRefusals are texts of git that tell of an answer of the registry, not of a fault of the transport: a try
// again gets the same answer.
var gitRefusals = []string{
	"repository not found", "authentication failed", "could not read username", "could not read password",
	"permission denied", "couldn't find remote ref", "not our ref", "returned error: 400", "returned error: 401",
	"returned error: 403", "returned error: 404", "returned error: 410", "does not appear to be a git repository",
	"no such file or directory",
}

// gitTransportFaults are texts of git that tell of a fault of the transport, which a later try can pass.
var gitTransportFaults = []string{
	"early eof", "unable to access", "rpc failed", "remote end hung up", "connection reset", "connection timed out",
	"connection refused", "could not resolve host", "operation timed out", "transfer closed", "unexpected disconnect",
	"index-pack failed", "returned error: 429", "returned error: 5", "gnutls", "ssl",
}

// transportFault tells whether the text of a failed git call names a fault of the transport and no refusal.
func transportFault(stderr string) bool {
	text := strings.ToLower(stderr)
	for _, refusal := range gitRefusals {
		if strings.Contains(text, refusal) {
			return false
		}
	}
	for _, fault := range gitTransportFaults {
		if strings.Contains(text, fault) {
			return true
		}
	}
	return false
}

// gitRepositoryVariables are the variables of the environment that point git at a repository, its objects, its
// index or its configuration: each one that `git rev-parse --local-env-vars` lists, and GIT_NAMESPACE and
// GIT_INTERNAL_SUPER_PREFIX. git sets GIT_DIR for hooks and for `git rebase --exec`, so stego run from a hook in a
// worktree would otherwise configure and fetch into the caller's repository (security review sec-79, F1).
var gitRepositoryVariables = []string{
	"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
	"GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE",
	"GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE", "GIT_PREFIX", "GIT_SHALLOW_FILE", "GIT_COMMON_DIR",
	"GIT_NAMESPACE", "GIT_INTERNAL_SUPER_PREFIX",
}

// gitEnvironment is the environment of each git call of the standing read: the environment of stego without the
// variables that point git at another repository or configuration (gitRepositoryVariables, and the settings
// GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>), with prompts and the system configuration turned off.
func gitEnvironment(offline bool) []string {
	var environment []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(gitRepositoryVariables, name) || strings.HasPrefix(name, "GIT_CONFIG_KEY_") ||
			strings.HasPrefix(name, "GIT_CONFIG_VALUE_") {
			continue
		}
		environment = append(environment, entry)
	}
	environment = append(environment, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	if offline {
		environment = append(environment, "GIT_NO_LAZY_FETCH=1")
	}
	return environment
}

// gitRead is one standing read of the registry: the temporary repository it fetches into, the deadline of each git
// call, the context that ends the whole read after gitReadDeadlines deadlines, and the secrets of the registry
// address, which the texts of git that its errors hold show as xxxxx.
type gitRead struct {
	ctx        context.Context
	timeout    time.Duration
	repository string
	secrets    []string
}

// overall is the error of a read that its time limit stopped.
func (read gitRead) overall() error {
	return fmt.Errorf("the standing read of the registry was stopped after %s, %d times the deadline of each git call (set %s to change it)",
		time.Duration(gitReadDeadlines)*read.timeout, gitReadDeadlines, gitTimeoutVariable)
}

// call runs one git command in the repository, each try with a deadline of its own. It tries again, at most
// gitTries times in all, when git was stopped at the deadline, died of a signal or names a fault of the transport;
// a refusal, such as an unknown address or a missing path, stops at the first try, and so does the end of the time
// limit of the read. With offline set, git may not fetch a missing object from the promisor remote.
func (read gitRead) call(stdin []byte, offline bool, args ...string) ([]byte, error) {
	var last error
	for try := 1; try <= gitTries; try++ {
		if try > 1 {
			pause := time.NewTimer(time.Duration(try-1) * gitRetryPause)
			select {
			case <-read.ctx.Done():
				pause.Stop()
				return nil, fmt.Errorf("%w: %w", read.overall(), last)
			case <-pause.C:
			}
		}
		output, again, err := read.try(stdin, offline, args)
		if err == nil {
			return output, nil
		}
		last = err
		if read.ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", read.overall(), err)
		}
		if !again {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w (%d tries)", last, gitTries)
}

// try runs git once on the repository, named by --git-dir and with the environment of gitEnvironment, and tells
// whether a failure may pass on a later try.
func (read gitRead) try(stdin []byte, offline bool, args []string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(read.ctx, read.timeout)
	defer cancel()
	command := exec.CommandContext(ctx, "git", append([]string{"--git-dir=" + read.repository}, args...)...)
	command.Dir = filepath.Dir(read.repository)
	command.Env = gitEnvironment(offline)
	// A helper that git starts can keep the output open after git is stopped; the wait for it ends here.
	command.WaitDelay = 10 * time.Second
	if stdin != nil {
		command.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err == nil {
		return output, false, nil
	}
	// git's own text can name the address with its secret, such as "could not read Password for
	// 'https://<token>@host'" after a 401 (delta review sec-79b, D1).
	text := redactedText(strings.TrimSpace(stderr.String()), read.secrets)
	if read.ctx.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, true, fmt.Errorf("git %s was stopped after %s, the deadline of each git call (set %s to change it): %v: %s",
			args[0], read.timeout, gitTimeoutVariable, err, text)
	}
	var exit *exec.ExitError
	killed := errors.As(err, &exit) && !exit.Exited()
	return nil, killed || transportFault(text), fmt.Errorf("git %s: %v: %s", args[0], err, text)
}

// addressCredentials are the parts of a registry address around its user: the address is prefix, user, then
// ":" and password when hasPassword, then tail. tokenUser tells that the user of an HTTP(S) address is secret, as
// a token given as the user is.
type addressCredentials struct {
	prefix, user, password, tail string
	hasPassword, tokenUser       bool
}

// credentialsOf reads the user and password of a URL (scheme://user:password@host/path) or of the scp-like form
// (user:password@host:path); ok is false for an address with no user.
func credentialsOf(address string) (credentials addressCredentials, ok bool) {
	scheme, rest, found := strings.Cut(address, "://")
	if !found {
		scheme, rest = "", address
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return credentials, false
	}
	credentials.prefix = address[:len(address)-len(rest)]
	credentials.tail = rest[at:]
	credentials.user, credentials.password, credentials.hasPassword = strings.Cut(authority[:at], ":")
	scheme = strings.ToLower(scheme)
	credentials.tokenUser = !credentials.hasPassword && (scheme == "http" || scheme == "https" ||
		strings.HasSuffix(scheme, "+http") || strings.HasSuffix(scheme, "+https"))
	return credentials, true
}

// redactedURL is the registry address with the password of its user, or the token that an HTTP address gives as
// its user, replaced by xxxxx, for the texts of stego's errors (security review sec-79, F4).
func redactedURL(address string) string {
	credentials, ok := credentialsOf(address)
	switch {
	case !ok:
		return address
	case credentials.hasPassword:
		return credentials.prefix + credentials.user + ":xxxxx" + credentials.tail
	case credentials.tokenUser:
		return credentials.prefix + "xxxxx" + credentials.tail
	}
	return address
}

// addressSecrets are the parts of the registry address that redactedURL hides, each as given and percent-decoded,
// longest first: the password, or the token that an HTTP address gives as its user.
func addressSecrets(address string) []string {
	credentials, ok := credentialsOf(address)
	var secret string
	switch {
	case !ok:
		return nil
	case credentials.hasPassword:
		secret = credentials.password
	case credentials.tokenUser:
		secret = credentials.user
	}
	var secrets []string
	for _, form := range []string{secret, percentDecoded(secret)} {
		if form != "" && !slices.Contains(secrets, form) {
			secrets = append(secrets, form)
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

// percentDecoded is the text with each %XX decoded, or the text as given when it holds a broken escape.
func percentDecoded(text string) string {
	decoded, err := neturl.PathUnescape(text)
	if err != nil {
		return text
	}
	return decoded
}

// redactedText is a text of git with each secret of the registry address replaced by xxxxx.
func redactedText(text string, secrets []string) string {
	for _, secret := range secrets {
		text = strings.ReplaceAll(text, secret, "xxxxx")
	}
	return text
}

// fetchHeadFolder fetches into the repository the head commit of the registry and only the files of the folder
// at it: a shallow partial fetch from the promisor remote origin gets the commit and its trees, and one more fetch
// gets the blobs of the folder. Each network call gets the retries of gitRead.call.
func fetchHeadFolder(read gitRead, url, folder string) error {
	if _, err := read.call(nil, true, "init", "-q", "--bare"); err != nil {
		return err
	}
	for _, setting := range [][2]string{{"remote.origin.url", url}, {"remote.origin.promisor", "true"},
		{"remote.origin.partialclonefilter", "blob:none"}} {
		if _, err := read.call(nil, true, "config", setting[0], setting[1]); err != nil {
			return err
		}
	}
	// "--" ends the options; an address that starts with "-" is refused before git runs.
	if _, err := read.call(nil, false, "fetch", "-q", "--depth", "1", "--no-tags",
		"--filter=blob:none", "--", "origin", "HEAD"); err != nil {
		return fmt.Errorf("fetching the head of the registry %s: %w", redactedURL(url), err)
	}
	listing, err := read.call(nil, true, "ls-tree", "-r", "FETCH_HEAD", "--", folder+"/")
	if err != nil {
		return err
	}
	var blobs bytes.Buffer
	for _, line := range strings.Split(strings.TrimSpace(string(listing)), "\n") {
		if fields := strings.Fields(strings.SplitN(line, "\t", 2)[0]); len(fields) == 3 && fields[1] == "blob" {
			fmt.Fprintln(&blobs, fields[2])
		}
	}
	if len(bytes.TrimSpace(listing)) == 0 {
		return fmt.Errorf("%w at the head of the registry %s", lifecycle.ErrNoFolder, redactedURL(url))
	}
	if blobs.Len() == 0 {
		return nil
	}
	if _, err := read.call(blobs.Bytes(), false, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q",
		"--no-tags", "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin", "origin"); err != nil {
		return fmt.Errorf("fetching the lifecycle files at the head of the registry %s: %w", redactedURL(url), err)
	}
	return nil
}

// gitHeadLifecycles fetches the head commit of the registry repository and the files of its lifecycle folder into
// a temporary repository and reads the lifecycle records from them.
func gitHeadLifecycles(url, subfolder string) ([]lifecycle.Lifecycle, error) {
	if strings.HasPrefix(url, "-") {
		return nil, fmt.Errorf("the registry address %q starts with \"-\", which git would read as an option", redactedURL(url))
	}
	timeout, err := gitTimeout()
	if err != nil {
		return nil, err
	}
	temporary, err := os.MkdirTemp("", "stego-lifecycle-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(temporary)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(gitReadDeadlines)*timeout)
	defer cancel()
	read := gitRead{ctx: ctx, timeout: timeout, repository: filepath.Join(temporary, "head.git"), secrets: addressSecrets(url)}
	folder := lifecycle.Folder
	if subfolder != "" {
		folder = path.Join(subfolder, lifecycle.Folder)
	}
	if err := fetchHeadFolder(read, url, folder); err != nil {
		return nil, err
	}
	extract := filepath.Join(temporary, "head")
	store := lifecycle.NewStore(extract)
	// The archive of the folder's own tree reads only the blobs of the folder, which are local now; offline, a blob
	// that the fetch did not get fails the read and is not fetched again.
	archive, err := read.call(nil, true, "archive", "--format=tar", "--prefix="+folder+"/", "FETCH_HEAD:"+folder)
	if err != nil {
		return nil, fmt.Errorf("reading the lifecycle files at the head of the registry %s: %w", redactedURL(url), err)
	}
	if err := os.MkdirAll(store.Dir(), 0o700); err != nil {
		return nil, err
	}
	reader := tar.NewReader(bytes.NewReader(archive))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag == tar.TypeDir || header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := path.Base(header.Name)
		if path.Dir(header.Name) != folder || header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the lifecycle folder at the head of the registry holds %s, which is not an advisory file", header.Name)
		}
		data, err := io.ReadAll(io.LimitReader(reader, 1<<20+1))
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(store.Dir(), name), data, 0o600); err != nil {
			return nil, err
		}
	}
	return store.All()
}

// checkPinStanding prints the standing of each pin of the run to out, and refuses the run when a pin does not stand:
// past its fail date, a new pin to a withdrawn digest, or a standing that could not be read (ST-DIS-UC05-R03,
// ST-DIS-UC05-R04, ST-DIS-UC07-R03). A superseded pin before its fail date is reported and does not fail the run
// (ST-DIS-UC05-R01).
func checkPinStanding(input compiler.ReconcilerInput, plan *compiler.Plan, out io.Writer) error {
	report := readPinStanding(input, plan, time.Now())
	report.write(out)
	if problems := report.problems(); len(problems) > 0 {
		return fmt.Errorf("a pin does not stand: %s", strings.Join(problems, "; "))
	}
	return nil
}
