package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// A slot contract changes under the same slot name only within Buf's FILE breaking rules, against the contract last
// released (ST-SUP-INV14, ST-SUP-UC08-R02). stego registry release (CheckRelease) and stego registry declare-slot
// (DeclareSlot) compare each slot contract of a component with the contract of the same slot at the commit of the
// registry checkout that recorded the component's last release, and run the pinned Buf binary on the two as a separate
// process. Buf's Go packages are not a dependency of STEGO: they refuse to run outside Buf's own modules.
//
// The pin is buf.pin beside this file, which the stego binary embeds: the version and the sha256 of the release asset
// of each platform. stego takes buf from STEGO_BUF, or else from PATH, and refuses, never skips, a missing buf or one
// whose sha256 or version is not the pinned one. It runs a private copy of the bytes it checked, so the file cannot
// change between the check and the run. A contract with the same bytes as the released one passes every rule, so Buf
// runs only for a contract that changed.

//go:embed buf.pin
var bufPinFile []byte

// BufPin is the pinned Buf binary: its version and, for each platform as Buf names its release assets
// (buf-<platform>), the sha256 of the asset.
type BufPin struct {
	Version string
	SHA256  map[string]string
}

// BufPinFile is the path of the pin in STEGO's source tree, which a refusal names.
const BufPinFile = "internal/registry/buf.pin"

// pinnedBuf is the pin that this stego binary embeds.
var pinnedBuf = mustParseBufPin(bufPinFile)

// PinnedBuf gives the pin that this stego binary embeds.
func PinnedBuf() BufPin {
	return BufPin{Version: pinnedBuf.Version, SHA256: maps.Clone(pinnedBuf.SHA256)}
}

func mustParseBufPin(data []byte) BufPin {
	pin, err := ParseBufPin(data)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", BufPinFile, err))
	}
	return pin
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseBufPin reads a pin: comment lines that start with #, one line "version <major.minor.patch>" and lines "sha256
// <platform> <64 hex digits>", each platform once.
func ParseBufPin(data []byte) (BufPin, error) {
	pin := BufPin{SHA256: map[string]string{}}
	for number, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "version" && pin.Version == "" && ReleaseVersion(fields[1]):
			pin.Version = fields[1]
		case len(fields) == 3 && fields[0] == "sha256" && pin.SHA256[fields[1]] == "" && sha256Hex.MatchString(fields[2]):
			pin.SHA256[fields[1]] = fields[2]
		default:
			return BufPin{}, fmt.Errorf("line %d is not a version line, given once, or a sha256 line of a platform not given before: %q", number+1, line)
		}
	}
	if pin.Version == "" || len(pin.SHA256) == 0 {
		return BufPin{}, errors.New("the pin holds no version or no sha256")
	}
	return pin, nil
}

// BufPlatform gives the platform of a Go operating system and architecture as Buf names its release assets.
func BufPlatform(goos, goarch string) string {
	system := map[string]string{"linux": "Linux", "darwin": "Darwin"}[goos]
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[goarch]
	if goos == "darwin" && goarch == "arm64" {
		arch = "arm64"
	}
	if system == "" || arch == "" {
		return goos + "-" + goarch
	}
	return system + "-" + arch
}

// BufError is a refusal because the pinned Buf binary cannot be run: it is missing, or it is not the pinned one. It
// names the pinned version and how to install it.
type BufError struct {
	Pin    BufPin
	Reason string
}

func (e *BufError) Error() string {
	platform := BufPlatform(runtime.GOOS, runtime.GOARCH)
	asset := fmt.Sprintf("buf-%s of https://github.com/bufbuild/buf/releases/tag/v%s", platform, e.Pin.Version)
	if sum := e.Pin.SHA256[platform]; sum != "" {
		asset += " (sha256 " + sum + ")"
	}
	return fmt.Sprintf("the pinned Buf %s, which checks slot contracts with Buf's FILE breaking rules (ST-SUP-INV14), cannot be run: %s; "+
		"install Buf %s with sh ci/install-buf.sh <folder> from STEGO's source, or download %s, and put it on PATH or set STEGO_BUF to its path (the pin is %s)",
		e.Pin.Version, e.Reason, e.Pin.Version, asset, BufPinFile)
}

// maxBufBytes bounds the read of the buf binary.
const maxBufBytes = 512 << 20

// bufRunner is a checked copy of the pinned Buf binary in a private folder. Close removes the folder.
type bufRunner struct {
	dir    string
	binary string
}

// openPinnedBuf finds buf at STEGO_BUF, or else on PATH, and checks it against the pin of this binary.
func openPinnedBuf() (*bufRunner, error) {
	return openBuf(os.Getenv("STEGO_BUF"), exec.LookPath, pinnedBuf, BufPlatform(runtime.GOOS, runtime.GOARCH))
}

// openBuf finds buf at the configured path, or else with lookPath, reads it once, refuses it unless the sha256 of
// its bytes is the pin of the platform, writes those bytes to a private folder and refuses the copy unless buf
// --version prints the pinned version. The copy is what runs, so a change of the file after the check is not run.
func openBuf(configured string, lookPath func(string) (string, error), pin BufPin, platform string) (*bufRunner, error) {
	refuse := func(format string, args ...any) error {
		return &BufError{Pin: pin, Reason: fmt.Sprintf(format, args...)}
	}
	want := pin.SHA256[platform]
	if want == "" {
		return nil, refuse("the pin holds no sha256 for the platform %s", platform)
	}
	location := configured
	if location == "" {
		found, err := lookPath("buf")
		if err != nil {
			return nil, refuse("STEGO_BUF is not set and PATH holds no buf")
		}
		location = found
	}
	file, err := os.Open(location)
	if err != nil {
		return nil, refuse("buf is missing at %s: %v", location, err)
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, refuse("buf at %s is not a regular file", location)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBufBytes+1))
	if err != nil {
		return nil, refuse("buf at %s cannot be read: %v", location, err)
	}
	if len(data) > maxBufBytes {
		return nil, refuse("buf at %s is larger than %d bytes", location, maxBufBytes)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, refuse("buf at %s has the sha256 %s, not the pinned %s of buf-%s %s", location, got, want, platform, pin.Version)
	}
	dir, err := os.MkdirTemp("", "stego-buf-")
	if err != nil {
		return nil, err
	}
	runner := &bufRunner{dir: dir, binary: filepath.Join(dir, "buf")}
	if err := os.WriteFile(runner.binary, data, 0o700); err != nil {
		runner.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, runner.binary, "--version")
	command.Dir = dir
	command.Env = runner.env()
	output, err := command.Output()
	if version := strings.TrimSpace(string(output)); err != nil || version != pin.Version {
		runner.Close()
		return nil, refuse("buf at %s gives the version %q (%v), not the pinned %s", location, version, err, pin.Version)
	}
	return runner, nil
}

// Close removes the private folder of the copy.
func (b *bufRunner) Close() {
	_ = os.RemoveAll(b.dir)
}

// env is the environment of a run of buf: Buf's cache is in the private folder, so a run writes nothing outside it.
func (b *bufRunner) env() []string {
	return append(os.Environ(), "BUF_CACHE_DIR="+filepath.Join(b.dir, "cache"))
}

// BufFault is one failure of a Buf breaking rule: the rule as the pinned Buf names it, the file and Buf's message.
type BufFault struct {
	Rule    string `json:"type"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

// bufFileRules is the configuration of both sides of buf breaking: Buf's FILE rule set and nothing else.
const bufFileRules = `{"version":"v2","breaking":{"use":["FILE"]}}`

// breaking runs buf breaking with the FILE rule set on the current files against the released ones, each a map from
// the path Buf compiles the file at to its bytes, and gives each failure. Buf exits 100 when a rule fails.
func (b *bufRunner) breaking(released, current map[string][]byte) ([]BufFault, error) {
	run, err := os.MkdirTemp(b.dir, "run-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(run)
	for side, files := range map[string]map[string][]byte{"released": released, "current": current} {
		for name, data := range files {
			target := filepath.Join(run, side, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(target, data, 0o600); err != nil {
				return nil, err
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, b.binary, "breaking", ".", "--against", "../released", "--error-format", "json",
		"--config", bufFileRules, "--against-config", bufFileRules)
	command.Dir = filepath.Join(run, "current")
	command.Env = b.env()
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil, nil
	case errors.As(err, &exit) && exit.ExitCode() == 100:
	default:
		return nil, fmt.Errorf("buf breaking failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	var faults []BufFault
	decoder := json.NewDecoder(&stdout)
	for {
		var fault BufFault
		if err := decoder.Decode(&fault); errors.Is(err, io.EOF) {
			break
		} else if err != nil || fault.Rule == "" {
			return nil, fmt.Errorf("buf breaking gave output that is not a failure of a rule: %v: %s", err, strings.TrimSpace(stdout.String()))
		}
		faults = append(faults, fault)
	}
	if len(faults) == 0 {
		return nil, fmt.Errorf("buf breaking exited 100 and named no rule: %s", strings.TrimSpace(stderr.String()))
	}
	return faults, nil
}

// protoImport is an import statement of a protobuf file.
var protoImport = regexp.MustCompile(`(?m)^\s*import\s+(?:public\s+|weak\s+)?"([^"]+)"\s*;`)

// maxContractFiles bounds the files of one slot contract with its imports.
const maxContractFiles = 64

// contractFiles gives the contract file of a slot with every file it imports, at any depth, each at the path Buf
// compiles it at: the contract at its path in the registry, an import at its import name. read reads a path of the
// registry, with fs.ErrNotExist only for a file that is not there; an import stego/<file> is the registry file <file>
// when that file is there, as Registry.ReadProtoImport reads it. Buf's own well-known types (google/protobuf/...) are
// left to Buf.
func contractFiles(contract string, read func(string) ([]byte, error)) (map[string][]byte, error) {
	files := map[string][]byte{}
	var add func(name, file string) error
	add = func(name, file string) error {
		if _, done := files[name]; done {
			return nil
		}
		if len(files) == maxContractFiles {
			return fmt.Errorf("the contract %s imports more than %d files", contract, maxContractFiles)
		}
		data, err := read(file)
		if err != nil {
			return err
		}
		files[name] = data
		for _, match := range protoImport.FindAllSubmatch(data, -1) {
			imported := string(match[1])
			if strings.HasPrefix(imported, "google/protobuf/") {
				continue
			}
			if path.Ext(imported) != ".proto" || path.Clean(imported) != imported || path.IsAbs(imported) || strings.HasPrefix(imported, "../") {
				return fmt.Errorf("%s imports %q, which is not a protobuf file of the registry", name, imported)
			}
			source := imported
			if trimmed, ok := strings.CutPrefix(imported, "stego/"); ok {
				if _, err := read(trimmed); err == nil {
					source = trimmed
				} else if !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			}
			if err := add(imported, source); err != nil {
				return err
			}
		}
		return nil
	}
	return files, add(contract, contract)
}

// fileAt reads a file of the registry source at a commit, with the git command of historyGit. The error is
// fs.ErrNotExist only when the tree of the commit does not hold the file. In a partial clone (git clone
// --filter=blob:none) the tree is there and the bytes may not be: git fetches them from the remote of the checkout,
// and when it cannot, the error is git's own, so a file that cannot be read never reads as a file that is not there.
func fileAt(gitCommand func(args ...string) ([]byte, error), commit, file string) ([]byte, error) {
	entry, err := gitCommand("ls-tree", "-z", commit, "--", file)
	if err != nil {
		return nil, err
	}
	if len(entry) == 0 {
		return nil, &fs.PathError{Op: "read at the commit " + commit, Path: file, Err: fs.ErrNotExist}
	}
	mode, _, _ := strings.Cut(string(entry), "\t")
	fields := strings.Fields(mode)
	if len(fields) != 3 || fields[1] != "blob" {
		return nil, fmt.Errorf("%s is not a file at the commit %s", file, commit)
	}
	data, err := gitCommand("cat-file", "blob", fields[2])
	if err != nil {
		return nil, fmt.Errorf("%s at the commit %s is not in the checkout and git could not get it; in a partial clone, run with the remote of the checkout reachable, or use a full clone: %w", file, commit, err)
	}
	return data, nil
}

// releasedCommit gives the commit of the history of the registry source that recorded the last release of the
// component, the oldest commit whose release record holds that version, and a git command in the source. It refuses
// a source with no history (not in Git, or shallow), a last release that no commit recorded, and a record of an earlier
// commit that cannot be read, since that commit may be the one that recorded the release.
func releasedCommit(source Source, name string, record *ReleaseRecord) (string, func(args ...string) ([]byte, error), error) {
	gitCommand, err := historyGit(source, "slot contracts")
	if err != nil {
		return "", nil, err
	}
	head := source.Commit
	if head == "" {
		head = "HEAD"
	}
	file := path.Join("components", name, ReleaseFile)
	log, err := gitCommand("log", "--format=%H", "--no-renames", "--full-history", "-m", "--diff-filter=AM", head, "--", file)
	if err != nil {
		return "", nil, err
	}
	last := record.Releases[len(record.Releases)-1].Version
	found := ""
	for _, commit := range strings.Fields(string(log)) {
		data, err := fileAt(gitCommand, commit, file)
		if err != nil {
			return "", nil, err
		}
		earlier, err := parseReleaseRecord(data, file, name)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(earlier.Releases, func(release Release) bool { return release.Version == last }) {
			found = commit
		}
	}
	if found == "" {
		return "", nil, fmt.Errorf("no commit of the registry checkout records the release %s of the component %s, so the contract each slot was released with cannot be read; commit %s first", last, name, file)
	}
	return found, gitCommand, nil
}

// slotContractFaults compares each slot contract of the component in the loaded registry, or only the named slot when
// only is not empty, with the contract of the same slot at the commit that recorded the component's last release, and
// gives a fault for each slot whose contract fails a FILE breaking rule of the pinned Buf, naming the slot and each
// rule, and a fault when the comparison cannot be made. A component with no release record, a slot that the last
// release did not hold, and a contract with the same files as the released one need no Buf. A released contract that
// cannot be read (fileAt) and a missing or mismatched buf are each a fault, never a skip.
func slotContractFaults(reg *Registry, name, only string) []string {
	component := reg.Component(name)
	if component == nil || len(component.Slots) == 0 {
		return nil
	}
	record, err := reg.ReleaseRecordOf(name)
	if err != nil {
		return []string{fmt.Sprintf("the release record of the component %s cannot be read, so its slot contracts cannot be compared with the released ones: %v", name, err)}
	}
	if record == nil {
		return nil
	}
	index, ok := reg.componentSource[name]
	if !ok || index >= len(reg.loaded) {
		return []string{fmt.Sprintf("the registry source of the component %s is not known, so its slot contracts cannot be compared with the released ones", name)}
	}
	commit, gitCommand, err := releasedCommit(reg.loaded[index], name, record)
	if err != nil {
		return []string{fmt.Sprintf("the slot contracts of the component %s cannot be compared with the contracts of its release %s: %v", name, record.Releases[len(record.Releases)-1].Version, err)}
	}
	released := func(file string) ([]byte, error) { return fileAt(gitCommand, commit, file) }
	var faults []string
	var buf *bufRunner
	defer func() {
		if buf != nil {
			buf.Close()
		}
	}()
	version := record.Releases[len(record.Releases)-1].Version
	for _, slot := range component.Slots {
		if only != "" && slot.Name != only {
			continue
		}
		contract := path.Join("components", name, "slots", slot.Name+".proto")
		if _, err := released(contract); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		before, err := contractFiles(contract, released)
		if err != nil {
			faults = append(faults, fmt.Sprintf("the slot %s of the component %s: the contract %s of its release %s cannot be read: %v", slot.Name, name, contract, version, err))
			continue
		}
		now, err := contractFiles(contract, reg.ReadFile)
		if err != nil {
			faults = append(faults, fmt.Sprintf("the slot %s of the component %s: the contract %s cannot be read: %v", slot.Name, name, contract, err))
			continue
		}
		if maps.EqualFunc(before, now, bytes.Equal) {
			continue
		}
		if buf == nil {
			if buf, err = openPinnedBuf(); err != nil {
				return append(faults, fmt.Sprintf("the slot %s of the component %s changes its contract %s since the release %s, and %v", slot.Name, name, contract, version, err))
			}
		}
		failures, err := buf.breaking(before, now)
		if err != nil {
			faults = append(faults, fmt.Sprintf("the slot %s of the component %s: the contract %s cannot be compared with the one of the release %s: %v", slot.Name, name, contract, version, err))
			continue
		}
		if len(failures) == 0 {
			continue
		}
		rules := make([]string, 0, len(failures))
		for _, failure := range failures {
			rules = append(rules, fmt.Sprintf("%s (%s: %s)", failure.Rule, failure.Path, failure.Message))
		}
		faults = append(faults, fmt.Sprintf("the slot %s of the component %s changes its contract %s outside Buf's FILE breaking rules against the contract of the release %s (commit %s), so a fill built against it would no longer compile: %s; give the changed contract a new slot name (ST-SUP-INV14)",
			slot.Name, name, contract, version, commit, strings.Join(rules, "; ")))
	}
	return faults
}
