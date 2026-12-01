package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// EvidenceFolder holds the quality evidence of the components of a registry, one file <component>.yaml each, outside
// the components' folders, so that recording evidence does not move the digest of the component it is about.
const EvidenceFolder = "evidence"

// EvidenceRecord is the quality evidence of one component: every piece recorded for it, in the order recorded.
type EvidenceRecord struct {
	Kind      string            `yaml:"kind"`
	Component string            `yaml:"component"`
	Records   []QualityEvidence `yaml:"records"`
}

// Figure is one benchmark figure: a metric of the component measured against one reference, with its value, its
// unit and whether a lower or a higher value is better (ST-SUP-UC05-R07).
type Figure struct {
	Reference string   `yaml:"reference"`
	Metric    string   `yaml:"metric"`
	Value     *float64 `yaml:"value"`
	Unit      string   `yaml:"unit"`
	Better    string   `yaml:"better"`
}

// EvidenceInput is the evidence file that stego registry evidence --file reads; each kind uses its own fields.
type EvidenceInput struct {
	Reviewer          string            `yaml:"reviewer"`
	Result            string            `yaml:"result"`
	Reference         string            `yaml:"reference"`
	Port              string            `yaml:"port"`
	Figures           []Figure          `yaml:"figures"`
	References        []string          `yaml:"references"`
	NoReferenceReason string            `yaml:"no_reference_reason"`
	Promises          []ComparedPromise `yaml:"promises"`
	ComponentDigest   string            `yaml:"component_digest"`
	ContractSetDigest string            `yaml:"contract_set_digest"`
}

// evidenceFile gives the path of the evidence of a component in a registry.
func evidenceFile(name string) string {
	return path.Join(EvidenceFolder, name+".yaml")
}

// EvidenceOf gives the quality evidence recorded for a component in the evidence folder of its own source, the
// source that supplies the component, or nil when that source holds none: evidence in another source does not count
// for it (sec-80b B4). It refuses a file that names another component or holds a piece that is not valid evidence
// (pieceFaults, sec-80 F1).
func (r *Registry) EvidenceOf(name string) (*EvidenceRecord, error) {
	index, known := r.componentSource[name]
	if !known || index >= len(r.captured) {
		return nil, nil
	}
	file := evidenceFile(name)
	data, ok := r.captured[index].files[file]
	if !ok {
		return nil, nil
	}
	return parseEvidenceRecord(data.data, file, name)
}

// parseEvidenceRecord decodes the evidence file of the component name, refusing a file that names another component
// or holds a piece that is not valid evidence (pieceFaults).
func parseEvidenceRecord(data []byte, file, name string) (*EvidenceRecord, error) {
	record, err := parser.ParseKind(data, file, "evidence", func(record *EvidenceRecord) string { return record.Kind })
	if err != nil {
		return nil, err
	}
	if record.Component != name {
		return nil, fmt.Errorf("%s names the component %q, not %q", file, record.Component, name)
	}
	var faults []string
	for i, piece := range record.Records {
		for _, fault := range pieceFaults(name, piece) {
			faults = append(faults, fmt.Sprintf("the piece %d (%s): %s", i+1, piece.Kind, fault))
		}
	}
	if len(faults) > 0 {
		return nil, fmt.Errorf("%s holds evidence that is not valid:\n  - %s", file, strings.Join(faults, "\n  - "))
	}
	return record, nil
}

// digestForm is the form of a digest that a piece of evidence states: 64 lower-case hexadecimal digits.
var digestForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pieceFaults gives each fault of one piece of the evidence file of the component name, as the registry loads it
// (sec-80 F1): a piece names the component of its file, one of the five kinds, its version, the digest it was made
// at, the result pass or fail and when it was recorded; a review names its reviewer; a conformance pass names its
// port, its suite and their digests; a benchmark holds valid figures; a reference comparison names the digest of
// its contract set and its references or the reason none exists.
func pieceFaults(name string, piece QualityEvidence) []string {
	var faults []string
	if piece.Component != name {
		faults = append(faults, fmt.Sprintf("it names the component %q, not %q", piece.Component, name))
	}
	if _, err := ParseEvidenceKind(string(piece.Kind)); err != nil {
		faults = append(faults, err.Error())
	}
	if strings.TrimSpace(piece.Version) == "" {
		faults = append(faults, "it names no version")
	}
	if !digestForm.MatchString(piece.ComponentDigest) {
		faults = append(faults, fmt.Sprintf("its component_digest %q is not a digest", piece.ComponentDigest))
	}
	if piece.Result != ResultPass && piece.Result != ResultFail {
		faults = append(faults, fmt.Sprintf("its result %q is not %s or %s", piece.Result, ResultPass, ResultFail))
	}
	if strings.TrimSpace(piece.RecordedAt) == "" {
		faults = append(faults, "it states no recorded_at")
	}
	switch piece.Kind {
	case EvidenceSecurityReview, EvidenceDesignReview:
		if strings.TrimSpace(piece.Reviewer) == "" {
			faults = append(faults, "it names no reviewer")
		}
	case EvidenceConformance:
		if piece.Port == "" || piece.Suite == "" || !digestForm.MatchString(piece.SuiteDigest) || !digestForm.MatchString(piece.PortDigest) {
			faults = append(faults, "a conformance pass names its port, its suite, the suite_digest and the port_digest")
		}
	case EvidenceBenchmark:
		faults = append(faults, figureFaults(piece.Figures)...)
	case EvidenceReferenceComparison:
		if !digestForm.MatchString(piece.ContractSetDigest) {
			faults = append(faults, fmt.Sprintf("its contract_set_digest %q is not a digest", piece.ContractSetDigest))
		}
		if len(piece.References) == 0 && strings.TrimSpace(piece.NoReferenceReason) == "" {
			faults = append(faults, "it names no reference and no reason why none exists")
		}
	}
	return faults
}

// GABeforeTheBarFile lists, in the evidence folder of a registry, each ga component that was ga before the registry
// kept quality evidence. Such a component is not held to the quality bar while it has no evidence file; the list
// may only lose names across the pinned commits of the registry (sec-80 F1).
const GABeforeTheBarFile = "ga-before-the-bar.yaml"

// GABeforeTheBar is the list of GABeforeTheBarFile.
type GABeforeTheBar struct {
	Kind       string   `yaml:"kind"`
	Components []string `yaml:"components"`
}

// parseGABeforeTheBar decodes the list of the ga components that were ga before the bar.
func parseGABeforeTheBar(data []byte, file string) (*GABeforeTheBar, error) {
	return parser.ParseKind(data, file, "ga-before-the-bar", func(list *GABeforeTheBar) string { return list.Kind })
}

// loadEvidence checks the evidence folder of each source of the loaded registry (sec-80 F1): each file is the
// evidence of a component of the registry, every piece of which is valid (parseEvidenceRecord), or the list of the ga
// components that were ga before the bar, each of which the registry holds at ga.
func loadEvidence(r *Registry) error {
	for _, file := range r.filesUnder(EvidenceFolder) {
		base := path.Base(file)
		if path.Dir(file) != EvidenceFolder || path.Ext(base) != ".yaml" {
			return fmt.Errorf("%s is not a file of the evidence folder: it holds <component>.yaml and %s only", file, GABeforeTheBarFile)
		}
		data := r.source.files[file].data
		if base == GABeforeTheBarFile {
			list, err := parseGABeforeTheBar(data, file)
			if err != nil {
				return err
			}
			for _, name := range list.Components {
				if component := r.components[name]; component == nil || component.Stage != types.StageGA {
					return fmt.Errorf("%s lists %s, which is not a ga component of the registry", file, name)
				}
			}
			continue
		}
		name := strings.TrimSuffix(base, ".yaml")
		if r.components[name] == nil {
			return fmt.Errorf("%s is the evidence of the component %s, which the registry does not hold", file, name)
		}
		if _, err := parseEvidenceRecord(data, file, name); err != nil {
			return err
		}
	}
	return nil
}

// contractSetDomain separates the digest of a contract set from every other digest STEGO writes.
const contractSetDomain = "stego-contract-set-v1\x00"

// ContractSetDigest is the digest of the contract set of a component: its output contracts, the files under
// components/<name>/contracts/, each by its path and the sha256 of its bytes, in byte order of the paths. A component
// with no output contract has the digest of the empty set. A reference comparison is made at this digest, so a
// change of the component's generator that leaves its contracts alone does not make the comparison stale.
func (r *Registry) ContractSetDigest(name string) string {
	prefix := path.Join("components", name, "contracts") + "/"
	digest := sha256.New()
	io.WriteString(digest, contractSetDomain)
	var length [8]byte
	for _, file := range slices.Sorted(maps.Keys(r.source.files)) {
		relative, ok := strings.CutPrefix(file, prefix)
		if !ok {
			continue
		}
		sum := sha256.Sum256(r.source.files[file].data)
		binary.BigEndian.PutUint64(length[:], uint64(len(relative)))
		digest.Write(length[:])
		io.WriteString(digest, relative)
		digest.Write(sum[:])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// EvidenceError is evidence that stego registry evidence refuses: the component, the kind and each fault.
type EvidenceError struct {
	Component string
	Kind      EvidenceKind
	Faults    []string
}

func (e *EvidenceError) Error() string {
	return fmt.Sprintf("stego registry evidence refuses the %s of the component %s:\n  - %s", e.Kind, e.Component, strings.Join(e.Faults, "\n  - "))
}

// figureNeeds says what a benchmark figure holds.
const figureNeeds = "a figure needs a reference, a metric, a value, a unit and a better direction (lower or higher)"

// RecordEvidence is the check of stego registry evidence (ST-SUP-CMD11, ST-SUP-UC05): the evidence file data of the
// kind for the component name of the loaded registry checkout, made at digest, the component's current digest
// (ST-GEN-DS01), or at the current digest of its contract set for a reference comparison. The file states the
// digest it was made at (component_digest), and a reference comparison also the digest of the contract set
// (contract_set_digest), and each must be the current one (sec-80 F3); it states the result pass or fail (sec-80
// F2). It refuses evidence whose file states no digest or another digest, a review with no reviewer, a conformance
// pass of a port the component does not provide, that has no definition or whose suite is missing, a reference
// comparison that comparisonFaults refuses, and a benchmark that is not figures, a figure that lacks a field, is not
// finite, states a better direction other than lower or higher, repeats a reference and metric, or changes the unit
// or the better direction an earlier figure of its reference and metric stated, or a reference of the component
// with no figure (R07, sec-80 F4). It gives the evidence record with the new piece last, which the caller writes,
// and for a benchmark each figure that regressed against the benchmark of the previous version.
func RecordEvidence(reg *Registry, name string, kind EvidenceKind, data []byte, file, digest, recordedAt string) (*EvidenceRecord, []string, error) {
	component := reg.Component(name)
	if component == nil {
		return nil, nil, fmt.Errorf("the registry checkout holds no component %s", name)
	}
	refuse := func(faults ...string) error { return &EvidenceError{Component: name, Kind: kind, Faults: faults} }
	var input EvidenceInput
	if err := parser.DecodeStrict(data, file, &input); err != nil {
		if kind == EvidenceBenchmark {
			return nil, nil, refuse(fmt.Sprintf("the benchmark in %s is not a list of figures; %s: %v", file, figureNeeds, err))
		}
		return nil, nil, refuse(err.Error())
	}
	record, err := reg.EvidenceOf(name)
	if err != nil {
		return nil, nil, err
	}
	if record == nil {
		record = &EvidenceRecord{Kind: "evidence", Component: name}
	}
	piece := QualityEvidence{Component: name, Version: component.Version, ComponentDigest: digest, Kind: kind,
		Reviewer: input.Reviewer, Result: input.Result, Reference: input.Reference, RecordedAt: recordedAt}
	var faults []string
	switch {
	case input.ComponentDigest == "":
		faults = append(faults, fmt.Sprintf("the evidence states no component_digest, the digest of the component it was made at; the current digest of the component %s is %s", name, digest))
	case input.ComponentDigest != digest:
		faults = append(faults, fmt.Sprintf("the evidence was made at the digest %s, and the current digest of the component %s is %s", input.ComponentDigest, name, digest))
	}
	if input.Result != ResultPass && input.Result != ResultFail {
		faults = append(faults, fmt.Sprintf("the evidence states the result %q; the result is %s or %s", input.Result, ResultPass, ResultFail))
	}
	switch kind {
	case EvidenceSecurityReview, EvidenceDesignReview:
		if strings.TrimSpace(input.Reviewer) == "" {
			faults = append(faults, fmt.Sprintf("a %s names its reviewer", strings.ReplaceAll(string(kind), "-", " ")))
		}
	case EvidenceConformance:
		port := reg.Port(input.Port)
		switch {
		case input.Port == "":
			faults = append(faults, "a conformance pass names the port whose suite passed (port)")
		case !slices.ContainsFunc(component.Provides, func(provided Port) bool { return provided.Name == input.Port }):
			faults = append(faults, fmt.Sprintf("the component %s does not provide the port %s", name, input.Port))
		case port == nil:
			faults = append(faults, fmt.Sprintf("the port %s has no definition in the registry, so it has no conformance suite", input.Port))
		default:
			if missing := reg.SuiteMissing(port); missing != "" {
				faults = append(faults, missing)
			}
			piece.Port, piece.Suite, piece.SuiteDigest, piece.PortDigest = port.Name, port.Conformance, reg.SuiteDigest(port), reg.PortDigest(port.Name)
		}
	case EvidenceReferenceComparison:
		current := reg.ContractSetDigest(name)
		switch {
		case input.ContractSetDigest == "":
			faults = append(faults, fmt.Sprintf("the reference comparison states no contract_set_digest, the digest of the contract set it was made at; the current digest of the contract set of %s is %s", name, current))
		case input.ContractSetDigest != current:
			faults = append(faults, fmt.Sprintf("the reference comparison was made at the contract set digest %s, and the current digest of the contract set of %s is %s", input.ContractSetDigest, name, current))
		}
		faults = append(faults, comparisonFaults(reg, component, input.References, input.NoReferenceReason, input.Promises)...)
		piece.ContractSetDigest, piece.References, piece.NoReferenceReason, piece.Promises = current, input.References, input.NoReferenceReason, input.Promises
	case EvidenceBenchmark:
		faults = append(faults, benchmarkFaults(component, input.Figures, record.Records)...)
		piece.Figures = input.Figures
	}
	if len(faults) > 0 {
		return nil, nil, refuse(faults...)
	}
	var regressed []string
	if kind == EvidenceBenchmark {
		regressed = regressions(record.Records, piece)
	}
	record.Records = append(record.Records, piece)
	return record, regressed, nil
}

// figureFaults gives a fault for a benchmark with no figure, for each figure that lacks a field, whose value is not
// finite or that states another better direction, and for each reference and metric given twice.
func figureFaults(figures []Figure) []string {
	if len(figures) == 0 {
		return []string{"the benchmark holds no figure; " + figureNeeds}
	}
	var faults []string
	seen := map[[2]string]bool{}
	for i, figure := range figures {
		label := fmt.Sprintf("the figure %d (%s of %s)", i+1, figure.Metric, figure.Reference)
		for _, field := range []struct {
			missing bool
			name    string
		}{
			{strings.TrimSpace(figure.Reference) == "", "reference"},
			{strings.TrimSpace(figure.Metric) == "", "metric"},
			{figure.Value == nil, "value"},
			{strings.TrimSpace(figure.Unit) == "", "unit"},
			{strings.TrimSpace(figure.Better) == "", "better direction (better)"},
		} {
			if field.missing {
				faults = append(faults, fmt.Sprintf("%s has no %s; %s", label, field.name, figureNeeds))
			}
		}
		if figure.Value != nil && (math.IsNaN(*figure.Value) || math.IsInf(*figure.Value, 0)) {
			faults = append(faults, fmt.Sprintf("%s has the value %v, which is not a finite number", label, *figure.Value))
		}
		if figure.Better != "" && figure.Better != "lower" && figure.Better != "higher" {
			faults = append(faults, fmt.Sprintf("%s states the better direction %q; it is lower or higher", label, figure.Better))
		}
		key := [2]string{figure.Reference, figure.Metric}
		if seen[key] {
			faults = append(faults, fmt.Sprintf("%s repeats the metric %s of the reference %s; a benchmark gives one figure for each", label, figure.Metric, figure.Reference))
		}
		seen[key] = true
	}
	return faults
}

// benchmarkFaults gives the faults of figureFaults, a fault for each figure whose unit or better direction is not
// the one the first figure of its reference and metric among the records stated, since a figure's unit and
// direction are fixed by its name (sec-80 F4), and a fault for each reference of the component with no figure.
func benchmarkFaults(component *Component, figures []Figure, records []QualityEvidence) []string {
	faults := figureFaults(figures)
	if len(figures) == 0 {
		return faults
	}
	covered := map[string]bool{}
	for i, figure := range figures {
		label := fmt.Sprintf("the figure %d (%s of %s)", i+1, figure.Metric, figure.Reference)
		if first := firstFigure(records, figure.Reference, figure.Metric); first != nil {
			if first.figure.Unit != figure.Unit {
				faults = append(faults, fmt.Sprintf("%s states the unit %q, and the figure of %s against %s is in %q since %s; a figure keeps its unit", label, figure.Unit, figure.Metric, figure.Reference, first.figure.Unit, first.version))
			}
			if first.figure.Better != figure.Better {
				faults = append(faults, fmt.Sprintf("%s states that %s is better, and %s is better for %s against %s since %s; a figure keeps its better direction", label, figure.Better, first.figure.Better, figure.Metric, figure.Reference, first.version))
			}
		}
		covered[figure.Reference] = true
	}
	for _, reference := range component.References {
		if !covered[reference] {
			faults = append(faults, fmt.Sprintf("the benchmark has no figure for the reference %s of the component %s; a benchmark gives a figure for each reference", reference, component.Name))
		}
	}
	return faults
}

// recordedFigure is a figure of an earlier benchmark, with the version it was recorded at.
type recordedFigure struct {
	figure  Figure
	version string
}

// firstFigure gives the first figure of the reference and metric among the benchmarks of records, or nil.
func firstFigure(records []QualityEvidence, reference, metric string) *recordedFigure {
	for _, record := range records {
		if record.Kind != EvidenceBenchmark {
			continue
		}
		for _, figure := range record.Figures {
			if figure.Reference == reference && figure.Metric == metric {
				return &recordedFigure{figure: figure, version: record.Version}
			}
		}
	}
	return nil
}

// previousBenchmark gives the last benchmark recorded at the previous version: the highest version below the
// version of the piece, by semantic version, at which a benchmark was recorded (sec-80 F4), or nil.
func previousBenchmark(records []QualityEvidence, version string) *QualityEvidence {
	var previous *QualityEvidence
	for i := range records {
		record := &records[i]
		if record.Kind != EvidenceBenchmark || semver.Compare("v"+record.Version, "v"+version) >= 0 {
			continue
		}
		if previous == nil || semver.Compare("v"+record.Version, "v"+previous.Version) >= 0 {
			previous = record
		}
	}
	return previous
}

// regressions gives each figure of the benchmark piece that is worse than the figure of the same reference and
// metric in the benchmark of the previous version (previousBenchmark), by the better direction that figure states.
func regressions(records []QualityEvidence, piece QualityEvidence) []string {
	previous := previousBenchmark(records, piece.Version)
	if previous == nil {
		return nil
	}
	number := func(value float64) string { return strconv.FormatFloat(value, 'f', -1, 64) }
	var regressed []string
	for _, figure := range piece.Figures {
		for _, old := range previous.Figures {
			if old.Reference != figure.Reference || old.Metric != figure.Metric || old.Value == nil || figure.Value == nil {
				continue
			}
			worse := (old.Better == "lower" && *figure.Value > *old.Value) || (old.Better == "higher" && *figure.Value < *old.Value)
			if worse {
				regressed = append(regressed, fmt.Sprintf("%s against %s regressed from %s %s at %s to %s %s at %s (%s is better)",
					figure.Metric, figure.Reference, number(*old.Value), old.Unit, previous.Version, number(*figure.Value), figure.Unit, piece.Version, old.Better))
			}
		}
	}
	return regressed
}

// WriteEvidence writes the evidence record of a component into the evidence folder of the registry checkout root,
// through os.Root, refusing a symbolic link on the way, and keeping the mode of the file it replaces.
func WriteEvidence(root string, record *EvidenceRecord) error {
	data, err := yaml.Marshal(record)
	if err != nil {
		return err
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer tree.Close()
	if err := tree.Mkdir(EvidenceFolder, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if info, err := tree.Lstat(EvidenceFolder); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a folder (a symbolic link is refused); the evidence is not written", EvidenceFolder)
	}
	folder, err := tree.OpenRoot(EvidenceFolder)
	if err != nil {
		return err
	}
	defer folder.Close()
	header := []byte("# The quality evidence of the component " + record.Component + ", which stego registry evidence writes: each piece\n# at the digest it was made at.\n")
	return replaceFile(folder, record.Component+".yaml", append(header, data...))
}

// historyFile is one version of a file of a registry source at an earlier commit of its pinned history.
type historyFile struct {
	commit, file string
	data         []byte
	// evidenceBefore is set for the list of the ga components before the bar at a commit that added it, when a
	// parent of that commit that does not hold the list already held a file under the evidence folder (sec-80b B2,
	// sec-80c C1).
	evidenceBefore bool
	// withoutList is set for a file under the evidence folder, other than the list, at a commit that does not hold
	// the list as a regular file (sec-80d D1).
	withoutList bool
}

// sourceHistory reads, from the history of the commit a source is pinned at, each version of each file under the
// folders at each commit that added or changed it, newest first. Rename detection is off (--no-renames), so a
// version that arrived by a rename or a copy is read as added (sec-80b B3). Every parent of a merge is followed
// (--full-history) and a merge is compared with each of its parents (-m), so neither a merge that keeps one side
// (git merge -s ours) nor a file that a merge adds by itself hides a version (sec-80c C1). For the list of the ga
// components before the bar at a commit that added it, or turned a link into it (status T), it reads whether a
// parent of that commit that does not hold the list as a regular file held a file under the evidence folder: a
// branch that created the folder with the list stays accepted when it is merged into a line that had no evidence.
// For every other file under the evidence folder it reads whether its commit holds the list as a regular file (a
// folder or a symbolic link of that name does not count, sec-80d D2).
func sourceHistory(source Source, folders ...string) ([]historyFile, error) {
	gitCommand := func(args ...string) ([]byte, error) {
		command := exec.Command("git", append([]string{"-c", "log.showSignature=false"}, args...)...)
		command.Dir = source.Dir
		var stderr bytes.Buffer
		command.Stderr = &stderr
		output, err := command.Output()
		if err != nil {
			return nil, fmt.Errorf("registry source %s: reading the history of its evidence and ports: git %s: %v: %s", source.Name, args[0], err, strings.TrimSpace(stderr.String()))
		}
		return output, nil
	}
	log, err := gitCommand(append([]string{"log", "--relative", "--no-renames", "--full-history", "-m", "--format=commit %H", "--name-status", "--diff-filter=AMT", source.Commit, "--"}, folders...)...)
	if err != nil {
		return nil, err
	}
	var history []historyFile
	before := map[string]bool{}
	list := path.Join(EvidenceFolder, GABeforeTheBarFile)
	lists := map[string]bool{}
	// holdsList tells whether a commit holds the list as a regular file: not a folder of that name and not a
	// symbolic link (sec-80d D2).
	holdsList := func(commit string) (bool, error) {
		if held, read := lists[commit]; read {
			return held, nil
		}
		entry, err := gitCommand("ls-tree", commit, "--", list)
		if err != nil {
			return false, err
		}
		mode, _, _ := strings.Cut(string(entry), " ")
		lists[commit] = mode == "100644" || mode == "100755"
		return lists[commit], nil
	}
	commit := ""
	for _, line := range strings.Split(string(log), "\n") {
		if after, found := strings.CutPrefix(line, "commit "); found {
			commit = after
			continue
		}
		status, file, found := strings.Cut(line, "\t")
		if !found || commit == "" || path.Ext(file) != ".yaml" {
			continue
		}
		data, err := gitCommand("show", commit+":./"+file)
		if err != nil {
			return nil, err
		}
		entry := historyFile{commit: commit, file: file, data: data}
		if (status == "A" || status == "T") && file == list {
			if _, read := before[commit]; !read {
				parents, err := gitCommand("rev-list", "--parents", "-n", "1", commit)
				if err != nil {
					return nil, err
				}
				before[commit] = false
				for _, parent := range strings.Fields(string(parents))[1:] {
					listed, err := holdsList(parent)
					if err != nil {
						return nil, err
					}
					if listed {
						continue
					}
					held, err := gitCommand("ls-tree", "-r", "--name-only", parent, "--", EvidenceFolder)
					if err != nil {
						return nil, err
					}
					before[commit] = before[commit] || len(bytes.TrimSpace(held)) > 0
				}
			}
			entry.evidenceBefore = before[commit]
		}
		if path.Dir(file) == EvidenceFolder && file != list {
			listed, err := holdsList(commit)
			if err != nil {
				return nil, err
			}
			entry.withoutList = !listed
		}
		history = append(history, entry)
	}
	return history, nil
}

// keepsEvidenceHistory refuses a pinned source whose evidence or port definitions were rewritten (sec-80 F1, F6):
// each piece an earlier commit recorded for a component is still its piece at the same place, the list of the ga
// components that were ga before the bar holds no name that an earlier list did not, and each port definition an
// earlier commit held is the same, byte for byte. The list is created in the commit that first creates the evidence
// folder, or never, and once committed it is not removed: it ends as components: [] (sec-80b B1, B2). When the pin
// holds the list, every commit of the history that adds or changes a file under the evidence folder holds the list
// as a regular file too (sec-80d D1), so removing the folder and creating it again with the list is refused. Evidence and
// the list are compared with the files of the source itself, the index-th source of r.
func keepsEvidenceHistory(r *Registry, index int, source Source, history []historyFile) error {
	files := r.captured[index].files
	for _, earlier := range history {
		switch {
		case path.Dir(earlier.file) == EvidenceFolder && path.Base(earlier.file) == GABeforeTheBarFile:
			if earlier.evidenceBefore {
				return fmt.Errorf("registry source %s: %s is created at the commit %s, after the evidence folder was; the list of the ga components before the bar is created in the commit that first creates the evidence folder, or never", source.Name, earlier.file, earlier.commit)
			}
			data, ok := files[earlier.file]
			if !ok {
				return fmt.Errorf("registry source %s: %s, which the commit %s held, is removed; the list of the ga components before the bar stays, and ends as components: [] once each of them holds the bar", source.Name, earlier.file, earlier.commit)
			}
			list, err := parseGABeforeTheBar(earlier.data, earlier.file)
			if err != nil {
				continue
			}
			current, err := parseGABeforeTheBar(data.data, earlier.file)
			if err != nil {
				return err
			}
			for _, name := range current.Components {
				if !slices.Contains(list.Components, name) {
					return fmt.Errorf("registry source %s: %s lists %s, which the list at the commit %s does not; the list of the ga components before the bar only loses names", source.Name, earlier.file, name, earlier.commit)
				}
			}
		case path.Dir(earlier.file) == EvidenceFolder:
			if _, listed := files[path.Join(EvidenceFolder, GABeforeTheBarFile)]; listed && earlier.withoutList {
				return fmt.Errorf("registry source %s: the commit %s holds %s without %s/%s; the list of the ga components before the bar is created in the commit that first creates the evidence folder, or never", source.Name, earlier.commit, earlier.file, EvidenceFolder, GABeforeTheBarFile)
			}
			name := strings.TrimSuffix(path.Base(earlier.file), ".yaml")
			before, err := parser.ParseKind(earlier.data, earlier.file, "evidence", func(record *EvidenceRecord) string { return record.Kind })
			if err != nil || before.Component != name {
				continue
			}
			var now []QualityEvidence
			if data, ok := files[earlier.file]; ok {
				record, err := parseEvidenceRecord(data.data, earlier.file, name)
				if err != nil {
					return err
				}
				now = record.Records
			}
			for i, piece := range before.Records {
				if i >= len(now) || !reflect.DeepEqual(now[i], piece) {
					return fmt.Errorf("registry source %s: the evidence of the component %s no longer holds, as its piece %d, the %s recorded at %s that the commit %s recorded; evidence is append-only, so record a new piece instead", source.Name, name, i+1, piece.Kind, piece.RecordedAt, earlier.commit)
				}
			}
		case path.Base(earlier.file) == PortFile && path.Dir(path.Dir(earlier.file)) == "ports":
			current, ok := r.source.files[earlier.file]
			if !ok || !bytes.Equal(current.data, earlier.data) {
				return fmt.Errorf("registry source %s: the port definition %s is not the one the commit %s defined; a defined port does not change, so a changed meaning is a new port name", source.Name, earlier.file, earlier.commit)
			}
		}
	}
	return nil
}
