package registry

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/parser"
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

// EvidenceOf gives the quality evidence recorded for a component, or nil when the registry holds none.
func (r *Registry) EvidenceOf(name string) (*EvidenceRecord, error) {
	file := evidenceFile(name)
	data, err := r.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record, err := parser.ParseKind(data, file, "evidence", func(record *EvidenceRecord) string { return record.Kind })
	if err != nil {
		return nil, err
	}
	if record.Component != name {
		return nil, fmt.Errorf("%s names the component %q, not %q", file, record.Component, name)
	}
	return record, nil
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
// (ST-GEN-DS01), or at the current digest of its contract set for a reference comparison. It refuses evidence
// whose file states another digest, a review with no reviewer or result, a conformance pass of a port the component
// does not provide or that has no definition, and a benchmark that is not figures, a figure that lacks a field or
// states a better direction other than lower or higher, or a reference of the component with no figure (R07). It
// gives the evidence record with the new piece last, which the caller writes, and for a benchmark each figure that
// regressed against the last benchmark recorded at another version.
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
	piece := QualityEvidence{Component: name, Version: component.Version, ComponentDigest: digest, Kind: kind,
		Reviewer: input.Reviewer, Result: input.Result, Reference: input.Reference, RecordedAt: recordedAt}
	var faults []string
	if input.ComponentDigest != "" && input.ComponentDigest != digest {
		faults = append(faults, fmt.Sprintf("the evidence was made at the digest %s, and the current digest of the component %s is %s", input.ComponentDigest, name, digest))
	}
	switch kind {
	case EvidenceSecurityReview, EvidenceDesignReview:
		if strings.TrimSpace(input.Reviewer) == "" || strings.TrimSpace(input.Result) == "" {
			faults = append(faults, fmt.Sprintf("a %s names its reviewer and its result", strings.ReplaceAll(string(kind), "-", " ")))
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
			piece.Port, piece.Suite = port.Name, port.Conformance
		}
	case EvidenceReferenceComparison:
		current := reg.ContractSetDigest(name)
		if input.ContractSetDigest != "" && input.ContractSetDigest != current {
			faults = append(faults, fmt.Sprintf("the reference comparison was made at the contract set digest %s, and the current digest of the contract set of %s is %s", input.ContractSetDigest, name, current))
		}
		piece.ContractSetDigest, piece.References, piece.NoReferenceReason, piece.Promises = current, input.References, input.NoReferenceReason, input.Promises
	case EvidenceBenchmark:
		faults = append(faults, benchmarkFaults(component, input.Figures)...)
		piece.Figures = input.Figures
	}
	if len(faults) > 0 {
		return nil, nil, refuse(faults...)
	}
	record, err := reg.EvidenceOf(name)
	if err != nil {
		return nil, nil, err
	}
	if record == nil {
		record = &EvidenceRecord{Kind: "evidence", Component: name}
	}
	var regressed []string
	if kind == EvidenceBenchmark {
		regressed = regressions(record.Records, piece)
	}
	record.Records = append(record.Records, piece)
	return record, regressed, nil
}

// benchmarkFaults gives a fault for a benchmark with no figure, for each figure that lacks a field or states another
// better direction, and for each reference of the component with no figure.
func benchmarkFaults(component *Component, figures []Figure) []string {
	if len(figures) == 0 {
		return []string{"the benchmark holds no figure; " + figureNeeds}
	}
	var faults []string
	covered := map[string]bool{}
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
		if figure.Better != "" && figure.Better != "lower" && figure.Better != "higher" {
			faults = append(faults, fmt.Sprintf("%s states the better direction %q; it is lower or higher", label, figure.Better))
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

// regressions gives each figure of the benchmark piece that is worse than the figure of the same reference and
// metric in the last benchmark recorded at another version, by the figure's better direction.
func regressions(records []QualityEvidence, piece QualityEvidence) []string {
	var previous *QualityEvidence
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].Kind == EvidenceBenchmark && records[i].Version != piece.Version {
			previous = &records[i]
			break
		}
	}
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
			worse := (figure.Better == "lower" && *figure.Value > *old.Value) || (figure.Better == "higher" && *figure.Value < *old.Value)
			if worse {
				regressed = append(regressed, fmt.Sprintf("%s against %s regressed from %s %s at %s to %s %s at %s (%s is better)",
					figure.Metric, figure.Reference, number(*old.Value), old.Unit, previous.Version, number(*figure.Value), figure.Unit, piece.Version, figure.Better))
			}
		}
	}
	return regressed
}

// WriteEvidence writes the evidence record of a component into the registry checkout root.
func WriteEvidence(root string, record *EvidenceRecord) error {
	data, err := yaml.Marshal(record)
	if err != nil {
		return err
	}
	folder := filepath.Join(root, EvidenceFolder)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	header := []byte("# The quality evidence of the component " + record.Component + ", which stego registry evidence writes: each piece\n# at the digest it was made at.\n")
	tree, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer tree.Close()
	return replaceFile(tree, record.Component+".yaml", append(header, data...))
}
