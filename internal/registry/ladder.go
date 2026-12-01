package registry

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// GraduateError is a component that stego registry graduate refuses, with each missing piece of the quality bar.
type GraduateError struct {
	Component string
	Stage     types.Stage
	Faults    []string
}

func (e *GraduateError) Error() string {
	return fmt.Sprintf("stego registry graduate refuses to move the component %s from %s to ga; it stays at %s:\n  - %s", e.Component, e.Stage, e.Stage, strings.Join(e.Faults, "\n  - "))
}

// latestEvidence gives the last piece of a kind, and for a conformance pass of the port, among records.
func latestEvidence(records []QualityEvidence, kind EvidenceKind, port string) *QualityEvidence {
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].Kind == kind && (kind != EvidenceConformance || records[i].Port == port) {
			return &records[i]
		}
	}
	return nil
}

// Graduate is the check of stego registry graduate (ST-SUP-CMD05, ST-SUP-UC05): the component name of the loaded
// registry checkout moves one stage up the maturity ladder, from alpha to beta or from beta to ga. To reach ga it
// holds the quality bar at digest, its current digest (qualityFaults). It refuses, naming every missing or stale
// piece at once, and gives the new stage, which the caller writes with WriteStage.
func Graduate(reg *Registry, name, digest string) (types.Stage, error) {
	component := reg.Component(name)
	if component == nil {
		return "", fmt.Errorf("the registry checkout holds no component %s", name)
	}
	switch component.Stage {
	case types.StageAlpha:
		return types.StageBeta, nil
	case types.StageGA:
		return "", fmt.Errorf("the component %s is ga already; ga is the last stage", name)
	case types.StageBeta:
	default:
		return "", fmt.Errorf("the component %s states the stage %q, which is not on the maturity ladder", name, component.Stage)
	}
	faults, err := qualityFaults(reg, component, digest)
	if err != nil {
		return "", err
	}
	if len(faults) > 0 {
		return "", &GraduateError{Component: name, Stage: component.Stage, Faults: faults}
	}
	return types.StageGA, nil
}

// qualityFaults gives each piece of the quality bar that the component does not hold at digest, its current digest
// (ST-GEN-DS01): the latest security review, benchmark and design review, and for each port it provides the latest
// pass of the conformance suite of the port's definition, which the registry holds (ST-SUP-UC05-R04, ST-SUP-UC07-R02,
// ST-SUP-UC07-R04), each made at digest and with the result pass (sec-80 F2), each conformance pass made at the
// current digests of the suite and of the port's definition (sec-80 F5, F6); and a passed reference comparison at
// the current digest of the component's contract set that leaves no promise undecided (ST-SUP-UC05-R05). The latest
// piece of each kind decides, so a fail recorded after a pass takes the pass back.
func qualityFaults(reg *Registry, component *Component, digest string) ([]string, error) {
	name := component.Name
	record, err := reg.EvidenceOf(name)
	if err != nil {
		return nil, err
	}
	var records []QualityEvidence
	if record != nil {
		records = record.Records
	}
	var faults []string
	held := func(piece *QualityEvidence, what string) bool {
		switch {
		case piece == nil:
			faults = append(faults, what+" is missing")
		case piece.ComponentDigest != digest:
			faults = append(faults, fmt.Sprintf("%s was made at the old digest %s; the current digest of %s is %s", what, piece.ComponentDigest, name, digest))
		case piece.Result != ResultPass:
			faults = append(faults, fmt.Sprintf("the latest of %s, recorded at %s, has the result %q; only a pass counts", what, piece.RecordedAt, piece.Result))
		default:
			return true
		}
		return false
	}
	held(latestEvidence(records, EvidenceSecurityReview, ""), "the security review")
	held(latestEvidence(records, EvidenceBenchmark, ""), "the benchmark")
	held(latestEvidence(records, EvidenceDesignReview, ""), "the design review")
	for _, provided := range component.Provides {
		port := reg.Port(provided.Name)
		if port == nil {
			faults = append(faults, fmt.Sprintf("the port %s has no definition in the registry, so it has no conformance suite for the conformance pass", provided.Name))
			continue
		}
		if missing := reg.SuiteMissing(port); missing != "" {
			faults = append(faults, missing)
			continue
		}
		what := fmt.Sprintf("the conformance pass of the port %s with its suite %s", port.Name, port.Conformance)
		piece := latestEvidence(records, EvidenceConformance, port.Name)
		if !held(piece, what) {
			continue
		}
		if piece.SuiteDigest != reg.SuiteDigest(port) {
			faults = append(faults, fmt.Sprintf("%s is stale: the suite changed since the pass (suite digest %s, now %s)", what, piece.SuiteDigest, reg.SuiteDigest(port)))
		}
		if piece.PortDigest != reg.PortDigest(port.Name) {
			faults = append(faults, fmt.Sprintf("%s is stale: the definition ports/%s/%s changed since the pass", what, port.Name, PortFile))
		}
	}
	if err := bestOfBreed(reg, component, latestEvidence(records, EvidenceReferenceComparison, ""), reg.ContractSetDigest(name)); err != nil {
		faults = append(faults, err.Error())
	}
	return faults, nil
}

// QualityBarError is a registry that stego registry compose and stego plan refuse: each ga component that does not
// hold the quality bar at its current digest, with each missing piece.
type QualityBarError struct {
	Faults []string
}

func (e *QualityBarError) Error() string {
	return "ga components that do not hold the quality bar at their current digest:\n  - " + strings.Join(e.Faults, "\n  - ")
}

// gaBeforeTheBar lists each ga component that was ga before its registry kept quality evidence, by its name and
// its exact component digest (compiler.ComponentDigest): CheckQualityBars does not hold such a component to the bar
// while it has no evidence and its current digest is the listed digest, so any change of the component holds it to
// the bar (fix80e, sec-80e E5). The list is compiled into stego and changes only through a reviewed change of this
// file; a registry holds no list of its own. It is empty: no registry that keeps evidence holds such a component yet
// (recording the evidence of the shipped registry is a follow-up). It is unexported and no product code writes it:
// only a test build of stego adds entries, through AddGABeforeTheBar in ladder_testhook.go, which the build tag
// stegotesthook compiles in (sec-80f G3).
var gaBeforeTheBar = map[string]string{}

// CheckQualityBars is the check of stego registry compose and stego plan (ST-SUP-UC05-R04, sec-80 F1): in each
// source of the loaded registry that keeps quality evidence, every ga component holds the quality bar at its current
// digest, which digest gives (compiler.ComponentDigest), as graduation to ga needs it, unless gaBeforeTheBar lists it
// at that digest and it has no evidence. So a stage of ga written by hand, and a ga component whose digest moved
// since its evidence, are refused until the evidence is recorded at the current digest. A source keeps evidence when
// it holds a folder evidence/ or, pinned at a commit, when any earlier commit held a file under evidence/, so
// removing the folder does not leave the bar (sec-80b B1). In a pinned source it also refuses evidence and port
// definitions that an earlier commit held and that were since rewritten or removed (keepsEvidenceHistory). Evidence
// counts only from the component's own source (EvidenceOf), and a ga component that has evidence in any source, now
// or at an earlier pinned commit, is held to the bar, so a ga component moved to a source without evidence is refused
// (sec-80b B4). A source that keeps no evidence, such as the shipped registry until its evidence is recorded, is not
// held to the bar.
func CheckQualityBars(reg *Registry, digest func(name string) (string, error)) error {
	keeps := map[int]bool{}
	evidenced := map[string]bool{}
	for _, file := range reg.filesUnder(EvidenceFolder) {
		evidenced[strings.TrimSuffix(path.Base(file), ".yaml")] = true
	}
	for index, source := range reg.loaded {
		if index >= len(reg.captured) {
			continue
		}
		keeps[index] = reg.captured[index].directories[EvidenceFolder]
		if source.Commit == "" {
			continue
		}
		history, err := sourceHistory(source, EvidenceFolder, "ports")
		if err != nil {
			return err
		}
		if err := keepsEvidenceHistory(reg, index, source, history); err != nil {
			return err
		}
		for _, earlier := range history {
			if path.Dir(earlier.file) == EvidenceFolder {
				keeps[index] = true
				evidenced[strings.TrimSuffix(path.Base(earlier.file), ".yaml")] = true
			}
		}
	}
	var faults []string
	for _, name := range slices.Sorted(maps.Keys(reg.components)) {
		component := reg.components[name]
		index, known := reg.componentSource[name]
		if component.Stage != types.StageGA || !known || index >= len(reg.captured) || !(keeps[index] || evidenced[name]) {
			continue
		}
		current, err := digest(name)
		if err != nil {
			return err
		}
		if excused, listed := gaBeforeTheBar[name]; listed && excused == current && !evidenced[name] {
			continue
		}
		missing, err := qualityFaults(reg, component, current)
		if err != nil {
			return err
		}
		if len(missing) > 0 {
			faults = append(faults, fmt.Sprintf("the component %s is ga and does not hold the quality bar at its current digest %s: %s; record the evidence at the current digest with stego registry evidence", name, current, strings.Join(missing, "; ")))
		}
	}
	if len(faults) > 0 {
		return &QualityBarError{Faults: faults}
	}
	return nil
}

// WriteStage sets the stage of the component's component.yaml in the registry checkout root and, at ga, removes its
// sunset date, because a ga component carries no clock (ST-SUP-UC05-R03). It finds the top-level stage and sunset
// in the parsed YAML (sec-80 F7), so a comment or a missing final newline leaves no sunset behind, writes through
// os.Root, refusing a symbolic link and a component.yaml whose bytes are not those of reg, the checked snapshot,
// and then loads the checkout again and runs verify on it. When the checkout does not load with the component at the
// new stage, or verify refuses it, it puts the former component.yaml back and gives the reason.
func WriteStage(reg *Registry, root, name string, stage types.Stage, verify func(*Registry) error) error {
	file := path.Join("components", name, "component.yaml")
	checked, err := reg.ReadFile(file)
	if err != nil {
		return err
	}
	text, err := stagedDeclaration(checked, stage, "")
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer tree.Close()
	folder, err := tree.OpenRoot(path.Join("components", name))
	if err != nil {
		return err
	}
	defer folder.Close()
	current, err := folder.ReadFile("component.yaml")
	if err != nil {
		return err
	}
	if !bytes.Equal(current, checked) {
		return fmt.Errorf("%s changed after it was checked; the stage is not written", file)
	}
	if err := replaceFile(folder, "component.yaml", text); err != nil {
		return err
	}
	reloaded, err := LoadDirectories(root)
	if err == nil && (reloaded.Component(name) == nil || reloaded.Component(name).Stage != stage) {
		err = fmt.Errorf("the component %s is not at %s after the write", name, stage)
	}
	if err == nil && verify != nil {
		err = verify(reloaded)
	}
	if err != nil {
		if restore := replaceFile(folder, "component.yaml", checked); restore != nil {
			return fmt.Errorf("the checkout does not load after the stage of %s was written (%v), and %s could not be put back: %w", name, err, file, restore)
		}
		return fmt.Errorf("the checkout does not load with the component %s at %s, so %s is left as it was: %w", name, stage, file, err)
	}
	return nil
}

// stagedDeclaration gives the declaration text with its top-level stage set to stage and, at ga, its top-level
// sunset removed; a sunset that is not empty replaces the top-level sunset, on the line after the stage (a promoted
// component, ST-SUP-UC06-R02). The lines of each are found in the parsed YAML, and the rest of the text is kept byte
// for byte.
func stagedDeclaration(text []byte, stage types.Stage, sunset string) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(text, &document); err != nil {
		return nil, err
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("the declaration is not one YAML mapping")
	}
	lines := strings.SplitAfter(string(text), "\n")
	stageLine, drop := -1, map[int]bool{}
	mapping := document.Content[0]
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key, value := mapping.Content[i], mapping.Content[i+1]
		switch key.Value {
		case "stage":
			if stageLine >= 0 || key.Line != value.Line || value.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("the declaration does not state its stage once, on one line")
			}
			stageLine = key.Line - 1
		case "sunset":
			if stage == types.StageGA || sunset != "" {
				last := value.Line
				if value.Kind != yaml.ScalarNode || value.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
					return nil, fmt.Errorf("the declaration states its sunset date over more than one line")
				}
				for line := key.Line; line <= last; line++ {
					drop[line-1] = true
				}
			}
		}
	}
	if stageLine < 0 {
		return nil, fmt.Errorf("the declaration states no stage")
	}
	var out strings.Builder
	for i, line := range lines {
		switch {
		case drop[i]:
			continue
		case i == stageLine:
			out.WriteString("stage: " + string(stage))
			if sunset != "" {
				out.WriteString("\nsunset: " + sunset)
			}
			if strings.HasSuffix(line, "\n") || sunset != "" {
				out.WriteString("\n")
			}
		default:
			out.WriteString(line)
		}
	}
	return []byte(out.String()), nil
}
