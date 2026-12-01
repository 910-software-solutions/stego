package registry

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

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
// holds, at digest, its current digest (ST-GEN-DS01), a security review, a benchmark, a design review and, for each
// port it provides, a pass of the conformance suite of the port's definition, which the registry holds
// (ST-SUP-UC05-R04, ST-SUP-UC07-R02, ST-SUP-UC07-R04); and a reference comparison at the current digest of its
// contract set that leaves no promise undecided (ST-SUP-UC05-R05). It refuses, naming every missing or stale piece at
// once, and gives the new stage, which the caller writes with WriteStage.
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
	record, err := reg.EvidenceOf(name)
	if err != nil {
		return "", err
	}
	var records []QualityEvidence
	if record != nil {
		records = record.Records
	}
	var faults []string
	held := func(piece *QualityEvidence, what string) {
		switch {
		case piece == nil:
			faults = append(faults, what+" is missing")
		case piece.ComponentDigest != digest:
			faults = append(faults, fmt.Sprintf("%s was made at the old digest %s; the current digest of %s is %s", what, piece.ComponentDigest, name, digest))
		}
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
		held(latestEvidence(records, EvidenceConformance, port.Name), fmt.Sprintf("the conformance pass of the port %s with its suite %s", port.Name, port.Conformance))
	}
	if err := bestOfBreed(latestEvidence(records, EvidenceReferenceComparison, ""), reg.ContractSetDigest(name)); err != nil {
		faults = append(faults, err.Error())
	}
	if len(faults) > 0 {
		return "", &GraduateError{Component: name, Stage: component.Stage, Faults: faults}
	}
	return types.StageGA, nil
}

var (
	componentStageLine  = regexp.MustCompile(`(?m)^stage:[ \t]*\S+[ \t]*$`)
	componentSunsetLine = regexp.MustCompile(`(?m)^sunset:[ \t]*\S*[ \t]*\n`)
)

// WriteStage sets the stage of the component's component.yaml in the registry checkout root; at ga it removes the
// sunset date, because a ga component carries no clock (ST-SUP-UC05-R03).
func WriteStage(root, name string, stage types.Stage) error {
	declaration := filepath.Join(root, "components", name, "component.yaml")
	text, err := os.ReadFile(declaration)
	if err != nil {
		return err
	}
	if lines := componentStageLine.FindAllIndex(text, -1); len(lines) != 1 {
		return fmt.Errorf("%s holds %d stage lines at the top level, want 1", declaration, len(lines))
	}
	text = componentStageLine.ReplaceAll(text, []byte("stage: "+string(stage)))
	if stage == types.StageGA {
		text = componentSunsetLine.ReplaceAll(text, nil)
	}
	tree, err := os.OpenRoot(filepath.Dir(declaration))
	if err != nil {
		return err
	}
	defer tree.Close()
	return replaceFile(tree, filepath.Base(declaration), text)
}
