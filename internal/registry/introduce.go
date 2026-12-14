package registry

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// IntroduceError is a component that stego registry introduce refuses, with each missing or wrong piece of its
// request. A refused component is not added.
type IntroduceError struct {
	Component string
	Faults    []string
}

func (e *IntroduceError) Error() string {
	return fmt.Sprintf("stego registry introduce refuses the component %s; it is not added:\n  - %s", e.Component, strings.Join(e.Faults, "\n  - "))
}

// Introduce is the check of stego registry introduce (ST-SUP-CMD04, ST-SUP-UC04): the component name of the loaded
// registry checkout enters at stage, alpha or beta, with sunset, the date it stops working. It refuses a sunset that
// is already past on today (ST-SUP-UC04-R01): the sunset of today is not past, as PastSunset reads it. It refuses a
// component that states no outcome, no reference and no reason why none exists, or no output contract under
// components/<name>/contracts/, its promise list (ST-SUP-UC04-R03). Each promise that a reference makes
// (ReferencePromises) must be adopted as an output contract of the contract set or declined with a reason, and none
// may be left unmentioned. It names every fault at once. It reads no generator, so a component is introduced before
// its generator is written. It writes nothing; the caller writes the stage and the sunset with WriteIntroduction.
func Introduce(reg *Registry, name string, stage types.Stage, sunset string, today time.Time) error {
	component := reg.Component(name)
	if component == nil {
		return fmt.Errorf("the registry checkout holds no component %s", name)
	}
	var faults []string
	if stage != types.StageAlpha && stage != types.StageBeta {
		faults = append(faults, fmt.Sprintf("the stage %q is not alpha or beta; introduce adds an experiment, and only graduation reaches ga", stage))
	}
	date, err := time.Parse(sunsetLayout, sunset)
	year, month, day := today.Date()
	switch {
	case sunset == "":
		faults = append(faults, "the sunset date is missing; an alpha or beta component must state the date it stops working")
	case err != nil:
		faults = append(faults, fmt.Sprintf("the sunset date %q is not a date of the form 2006-01-02", sunset))
	case date.Before(time.Date(year, month, day, 0, 0, 0, 0, time.UTC)):
		faults = append(faults, fmt.Sprintf("the sunset date %s is past (today is %s); give a date that is today or later", sunset, today.UTC().Format(sunsetLayout)))
	}
	if strings.TrimSpace(component.Outcome) == "" {
		faults = append(faults, "the outcome is missing: the component states no business outcome it serves (outcome)")
	}
	if len(component.References) == 0 && strings.TrimSpace(component.NoReferenceReason) == "" {
		faults = append(faults, "the references are missing: the component names no best-in-field reference (references) and no reason why none exists (no_reference_reason)")
	}
	contracts := reg.filesUnder(path.Join("components", name, "contracts"))
	if len(contracts) == 0 {
		faults = append(faults, fmt.Sprintf("the promise list is missing: the component has no output contract under components/%s/contracts/", name))
	}
	faults = append(faults, promiseFaults(component, contracts)...)
	if len(faults) > 0 {
		return &IntroduceError{Component: name, Faults: faults}
	}
	return nil
}

// promiseFaults gives a fault for each reference that states no promises, for each stated promise of a reference
// that the component does not name, for each promise neither adopted as a file of contracts nor declined with a
// reason, and for each judged promise that no reference of the component states (ST-SUP-UC04-R03).
func promiseFaults(component *Component, contracts []string) []string {
	var faults []string
	for _, reference := range slices.Sorted(maps.Keys(component.ReferencePromises)) {
		if !slices.Contains(component.References, reference) {
			faults = append(faults, fmt.Sprintf("reference_promises names %s, which is not a reference of the component (references: %s)", reference, strings.Join(component.References, ", ")))
		}
	}
	judged := map[[2]string]bool{}
	for _, promise := range component.Promises {
		key := [2]string{promise.Reference, promise.Promise}
		if judged[key] {
			faults = append(faults, fmt.Sprintf("the promise %s of the reference %s is judged more than once", promise.Promise, promise.Reference))
		}
		judged[key] = true
		if !slices.Contains(component.ReferencePromises[promise.Reference], promise.Promise) {
			faults = append(faults, fmt.Sprintf("the judged promise %s of %s is not a promise that reference_promises states for %s", promise.Promise, promise.Reference, promise.Reference))
		}
		switch promise.Verdict {
		case "adopted":
			contract := path.Join("components", component.Name, path.Clean(promise.Contract))
			if strings.TrimSpace(promise.Contract) == "" || !strings.HasPrefix(path.Clean(promise.Contract), "contracts/") || !slices.Contains(contracts, contract) {
				faults = append(faults, fmt.Sprintf("the adopted promise %s of %s names the contract %q, which is not a file of the promise list (components/%s/contracts/)", promise.Promise, promise.Reference, promise.Contract, component.Name))
			}
		case "declined":
			if strings.TrimSpace(promise.Reason) == "" {
				faults = append(faults, fmt.Sprintf("the declined promise %s of %s states no reason; the reason is missing", promise.Promise, promise.Reference))
			}
		default:
			faults = append(faults, fmt.Sprintf("the promise %s of %s has the verdict %q; a promise is adopted or declined", promise.Promise, promise.Reference, promise.Verdict))
		}
	}
	for _, reference := range component.References {
		promises, stated := component.ReferencePromises[reference]
		if !stated || len(promises) == 0 {
			faults = append(faults, fmt.Sprintf("the reference %s states no promise; list what it promises under reference_promises, so that each is adopted or declined", reference))
			continue
		}
		for _, promise := range promises {
			if !judged[[2]string{reference, promise}] {
				faults = append(faults, fmt.Sprintf("the promise %s of the reference %s is not mentioned; adopt it as an output contract or decline it with a reason", promise, reference))
			}
		}
	}
	return faults
}

// IntroducedDeclaration gives the declaration text of a component with its top-level stage and sunset set, the rest
// kept byte for byte: a stated stage and sunset are replaced (stagedDeclaration), and a declaration that states no
// stage has both appended. It refuses a declaration that states the stage ga, because introduce adds only an
// experiment, and one that states a sunset with no stage.
func IntroducedDeclaration(text []byte, stage types.Stage, sunset string) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(text, &document); err != nil {
		return nil, err
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("the declaration is not one YAML mapping")
	}
	stated := map[string]string{}
	mapping := document.Content[0]
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		stated[mapping.Content[i].Value] = mapping.Content[i+1].Value
	}
	if current, ok := stated["stage"]; ok {
		if current == string(types.StageGA) {
			return nil, fmt.Errorf("the declaration states the stage ga; introduce adds only an alpha or beta component")
		}
		return stagedDeclaration(text, stage, sunset)
	}
	if _, ok := stated["sunset"]; ok {
		return nil, fmt.Errorf("the declaration states a sunset date and no stage")
	}
	out := slices.Clone(text)
	if len(out) > 0 && !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return append(out, []byte("stage: "+string(stage)+"\nsunset: "+sunset+"\n")...), nil
}

// WriteIntroduction writes text, the introduced declaration, over the component.yaml of the component name in the
// registry checkout root through os.Root, refusing a symbolic link and a component.yaml whose bytes are not before,
// the bytes the caller read. It then loads the checkout again and runs check on it, Introduce with the caller's
// stage, sunset and today. When the checkout does not load or check refuses it, it puts before back and gives the
// reason, so a refused component is not added (ST-SUP-UC04-R01, ST-SUP-UC04-R03).
func WriteIntroduction(root, name string, before, text []byte, check func(*Registry) error) error {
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
	current, err := folder.ReadFile(componentFile)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, before) {
		return fmt.Errorf("components/%s/%s changed after it was read; the component is not added", name, componentFile)
	}
	if err := replaceFile(folder, componentFile, text); err != nil {
		return err
	}
	reloaded, err := LoadDirectories(root)
	if err == nil {
		err = check(reloaded)
	}
	if err != nil {
		if restore := replaceFile(folder, componentFile, before); restore != nil {
			return fmt.Errorf("%w; and components/%s/%s could not be put back: %v", err, name, componentFile, restore)
		}
		return err
	}
	return nil
}
