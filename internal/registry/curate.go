package registry

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// CurateError is an archetype that stego registry curate refuses: the archetype and each fault, in the order of the
// checks.
type CurateError struct {
	Archetype string
	Faults    []string
}

func (e *CurateError) Error() string {
	return fmt.Sprintf("stego registry curate refuses the archetype %s:\n  - %s", e.Archetype, strings.Join(e.Faults, "\n  - "))
}

// Curate is the stage check of stego registry curate (ST-SUP-CMD07): the archetype name of the loaded registry
// checkout, whose load has already refused a component of it that is not ga (checkGoldenPaths). It refuses a default
// provider of a port that is not ga, naming the port and each provider of the port in the registry with its stage
// and, for a provider below ga, the conformance suite of the port that it has not passed (ST-SUP-UC09-R02). It
// refuses a default concern that the registry does not hold, or that is not ga, naming the component and its stage
// (ST-SUP-UC10-R05). The caller checks the ports of the archetype's component set with ports.Resolve, which this
// package cannot import.
func Curate(reg *Registry, name string) (*Archetype, error) {
	archetype := reg.Archetype(name)
	if archetype == nil {
		return nil, fmt.Errorf("the registry checkout holds no archetype %s", name)
	}
	var faults []string
	for _, port := range slices.Sorted(maps.Keys(archetype.Bindings)) {
		chosen := archetype.Bindings[port]
		component := reg.Component(chosen)
		if component == nil || component.Stage == types.StageGA {
			// A default provider that the registry does not hold is a port with no provider, which ports.Resolve
			// names.
			continue
		}
		var named []string
		for _, provider := range reg.providersOf(port) {
			named = append(named, reg.providerState(provider, port))
		}
		faults = append(faults, fmt.Sprintf("the default provider %s of the port %s is %s, and an archetype answers a port by default only with a ga component; the providers of %s are %s", chosen, port, component.Stage, port, strings.Join(named, "; ")))
	}
	for _, concern := range archetype.DefaultConcerns {
		component := reg.Component(concern)
		switch {
		case component == nil:
			faults = append(faults, fmt.Sprintf("the default concern %s is not a component of the registry", concern))
		case component.Stage != types.StageGA:
			faults = append(faults, fmt.Sprintf("the default concern %s is %s; a component named as a default concern must be ga", concern, component.Stage))
		}
	}
	if len(faults) > 0 {
		return nil, &CurateError{Archetype: name, Faults: faults}
	}
	return archetype, nil
}

// providersOf gives the name of each component of the registry that provides the port, in order.
func (r *Registry) providersOf(port string) []string {
	var providers []string
	for _, name := range slices.Sorted(maps.Keys(r.components)) {
		for _, provided := range r.components[name].Provides {
			if provided.Name == port {
				providers = append(providers, name)
				break
			}
		}
	}
	return providers
}

// providerState names a provider of a port with its stage and, for a provider below ga, the conformance suite of the
// port that it has not passed: the latest conformance piece of its evidence for the port is missing or is not a pass.
func (r *Registry) providerState(name, port string) string {
	component := r.components[name]
	state := fmt.Sprintf("%s (%s)", name, component.Stage)
	if component.Stage == types.StageGA {
		return state
	}
	suite := "the conformance suite of " + port
	if definition := r.Port(port); definition != nil && definition.Conformance != "" {
		suite = "the conformance suite " + definition.Conformance + " of " + port
	}
	var records []QualityEvidence
	if record, err := r.EvidenceOf(name); err == nil && record != nil {
		records = record.Records
	}
	if piece := latestEvidence(records, EvidenceConformance, port); piece == nil || piece.Result != ResultPass {
		state += ", which has not passed " + suite
	}
	return state
}
