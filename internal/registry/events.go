package registry

import (
	"maps"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// The event types of Supplying (ST-SUP-EV01 to ST-SUP-EV12). An event that Supplying publishes has the registry under
// version control as its durable form (ST-STD-TRUST-R06): it is not sent through a relay or a running service, and a
// command that hears it reads two commits of the registry at its next run, the one it read last and the current one,
// and takes the event from the records there (PublishedBetween). The other events are delivered in process.

// ComponentAdded tells that a new component is in the registry (ST-SUP-EV01).
type ComponentAdded struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	// Namespace is the output path the component writes into.
	Namespace string `json:"namespace"`
}

// ComponentVersionReleased tells that a component has a new version, so services built from the old version can be
// told (ST-SUP-EV02). Its record is the release record of the component (ReleaseFile).
type ComponentVersionReleased struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	// PreviousVersion is the version the new one supersedes.
	PreviousVersion string `json:"previous_version"`
}

// ActiveRegistryComposed tells that the sources of the active registry are pinned and their parts are one active set
// (ST-SUP-EV03).
type ActiveRegistryComposed struct {
	ContentDigest string `json:"content_digest"`
	// References are the reference of each source, in order.
	References []string `json:"references"`
}

// ExperimentalComponentIntroduced tells that a component that is not ga is in the registry until its sunset
// (ST-SUP-EV04).
type ExperimentalComponentIntroduced struct {
	Component string      `json:"component"`
	Version   string      `json:"version"`
	Stage     types.Stage `json:"stage"`
	Sunset    string      `json:"sunset"`
}

// ComponentGraduated tells that a component moved up the maturity ladder (ST-SUP-EV05). Its record is the stage in
// the component's component.yaml.
type ComponentGraduated struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	// Stage is the component's stage after the change.
	Stage types.Stage `json:"stage"`
}

// ComponentWithdrawn tells that a component is no longer in the registry, so services built from it can be told
// (ST-SUP-EV06). Its record is the commit of the registry that no longer holds the component's folder.
type ComponentWithdrawn struct {
	Component string `json:"component"`
	// Version is the version the component declared before it was withdrawn.
	Version string `json:"version"`
}

// ArchetypeCurated tells that an archetype has a new set of components and default providers (ST-SUP-EV07).
type ArchetypeCurated struct {
	Archetype string `json:"archetype"`
	Version   string `json:"version"`
}

// MixinAdded tells that an archetype accepts a further mixin (ST-SUP-EV08).
type MixinAdded struct {
	Archetype string `json:"archetype"`
	Mixin     string `json:"mixin"`
}

// PortDefined tells that a port and the meaning of its fields are in the registry (ST-SUP-EV09).
type PortDefined struct {
	Port string `json:"port"`
}

// SlotDeclared tells that a component offers a new slot (ST-SUP-EV10).
type SlotDeclared struct {
	Slot      string `json:"slot"`
	Component string `json:"component"`
}

// QualityEvidenceRecorded tells that a component version holds a new piece of ga quality evidence (ST-SUP-EV11).
type QualityEvidenceRecorded struct {
	Component       string       `json:"component"`
	ComponentDigest string       `json:"component_digest"`
	Kind            EvidenceKind `json:"kind"`
}

// ComponentPromoted tells that a component written in a team's local registry entered the common registry
// (ST-SUP-EV12).
type ComponentPromoted struct {
	Component       string `json:"component"`
	ComponentDigest string `json:"component_digest"`
	// SourceRegistry is the local registry the component came from.
	SourceRegistry string `json:"source_registry"`
}

// PublishedEvents are the events of ST-STD-TRUST-R06 that Supplying publishes, as two commits of the registry show
// them, each list in name order.
type PublishedEvents struct {
	Released  []ComponentVersionReleased
	Graduated []ComponentGraduated
	Withdrawn []ComponentWithdrawn
}

// stageRank orders the stages of the maturity ladder.
var stageRank = map[types.Stage]int{types.StageAlpha: 1, types.StageBeta: 2, types.StageGA: 3}

// PublishedBetween gives the events that the registry published between before, the registry at the commit a
// command read last, and after, the registry at its current commit (ST-STD-TRUST-R06). A component that both hold is
// released when the last version of its release record changed, and graduated when its stage is higher on the
// ladder. A component that before holds and after does not is withdrawn. A component that only after holds was added
// or introduced, which these events do not cover.
func PublishedBetween(before, after *Registry) (PublishedEvents, error) {
	var events PublishedEvents
	for _, name := range slices.Sorted(maps.Keys(before.components)) {
		old, current := before.components[name], after.components[name]
		if current == nil {
			events.Withdrawn = append(events.Withdrawn, ComponentWithdrawn{Component: name, Version: old.Version})
			continue
		}
		if stageRank[current.Stage] > stageRank[old.Stage] {
			events.Graduated = append(events.Graduated, ComponentGraduated{Component: name, Version: current.Version, Stage: current.Stage})
		}
		oldRecord, err := before.ReleaseRecordOf(name)
		if err != nil {
			return PublishedEvents{}, err
		}
		record, err := after.ReleaseRecordOf(name)
		if err != nil {
			return PublishedEvents{}, err
		}
		if oldRecord == nil || record == nil {
			continue
		}
		previous, last := oldRecord.Releases[len(oldRecord.Releases)-1].Version, record.Releases[len(record.Releases)-1].Version
		if last != previous {
			events.Released = append(events.Released, ComponentVersionReleased{Component: name, Version: last, PreviousVersion: previous})
		}
	}
	return events, nil
}
