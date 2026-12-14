package compiler

import (
	"fmt"
	"maps"
	"slices"

	"github.com/910-software-solutions/stego/internal/buildidentity"
)

// The event types of Generating (ST-GEN-EV01 to ST-GEN-EV03). Service build applied is published, and its durable
// form is the committed generation record .stego/state.yaml itself (ST-STD-TRUST-R06): no relay carries it, a command
// that hears it reads the record at its next run, and the record's format version is the event's contract
// (ServiceBuildAppliedIn). The other two are delivered in process.

// ServiceBuildApplied tells that apply wrote a service's generated files and its new record together (ST-GEN-EV01).
type ServiceBuildApplied struct {
	Service string `json:"service"`
	// ComponentPins are each component the build used, with its version and its component digest.
	ComponentPins map[string]ComponentState `json:"component_pins"`
	// RegistryContentDigest is the registry content the build read.
	RegistryContentDigest string `json:"registry_content_digest"`
	// CompilerBuild is the compiler that ran the apply.
	CompilerBuild *buildidentity.Record `json:"compiler_build,omitempty"`
	// ChangedFiles is how many generated files the apply wrote or deleted.
	ChangedFiles int `json:"changed_files"`
}

// ApplyRecovered tells that recovery completed an interrupted apply, and the files and the record agree again
// (ST-GEN-EV02).
type ApplyRecovered struct {
	Service string `json:"service"`
	// OutputFolder is the output folder the apply wrote to.
	OutputFolder string `json:"output_folder"`
}

// PlanSaved tells that a plan was saved under .stego/, and apply can carry it out (ST-GEN-EV03).
type PlanSaved struct {
	Service string `json:"service"`
	// BaseRecordDigest is the digest of the record the plan starts from; it is empty for a service with no record.
	BaseRecordDigest string `json:"base_record_digest,omitempty"`
	// PlannedChanges is how many generated files the plan creates, updates or deletes.
	PlannedChanges int `json:"planned_changes"`
}

// ServiceBuildAppliedIn gives the service build applied event of the generation record current, as a command reads
// it at its next run (ST-STD-TRUST-R06), against previous, the record it read last: nil when it read none. The changed
// files are the generated files and project files that current adds, removes or holds with another digest than
// previous. It refuses a record with no last apply.
func ServiceBuildAppliedIn(previous, current *State) (ServiceBuildApplied, error) {
	if current == nil || current.LastApplied == nil {
		return ServiceBuildApplied{}, fmt.Errorf("the generation record holds no apply")
	}
	applied := current.LastApplied
	event := ServiceBuildApplied{Service: applied.ServiceName, ComponentPins: maps.Clone(applied.Components), RegistryContentDigest: applied.RegistryContentSHA256, CompilerBuild: applied.CompilerBuild}
	var before *AppliedState
	if previous != nil {
		before = previous.LastApplied
	}
	for _, pick := range []func(*AppliedState) map[string]string{
		func(state *AppliedState) map[string]string { return state.Files },
		func(state *AppliedState) map[string]string { return state.ProjectFiles },
	} {
		now, old := pick(applied), map[string]string(nil)
		if before != nil {
			old = pick(before)
		}
		names := slices.Collect(maps.Keys(now))
		for name := range old {
			if _, kept := now[name]; !kept {
				names = append(names, name)
			}
		}
		for _, name := range names {
			if now[name] != old[name] {
				event.ChangedFiles++
			}
		}
	}
	return event, nil
}
