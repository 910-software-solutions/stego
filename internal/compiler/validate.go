package compiler

import (
	"errors"
	"fmt"
	"go/version"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/capability"
	commandgen "github.com/910-software-solutions/stego/internal/generator/command"
	querygen "github.com/910-software-solutions/stego/internal/generator/query"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	workergen "github.com/910-software-solutions/stego/internal/generator/worker"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/ports"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
	"golang.org/x/mod/semver"
)

// ValidationError is one fault of the check, as Declaring's fault list holds it (ST-DECL-RM01).
type ValidationError = declaration.ValidationError

// ValidationResult is every fault the check finds.
type ValidationResult = declaration.ValidationResult

// FormatValidation renders the faults for a person.
func FormatValidation(r *ValidationResult) string { return declaration.FormatValidation(r) }

// Validate checks the service declaration against the registry and reports all
// semantic validation errors without rendering output. Declaration and registry
// loading failures are returned as Go errors. Component input failures and
// semantic issues are collected in ValidationResult.Errors.
func Validate(input ReconcilerInput) (*ValidationResult, error) {
	// Validate writes nothing.
	input.CheckOnly = true
	source, err := loadCompilationSource(input)
	var unreadable *declarationReadError
	if errors.As(err, &unreadable) {
		return &ValidationResult{Errors: []ValidationError{declaration.ReadingFault(unreadable.err)}}, nil
	}
	if err != nil {
		return nil, err
	}
	result, err := validateSource(input, source)
	if result != nil {
		result.Settings = append(declaration.ResolvedSettings(source.Service), guestReachSettings(source.Service, input.ProjectDir)...)
		unproved := result.Warnings
		result.Warnings = aliasNotices(source.Registry, source.Service, declaration.Warnings(source.Service))
		result.Warnings = append(result.Warnings, scopedAccessWarnings(source.Service, input.ProjectDir)...)
		if service := source.Service; runtimeDataPath(len(service.Entities) == 0 && len(service.Commands) == 0 && len(service.Queries) == 0, slices.Collect(maps.Keys(source.Active))) {
			result.Warnings = append(result.Warnings, declaration.RateLimitWarnings(service)...)
		}
		result.Warnings = append(result.Warnings, unproved...)
		for _, ended := range EndedVersions(source.Service, time.Now()) {
			result.Warnings = append(result.Warnings, ValidationError{Category: "service", Rule: "api-version-ended", Path: "earlier_versions", Message: ended})
		}
		declaration.NoteRenamed(source.Service, result.Warnings)
	}
	return result, err
}

// ScopedAccessWarnings gives the warnings of the declaration in the project of input about each permission of a scoped
// collection that does not need the read of its parent (ST-SUP-Q156), which stego plan prints too. A declaration that
// cannot be read gives none: stego validate reports it.
func ScopedAccessWarnings(input ReconcilerInput) []ValidationError {
	source, err := loadCompilationSource(input)
	if err != nil {
		return nil
	}
	return scopedAccessWarnings(source.Service, input.ProjectDir)
}

// scopedAccessWarnings gives the warnings of each permission of a scoped collection that does not need the read of
// its parent (declaration.ScopedAccessWarnings, ST-SUP-Q156), from the schema that the declaration binds in the
// project folder. A schema that cannot be read gives none: the checks of the schema report it.
func scopedAccessWarnings(service *types.ServiceDeclaration, projectDir string) []ValidationError {
	schema := boundSchema(service, projectDir)
	if schema == nil {
		return nil
	}
	// An entity that a worker can create with no parent needs the worker's permission on the type tenant
	// (ST-SUP-RP10-LC17, ST-SUP-Q164 (b)).
	// A worker's permission on each resource type it decides reaches its relation on the type tenant (walkthrough 28,
	// CHK-WREL).
	warnings := append(declaration.ScopedAccessWarnings(service, schema), declaration.RootCreateWarnings(service, schema)...)
	// The activity and the viewers of a row name people (ST-SUP-RC20-OC70).
	warnings = append(warnings, declaration.FeedWildcardWarnings(service, schema)...)
	// A decision of a reference that creates_with_children cannot prove is decided at the provider (ST-DECL-INV108).
	warnings = append(warnings, declaration.NewReferenceWarnings(service, schema)...)
	// A tree whose rows below a row cannot be deleted with it, and a share that each create gives its caller
	// (ST-DECL-INV118).
	warnings = append(warnings, declaration.TreeWarnings(service, schema)...)
	// A tree whose row with rows below it cannot go to the trash or the archive (ST-DECL-INV128).
	warnings = append(warnings, declaration.TreeMarkWarnings(service, schema)...)
	warnings = append(warnings, declaration.KeepForWarnings(service, schema)...)
	if moveAccessPending(projectDir, "v"+MoveAccessRuntimeVersion) {
		warnings = append(warnings, declaration.MoveAccessWarnings(service, schema)...)
	}
	// A permission that nobody can hold hides its rows with no other sign.
	warnings = append(warnings, declaration.UngrantedPermissionWarnings(service, schema)...)
	return append(warnings, declaration.WorkerRelationWarnings(service, schema)...)
}

// MoveAccessRuntimeVersion is the first runtime library version that decides a move of a row on the row that it leaves
// too (ST-SUP-RP10-LC05). The bump that releases it sets it to its own version, with no v before it: the next run of
// scripts/runtime-bump.sh refuses a Go source that still names the version before as "vX.Y.Z".
const MoveAccessRuntimeVersion = "0.0.0-set-at-the-bump"

// moveAccessPending tells whether the last apply of the project took a runtime library before version first, so the
// next apply changes who may move a row (ST-DECL-INV85). A record that names no runtime library, or a version that does
// not parse, counts as before. A project with no apply yet, or with a record that cannot be read, has no such upgrade.
func moveAccessPending(projectDir, first string) bool {
	state, err := LoadState(filepath.Join(projectDir, ".stego", "state.yaml"))
	if err != nil || state == nil || state.LastApplied == nil {
		return false
	}
	archetype := state.LastApplied.Archetype
	if archetype == nil || archetype.Runtime == nil || !semver.IsValid(archetype.Runtime.Version) {
		return true
	}
	return semver.Compare(archetype.Runtime.Version, first) < 0
}

// serveGuests lets a service have guests (ST-DECL-EN32). It is false until the security reading of their runtime is done,
// so validate refuses tenancy.guests in each service.
var serveGuests = false

// guestReachSettings gives what each share of the service opens to a guest (ST-DECL-INV134).
func guestReachSettings(service *types.ServiceDeclaration, projectDir string) []declaration.Setting {
	if service == nil || service.Tenancy == nil || service.Tenancy.Guests == nil {
		return nil
	}
	return declaration.GuestReachSettings(service, boundSchema(service, projectDir))
}

// boundSchema gives the authorization schema that the declaration binds in the project folder, or nil when it binds none
// or when it cannot be read, which the checks of the schema report.
func boundSchema(service *types.ServiceDeclaration, projectDir string) *declaration.AuthzSchema {
	if service == nil || service.Authorization == nil || service.Authorization.SchemaPath == "" {
		return nil
	}
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return nil
	}
	defer root.Close()
	schema, err := declaration.ReadAuthzSchema(service, root.FS())
	if err != nil {
		return nil
	}
	return schema
}

// aliasNotices gives, for each deprecated alias that the declaration binds, one notice that names the mixins of the
// alias and the sunset date that the registry states for it (ST-SUP-INV17, decision on ST-SUP-Q117 (b)). The notice
// takes the place of the notice of the declaration at the same path, which cannot know the date.
func aliasNotices(reg *registry.Registry, service *types.ServiceDeclaration, warnings []ValidationError) []ValidationError {
	if reg == nil || service == nil {
		return warnings
	}
	for i, name := range service.Mixins {
		alias := reg.Mixin(name)
		if alias == nil || len(alias.AliasOf) == 0 {
			continue
		}
		notice := ValidationError{Category: "mixin", Rule: "deprecated-alias", Path: fmt.Sprintf("mixins[%d]", i), Found: name, Allowed: slices.Clone(alias.AliasOf),
			Message: fmt.Sprintf("the mixin %s is a deprecated alias of the mixins %s, and the registry removes it at its sunset on %s; bind %s instead", name, strings.Join(alias.AliasOf, " and "), alias.Sunset, strings.Join(alias.AliasOf, " and "))}
		replaced := false
		for j := range warnings {
			if warnings[j].Rule == notice.Rule && warnings[j].Path == notice.Path {
				warnings[j], replaced = notice, true
			}
		}
		if !replaced {
			warnings = append(warnings, notice)
		}
	}
	return warnings
}

// validateSource is the common semantic gate for validate, plan, and apply. A fault that names a renamed entity or
// field by its ID names it by its name too (ST-DECL-INV125).
func validateSource(input ReconcilerInput, source *compilationSource) (*ValidationResult, error) {
	result, err := checkSource(input, source)
	if result != nil {
		declaration.NoteRenamed(source.Service, result.Errors)
		declaration.NoteRenamed(source.Service, result.Warnings)
	}
	return result, err
}

// checkSource runs the checks of validateSource.
func checkSource(input ReconcilerInput, source *compilationSource) (*ValidationResult, error) {
	result := &ValidationResult{}
	if err := validateBuildTarget(input.ModuleName, input.GoVersion); err != nil {
		result.Errors = append(result.Errors, ValidationError{Category: "target", Rule: "build-target", Path: "build target", Found: input.ModuleName + " go" + input.GoVersion, Message: err.Error()})
	}
	svcDecl, reg := source.Service, source.Registry
	result.Errors = append(result.Errors, validateDeclarationVersion(svcDecl, reg)...)

	// Validate archetype exists.
	archetype := reg.Archetype(svcDecl.Archetype)
	if archetype == nil && svcDecl.Archetype != "" {
		result.Errors = append(result.Errors, ValidationError{
			Category: "archetype", Rule: "archetype", Path: "archetype", Found: svcDecl.Archetype, Allowed: archetypeNames(reg),
			Message: fmt.Sprintf("archetype %q not found in registry", svcDecl.Archetype),
		})
	}

	// Validate language: must match archetype's language and only "go" is
	// supported in MVP.
	if archetype != nil {
		result.Errors = append(result.Errors, validateLanguage(svcDecl.Language, archetype.Language)...)
	}

	// Component and port validation require a valid archetype.
	var components map[string]*registry.Component
	var baselineNames []string
	if archetype != nil {
		var faults []ValidationError
		baselineNames, components, faults = activeSet(archetype, svcDecl, reg)
		result.Errors = append(result.Errors, faults...)
		result.Errors = append(result.Errors, validateSelectedComponents(svcDecl, reg)...)
		result.Errors = append(result.Errors, validateAcceptedComponents(svcDecl, components)...)
		result.Errors = append(result.Errors, validatePipelineComponent(svcDecl, reg)...)
	}

	own := declaration.Validate(svcDecl, source.Undeclared...)
	result.Errors = append(result.Errors, own.Undeclared...)
	result.Errors = append(result.Errors, own.Service...)
	result.Errors = append(result.Errors, applyComponentNamespaces(svcDecl.ComponentNamespaces, components)...)
	if components != nil {
		result.Errors = append(result.Errors, validateComponentConfig(svcDecl, components)...)
		result.Errors = append(result.Errors, validateComponentNamespaces(components)...)
		result.Errors = append(result.Errors, validateAlternativeComponents(components)...)
		result.Errors = append(result.Errors, validateSchemaConversions(svcDecl, components)...)
		for _, name := range sortedKeys(components) {
			if !generatorAvailable(input.Generators[name]) {
				result.Errors = append(result.Errors, ValidationError{
					Category: "generator", Rule: "generator", Path: "archetype", Found: name,
					Message: fmt.Sprintf("component %q has no generator in this compiler build", name),
				})
				continue
			}
			result.Errors = append(result.Errors, validateGeneratorGoVersion(name, input.Generators[name], input.GoVersion)...)
		}
	}

	result.Errors = append(result.Errors, own.Entities...)
	result.Errors = append(result.Errors, own.Collections...)

	// Validate slot bindings reference available slots.
	if components != nil {
		// Collect mixin-added slots (adds_slots) — these are defined by the
		// mixin itself, not by any component, so they must be added to the
		// available set separately.
		var mixinSlots []registry.SlotDefinition
		mixins, _ := boundMixins(reg, svcDecl.Mixins)
		for _, mixinName := range mixins {
			mixin := reg.Mixin(mixinName)
			if mixin != nil {
				mixinSlots = append(mixinSlots, mixin.AddsSlots...)
			}
		}
		result.Errors = append(result.Errors, validateSlotNames(svcDecl.Slots, components, mixinSlots)...)
		result.Errors = append(result.Errors, validateSlotConsumption(svcDecl.Slots, input.Generators)...)
	}

	result.Errors = append(result.Errors, own.Slots...)
	authorization, err := checkAuthorization(svcDecl, input.ProjectDir)
	if err != nil {
		return nil, err
	}
	result.Errors = append(result.Errors, authorization...)
	if err := validateSlotVarNameUniqueness(svcDecl.Slots); err != nil {
		result.Errors = append(result.Errors, ValidationError{Category: "slot-binding", Rule: "slot-variable-name", Path: "slots", Message: err.Error()})
	}

	facts, err := compositionFacts(input, svcDecl, components)
	if err != nil {
		return nil, err
	}
	result.Errors = append(result.Errors, declaration.ValidateComposition(svcDecl, facts)...)

	// Validate fills exist on disk and reference valid collections.
	fillErrs, fillInfraErr := validateFillsExist(svcDecl.Slots, svcDecl.Collections, input.ProjectDir, input.ReadFill)
	if fillInfraErr != nil {
		return nil, fillInfraErr
	}
	result.Errors = append(result.Errors, fillErrs...)

	if components != nil {
		source.Active = components
		check := fillCheck(input, svcDecl, reg, components)
		// A compiler given no qualifier checks no qualification; cmd/stego,
		// which runs validate, plan and apply, always gives one.
		if len(fillErrs) == 0 && (len(check.Bindings) > 0 || len(check.CommandFills) > 0 || len(check.QueryFills) > 0 || len(check.WorkerFills) > 0) && input.QualifyFills != nil {
			faults, err := input.QualifyFills(check)
			if err != nil {
				return nil, &FillError{fmt.Errorf("checking the bound fills: %w", err)}
			}
			var contractFaults []ValidationError
			faults, contractFaults = contractFailureFaults(check, faults, svcDecl, result.Errors)
			result.Errors = append(result.Errors, contractFaults...)
			for _, fault := range faults {
				checked := ValidationError{Category: "fill", Rule: fault.Rule, Path: fault.Path, Found: fault.Found, Message: fault.Message}
				if fault.Unproved && input.WarnUnproved {
					// stego validate accepts the declaration and names the two steps that plan, apply and build
					// need (ST-DECL-UC01-R01).
					checked.Message += "; plan, apply and build refuse the fill until then"
					result.Warnings = append(result.Warnings, checked)
					continue
				}
				result.Errors = append(result.Errors, checked)
			}
		}
	}

	if !result.HasErrors() {
		// Reconcile generates from what is prepared here, so a run that writes prepares it as a run that writes. A
		// run that only checks, and a run whose declaration generation refuses by name right after this check, prepare
		// it as a check: the generators get the stored shape with no schema step that generation does not carry out
		// yet (ST-DECL-UC09-R06), and no declared invariant (ST-DECL-INV30).
		checked := input
		checked.CheckOnly = input.CheckOnly || unbuiltSchemaChanges(svcDecl) != nil ||
			unemittedInvariants(svcDecl.Invariants, slices.Collect(maps.Keys(components))) != nil
		if facts.RuntimeData && components[auditComponent] == nil {
			result.Errors = append(result.Errors, noAuditFault(svcDecl))
		}
		resolved, err := prepareComponents(checked, source, baselineNames, components)
		if err != nil {
			result.Errors = append(result.Errors, generatorInputFault(err, svcDecl))
		} else {
			source.Resolved = resolved
			result.Errors = append(result.Errors, validateOperationRoutes(svcDecl, resolved.HTTPRoutes)...)
			result.Errors = append(result.Errors, validateOwnComponentRoutes(svcDecl, resolved.HTTPRoutes)...)
			result.Warnings = append(result.Warnings, unmarkedSecretMembers(svcDecl, resolved.Contexts[commandComponent])...)
		}
	}
	return result, nil
}

// noAuditFault is the fault of a service on the runtime data path whose component set has no audit component, because
// the declaration omits audit, which selects none (ST-GEN-INV37), or turns it off: the runtime wiring writes the audit
// rows through that component.
func noAuditFault(service *types.ServiceDeclaration) ValidationError {
	found := "no audit"
	if service.Audit != nil {
		found = "audit off"
	}
	return ValidationError{Category: "generator", Rule: "generator-input", Path: "audit", Found: found,
		Message: "a service with entities, commands or queries writes an audit row for its operations, and the declaration selects no audit component; declare the audit, such as audit: {level: change}"}
}

// unmarkedSecretMembers warns of each member of the request message of a command that has the name of a secret
// field, readable or compare-only, of an entity that the command writes, and that the proto does not mark
// debug_redact: the OpenAPI document then does not mark it, and the generated CLI gives it a flag, which puts the
// secret in the shell history and the process list (walkthrough 16, W16-B2; ST-SUP-Q192). A proto that does not
// compile gives none: the checks of the command component report it.
func unmarkedSecretMembers(service *types.ServiceDeclaration, ctx gen.Context) []ValidationError {
	if len(service.Commands) == 0 || ctx.ComponentConfig == nil {
		return nil
	}
	descriptors, err := commandgen.MessageDescriptors(ctx)
	if err != nil {
		return nil
	}
	secrets := map[string]map[string]bool{}
	for _, e := range service.Entities {
		for _, f := range e.Fields {
			if f.Secret() {
				if secrets[e.Name] == nil {
					secrets[e.Name] = map[string]bool{}
				}
				secrets[e.Name][f.Name] = true
			}
		}
	}
	var warnings []ValidationError
	for i, c := range service.Commands {
		request := descriptors[commandgen.GoName(c.Name)+"Request"]
		if request == nil {
			continue
		}
		fields := request.Fields()
		for j := 0; j < fields.Len(); j++ {
			f := fields.Get(j)
			if commandgen.SecretMember(f) {
				continue
			}
			for _, entity := range c.Writes {
				if secrets[entity][string(f.Name())] {
					warnings = append(warnings, ValidationError{Category: "command", Rule: "unmarked-secret-member", Path: fmt.Sprintf("commands[%d]", i), Found: string(f.Name()),
						Message: fmt.Sprintf("the member %s of %s has the name of the secret field %s.%s and no [debug_redact = true]; the OpenAPI document does not mark it, and the generated CLI gives it a flag, which puts the secret in the shell history and the process list; mark it in the proto file", f.Name(), request.Name(), entity, f.Name())})
					break
				}
			}
		}
	}
	return warnings
}

// generatorInputFault gives the fault of a generator's inputs. When a generator names the setting and the value
// (gen.InputFault), or the part of the declaration (gen.DeclarationFault), the fault names it by its path; else it
// names the archetype (walkthrough 9, rank 3).
func generatorInputFault(err error, service *types.ServiceDeclaration) ValidationError {
	return attributed(err, service, ValidationError{Category: "generator", Rule: "generator-input", Path: "archetype", Found: service.Archetype, Message: err.Error()})
}

// attributed gives the fault with the path and the value found that err names: a setting under overrides
// (gen.InputFault), or an entity, a field or a schema change of the declaration (gen.DeclarationFault). It gives the
// fault unchanged when err names none that the declaration holds.
func attributed(err error, service *types.ServiceDeclaration, fault ValidationError) ValidationError {
	var setting *gen.InputFault
	if errors.As(err, &setting) && setting.Component != "" {
		fault.Path, fault.Found = "overrides."+setting.Component, setting.Found
		if setting.Setting != "" {
			fault.Path += "." + setting.Setting
		}
		return fault
	}
	var part *gen.DeclarationFault
	if !errors.As(err, &part) || service == nil {
		return fault
	}
	if part.Change != "" {
		if i := slices.IndexFunc(service.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == part.Change }); i >= 0 {
			fault.Path, fault.Found = fmt.Sprintf("schema_changes[%d]", i), part.Change
		}
		return fault
	}
	i := slices.IndexFunc(service.Entities, func(e types.Entity) bool { return e.Name == part.Entity })
	if i < 0 {
		return fault
	}
	fault.Path, fault.Found = fmt.Sprintf("entities[%d]", i), part.Entity
	if j := slices.IndexFunc(service.Entities[i].Fields, func(f types.Field) bool { return f.Name == part.Field }); part.Field != "" && j >= 0 {
		fault.Path, fault.Found = fmt.Sprintf("%s.fields[%d]", fault.Path, j), part.Field
	}
	return fault
}

// CheckPlan makes the check plan of a declaration that Validate accepted: the plan that stego validate makes only to
// check, which it never writes. A refusal of the plan is a fault as each fault of Validate, with the path that the
// refusal names, or service.yaml when it names none, so the caller knows whether the declaration is accepted before
// it says so (ST-DECL-UC03-R03).
func CheckPlan(input ReconcilerInput) (*Plan, []ValidationError) {
	input.CheckOnly = true
	plan, err := Reconcile(input)
	if err == nil {
		return plan, nil
	}
	var refused *ValidationFailure
	if errors.As(err, &refused) {
		return nil, refused.Result.Errors
	}
	var service *types.ServiceDeclaration
	if source, err := loadCompilationSource(input); err == nil {
		service = source.Service
	}
	return nil, []ValidationError{attributed(err, service, ValidationError{Category: "generator", Rule: "plan", Path: "service.yaml", Message: err.Error()})}
}

// contractFailureFaults gives a fault that the plan of the fills' contract stops at once, at the top level, and not
// inside the fault of each fill whose contract digest that plan gives (walkthrough 8 and 9, rank 3): a linked out/, a
// schema change that generation does not carry out yet, or a fault that the generators find, such as a proto message
// with the name of an entity. It gives the fill faults with no fault that holds that error, and the top-level faults
// to add. When validation refused the plan, the top-level faults are its faults that seen does not hold yet, so that
// validate does not repeat a fault that it gives already.
func contractFailureFaults(check FillCheck, faults []FillFault, service *types.ServiceDeclaration, seen []ValidationError) ([]FillFault, []ValidationError) {
	if check.contractFailure == nil {
		return faults, nil
	}
	failure := check.contractFailure()
	if failure == nil {
		return faults, nil
	}
	text := failure.Error()
	var kept []FillFault
	dropped := false
	for _, fault := range faults {
		if fault.Rule == "fill-qualified" && strings.Contains(fault.Message, text) {
			dropped = true
			continue
		}
		kept = append(kept, fault)
	}
	if !dropped {
		return faults, nil
	}
	var refused *ValidationFailure
	if !errors.As(failure, &refused) {
		return kept, []ValidationError{attributed(failure, service, ValidationError{Category: "generator", Rule: "fill-contract", Path: "archetype", Found: service.Archetype,
			Message: "the contract of the fills of the commands, queries and workers cannot be generated, so no fill of them is checked: " + text})}
	}
	have := map[faultKey]bool{}
	for _, e := range seen {
		have[validationKey(e)] = true
	}
	var top []ValidationError
	for _, e := range refused.Result.Errors {
		if key := validationKey(e); !have[key] {
			have[key] = true
			top = append(top, e)
		}
	}
	return kept, top
}

// faultKey is the part of a fault that tells two faults apart: its rule, its path and its text.
type faultKey struct{ rule, path, message string }

func validationKey(e ValidationError) faultKey { return faultKey{e.Rule, e.Path, e.Message} }

func validateGeneratorGoVersion(name string, generator gen.Generator, target string) []ValidationError {
	requirement, ok := generator.(gen.GoVersionRequirement)
	if !ok {
		return nil
	}
	minimum := requirement.MinimumGoVersion()
	var message string
	switch {
	case !version.IsValid("go" + minimum):
		message = fmt.Sprintf("component %q declares an invalid minimum Go version %q", name, minimum)
	case !version.IsValid("go" + target):
		message = fmt.Sprintf("component %q requires a valid Go target, got %q", name, target)
	case version.Compare("go"+target, "go"+minimum) < 0:
		message = fmt.Sprintf("component %q requires Go %s or later; target is %s", name, minimum, target)
	default:
		return nil
	}
	return []ValidationError{{Category: "generator", Rule: "generator-go-version", Path: "build target", Found: target, Message: message}}
}

// Reject typed nil implementations as well as missing map entries.
func generatorAvailable(generator gen.Generator) bool {
	if generator == nil {
		return false
	}
	value := reflect.ValueOf(generator)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !value.IsNil()
	default:
		return true
	}
}

// validateSlotNames checks that each slot binding references a slot defined by
// one of the resolved components or by a mixin's adds_slots.
func validateSlotNames(slots []types.SlotDeclaration, components map[string]*registry.Component, mixinSlots []registry.SlotDefinition) []ValidationError {
	// Build set of available slot names across all components.
	available := make(map[string]bool)
	for _, comp := range components {
		for _, sd := range comp.Slots {
			available[sd.Name] = true
		}
	}

	// Include mixin-added slots (adds_slots). These are defined directly
	// by mixins, not by any component — collectComponentNames only adds
	// the mixin's AddsComponents, not its AddsSlots.
	for _, sd := range mixinSlots {
		available[sd.Name] = true
	}

	var errs []ValidationError
	for si, sb := range slots {
		if !available[sb.Slot] {
			// Collect available slot names for a helpful error message.
			var names []string
			for name := range available {
				names = append(names, name)
			}
			sort.Strings(names)
			errs = append(errs, ValidationError{
				Category: "slot", Rule: "slot-name", Path: fmt.Sprintf("slots[%d].slot", si), Found: sb.Slot, Allowed: names,
				Message: fmt.Sprintf("slot binding references slot %q which is not defined by any component (available slots: %v)", sb.Slot, names),
			})
		}
	}
	return errs
}

// validateSlotConsumption checks that every bound slot is consumed by at
// least one resolved generator. A binding to an unconsumed slot wires an
// operator that no generated code ever calls, so the bound fills would be
// silent dead code.
func validateSlotConsumption(slots []types.SlotDeclaration, generators map[string]gen.Generator) []ValidationError {
	if len(slots) == 0 || len(generators) == 0 {
		return nil
	}
	consumed := make(map[string]bool)
	for _, generator := range generators {
		consumer, ok := generator.(gen.SlotConsumer)
		if !ok || !generatorAvailable(generator) {
			// An unavailable generator already errors elsewhere. A generator
			// that does not implement SlotConsumer consumes no slots.
			continue
		}
		for _, slot := range consumer.ConsumedSlots() {
			consumed[slot] = true
		}
	}
	var errs []ValidationError
	for si, sb := range slots {
		if consumed[sb.Slot] {
			continue
		}
		var available []string
		for name := range consumed {
			available = append(available, name)
		}
		sort.Strings(available)
		errs = append(errs, ValidationError{
			Category: "slot", Rule: "unconsumed-slot", Path: fmt.Sprintf("slots[%d].slot", si), Found: sb.Slot, Allowed: available,
			Message: fmt.Sprintf("slot binding references slot %q which no resolved generator consumes (consumed slots: %v)", sb.Slot, available),
		})
	}
	return errs
}

// validateFillsExist checks that each fill referenced in slot bindings has a
// fills/<name>/fill.yaml file in the project directory and that the fill's
// Collection field references a defined collection name. It returns validation
// errors for missing fills or invalid collection references, and returns an
// infrastructure Go error for unexpected filesystem or parsing failures.
func validateFillsExist(slots []types.SlotDeclaration, collections []types.Collection, projectDir string, readFill FillReader) ([]ValidationError, error) {
	fillNames := collectFillNames(slots)
	if len(fillNames) == 0 {
		return nil, nil
	}

	collectionNames := make(map[string]bool, len(collections))
	for _, c := range collections {
		collectionNames[c.Name] = true
	}

	var errs []ValidationError
	for _, name := range fillNames {
		// A name outside the fill-name form, such as ../../x, names no folder under fills: checking refuses it with
		// its path (ST-DECL-INV86), and the read skips it (security review of PR #499, I1).
		if !declaration.ValidFillName(name) {
			continue
		}
		fillPath := filepath.Join(projectDir, "fills", name, "fill.yaml")
		data, err := readProjectFill(projectDir, name)
		if errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, ValidationError{
				Category: "fill", Rule: "fill-exists", Path: fillReference(slots, name), Found: name,
				Message: fmt.Sprintf("fill %q referenced in slot bindings but fills/%s/fill.yaml does not exist", name, name),
			})
			continue
		}
		if err != nil {
			return nil, &FillError{fmt.Errorf("checking fill %q at %s: %w", name, fillPath, err)}
		}

		// Parse the fill and validate its Collection field.
		if readFill == nil {
			return nil, &FillError{fmt.Errorf("parsing fill %q at %s: the compiler was given no fill reader", name, fillPath)}
		}
		collection, err := readFill(data, fillPath)
		if err != nil {
			return nil, &FillError{fmt.Errorf("parsing fill %q at %s: %w", name, fillPath, err)}
		}
		if collection != "" && !collectionNames[collection] {
			var names []string
			for _, c := range collections {
				names = append(names, c.Name)
			}
			sort.Strings(names)
			errs = append(errs, ValidationError{
				Category: "fill", Rule: "fill-collection", Path: fillReference(slots, name), Found: collection, Allowed: names,
				Message: fmt.Sprintf("fill %q references collection %q which is not defined (available collections: %v)", name, collection, names),
			})
		}
	}
	return errs, nil
}

// readProjectFill reads fills/<name>/fill.yaml of the project folder through os.OpenRoot, so that no link in the path
// takes the read out of the project folder, and reads at most parser.MaxDocumentBytes (security review of PR #499,
// I1). A manifest that does not exist gives an error that matches fs.ErrNotExist.
func readProjectFill(projectDir, name string) ([]byte, error) {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(path.Join("fills", name, "fill.yaml"))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, parser.MaxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > parser.MaxDocumentBytes {
		return nil, fmt.Errorf("the fill manifest exceeds the %d byte limit", parser.MaxDocumentBytes)
	}
	return data, nil
}

// validateOperationRoutes checks that the route of each command and query conflicts with no route of the
// active components (ST-DECL-INV47), as ST-GEN-INV28 states for the routes of components. Declaring checks the
// method and the form of each route, and that the routes of the declaration do not conflict with each other.
func validateOperationRoutes(svcDecl *types.ServiceDeclaration, components map[string][]gen.HTTPRoute) []ValidationError {
	type operation struct {
		kind, name, path, route string
		lastVersion             int
	}
	var operations []operation
	for i, command := range svcDecl.Commands {
		operations = append(operations, operation{"command", command.Name, fmt.Sprintf("commands[%d].route", i), command.Route, command.LastVersion})
	}
	for i, query := range svcDecl.Queries {
		if query.Route == "" {
			// A stream query declares no route: it is served over gRPC only (ST-DECL-INV73). Declaring refuses an
			// empty route of every other query.
			continue
		}
		operations = append(operations, operation{"query", query.Name, fmt.Sprintf("queries[%d].route", i), query.Route, query.LastVersion})
	}
	var faults []ValidationError
	for _, op := range operations {
		groups := make(map[string][]gen.HTTPRoute, len(components)+1)
		for name, routes := range components {
			groups[name] = routes
		}
		groups[" "+op.kind+" "+op.name] = []gen.HTTPRoute{{Pattern: declaration.OperationPattern(types.VersionBase(svcDecl.BasePath, op.lastVersion), op.route)}}
		if err := gen.ValidateHTTPRouteGroups(groups); err != nil {
			faults = append(faults, ValidationError{Category: op.kind, Rule: "operation-route", Path: op.path, Found: op.route, Message: fmt.Sprintf("%s %q has the route %q, which conflicts with a route of the service: %v", op.kind, op.name, op.route, err)})
		}
	}
	return faults
}

// validateOwnComponentRoutes refuses each route of an active component under <base path>/stego/, which the generated
// service keeps for its own routes, such as the routes of a collection whose path comes from its path_prefix or its
// scope (ST-SUP-RC27-OC09, ST-SUP-RC27-OC11). Declaring refuses a declared path_prefix there already; this check holds
// the routes as the components register them.
func validateOwnComponentRoutes(svcDecl *types.ServiceDeclaration, components map[string][]gen.HTTPRoute) []ValidationError {
	names := make([]string, 0, len(components))
	for name := range components {
		names = append(names, name)
	}
	sort.Strings(names)
	var faults []ValidationError
	for _, name := range names {
		for _, route := range components[name] {
			if err := tenancy.CheckOwnPattern(svcDecl.BasePath, route.Pattern); err != nil {
				faults = append(faults, ValidationError{Category: "component", Rule: "own-route", Path: "components." + name, Found: route.Pattern,
					Message: fmt.Sprintf("component %q: %v", name, err)})
			}
		}
	}
	return faults
}

// compositionFacts reads what the checks of a service's composition need beside the declaration (ST-DECL-UC09):
// the slot that each fill named by a command, a query or a worker implements, read through the fill slot reader, and the outbox
// destinations that the active components declare in their setting destinations (ST-SUP-RC36-OC01). A fill that
// the project does not hold is left out, so that the check names it as missing. It also reads the kind of each gRPC
// method of the proto files of the grpc-application component (ST-DECL-INV73).
func compositionFacts(input ReconcilerInput, svcDecl *types.ServiceDeclaration, components map[string]*registry.Component) (declaration.Facts, error) {
	facts := declaration.Facts{FillSlots: map[string]string{}, Destinations: map[string]bool{}}
	var fills []string
	for _, command := range svcDecl.Commands {
		fills = append(fills, command.Fill...)
	}
	for _, query := range svcDecl.Queries {
		fills = append(fills, query.Fill...)
	}
	for _, worker := range svcDecl.Workers {
		fills = append(fills, worker.Fill...)
	}
	for _, name := range fills {
		if _, read := facts.FillSlots[name]; read || name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			continue
		}
		// The name guard above holds the read in a folder under fills. A fill folder that is a link is read here,
		// so that the fill rules refuse the link and the code behind it with their own faults (ST-EXT-UC01-R03-T14).
		path := filepath.Join(input.ProjectDir, "fills", name, "fill.yaml")
		data, err := parser.ReadDocument(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return facts, &FillError{fmt.Errorf("checking fill %q at %s: %w", name, path, err)}
		}
		if input.ReadFillSlot == nil {
			return facts, &FillError{fmt.Errorf("reading fill %q at %s: the compiler was given no fill slot reader", name, path)}
		}
		slot, err := input.ReadFillSlot(data, path)
		if err != nil {
			return facts, &FillError{fmt.Errorf("reading fill %q at %s: %w", name, path, err)}
		}
		facts.FillSlots[name] = slot
	}
	methods, err := grpcMethodFacts(input.ProjectDir, svcDecl, components)
	if err != nil {
		return facts, err
	}
	facts.GRPCMethods = methods
	// The runtime data path, whose outbox relay, audit sink and audit jobs need the worker and controller modes
	// (ST-DECL-INV89).
	names := make([]string, 0, len(components))
	for name := range components {
		names = append(names, name)
	}
	facts.CollectionsUnserved = components != nil && !servesCollections(components)
	facts.ComponentsUnresolved = components == nil
	facts.RateLimitsUnserved = components != nil && !countsRequests(names)
	// The routes of the shares are of the runtime data path (ST-DECL-EN32).
	facts.RuntimeData = runtimeDataPath(len(svcDecl.Entities) == 0 && len(svcDecl.Commands) == 0 && len(svcDecl.Queries) == 0, names)
	facts.GuestsUnserved = !serveGuests || components != nil && !facts.RuntimeData
	// The subject claim of the active auth provider, which verifies the person who opens a tenant (ST-DECL-INV113): the
	// setting subject_claim, or sub.
	slices.Sort(names)
	for _, name := range authProviders(names, components) {
		facts.AuthProvider, facts.SubjectClaim = name, subjectClaim(resolveComponentConfig(components[name], svcDecl))
	}
	for name := range components {
		config, _ := svcDecl.Overrides[name].(map[string]any)
		destinations, _ := config["destinations"].([]any)
		for _, item := range destinations {
			if destination, ok := item.(map[string]any); ok {
				if destinationName, ok := destination["name"].(string); ok && destinationName != "" {
					facts.Destinations[destinationName] = true
				}
			}
		}
	}
	return facts, nil
}

// subjectClaim gives the token claim that an auth provider with this configuration takes the subject of the caller from:
// its setting subject_claim, or sub, the default of the runtime verifier (ST-SUP-RP13-LC13).
func subjectClaim(config map[string]any) string {
	if claim, ok := config["subject_claim"].(string); ok && claim != "" {
		return claim
	}
	return "sub"
}

// ResolveFillCheck reads the declaration and the active registry and gives
// what a check of the fills needs: each slot of the active component set and
// of the declaration's mixins, each fill that a slot binding names, and the
// declared collections. It does not check the fills.
func ResolveFillCheck(input ReconcilerInput) (FillCheck, error) {
	source, err := loadCompilationSource(input)
	if err != nil {
		return FillCheck{}, err
	}
	input.QualifyFills = nil
	input.CheckOnly = true
	result, err := validateSource(input, source)
	if err != nil {
		return FillCheck{}, err
	}
	if source.Active == nil {
		return FillCheck{}, fmt.Errorf("the active component set cannot be resolved:\n%s", FormatValidation(result))
	}
	return fillCheck(input, source.Service, source.Registry, source.Active), nil
}

// commandComponent is the component that generates the commands (ST-SUP-RC32).
const commandComponent = "command"

// workerComponent is the component that generates the workers (ST-SUP-RC35).
const workerComponent = "worker"

// fillCheck gives the fill check of a declaration with its active component
// set.
func fillCheck(input ReconcilerInput, svcDecl *types.ServiceDeclaration, reg *registry.Registry, components map[string]*registry.Component) FillCheck {
	check := FillCheck{ProjectDir: input.ProjectDir, Contracts: reg, Module: input.ModuleName, RuntimeProxy: runtimeProxyStager(reg, svcDecl.Archetype),
		ContractRuntime: map[string][]string{}}
	for _, module := range svcDecl.FillModules {
		check.FillModules = append(check.FillModules, module.Module)
	}
	for _, name := range sortedKeys(components) {
		for _, sd := range components[name].Slots {
			check.Slots = append(check.Slots, FillSlot{
				Ref:      types.SlotRef{Component: name, Slot: sd.Name},
				Contract: "components/" + name + "/slots/" + sd.Name + ".proto",
			})
		}
		// The command, query and worker components declare no registry slot: the Go contract of each command,
		// query and worker is generated from the declaration. Their slot is named after the component, and its
		// contract is the Go contract package that generation writes for the component (decision on ST-EXT-Q30).
		if capabilityComponents[name] {
			check.Slots = append(check.Slots, FillSlot{
				Ref:      types.SlotRef{Component: name, Slot: name},
				Contract: "components/" + name + "/component.yaml",
			})
		}
	}
	mixins, _ := boundMixins(reg, svcDecl.Mixins)
	for _, mixinName := range mixins {
		mixin := reg.Mixin(mixinName)
		if mixin == nil {
			continue
		}
		for _, sd := range mixin.AddsSlots {
			check.Slots = append(check.Slots, FillSlot{
				Ref:      types.SlotRef{Component: mixin.Name, Slot: sd.Name},
				Contract: "mixins/" + mixin.Name + "/slots/" + sd.Name + ".proto",
			})
		}
	}
	// A fill may name a slot of a mixin that an alias names by the alias, such as event-publisher.on_entity_changed:
	// its contract is the one that the alias keeps in its own folder, so the digest of the fill's evidence holds.
	for _, aliasName := range svcDecl.Mixins {
		alias := reg.Mixin(aliasName)
		if alias == nil || len(alias.AliasOf) == 0 {
			continue
		}
		for _, target := range alias.AliasOf {
			if mixin := reg.Mixin(target); mixin != nil {
				for _, sd := range mixin.AddsSlots {
					check.Slots = append(check.Slots, FillSlot{
						Ref:      types.SlotRef{Component: alias.Name, Slot: sd.Name},
						Contract: "mixins/" + alias.Name + "/slots/" + sd.Name + ".proto",
					})
				}
			}
		}
	}
	for _, c := range svcDecl.Collections {
		check.Collections = append(check.Collections, c.Name)
	}
	// The fill of each command imports the command slot contract of the command component (ST-SUP-RC32-OC03).
	if command := components[commandComponent]; command != nil && command.OutputNamespace != "" {
		outDirName := "out"
		if input.OutDir != "" {
			if relative, err := outputRelative(input.ProjectDir, input.OutDir); err == nil {
				outDirName = relative
			}
		}
		contract := generatedImportPath(input.ModuleName, outDirName, command.OutputNamespace)
		check.ContractRuntime[contract] = commandgen.ContractRuntimeImports(svcDecl.Entities, svcDecl.Commands)
		for i, c := range svcDecl.Commands {
			if len(c.Fill) == 1 && c.Fill[0] != "" && !strings.ContainsAny(c.Fill[0], `/\.`) {
				check.CommandFills = append(check.CommandFills, CommandFill{Fill: c.Fill[0], Command: c.Name,
					Path: fmt.Sprintf("commands[%d].fill", i), Contract: contract})
			}
		}
	}
	// The fill of a query imports the query slot contract of the query component (ST-EXT-INV05).
	if q := components[queryComponent]; q != nil && q.OutputNamespace != "" {
		outDirName := "out"
		if input.OutDir != "" {
			if relative, err := outputRelative(input.ProjectDir, input.OutDir); err == nil {
				outDirName = relative
			}
		}
		check.QueryContract = generatedImportPath(input.ModuleName, outDirName, q.OutputNamespace)
		check.ContractRuntime[check.QueryContract] = querygen.ContractRuntimeImports(svcDecl.Entities, svcDecl.Queries)
		for i, query := range svcDecl.Queries {
			if len(query.Fill) == 1 && query.Fill[0] != "" && !strings.ContainsAny(query.Fill[0], `/\.`) {
				check.QueryFills = append(check.QueryFills, QueryFill{Fill: query.Fill[0], Query: query.Name,
					Path: fmt.Sprintf("queries[%d].fill", i)})
			}
		}
	}
	// The fill of a worker is held to the fill rules as every fill is (ST-SUP-RC35-OC03), with the worker slot
	// contract of the worker component when it is active.
	if w := components[workerComponent]; w != nil && w.OutputNamespace != "" {
		outDirName := "out"
		if input.OutDir != "" {
			if relative, err := outputRelative(input.ProjectDir, input.OutDir); err == nil {
				outDirName = relative
			}
		}
		check.WorkerContract = generatedImportPath(input.ModuleName, outDirName, w.OutputNamespace)
		check.ContractRuntime[check.WorkerContract] = workergen.ContractRuntimeImports(svcDecl.Entities, svcDecl.Workers)
	}
	for i, worker := range svcDecl.Workers {
		if len(worker.Fill) == 1 && worker.Fill[0] != "" && !strings.ContainsAny(worker.Fill[0], `/\.`) {
			check.WorkerFills = append(check.WorkerFills, QueryFill{Fill: worker.Fill[0], Query: worker.Name,
				Path: fmt.Sprintf("workers[%d].fill", i)})
		}
	}
	for i, sb := range svcDecl.Slots {
		for _, operator := range []struct {
			name  string
			fills []string
		}{{"gate", sb.Gate}, {"chain", sb.Chain}, {"fan-out", sb.FanOut}} {
			for j, name := range operator.fills {
				// A name outside the fill-name form names no folder under fills: checking refuses it with its path
				// (ST-DECL-INV86), and the fill rules do not read it (security review of PR #518, finding 1).
				if !declaration.ValidFillName(name) {
					continue
				}
				path := fmt.Sprintf("slots[%d].%s[%d]", i, operator.name, j)
				check.Bindings = append(check.Bindings, FillBinding{Fill: name, Slot: sb.Slot, Collection: sb.Collection, Path: path})
			}
		}
	}
	check.Bindings = append(check.Bindings, capabilityBindings(svcDecl)...)
	check.CapabilityContract, check.contractFailure = capabilityContracts(input, components)
	return check
}

// capabilityComponents are the components whose slot, named after the component, the fill of each command, query
// or worker implements (ST-SUP-RC32-OC01, ST-SUP-RC33-OC01, ST-SUP-RC35-OC01).
var capabilityComponents = map[string]bool{commandComponent: true, queryComponent: true, workerComponent: true}

// capabilityNamespaces are the output namespaces of the command, query and worker components, the folders under out
// that hold the contract package of their fills. The plan refuses a registry whose component names another
// (capabilityContracts), so stego build can find the contract of the source revision with no registry
// (RevisionFillCheck).
var capabilityNamespaces = map[string]string{commandComponent: "commands", queryComponent: "queries", workerComponent: "workers"}

// RevisionFillCheck gives the fill check of the fills of the commands, queries and workers of a declaration as the
// project folder holds them, with no registry: their bindings, the import path of each contract package under out,
// their contracts as the generated Go files of out/commands, out/queries and out/workers, and the fill modules. stego build compares
// the contract digest of each such fill's evidence with it (ST-GEN-INV10, decision on ST-EXT-Q30).
func RevisionFillCheck(projectDir, module string, svcDecl *types.ServiceDeclaration) FillCheck {
	contract := func(component string) string {
		return generatedImportPath(module, "out", capabilityNamespaces[component])
	}
	check := FillCheck{ProjectDir: projectDir, Module: module, Bindings: capabilityBindings(svcDecl),
		QueryContract: contract(queryComponent), WorkerContract: contract(workerComponent)}
	// The fill digest counts the files of each local fill module that a fill reaches (spike-localfill).
	for _, module := range svcDecl.FillModules {
		check.FillModules = append(check.FillModules, module.Module)
	}
	for _, binding := range check.Bindings {
		if binding.Slot == commandComponent {
			check.CommandFills = append(check.CommandFills, CommandFill{Fill: binding.Fill, Command: strings.TrimPrefix(binding.Owner, "command "),
				Path: binding.Path, Contract: contract(commandComponent)})
		}
	}
	check.CapabilityContract = func(component string) (map[string][]byte, error) {
		namespace, ok := capabilityNamespaces[component]
		if !ok {
			return nil, fmt.Errorf("%s is not the component of a command, query or worker", component)
		}
		folder := path.Join("out", namespace)
		// go build follows a link, so a link in the contract package could give the binary code that is not in the
		// source revision. The out folder, the contract folder and each file in it must be what they seem, or the
		// contract is refused.
		if info, err := os.Lstat(filepath.Join(projectDir, "out")); err == nil && !info.IsDir() {
			return nil, fmt.Errorf("the generated folder out is not a folder")
		}
		if info, err := os.Lstat(filepath.Join(projectDir, filepath.FromSlash(folder))); err == nil && !info.IsDir() {
			return nil, fmt.Errorf("the contract package %s is not a folder", folder)
		}
		entries, err := os.ReadDir(filepath.Join(projectDir, filepath.FromSlash(folder)))
		if err != nil {
			return nil, fmt.Errorf("the contract package %s cannot be read: %w", folder, err)
		}
		files := map[string][]byte{}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() {
				// A sub-folder is another package, which go build compiles only when a file imports it.
				continue
			}
			if !entry.Type().IsRegular() {
				return nil, fmt.Errorf("the contract package %q holds %q, which is not a regular file; go build would compile it, so stego build refuses it", folder, name)
			}
			if buildsWithGo(name) {
				return nil, fmt.Errorf("the contract package %q holds %q, which is not a Go file; go build would put it in the binary, so stego build refuses it", folder, name)
			}
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(projectDir, filepath.FromSlash(folder), name))
			if err != nil {
				return nil, err
			}
			files[path.Join(folder, name)] = data
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("the contract package %s holds no Go file", folder)
		}
		// The other folders under out are held to the same rule once per build, by CheckGeneratedTree.
		return files, nil
	}
	return check
}

// generatedFolder is the folder of the project that stego apply writes the generated code to, and the one folder
// that stego build checks: the contract packages of RevisionFillCheck are under it.
const generatedFolder = "out"

// CheckGeneratedTree refuses, once per build, a source revision whose generated code go build could take in a form
// that the generated Go files do not show (sec-419 LOW-2, sec-420 INFO-3, INFO-4). outputDir is the output folder
// that the generation state of the revision names: a folder other than out is refused, as stego build checks and
// builds out only. Go builds each package under out that a file imports, so every folder under out is checked,
// also for a service that binds only slot fills or no fill.
func CheckGeneratedTree(projectDir, outputDir string) error {
	if outputDir != generatedFolder {
		return fmt.Errorf("the generation state names the output folder %q; stego apply writes the generated code to %s, and stego build checks only %s, so stego build refuses it", outputDir, generatedFolder, generatedFolder)
	}
	return checkGeneratedTree(projectDir)
}

// checkGeneratedTree refuses an entry under the out folder of the project that go build could take but that the
// generated Go files do not show: an out that is not a folder, a link or another file that is not a regular file,
// at any depth, and a file that go build puts in the binary that is not a Go file. WalkDir does not follow a link,
// so a linked folder is refused as a link.
func checkGeneratedTree(projectDir string) error {
	out := filepath.Join(projectDir, generatedFolder)
	if info, err := os.Lstat(out); err != nil || !info.IsDir() {
		return fmt.Errorf("the generated folder %s is not a folder", generatedFolder)
	}
	return filepath.WalkDir(out, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == out {
			return nil
		}
		relative, err := filepath.Rel(projectDir, name)
		if err != nil {
			return err
		}
		folder, base := path.Split(filepath.ToSlash(relative))
		folder = strings.TrimSuffix(folder, "/")
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("the generated package %q holds %q, which is not a regular file; go build would compile it, so stego build refuses it", folder, base)
		}
		if buildsWithGo(base) {
			return fmt.Errorf("the generated package %q holds %q, which is not a Go file; go build would put it in the binary, so stego build refuses it", folder, base)
		}
		return nil
	})
}

// buildsWithGo tells if go build puts a file of this name in the package it builds, other than a Go file: assembler,
// cgo sources and headers, SWIG files and system objects (go help packages lists them).
func buildsWithGo(name string) bool {
	switch path.Ext(name) {
	case ".s", ".S", ".sx", ".syso", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".m", ".f", ".F",
		".for", ".f90", ".swig", ".swigcxx":
		return true
	}
	return false
}

// capabilityBindings gives the binding of the fill of each command, query and worker of the declaration that names
// one fill, in the order of the declaration: its slot, no collection and its owner (decision on ST-EXT-Q30).
func capabilityBindings(svcDecl *types.ServiceDeclaration) []FillBinding {
	one := func(fills types.FillNames) string {
		if len(fills) == 1 && fills[0] != "" && !strings.ContainsAny(fills[0], `/\.`) {
			return fills[0]
		}
		return ""
	}
	var bindings []FillBinding
	for i, c := range svcDecl.Commands {
		if name := one(c.Fill); name != "" {
			bindings = append(bindings, FillBinding{Fill: name, Slot: commandComponent, Path: fmt.Sprintf("commands[%d].fill", i), Owner: "command " + c.Name, GoName: capability.MixedCase(c.Name)})
		}
	}
	for i, q := range svcDecl.Queries {
		if name := one(q.Fill); name != "" {
			bindings = append(bindings, FillBinding{Fill: name, Slot: queryComponent, Path: fmt.Sprintf("queries[%d].fill", i), Owner: "query " + q.Name, GoName: capability.MixedCase(q.Name)})
		}
	}
	for i, w := range svcDecl.Workers {
		if name := one(w.Fill); name != "" {
			bindings = append(bindings, FillBinding{Fill: name, Slot: workerComponent, Path: fmt.Sprintf("workers[%d].fill", i), Owner: "worker " + w.Name, GoName: capability.MixedCase(w.Name)})
		}
	}
	return bindings
}

// capabilityContracts gives the function of FillCheck.CapabilityContract for the declaration: it makes the plan once,
// as apply makes it, with no fill check, and gives the generated Go files, not test files, of the contract package of
// the component, which the fill of each of its commands, queries or workers imports, by their paths in the project.
// The second function gives the error of that plan, nil when the plan was not made or was made.
func capabilityContracts(input ReconcilerInput, components map[string]*registry.Component) (func(component string) (map[string][]byte, error), func() error) {
	var once sync.Once
	var plan *Plan
	var planErr error
	var mu sync.Mutex
	failure := func() error {
		mu.Lock()
		defer mu.Unlock()
		return planErr
	}
	return func(component string) (map[string][]byte, error) {
		c := components[component]
		if c == nil || c.OutputNamespace == "" {
			return nil, fmt.Errorf("the component %s is not active, so the contract is not generated", component)
		}
		if c.OutputNamespace != capabilityNamespaces[component] {
			return nil, fmt.Errorf("the component %s writes its contract into out/%s, not out/%s, which stego build reads", component, c.OutputNamespace, capabilityNamespaces[component])
		}
		once.Do(func() {
			planned := input
			planned.QualifyFills = nil
			planned.CheckOnly = false
			// This plan only gives the contract of the fills and is never written; it checks no fill.
			planned.WarnUnproved = false
			made, err := Reconcile(planned)
			mu.Lock()
			plan, planErr = made, err
			mu.Unlock()
		})
		if err := failure(); err != nil {
			return nil, fmt.Errorf("the contract cannot be generated: %w", err)
		}
		relative := "out"
		if input.OutDir != "" {
			if r, err := outputRelative(input.ProjectDir, input.OutDir); err == nil {
				relative = r
			}
		}
		folder := filepath.ToSlash(filepath.Join(relative, filepath.FromSlash(c.OutputNamespace)))
		files := map[string][]byte{}
		for _, file := range plan.GeneratedFiles {
			name := filepath.ToSlash(projectFilePath(relative, file.Path))
			if path.Dir(name) == folder && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
				files[name] = file.Bytes()
			}
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("the plan writes no Go file into %s, the contract package of %s", folder, component)
		}
		return files, nil
	}, failure
}

// validateLanguage checks that the service declaration's language matches the
// archetype's declared language and that only supported languages are used.
// Only "go" is supported in MVP.
func validateLanguage(serviceLanguage, archetypeLanguage string) []ValidationError {
	var errs []ValidationError

	if serviceLanguage == "" {
		errs = append(errs, ValidationError{
			Category: "language", Rule: "language", Path: "language", Allowed: []string{archetypeLanguage},
			Message: "service declaration is missing the 'language' field",
		})
		return errs
	}

	if serviceLanguage != "go" {
		errs = append(errs, ValidationError{
			Category: "language", Rule: "language", Path: "language", Found: serviceLanguage, Allowed: []string{"go"},
			Message: fmt.Sprintf("unsupported language %q — only 'go' is supported", serviceLanguage),
		})
	}

	if archetypeLanguage != "" && serviceLanguage != archetypeLanguage {
		errs = append(errs, ValidationError{
			Category: "language", Rule: "language", Path: "language", Found: serviceLanguage, Allowed: []string{archetypeLanguage},
			Message: fmt.Sprintf("service language %q does not match archetype language %q", serviceLanguage, archetypeLanguage),
		})
	}

	return errs
}

// archetypeNames lists the archetypes the registry holds, in name order.
func archetypeNames(reg *registry.Registry) []string {
	names := make([]string, 0, len(reg.Archetypes()))
	for name := range reg.Archetypes() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// fillReference gives the path of the first slot binding place that names the fill.
func fillReference(slots []types.SlotDeclaration, name string) string {
	for i, binding := range slots {
		for _, operator := range []struct {
			name  string
			fills []string
		}{{"gate", binding.Gate}, {"chain", binding.Chain}, {"fan-out", binding.FanOut}} {
			for j, fill := range operator.fills {
				if fill == name {
					return fmt.Sprintf("slots[%d].%s[%d]", i, operator.name, j)
				}
			}
		}
	}
	return "slots"
}

// activeSet resolves the active component set of a declaration, as checking and generation read it: the archetype's
// components, its default auth and the declared mixins' components, with the archetype's port bindings and the
// declaration's port overrides. It gives the baseline names, and the active set when every component is found and
// the ports resolve; else the faults.
func activeSet(archetype *registry.Archetype, svcDecl *types.ServiceDeclaration, reg *registry.Registry) ([]string, map[string]*registry.Component, []ValidationError) {
	var faults []ValidationError
	baselineNames, err := collectComponentNames(archetype, svcDecl, reg)
	if err != nil {
		return baselineNames, nil, []ValidationError{{
			Category: "component", Rule: "component", Path: "mixins",
			Message: err.Error(),
		}}
	}
	baselineComponents := make(map[string]*registry.Component)
	for _, name := range baselineNames {
		comp := reg.Component(name)
		if comp == nil {
			faults = append(faults, ValidationError{
				Category: "component", Rule: "component", Path: "archetype", Found: name,
				Message: fmt.Sprintf("component %q not found in registry (referenced by archetype %q)", name, archetype.Name),
			})
			continue
		}
		baselineComponents[name] = comp
	}
	// Port resolution needs every baseline component.
	if len(faults) > 0 {
		return baselineNames, nil, faults
	}
	servicePortOverrides := make(map[string]string)
	for key, val := range svcDecl.Overrides {
		if strVal, ok := val.(string); ok {
			if declaration.IsConventionOverrideKey(key) {
				continue
			}
			servicePortOverrides[key] = strVal
		}
	}
	resolution, portErr := ports.Resolve(ports.ResolveInput{
		Components:        baselineComponents,
		ArchetypeBindings: archetype.Bindings,
		ServiceOverrides:  servicePortOverrides,
		ComponentLoader:   reg.Component,
	})
	if portErr != nil {
		return baselineNames, nil, []ValidationError{{
			Category: "port", Rule: "port-binding", Path: "overrides",
			Message: portErr.Error(),
		}}
	}
	return baselineNames, resolution.ActiveComponents, nil
}

// ActiveComponents gives the active component set of an archetype for a declaration that adds nothing to it: the
// set whose settings and slots checking reads, so that the report of what may be declared (ST-SUP-QRY01) and
// checking cannot disagree. It refuses an archetype the registry does not hold, naming the archetypes it holds.
func ActiveComponents(reg *registry.Registry, archetypeName string) (map[string]*registry.Component, error) {
	archetype := reg.Archetype(archetypeName)
	if archetype == nil {
		return nil, fmt.Errorf("archetype %q not found in registry (available: %s)", archetypeName, strings.Join(archetypeNames(reg), ", "))
	}
	_, components, faults := activeSet(archetype, &types.ServiceDeclaration{Kind: "service", Archetype: archetypeName, Language: archetype.Language}, reg)
	if len(faults) > 0 {
		var messages []string
		for _, fault := range faults {
			messages = append(messages, fault.Message)
		}
		return nil, fmt.Errorf("archetype %q has no active component set: %s", archetypeName, strings.Join(messages, "; "))
	}
	return components, nil
}

// checkAuthorization runs Declaring's authorization checks with the project folder opened as a root, so that the
// schema the declaration names is read only from inside the service's own source, also through a symbolic link.
func checkAuthorization(service *types.ServiceDeclaration, projectDir string) ([]ValidationError, error) {
	if service.Authorization == nil || service.Authorization.SchemaPath == "" {
		return declaration.CheckAuthorization(service, nil), nil
	}
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return nil, fmt.Errorf("opening the project folder to read the authorization schema: %w", err)
	}
	defer root.Close()
	return declaration.CheckAuthorization(service, root.FS()), nil
}

// authorizationComponent is the registry component whose generator emits the authorization checks of a declaration
// that binds authorization (ST-SUP-RC29).
const authorizationComponent = "spicedb-authz"

// schemaReader names the components that get the declaration's authorization schema among their inputs: the
// authorization component, the command and rest-api components, which read the relations of each resource type
// (ST-SUP-Q118), the worker component, and the query component, which reads how the rights of a tree go down.
var schemaReader = map[string]bool{authorizationComponent: true, commandComponent: true, restAPIComponent: true, workerComponent: true, queryComponent: true}

// authorizationGeneratorMissing refuses generation of a declaration that binds authorization while the registry
// holds no authorization component with a generator, so that STEGO never generates a service without the checks
// its declaration binds: authorization fails closed (ST-DECL-UC06-R07). Checking accepts such a declaration, since
// the declaration has no fault; the refusal is of the registry and the compiler build, not of the declaration.
func authorizationGeneratorMissing(service *types.ServiceDeclaration, reg *registry.Registry, generators map[string]gen.Generator) error {
	if service.Authorization == nil {
		return nil
	}
	if reg.Component(authorizationComponent) != nil && generatorAvailable(generators[authorizationComponent]) {
		return nil
	}
	return fmt.Errorf("generation refused: the declaration binds authorization, but the registry holds no component %s with a generator in this compiler build, which generates the authorization checks; STEGO does not generate a service without them. stego validate accepts the declaration, and generation runs once the registry holds %s", authorizationComponent, authorizationComponent)
}

// databaseConversions gives the conversions that the database component among components declares, by name, and
// whether one of them declares conversions: the component that provides the storage-adapter port.
func databaseConversions(components map[string]*registry.Component) (map[string]types.Conversion, bool) {
	for _, name := range sortedKeys(components) {
		component := components[name]
		if !slices.ContainsFunc(component.Provides, func(p registry.Port) bool { return p.Name == "storage-adapter" }) {
			continue
		}
		out := map[string]types.Conversion{}
		for _, c := range component.Conversions {
			out[c.Name] = c
		}
		return out, true
	}
	return nil, false
}

// validateSchemaConversions checks the conversions of each retype against the database component among components
// (declaration.ValidateSchemaConversions, ST-DECL-INV62, ST-DECL-INV63).
func validateSchemaConversions(service *types.ServiceDeclaration, components map[string]*registry.Component) []ValidationError {
	conversions, declared := databaseConversions(components)
	return declaration.ValidateSchemaConversions(service, conversions, declared)
}

// servesCollections tells whether a component of the active set serves the declared collections: one that provides
// the port http-server of the CRUD API, which today only rest-api does (ST-DECL-INV92).
func servesCollections(components map[string]*registry.Component) bool {
	for _, component := range components {
		for _, provided := range component.Provides {
			if provided.Name == declaration.CollectionPort {
				return true
			}
		}
	}
	return false
}
