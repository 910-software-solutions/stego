package registry

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	goparser "go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/bufbuild/protocompile/ast"
	protoparser "github.com/bufbuild/protocompile/parser"
	"github.com/bufbuild/protocompile/reporter"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// The registry authoring commands, in the model of the decision of 2026-12-01: a component's folder holds its
// declaration (component.yaml), its template data (templates/) and its contracts (slots/), and its generator code is
// in the stego binary, selected by the component's name. stego registry add and stego registry release check a
// component (CheckAdd, CheckRelease) and keep, for each released version, a digest of each file it emits for the
// two contrast declarations (ReleaseFile); stego registry compose and stego plan refuse a component whose emitted
// code moved under its version (CheckReleases).
//
// Limit (sec-78 F2, decision of 2026-12-01 03:5x): the digests cover the renders of the two contrast declarations
// only, which are a sample of the declarations a component can be given. Emitted code that changes only for other
// inputs, such as a second entity or another value of a setting, keeps the same digests, so R03 holds for the
// contrast declarations and not for every declaration.

// ReleaseFile is the release record of a component, in its folder.
const ReleaseFile = "releases.yaml"

// ReleaseRecord is the release record of a component: each version it was added or released at, in order, each with
// the digest of each file it emits (ST-SUP-UC01-R03).
type ReleaseRecord struct {
	Kind      string    `yaml:"kind"`
	Component string    `yaml:"component"`
	Releases  []Release `yaml:"releases"`
}

// Release is one released version of a component. Emitted gives, for each file of the render of each contrast
// declaration, as first:<path> or second:<path>, the sha256 of its bytes as sha256:<hex>.
type Release struct {
	Version string            `yaml:"version"`
	Emitted map[string]string `yaml:"emitted"`
}

// AuthoringError is a component that stego registry add or release refuses: the command, the component, its version
// and each fault, in the order of the checks.
type AuthoringError struct {
	Command   string
	Component string
	Version   string
	Faults    []string
}

func (e *AuthoringError) Error() string {
	return fmt.Sprintf("stego registry %s refuses the component %s at version %s:\n  - %s", e.Command, e.Component, e.Version, strings.Join(e.Faults, "\n  - "))
}

// ReleaseVersion tells whether a version is one that stego registry add and release take and a release record may
// hold: major.minor.patch, with no pre-release and no build metadata and no leading zeros (ST-SUP-UC01-R03).
func ReleaseVersion(version string) bool {
	return semver.IsValid("v"+version) && strings.Count(version, ".") == 2 && !strings.ContainsAny(version, "-+")
}

// versionFault is the fault of a version that ReleaseVersion refuses.
const versionFault = "the version is not a version of the form major.minor.patch (no pre-release, no build metadata)"

// ReleaseRecordOf gives the release record of a component, or nil when its folder holds none.
func (r *Registry) ReleaseRecordOf(name string) (*ReleaseRecord, error) {
	file := path.Join("components", name, ReleaseFile)
	data, err := r.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseReleaseRecord(data, file, name)
}

// parseReleaseRecord decodes the release record of a component and refuses one that names another component, holds
// no release, or holds a version that is not of the form major.minor.patch, twice, or not later than the one before
// it (ST-SUP-UC01-R03).
func parseReleaseRecord(data []byte, file, name string) (*ReleaseRecord, error) {
	record, err := parser.ParseKind(data, file, "releases", func(record *ReleaseRecord) string { return record.Kind })
	if err != nil {
		return nil, err
	}
	if record.Component != name {
		return nil, fmt.Errorf("%s names the component %q, not %q", file, record.Component, name)
	}
	if len(record.Releases) == 0 {
		return nil, fmt.Errorf("%s holds no release", file)
	}
	for i, release := range record.Releases {
		if !ReleaseVersion(release.Version) {
			return nil, fmt.Errorf("%s holds the version %q, which is not a version of the form major.minor.patch", file, release.Version)
		}
		if i > 0 && semver.Compare("v"+release.Version, "v"+record.Releases[i-1].Version) <= 0 {
			return nil, fmt.Errorf("%s holds the version %s after %s; each release is later than the one before it, and no version is held twice", file, release.Version, record.Releases[i-1].Version)
		}
	}
	return record, nil
}

// The two contrast declarations differ in every input that a component reads (ST-SUP-TD04, ST-SUP-SP06): the module
// path, the service name, which is the Go package name of the service, the output folder, the entities and their
// fields, each setting of the config schema and the component that answers each port.
var (
	contrastModules  = [2]string{"example.com/alpha/orders", "example.org/beta/tickets"}
	contrastServices = [2]string{"orders", "tickets"}
	contrastOutDirs  = [2]string{"out", "gen"}
	contrastWords    = [2]string{"alpha", "beta"}
	contrastEntities = [2][]types.Entity{
		{{Name: "Order", Fields: []types.Field{{Name: "total", Type: "integer"}}}},
		{{Name: "Ticket", Fields: []types.Field{{Name: "subject", Type: "string"}, {Name: "open", Type: "boolean"}}}},
	}
)

// ContrastContexts gives the contexts of the two contrast declarations for a component of the registry, with its
// template data. A setting takes the value of contrastValue by its type, unless the contrast declaration of the
// component (contrastDeclarations) gives the setting two values that its generator accepts. The companion
// components of that declaration are in the service too, each with its output namespace and its own contrast
// settings, and the parts of the declaration that the component reads are declared.
func ContrastContexts(reg *Registry, component *Component, templates map[string][]byte) [2]gen.Context {
	var contexts [2]gen.Context
	declaration := contrastDeclarations[component.Name]
	for i := range contexts {
		bindings := map[string]string{}
		for _, port := range slices.Concat(component.Requires, component.Provides) {
			bindings[port.Name] = contrastWords[i] + "-" + port.Name
		}
		namespaces := map[string]string{}
		configs := map[string]map[string]any{component.Name: contrastConfig(component, i)}
		if component.OutputNamespace != "" {
			namespaces[component.Name] = component.OutputNamespace
		}
		authPackage := ""
		for _, name := range declaration.peers {
			peer := reg.Component(name)
			if peer == nil {
				continue
			}
			configs[name] = contrastConfig(peer, i)
			if peer.OutputNamespace == "" {
				continue
			}
			namespaces[name] = peer.OutputNamespace
			if authPackage == "" && slices.ContainsFunc(peer.Provides, func(port Port) bool { return port.Name == "auth-provider" }) {
				authPackage = contrastModules[i] + "/" + contrastOutDirs[i] + "/" + peer.OutputNamespace
			}
		}
		contexts[i] = gen.Context{
			ModuleName:      contrastModules[i],
			ServiceName:     contrastServices[i],
			GoVersion:       "1.26.12",
			Entities:        contrastEntities[i],
			ComponentConfig: configs[component.Name],
			PortBindings:    bindings,
			OutputNamespace: component.OutputNamespace,
			OutDirName:      contrastOutDirs[i],
			AuthPackage:     authPackage,
			PeerNamespaces:  namespaces,
			PeerConfigs:     configs,
			Templates:       templates,
		}
		if declaration.declare != nil {
			declaration.declare(i, &contexts[i])
		}
		for name, text := range declaration.inputs[i] {
			if contexts[i].Inputs == nil {
				contexts[i].Inputs = map[string][]byte{}
			}
			contexts[i].Inputs[name] = []byte(text)
		}
	}
	return contexts
}

// contrastConfig gives the settings of a component in the contrast declaration i.
func contrastConfig(component *Component, i int) map[string]any {
	config := map[string]any{}
	for key, field := range component.Config {
		if values, ok := contrastDeclarations[component.Name].settings[key]; ok {
			if values[i] != nil {
				config[key] = values[i]
			}
			continue
		}
		config[key] = contrastValue(key, field, i)
	}
	return config
}

// contrastValue gives the value of a setting in the contrast declaration i, by the type of the setting.
func contrastValue(key string, field types.ConfigField, i int) any {
	if len(field.Enum) > 0 {
		return field.Enum[i*(len(field.Enum)-1)]
	}
	switch field.Type {
	case "bool", "boolean":
		return i == 1
	case "int", "integer":
		return i + 1
	case "number":
		return float64(i) + 1.5
	case "duration":
		return fmt.Sprintf("%ds", i+1)
	case "list":
		return []any{contrastWords[i] + "-" + key}
	}
	return contrastWords[i] + "-" + key
}

// render runs the generator of the component for both contrast declarations and gives the bytes of each file it
// emits, by its path, and the wiring of each render.
func render(reg *Registry, component *Component, generator gen.Generator, templates map[string][]byte) ([2]map[string][]byte, [2]*gen.Wiring, error) {
	var renders [2]map[string][]byte
	var wirings [2]*gen.Wiring
	for i, ctx := range ContrastContexts(reg, component, templates) {
		files, wiring, err := generator.Generate(ctx)
		if err != nil {
			return renders, wirings, fmt.Errorf("the generator of %s refused the %s contrast declaration: %v", component.Name, [2]string{"first", "second"}[i], err)
		}
		renders[i] = map[string][]byte{}
		for _, file := range files {
			renders[i][file.Path] = file.Content
		}
		wirings[i] = wiring
	}
	return renders, wirings, nil
}

// emittedDigests gives the digest of each file of both renders.
func emittedDigests(renders [2]map[string][]byte) map[string]string {
	digests := map[string]string{}
	for i, files := range renders {
		for name, data := range files {
			sum := sha256.Sum256(data)
			digests[[2]string{"first:", "second:"}[i]+name] = "sha256:" + hex.EncodeToString(sum[:])
		}
	}
	return digests
}

// changedFiles gives each emitted file whose digest differs between two releases, or that only one holds, once.
func changedFiles(old, current map[string]string) []string {
	changed := map[string]bool{}
	for _, key := range slices.Concat(slices.Collect(maps.Keys(old)), slices.Collect(maps.Keys(current))) {
		if old[key] != current[key] {
			_, name, _ := strings.Cut(key, ":")
			changed[name] = true
		}
	}
	return slices.Sorted(maps.Keys(changed))
}

// decisionRecordID is the form of the ID of a decision record that emits_no_code names, such as ST-SUP-RC25-G01.
var decisionRecordID = regexp.MustCompile(`^[A-Z]+(-[A-Z0-9]+)+$`)

// ReadsNotChecked is the word of the warning that stego registry add and release give for a component whose
// generator does not declare what it reads (sec-78 F3).
const ReadsNotChecked = "reads not checked"

// componentFaults runs the checks that stego registry add and release share on a component of a loaded registry
// checkout, in order, and gives the digest of each file it emits and each warning. The checks before the render run
// before the generator does, so a component refused by one of them never runs its generator.
func componentFaults(reg *Registry, component *Component, generators map[string]gen.Generator) ([]string, map[string]string, []string) {
	name := component.Name
	var faults, warnings []string
	// A component declares its config schema, the ports it requires and provides and the slots it offers before its
	// generator runs (ST-SUP-UC01-R01).
	for _, missing := range []struct {
		absent bool
		what   string
	}{
		{component.Config == nil, "its config schema (config)"},
		{component.Requires == nil, "the ports it requires (requires)"},
		{component.Provides == nil, "the ports it provides (provides)"},
		{component.Slots == nil, "the slots it offers (slots)"},
	} {
		if missing.absent {
			faults = append(faults, fmt.Sprintf("the component %s is missing %s; a component declares its config schema, its ports and its slots before its generator runs", name, missing.what))
		}
	}
	// No setting and no slot input of a component is a bypass (ST-SUP-UC01-R07). A contract that cannot be read or
	// parsed is a fault, not a contract with no mark.
	contracts := map[string][]byte{}
	for _, slot := range component.Slots {
		file := path.Join("components", name, "slots", slot.Name+".proto")
		data, err := reg.ReadFile(file)
		if err != nil {
			faults = append(faults, fmt.Sprintf("the contract %s of the slot %s of the component %s cannot be read: %v", file, slot.Name, name, err))
			continue
		}
		contracts[slot.Name] = data
	}
	marks, unread := BypassMarks(component, contracts)
	for _, mark := range marks {
		faults = append(faults, fmt.Sprintf("%s of the component %s is marked as a bypass; a component may not offer a way to turn off a check of the service", mark, name))
	}
	for _, fault := range unread {
		faults = append(faults, fmt.Sprintf("%s of the component %s; a contract whose marks cannot be read is refused", fault, name))
	}
	generator := generators[name]
	// A component that emits no code by design states the decision record that decides it, and has no generator, no
	// output namespace and no slot; it is accepted with no emitted file. No component is exempt by its name.
	if component.EmitsNoCode != "" {
		if !decisionRecordID.MatchString(component.EmitsNoCode) {
			faults = append(faults, fmt.Sprintf("the component %s states that it emits no code under %q, which is not the ID of a decision record, such as ST-SUP-RC25-G01", name, component.EmitsNoCode))
		}
		if generator != nil {
			faults = append(faults, fmt.Sprintf("the component %s states that it emits no code (%s), and this stego binary holds a generator for it; a component that emits code does not state emits_no_code", name, component.EmitsNoCode))
		}
		if component.OutputNamespace != "" {
			faults = append(faults, fmt.Sprintf("the component %s states that it emits no code (%s), and claims the output namespace %s; a component that emits no code claims none", name, component.EmitsNoCode, component.OutputNamespace))
		}
		for _, slot := range component.Slots {
			faults = append(faults, fmt.Sprintf("the component %s states that it emits no code (%s), and declares the slot %s, which no code of it can invoke", name, component.EmitsNoCode, slot.Name))
		}
		if len(faults) > 0 {
			return faults, nil, warnings
		}
		return nil, map[string]string{}, warnings
	}
	if generator == nil {
		faults = append(faults, fmt.Sprintf("this stego binary holds no generator for the component %s: a component's generator code is part of stego, selected by the component's name, so build stego with the generator first", name))
		return faults, nil, warnings
	}
	templates := reg.ComponentTemplates(name)
	// A generator reads only what its component declares (ST-SUP-UC01-R01). A generator that does not declare what
	// it reads is named in a warning, so that the output shows that this check did not run (sec-78 F3).
	if declarer, ok := generator.(gen.ReadsDeclarer); ok {
		reads, err := declarer.Reads(templates)
		if err != nil {
			faults = append(faults, fmt.Sprintf("the template data of the component %s does not parse: %v", name, err))
		}
		ports := map[string]bool{}
		for _, port := range slices.Concat(component.Requires, component.Provides) {
			ports[port.Name] = true
		}
		slots := map[string]bool{}
		for _, slot := range component.Slots {
			slots[slot.Name] = true
		}
		for _, setting := range reads.Settings {
			if _, declared := component.Config[setting]; !declared {
				faults = append(faults, fmt.Sprintf("the generator of the component %s reads the setting %s, which its config schema does not declare", name, setting))
			}
		}
		for _, port := range reads.Ports {
			if !ports[port] {
				faults = append(faults, fmt.Sprintf("the generator of the component %s reads the port %s, which the component neither requires nor provides", name, port))
			}
		}
		for _, slot := range reads.Slots {
			if !slots[slot] {
				faults = append(faults, fmt.Sprintf("the generator of the component %s invokes the slot %s, which the component does not offer", name, slot))
			}
		}
		faults = append(faults, deadSlots(component, reads)...)
	} else {
		warnings = append(warnings, fmt.Sprintf("warning: %s: the generator of the component %s does not declare the settings, ports and slots it reads, so this check did not compare its reads with the component's declaration", ReadsNotChecked, name))
	}
	// One output namespace is claimed by one component of the registry, unless two components state each other as
	// alternatives: the load of the checkout refuses any other overlap (checkNamespaceClaims, ST-SUP-UC01-R02).
	if len(faults) > 0 {
		return faults, nil, warnings
	}
	renders, wirings, err := render(reg, component, generator, templates)
	if err != nil {
		return []string{err.Error()}, nil, warnings
	}
	for _, files := range renders {
		if err := WritesOwnNamespace(name, reg.components, slices.Sorted(maps.Keys(files))); err != nil {
			return []string{err.Error()}, nil, warnings
		}
	}
	// A file that is the same for two declarations that differ in everything the component reads is static, and
	// belongs in the runtime library: in the runtime package of the component's provider when it names one
	// (ST-SUP-UC01-R06, ST-SUP-UC11-R02, ST-SUP-SP06).
	for _, file := range slices.Sorted(maps.Keys(renders[0])) {
		second, both := renders[1][file]
		if both && fileIsStatic(renders[0][file], second, contrastModules, contrastServices) {
			if component.RuntimeProvider != "" {
				faults = append(faults, fmt.Sprintf("the component %s emits the static file %s, which is the same for two declarations that differ in everything it reads; code that is the same for every service belongs in the runtime library, in the component's runtime package %s, and the component emits only what varies", name, file, component.RuntimeProvider))
				continue
			}
			faults = append(faults, fmt.Sprintf("the component %s emits the static file %s, which is the same for two declarations that differ in everything it reads; code that is the same for every service belongs in the runtime library (registry/runtime), and the component emits only what varies", name, file))
		}
	}
	// After a static file, a provider at a runtime library version that an archetype does not pin (ST-SUP-UC11-R04,
	// in the order of ST-SUP-UC11).
	faults = append(faults, runtimeVersionFaults(reg, name, renders, wirings)...)
	return faults, emittedDigests(renders), warnings
}

// runtimeVersionFaults enforces ST-SUP-UC11-R04 on the renders of a component: the emitted code imports the runtime
// library only at the version that each archetype of the registry pins. A module requirement of the runtime library
// at another version, or with no archetype that pins one, is refused, naming both versions; so is a requirement of
// another STEGO module, and an emitted Go file that imports the runtime library at another major version. Each fault
// is given once, also when both renders have it.
func runtimeVersionFaults(reg *Registry, name string, renders [2]map[string][]byte, wirings [2]*gen.Wiring) []string {
	archetypes := slices.Sorted(maps.Keys(reg.archetypes))
	seen := map[string]bool{}
	var faults []string
	add := func(fault string) {
		if !seen[fault] {
			seen[fault] = true
			faults = append(faults, fault)
		}
	}
	for _, wiring := range wirings {
		if wiring == nil {
			continue
		}
		for _, required := range slices.Sorted(maps.Keys(wiring.GoModRequires)) {
			version := wiring.GoModRequires[required]
			if !IsStegoModule(required) {
				continue
			}
			if required != RuntimeModule {
				add(fmt.Sprintf("the component %s requires %s %s, a STEGO module that is not the runtime library %s; its emitted code imports only the runtime library, at the version the archetype pins", name, required, version, RuntimeModule))
				continue
			}
			pinned := false
			for _, archetype := range archetypes {
				pin := reg.archetypes[archetype].Runtime
				if pin == nil {
					continue
				}
				pinned = true
				if pin.Module != required || pin.Version != version {
					add(fmt.Sprintf("the component %s imports the runtime library %s at %s, but the archetype %s pins %s %s; the emitted code imports the provider at the version the archetype pins", name, required, version, archetype, pin.Module, pin.Version))
				}
			}
			if !pinned {
				add(fmt.Sprintf("the component %s imports the runtime library %s at %s, but no archetype of the registry pins a version of it; the emitted code imports the provider at the version the archetype pins", name, required, version))
			}
		}
	}
	for _, files := range renders {
		for _, file := range slices.Sorted(maps.Keys(files)) {
			if !strings.HasSuffix(file, ".go") {
				continue
			}
			parsed, err := goparser.ParseFile(token.NewFileSet(), file, files[file], goparser.ImportsOnly)
			if err != nil {
				// A file whose imports do not parse is refused by the compiler at apply; here it imports nothing.
				continue
			}
			for _, spec := range parsed.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil || !InModule(imported, RuntimeModule) || imported == RuntimeModule {
					continue
				}
				first, _, _ := strings.Cut(strings.TrimPrefix(imported, RuntimeModule+"/"), "/")
				if _, major, ok := module.SplitPathVersion(RuntimeModule + "/" + first); !ok || major == "" {
					continue
				}
				pinned := false
				for _, archetype := range archetypes {
					if pin := reg.archetypes[archetype].Runtime; pin != nil {
						pinned = true
						add(fmt.Sprintf("the component %s emits %s, which imports %s, the runtime library at the major version %s, but the archetype %s pins %s %s; the emitted code imports the provider at the version the archetype pins", name, file, imported, first, archetype, pin.Module, pin.Version))
					}
				}
				if !pinned {
					add(fmt.Sprintf("the component %s emits %s, which imports %s, the runtime library at the major version %s, but no archetype of the registry pins a version of it; the emitted code imports the provider at the version the archetype pins", name, file, imported, first))
				}
			}
		}
	}
	return faults
}

// CheckAdd is the check of stego registry add (ST-SUP-CMD01, ST-SUP-UC01): the component of the folder name in the
// loaded registry checkout, which holds no release record yet, passes every check of componentFaults. It gives the
// release record of its first version, which the caller writes, and each warning.
func CheckAdd(reg *Registry, name string, generators map[string]gen.Generator) (*ReleaseRecord, []string, error) {
	component := reg.Component(name)
	if component == nil {
		return nil, nil, fmt.Errorf("the registry checkout holds no component %s", name)
	}
	if !ReleaseVersion(component.Version) {
		return nil, nil, &AuthoringError{Command: "add", Component: name, Version: component.Version, Faults: []string{versionFault}}
	}
	existing, err := reg.ReleaseRecordOf(name)
	if err != nil {
		return nil, nil, err
	}
	if existing != nil {
		return nil, nil, &AuthoringError{Command: "add", Component: name, Version: component.Version, Faults: []string{fmt.Sprintf("the component %s is added already: %s holds the version %s; release a new version with stego registry release", name, path.Join("components", name, ReleaseFile), existing.Releases[len(existing.Releases)-1].Version)}}
	}
	faults, emitted, warnings := componentFaults(reg, component, generators)
	if len(faults) > 0 {
		return nil, warnings, &AuthoringError{Command: "add", Component: name, Version: component.Version, Faults: faults}
	}
	return &ReleaseRecord{Kind: "releases", Component: name, Releases: []Release{{Version: component.Version, Emitted: emitted}}}, warnings, nil
}

// CheckRelease is the check of stego registry release (ST-SUP-CMD02): the component, with its new version, passes
// every check of componentFaults, each slot contract passes Buf's FILE breaking rules against the contract of the
// component's last release (slotContractFaults, ST-SUP-INV14, ST-SUP-UC08-R02), and a change of its emitted code
// comes with a new version, later than each version it was released at (ST-SUP-UC01-R03). It gives the release record with the new release last, whether the version
// was released already with the same emitted code, so that nothing changes, and each warning.
func CheckRelease(reg *Registry, name, version string, generators map[string]gen.Generator) (*ReleaseRecord, bool, []string, error) {
	component := reg.Component(name)
	if component == nil {
		return nil, false, nil, fmt.Errorf("the registry checkout holds no component %s", name)
	}
	refuse := func(faults ...string) error {
		return &AuthoringError{Command: "release", Component: name, Version: version, Faults: faults}
	}
	if !ReleaseVersion(version) {
		return nil, false, nil, refuse(versionFault)
	}
	record, err := reg.ReleaseRecordOf(name)
	if err != nil {
		return nil, false, nil, err
	}
	if record == nil {
		return nil, false, nil, refuse(fmt.Sprintf("the component %s has no release record; add it first with stego registry add", name))
	}
	faults, emitted, warnings := componentFaults(reg, component, generators)
	faults = append(faults, slotContractFaults(reg, name, "")...)
	if len(faults) > 0 {
		return nil, false, warnings, refuse(faults...)
	}
	last := record.Releases[len(record.Releases)-1]
	if version == last.Version {
		if changed := changedFiles(last.Emitted, emitted); len(changed) > 0 {
			return nil, false, warnings, refuse(fmt.Sprintf("the component %s is released at %s with other emitted code: the emitted code of %s changed; release the change at a new version", name, version, strings.Join(changed, ", ")))
		}
		return record, true, warnings, nil
	}
	for _, release := range record.Releases {
		if release.Version == version {
			return nil, false, warnings, refuse(fmt.Sprintf("the component %s was released at %s already, before %s", name, version, last.Version))
		}
	}
	if semver.Compare("v"+version, "v"+last.Version) <= 0 {
		return nil, false, warnings, refuse(fmt.Sprintf("the version %s is not later than %s, the last version the component %s was released at", version, last.Version, name))
	}
	released := &ReleaseRecord{Kind: record.Kind, Component: name, Releases: append(slices.Clone(record.Releases), Release{Version: version, Emitted: emitted})}
	return released, false, warnings, nil
}

// CheckReleases is the check of stego registry compose and stego plan (ST-SUP-UC01-R03): each component of the
// loaded registry with a generator in this binary keeps every release that an earlier commit of its pinned source
// recorded, with the same digests (the record is append-only, sec-78 F1), and, when it has a release record, still
// emits for both contrast declarations the code its record holds for its version. It refuses a component whose
// record lost or rewrote an earlier release, whose emitted code moved under its version, or whose version its record
// does not hold, naming the component, the version and each file.
func CheckReleases(reg *Registry, generators map[string]gen.Generator) error {
	histories := map[int]map[string][]recordedRelease{}
	for _, name := range slices.Sorted(maps.Keys(reg.components)) {
		component := reg.components[name]
		generator := generators[name]
		if generator == nil {
			continue
		}
		record, err := reg.ReleaseRecordOf(name)
		if err != nil {
			return err
		}
		if index, pinned := reg.componentSource[name]; pinned && index < len(reg.loaded) && reg.loaded[index].Commit != "" {
			if histories[index] == nil {
				if histories[index], err = recordHistory(reg.loaded[index]); err != nil {
					return err
				}
			}
			if err := keepsHistory(name, record, histories[index][name]); err != nil {
				return err
			}
		}
		if record == nil {
			continue
		}
		index := slices.IndexFunc(record.Releases, func(release Release) bool { return release.Version == component.Version })
		if index < 0 {
			return fmt.Errorf("the component %s is at version %s, which its release record does not hold; release it with stego registry release %s --version %s", name, component.Version, name, component.Version)
		}
		renders, _, err := render(reg, component, generator, reg.ComponentTemplates(name))
		if err != nil {
			return fmt.Errorf("the component %s %s: %w", name, component.Version, err)
		}
		if changed := changedFiles(record.Releases[index].Emitted, emittedDigests(renders)); len(changed) > 0 {
			return fmt.Errorf("the component %s %s is released with other emitted code: the emitted code of %s changed under the version %s; release the change at a new version with stego registry release", name, component.Version, strings.Join(changed, ", "), component.Version)
		}
	}
	return nil
}

// recordedRelease is a release that the release record of a component held at an earlier commit of its source.
type recordedRelease struct {
	commit  string
	release Release
}

// recordHistory reads, from the history of the commit a source is pinned at, each release of each component's
// release record at each commit that added or changed it, by the component's name. Every parent of a merge is
// followed and a merge is compared with each parent (--full-history -m), so a merge that keeps one side (git merge -s
// ours) does not hide a release an earlier commit recorded (sec-80c C2). The log is read with -z, so the folder of a
// component whose name git would quote is read as it is (sec-80e E3). It reads through historyGit, so replace refs
// and grafts are ignored and a shallow repository is refused (sec-80f G1). A record that does not parse at
// an earlier commit is passed over: it was never a record that compose took. The read turns rename detection off, so a
// record that arrived by git mv counts as added at that commit and is compared too.
func recordHistory(source Source) (map[string][]recordedRelease, error) {
	gitCommand, err := historyGit(source, "release records")
	if err != nil {
		return nil, err
	}
	log, err := gitCommand("log", "-z", "--relative", "--format=commit %H", "--name-only", "--no-renames", "--full-history", "-m", "--diff-filter=AM", source.Commit, "--", "components")
	if err != nil {
		return nil, err
	}
	history := map[string][]recordedRelease{}
	for _, entry := range parseHistoryLog(log, false) {
		commit, line := entry.commit, entry.file
		parts := strings.Split(line, "/")
		if len(parts) != 3 || parts[0] != "components" || parts[2] != ReleaseFile {
			continue
		}
		data, err := gitCommand("show", commit+":./"+line)
		if err != nil {
			return nil, err
		}
		earlier, err := parseReleaseRecord(data, line, parts[1])
		if err != nil {
			continue
		}
		for _, release := range earlier.Releases {
			history[parts[1]] = append(history[parts[1]], recordedRelease{commit: commit, release: release})
		}
	}
	return history, nil
}

// keepsHistory refuses a release record that no longer holds a release that an earlier commit recorded, or that
// holds it with other digests (sec-78 F1).
func keepsHistory(name string, record *ReleaseRecord, history []recordedRelease) error {
	for _, earlier := range history {
		if record == nil {
			return fmt.Errorf("the release record of the component %s was removed: the commit %s recorded its version %s; a release record keeps every release", name, earlier.commit, earlier.release.Version)
		}
		index := slices.IndexFunc(record.Releases, func(release Release) bool { return release.Version == earlier.release.Version })
		if index < 0 {
			return fmt.Errorf("the release record of the component %s no longer holds the version %s, which the commit %s recorded; a release record keeps every release", name, earlier.release.Version, earlier.commit)
		}
		if changed := changedFiles(earlier.release.Emitted, record.Releases[index].Emitted); len(changed) > 0 {
			return fmt.Errorf("the release record of the component %s rewrote the digests of the version %s, which the commit %s recorded, for %s; a released version keeps its digests, so release the change at a new version", name, earlier.release.Version, earlier.commit, strings.Join(changed, ", "))
		}
	}
	return nil
}

// componentVersionLine is the line of component.yaml that states the component's version.
var componentVersionLine = regexp.MustCompile(`(?m)^version:[ \t]*\S+[ \t]*$`)

// WriteRelease writes the release record of a component into its folder in the registry checkout root and sets the
// version of its component.yaml to the last release, each file through a new file that replaces it. It writes
// through os.Root, inside the component's folder, refuses a symbolic link on the way to it, refuses a component.yaml
// whose bytes are not those of reg, the checked snapshot, and keeps the mode of each file it replaces (sec-78 F6).
func WriteRelease(reg *Registry, root string, record *ReleaseRecord) error {
	data, err := yaml.Marshal(record)
	if err != nil {
		return err
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer tree.Close()
	folder := path.Join("components", record.Component)
	var visited fs.FileInfo
	for _, part := range []string{"components", folder} {
		info, err := tree.Lstat(part)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%s is not a folder (a symbolic link is refused); the release record is not written", part)
		}
		visited = info
	}
	component, err := tree.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer component.Close()
	if opened, err := component.Stat("."); err != nil || !os.SameFile(opened, visited) {
		return fmt.Errorf("%s changed while the release record was written; the release record is not written", folder)
	}
	checked, err := reg.ReadFile(path.Join(folder, "component.yaml"))
	if err != nil {
		return err
	}
	text, err := component.ReadFile("component.yaml")
	if err != nil {
		return err
	}
	if !bytes.Equal(text, checked) {
		return fmt.Errorf("%s changed after it was checked; the release record is not written", path.Join(folder, "component.yaml"))
	}
	if lines := componentVersionLine.FindAllIndex(text, -1); len(lines) != 1 {
		return fmt.Errorf("%s holds %d version lines at the top level, want 1", path.Join(folder, "component.yaml"), len(lines))
	}
	version := record.Releases[len(record.Releases)-1].Version
	text = componentVersionLine.ReplaceAll(text, []byte("version: "+version))
	header := []byte("# The release record of the component " + record.Component + ", which stego registry add and stego registry\n# release write: for each version, the digest of each file it emits for the two contrast declarations.\n")
	if err := replaceFile(component, ReleaseFile, append(header, data...)); err != nil {
		return err
	}
	return replaceFile(component, "component.yaml", text)
}

// replaceFile writes data to a new file beside name in the folder, with the mode of the file it replaces (0644 for a
// new file), and renames it over name. A symbolic link at name is refused.
func replaceFile(folder *os.Root, name string, data []byte) error {
	mode := fs.FileMode(0o644)
	if info, err := folder.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file (a symbolic link is refused)", name)
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	temporary := "." + name + "." + hex.EncodeToString(suffix)
	file, err := folder.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = folder.Chmod(temporary, mode)
	}
	if err == nil {
		err = folder.Rename(temporary, name)
	}
	if err != nil {
		_ = folder.Remove(temporary)
	}
	return err
}

// BypassMark is the comment that marks a slot input as a bypass: a comment on a field of a message of the slot's
// contract, before it, on its line or inside it, holds this word (ST-SUP-UC01-R07).
const BypassMark = "stego:bypass"

// BypassMarks gives each setting of the component's config schema that is marked as a bypass, at any depth of
// lists, as the setting <path>, and each slot input marked as a bypass, as the input <field> of the slot <slot>, in
// that order (ST-SUP-UC01-R07). contracts holds the contract of each slot by its name. It also gives a fault for each
// slot whose contract is missing or does not parse, since its marks cannot be read. stego registry add and release
// refuse a component with any.
func BypassMarks(component *Component, contracts map[string][]byte) ([]string, []string) {
	var marks, unread []string
	marks = append(marks, settingBypassMarks(component.Config, "")...)
	for _, slot := range component.Slots {
		contract, present := contracts[slot.Name]
		if !present {
			unread = append(unread, fmt.Sprintf("the slot %s has no contract", slot.Name))
			continue
		}
		fields, err := contractBypassFields(slot.Name+".proto", contract)
		if err != nil {
			unread = append(unread, fmt.Sprintf("the contract of the slot %s does not parse: %v", slot.Name, err))
			continue
		}
		for _, field := range fields {
			marks = append(marks, fmt.Sprintf("the input %s of the slot %s", field, slot.Name))
		}
	}
	return marks, unread
}

// settingBypassMarks gives the settings of one schema that are marked as a bypass, with those of list items.
func settingBypassMarks(config map[string]types.ConfigField, prefix string) []string {
	var marks []string
	for _, key := range slices.Sorted(maps.Keys(config)) {
		field := config[key]
		if field.Bypass {
			marks = append(marks, "the setting "+prefix+key)
		}
		if field.Items != nil {
			if field.Items.Fields != nil {
				marks = append(marks, settingBypassMarks(field.Items.Fields, prefix+key+"[].")...)
			}
			if field.Items.Inline != nil && field.Items.Inline.Bypass {
				marks = append(marks, "the setting "+prefix+key+"[]")
			}
		}
	}
	return marks
}

// contractBypassFields parses a contract with the protobuf parser and gives the name of each field of a message, at
// any depth, including map fields and groups, in the order of the contract, that a comment of any form (line or
// block) holding BypassMark marks: a comment just before the field, inside it, or after it on the line where it ends
// (sec-78 F4).
func contractBypassFields(name string, contract []byte) ([]string, error) {
	file, err := protoparser.Parse(name, bytes.NewReader(contract), reporter.NewHandler(nil))
	if err != nil {
		return nil, err
	}
	var marks []ast.Comment
	items := file.Items()
	for item, more := items.First(); more; item, more = items.Next(item) {
		if _, comment := file.GetItem(item); comment.IsValid() && strings.Contains(comment.RawText(), BypassMark) {
			marks = append(marks, comment)
		}
	}
	var fields []string
	visit := func(node ast.Node, field string) {
		info := file.NodeInfo(node)
		start, end := info.Start(), info.End()
		leading := info.LeadingComments()
		for i := range leading.Len() {
			if strings.Contains(leading.Index(i).RawText(), BypassMark) {
				fields = append(fields, field)
				return
			}
		}
		for _, mark := range marks {
			if at := mark.Start(); at.Offset >= start.Offset && (at.Offset <= end.Offset || at.Line == end.Line) {
				fields = append(fields, field)
				return
			}
		}
	}
	err = ast.Walk(file, &ast.SimpleVisitor{
		DoVisitFieldNode:    func(field *ast.FieldNode) error { visit(field, field.Name.Val); return nil },
		DoVisitMapFieldNode: func(field *ast.MapFieldNode) error { visit(field, field.Name.Val); return nil },
		DoVisitGroupNode:    func(field *ast.GroupNode) error { visit(field, field.Name.Val); return nil },
	})
	return fields, err
}

// deadSlots gives a fault for each slot that the component declares and that its own generator never invokes, so
// that a declared extension point cannot be dead (ST-SUP-INV06, ST-SUP-UC08-R03). The reads come from the parse of
// the generator's template data: a slot named only in a comment or a string is not a call, and a call by the
// generator of another component does not count.
func deadSlots(component *Component, reads gen.Reads) []string {
	invoked := map[string]bool{}
	for _, slot := range reads.Slots {
		invoked[slot] = true
	}
	var faults []string
	for _, slot := range component.Slots {
		if !invoked[slot.Name] {
			faults = append(faults, fmt.Sprintf("the component %s declares the slot %s, which its generator never invokes; a declared slot must be invoked", component.Name, slot.Name))
		}
	}
	return faults
}

// contrastDeclaration is what the two contrast declarations of a shipped component hold beyond what ContrastContexts
// derives from its config schema, so that its generator accepts both and renders what it emits for a service: two
// values of a setting whose generator takes only some values of its type (nil leaves the setting out), the companion
// components that the service holds with it, and the parts of the declaration that it reads. Each part has a
// different value in the two declarations, so that a file that is the same in both is still static (ST-SUP-TD04).
// Limit: a setting with nil in both declarations is left out of both, so a file that varies only with it is not seen
// to vary; such a setting is optional, and its generator takes the declaration without it.
type contrastDeclaration struct {
	settings map[string][2]any
	peers    []string
	inputs   [2]map[string]string
	declare  func(i int, ctx *gen.Context)
}

// contrastDeclarations holds the contrast declaration of each shipped component that needs more than its schema.
var contrastDeclarations = map[string]contrastDeclaration{
	"audit-log": {settings: map[string][2]any{"anchor_period": {"1h", "15m"}}},
	"jwt-auth": {settings: map[string][2]any{
		"issuer":          {"https://alpha.example.com/", "https://beta.example.org/realms/tickets"},
		"header":          {"Authorization", "X-Ticket-Token"},
		"roles_claim":     {"roles", "realm_access.roles"},
		"key_id":          {"alpha-key", "beta-key"},
		"algorithms":      {[]any{"RS256"}, nil},
		"public_key_file": {"/etc/alpha/key.pem", "/var/run/beta/key.pem"},
	}},
	"oidc-auth": {settings: map[string][2]any{
		"issuer":        {"https://alpha.example.com/", "https://beta.example.org/realms/tickets"},
		"header":        {"Authorization", "X-Ticket-Token"},
		"roles_claim":   {"roles", "realm_access.roles"},
		"subject_claim": {"sub", "oid"},
		"algorithms":    {[]any{"RS256"}, []any{"ES256", "RS256"}},
		"ca_file":       {nil, "/etc/beta/ca.pem"},
		// A list of providers states no setting of one provider, so true cannot stand beside the others. The first
		// declaration states no value, and the second states the default.
		"provider_list": {nil, false},
	}},
	"rh-sso-auth": {settings: map[string][2]any{
		"issuer":        {"https://alpha.example.com/auth/realms/orders", "https://beta.example.org/auth/realms/tickets"},
		"jwk_cert_url":  {"https://alpha.example.com/certs", "https://beta.example.org/certs"},
		"jwk_ca_file":   {nil, "/etc/beta/ca.pem"},
		"jwk_cert_file": {nil, "/etc/beta/certs.json"},
		"public_paths":  {[]any{"/healthcheck"}, []any{"/healthz", "/metrics"}},
	}},
	"command": {
		settings: map[string][2]any{"proto_files": {
			[]any{map[string]any{"path": "proto/orders.proto", "import_path": "orders/v1/orders.proto"}},
			[]any{map[string]any{"path": "api/tickets.proto", "import_path": "tickets/v2/tickets.proto"}},
		}},
		peers:   contrastDataPath,
		declare: contrastService,
	},
	"query":       {peers: contrastDataPath, declare: contrastService},
	"idempotency": {peers: contrastDataPath, declare: contrastService},
	"postgres-adapter": {
		settings: map[string][2]any{"schema_generation": {"alpha", "beta"}, "writer_lease": {nil, "off"}},
		peers:    contrastDataPath,
		declare:  contrastService,
	},
	"spicedb-authz": {
		settings: map[string][2]any{"alert_bound": {"5s", "7s"}, "watch_interval": {"1s", "2s"}, "wait_cap": {"10s", "20s"}},
		peers:    contrastDataPath,
		declare:  contrastService,
	},
	"tenancy": {
		settings: map[string][2]any{"runtime_role": {"orders_runtime", "tickets_runtime"}, "owner_role": {"orders_owner", "tickets_owner"}},
		peers:    contrastDataPath,
		declare:  contrastService,
	},
	"http-application": {
		settings: map[string][2]any{"factory_package": {"app", "cmd/tickets/factory"}, "document": {nil, nil}, "references": {nil, nil}, "response_mappings": {nil, nil}},
		peers:    append([]string{"jwt-auth", "otel-tracing", "health-check"}, contrastDataPath...),
		declare:  contrastService,
	},
	"browser-backend": {
		settings: map[string][2]any{"logout_scope": {"console", "identity_provider"}, "sessions_per_person": {nil, 5}, "api_prefix": {"/api", "/backend/v2"}, "routes": {[]any{"/"}, []any{"/", "/tickets", "/tickets/settings"}}, "apis": {nil, nil}, "accounts_api": {nil, nil}, "file_documents": {nil, []any{"api/tickets.json"}}, "asset_bundle": {nil, nil}, "assets": {[]any{map[string]any{"source": "web/index.html", "path": "/index.html"}}, []any{map[string]any{"source": "dist/index.html", "path": "/index.html"}, map[string]any{"source": "dist/app.js", "path": "/assets/app.js"}}}, "roles_claim": {"roles", "realm_access.roles"}, "telemetry_service_name": {"orders-web", "tickets-web"}, "additional_scopes": {nil, []any{"profile"}}},
		peers:    append([]string{"otel-tracing", "health-check"}, contrastDataPath...),
		inputs: [2]map[string]string{
			{"web/index.html": "<!doctype html><html><head><title>Orders</title></head><body></body></html>"},
			{"dist/index.html": "<!doctype html><html><head><title>Tickets</title><script src=\"/assets/app.js\"></script></head><body></body></html>", "dist/app.js": "console.log(\"tickets\")",
				"api/tickets.json": `{"openapi": "3.0.3", "info": {"title": "tickets", "version": "1"}, "paths": {"/backend/v2/tickets/{id}/photo": {"put": {"operationId": "uploadTicketsPhoto", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}], "requestBody": {"required": true, "content": {"image/png": {"schema": {"type": "string", "format": "binary", "maxLength": 1048576}}}}, "responses": {"201": {"description": "stored"}}}}}}`},
		},
		declare: contrastService,
	},
	"grpc-application": {
		settings: map[string][2]any{"proto_files": {
			[]any{map[string]any{"path": "proto/orders.proto", "import_path": "orders/v1/orders.proto"}, map[string]any{"path": "proto/orders_service.proto", "import_path": "orders/v1/orders_service.proto"}},
			[]any{map[string]any{"path": "api/tickets.proto", "import_path": "tickets/v2/tickets.proto"}, map[string]any{"path": "api/desk.proto", "import_path": "tickets/v2/desk.proto"}},
		}},
		peers: append([]string{"jwt-auth", "otel-tracing", "health-check"}, contrastDataPath...),
		inputs: [2]map[string]string{{"proto/orders_service.proto": `syntax = "proto3";

package orders.v1;

import "orders/v1/orders.proto";

service Orders {
  rpc PlaceOrder(PlaceOrderRequest) returns (PlaceOrderResponse);
  rpc GetOrder(GetOrderRequest) returns (OrderView);
}

message GetOrderRequest {
  string order_id = 1;
}

message OrderView {
  string id = 1;
  int64 total = 2;
}
`}, {"api/desk.proto": `syntax = "proto3";

package tickets.v2;

import "tickets/v2/tickets.proto";

service Desk {
  rpc CloseTicket(CloseTicketRequest) returns (CloseTicketResponse);
  rpc ReadTicket(ReadTicketRequest) returns (TicketView);
}

message ReadTicketRequest {
  string ticket_id = 1;
  bool with_history = 2;
}

message TicketView {
  string id = 1;
  string subject = 2;
  string status = 3;
}
`}},
		declare: contrastService,
	},
	"go-sdk": {
		settings: map[string][2]any{"document": {"api/openapi.yaml", "spec/tickets.yaml"}, "references": {nil, nil}},
		inputs:   contrastDocuments,
	},
	"typescript-sdk": {
		settings: map[string][2]any{"document": {"api/openapi.yaml", "spec/tickets.yaml"}, "references": {nil, nil}, "error_codes": {[]any{"order.unknown"}, []any{"ticket.closed", "ticket.locked"}}},
		inputs:   contrastDocuments,
	},
	"runtime-configuration": {settings: map[string][2]any{"groups": {
		contrastJSON(`[{"name":"Orders","fields":[{"name":"Address","env":"ORDERS_ADDRESS","type":"string","min_length":1,"max_length":256,"required":true,"description":"The address of the order store."}]}]`),
		contrastJSON(`[{"name":"Desk","fields":[{"name":"Resync","env":"DESK_RESYNC","type":"duration","min":"1ms","max":"1h","default":"30s","required":false,"description":"The time between two reads."},{"name":"Enabled","env":"DESK_ENABLED","type":"boolean","default":"false","required":false,"description":"Turns the desk on."}]}]`),
	}}},
	"keycloak-provider": {
		settings: map[string][2]any{"managed_clients": {
			[]any{map[string]any{"kind": "gateway", "client_id": "orders-gateway-{gateway}", "ids": []any{"gateway"}, "attributes": []any{map[string]any{"key": "orders.gateway", "value": "{gateway}"}}}},
			[]any{map[string]any{"kind": "service-account", "client_id": "desk-sa-{desk}-{account}", "ids": []any{"desk", "account"}, "attributes": []any{map[string]any{"key": "tickets.account", "value": "{account}"}, map[string]any{"key": "tickets.desk", "value": "{desk}"}}, "legacy": true, "legacy_client_id": true}},
		}},
		peers: []string{"http-application", "jwt-auth"},
	},
	"kubernetes-client": {peers: []string{"http-application", "jwt-auth"}},
	"ledger":            {declare: contrastLedger},
	"kubernetes-service": {
		settings: map[string][2]any{
			"source_directories": {[]any{"internal"}, []any{"cmd", "pkg"}},
			"network_peers": {
				[]any{map[string]any{"direction": "ingress", "namespace": "self", "pod_label": "app.kubernetes.io/name", "pod_value": "client", "port": 8443, "protocol": "TCP"}},
				[]any{map[string]any{"direction": "egress", "namespace": "self", "pod_label": "app.kubernetes.io/component", "pod_value": "store", "port": 5432, "protocol": "TCP"}},
			},
			"local_applications": {nil, nil}, "kubernetes_api": {nil, nil}, "kubernetes_permissions": {nil, nil}, "env_secret": {nil, nil},
			"files_secret": {nil, nil}, "dns_namespace": {nil, nil}, "dns_port": {nil, nil}, "external_endpoints": {nil, nil},
			"optional_external_endpoints": {nil, nil}, "rpc_processes": {nil, nil},
			// The renderer that the component emits names the declared workloads (ST-SUP-RP24): one worker each.
			"workers": {
				[]any{map[string]any{"name": "sync", "package": "internal/task", "function": "Run"}},
				[]any{map[string]any{"name": "tenants", "package": "cmd/tenants", "function": "Allocate"}},
			},
		},
		peers: []string{"rest-api", "health-check", "controller"},
		inputs: [2]map[string]string{
			{"internal/task/worker.go": "package task\nimport(\"context\"; engine \"github.com/910-software-solutions/stego/registry/runtime/controller\")\nfunc Run(ctx context.Context, metrics *engine.Metrics) error { return nil }\n"},
			{"cmd/tenants/worker.go": "package tenants\nimport(\"context\"; engine \"github.com/910-software-solutions/stego/registry/runtime/controller\")\nfunc Allocate(ctx context.Context, metrics *engine.Metrics) error { return nil }\n"},
		},
	},
	"grpc-processes": {
		settings: map[string][2]any{
			"proto_files": {
				[]any{map[string]any{"path": "api/records.proto", "import_path": "records/v1/records.proto"}},
				[]any{map[string]any{"path": "rpc/desk.proto", "import_path": "desk/v3/desk.proto"}},
			},
			"processes":         {[]any{map[string]any{"name": "records", "factory_package": "factory"}}, []any{map[string]any{"name": "desk", "factory_package": "cmd/desk/open"}}},
			"response_mappings": {nil, nil},
		},
		peers: []string{"jwt-auth", "otel-tracing"},
		inputs: [2]map[string]string{{
			"api/records.proto": `syntax = "proto3";
package records.v1;
message EchoRequest { string text = 1; }
message EchoResponse { string text = 1; }
service Records { rpc Echo(EchoRequest) returns (EchoResponse); }
`,
			"factory/rpc.go": `package factory

import (
	"context"

	process "example.com/alpha/orders/out/grpcapi/process"
)

func Open(ctx context.Context) (process.Application, error) { return nil, nil }
`,
		}, {
			"rpc/desk.proto": `syntax = "proto3";
package desk.v3;
message Lookup { string ticket_id = 1; bool full = 2; }
message Entry { string id = 1; repeated string notes = 2; }
service Desk {
  rpc Find(Lookup) returns (Entry);
  rpc Follow(Lookup) returns (stream Entry);
}
`,
			"cmd/desk/open/rpc.go": `package open

import (
	"context"

	rpcprocess "example.org/beta/tickets/gen/grpcapi/process"
)

// Open opens the desk process.
func Open(ctx context.Context) (rpcprocess.Application, error) { return nil, nil }
`,
		}},
	},
	"namespace-allocation": {
		settings: map[string][2]any{
			"allocator": {"allocator", "tenants"},
			"allocation_roles": {
				[]any{map[string]any{"name": "data", "scope": "namespace", "rules": []any{map[string]any{"api_group": "", "resources": []any{"secrets"}, "verbs": []any{"get"}}}}},
				[]any{
					map[string]any{"name": "reader", "scope": "namespace", "rules": []any{map[string]any{"api_group": "", "resources": []any{"configmaps"}, "verbs": []any{"get", "list"}}}},
					map[string]any{"name": "review", "scope": "cluster", "rules": []any{map[string]any{"api_group": "authentication.k8s.io", "resources": []any{"tokenreviews"}, "verbs": []any{"create"}}}},
				},
			},
			"allocation_profiles": {
				[]any{map[string]any{"name": "tenant", "namespace_prefix": "tenant-", "suffix_length": 8, "owner_label": "example.com/owner", "manager": "orders",
					"quota":    contrastQuota(0),
					"bindings": []any{map[string]any{"role": "data", "service_account": "orders-data", "namespace": "control"}}}},
				[]any{map[string]any{"name": "desk", "namespace_prefix": "desk-", "suffix_length": 12, "owner_label": "example.org/team", "manager": "tickets",
					"quota":    contrastQuota(1),
					"bindings": []any{map[string]any{"role": "reader", "service_account": "tickets-reader", "namespace": "control"}, map[string]any{"role": "review", "service_account": "gateway", "namespace": "allocated"}}}},
			},
		},
		peers: []string{"kubernetes-service", "controller", "kubernetes-client", "http-application", "health-check"},
		inputs: [2]map[string]string{
			{"internal/task/worker.go": "package task\nimport(\"context\"; engine \"github.com/910-software-solutions/stego/registry/runtime/controller\")\nfunc Run(ctx context.Context, metrics *engine.Metrics) error { return nil }\n"},
			{"cmd/tenants/run.go": "package tenants\nimport(\"context\"; engine \"github.com/910-software-solutions/stego/registry/runtime/controller\")\nfunc Allocate(ctx context.Context, metrics *engine.Metrics) error { return nil }\n"},
		},
		declare: contrastAllocator,
	},
	"rest-api":       {peers: append([]string{"jwt-auth", "otel-tracing", "health-check"}, contrastDataPath...), declare: contrastCollections},
	"worker":         {peers: append([]string{"outbox"}, contrastDataPath...), declare: contrastService},
	"kafka-consumer": {peers: append([]string{"outbox", "worker"}, contrastDataPath...), declare: contrastService},
	"kafka-producer": {peers: append([]string{"outbox"}, contrastDataPath...), declare: contrastService},
	"https-destination": {
		settings: map[string][2]any{"destinations": {
			[]any{map[string]any{"name": "billing", "origin": "https://billing.example.com", "path": "/charges", "must_land": true, "idempotent": false, "credential": "billing-token"}},
			[]any{map[string]any{"name": "crm", "origin": "https://crm.example.org", "path": "/v2/events", "method": "PUT", "must_land": false, "idempotent": true, "accepts_idempotency_key": true, "timeout": "10s", "credential": "crm-key"}},
		}},
		peers:   append([]string{"outbox"}, contrastDataPath...),
		declare: contrastService,
	},
}

// contrastDocuments are the OpenAPI documents that the SDK components of the two contrast declarations name.
var contrastDocuments = [2]map[string]string{{"api/openapi.yaml": `openapi: 3.0.3
info: {title: Orders, version: '1'}
paths:
  /orders/{id}:
    get:
      operationId: getOrder
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses:
        '200':
          description: Order
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Order'}
components:
  schemas:
    Order:
      type: object
      required: [id]
      properties:
        id: {type: string}
        total: {type: integer, format: int64}
`}, {"spec/tickets.yaml": `openapi: 3.0.3
info: {title: Tickets, version: '2'}
paths:
  /tickets:
    post:
      operationId: openTicket
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Ticket'}
      responses:
        '201':
          description: Ticket
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Ticket'}
        '409': {description: Conflict}
components:
  schemas:
    Ticket:
      type: object
      required: [subject]
      properties:
        id: {type: string}
        subject: {type: string}
        open: {type: boolean}
`}}

// contrastJSON gives the value of a JSON text, as a declaration read from YAML holds it: numbers are float64.
func contrastJSON(text string) any {
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		panic(fmt.Sprintf("a contrast setting does not parse: %v", err))
	}
	return value
}

// contrastLedgers are the ledger entities of the two contrast declarations of the ledger component.
var contrastLedgers = [2]string{`- name: Wallet
  kind: ledger
  ledger:
    currency: EUR
    transfer_codes: [topup, purchase]
    two_phase: true
    pending_timeout: 15m
    snapshot_every: 3
    accounts:
      - {name: customer_wallet, normal: credit}
      - {name: settlement, normal: debit, hot: true}
`, `- name: Points
  kind: ledger
  ledger:
    currency: USD
    transfer_codes: [earn]
    pending_timeout: 1h
    accounts:
      - {name: points, normal: credit}
      - {name: issued, normal: debit, hot: true}
      - {name: fees, normal: credit}
`}

// contrastLedger adds the ledger entity of the contrast declaration i to its entities.
func contrastLedger(i int, ctx *gen.Context) {
	var entities []types.Entity
	if err := yaml.Unmarshal([]byte(contrastLedgers[i]), &entities); err != nil {
		panic(fmt.Sprintf("the contrast ledger %d does not parse: %v", i, err))
	}
	ctx.Entities = append(slices.Clone(ctx.Entities), entities...)
}

// contrastAllocators are the allocator workers of kubernetes-service in the two contrast declarations of
// namespace-allocation, which the setting allocator names.
var contrastAllocators = [2]map[string]any{
	{"name": "allocator", "package": "internal/task", "function": "Run", "kubernetes_api": true, "external_endpoints": []any{"kubernetes"}},
	{"name": "tenants", "package": "cmd/tenants", "function": "Allocate", "kubernetes_api": true, "external_endpoints": []any{"kubernetes"}},
}

// contrastAllocator gives kubernetes-service, in the contrast declaration i of namespace-allocation, the allocator
// worker that the setting allocator names.
func contrastAllocator(i int, ctx *gen.Context) {
	service := maps.Clone(ctx.PeerConfigs["kubernetes-service"])
	service["workers"] = []any{contrastAllocators[i]}
	ctx.PeerConfigs["kubernetes-service"] = service
}

// contrastQuota gives the five resource bounds of an allocated namespace in the contrast declaration i.
func contrastQuota(i int) []any {
	values := [2][5]string{{"1", "1", "256Mi", "128Mi", "1Gi"}, {"4", "2", "1Gi", "512Mi", "8Gi"}}[i]
	var quota []any
	for n, resource := range []string{"pods", "limits.cpu", "limits.memory", "limits.ephemeral-storage", "requests.storage"} {
		quota = append(quota, map[string]any{"resource": resource, "value": values[n]})
	}
	return quota
}

// contrastCollections gives the contrast service i with one collection over its entity.
func contrastCollections(i int, ctx *gen.Context) {
	contrastService(i, ctx)
	ctx.Collections = [2][]types.Collection{
		{{Name: "orders", Entity: "Order", Operations: []types.Operation{types.OpRead, types.OpList}}},
		{{Name: "open-tickets", Entity: "Ticket", Operations: []types.Operation{types.OpRead}}},
	}[i]
}

// contrastYes is the true of a declared delivery property.
var contrastYes = true

// contrastDataPath holds the components of a service on the runtime data path, which the contrast declaration of a
// component that serves or stores its data holds with it.
var contrastDataPath = []string{"command", "query", "postgres-adapter", "tenancy", "spicedb-authz", "domain-probe"}

// contrastServiceYAML holds the two contrast declarations of a service on the runtime data path: pooled tenancy,
// authorization by SpiceDB, an entity with a resource type, one command, one query, one worker with the subscription
// that it consumes and the idempotency of creates, with the proto file of the command messages and the authorization
// schema that the compiler captures for them. They differ in every name, field, route, permission and message.
var contrastServiceYAML = [2]string{`name: orders
base_path: /api/orders/v1
error_type_base: https://errors.example.com/orders/
tenancy: {kind: pooled}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
entities:
  - name: Order
    resource_type: order
    permissions: {read: view, list: view}
    fields:
      - {name: total, type: int64}
commands:
  - name: place-order
    writes: [Order]
    resource_type: order
    permission: place
    resource_member: orderId
    route: POST /orders/{orderId}/placements
    method: orders.v1.Orders/PlaceOrder
    fill: place-order
queries:
  - name: get-order
    reads: [Order]
    resource_type: order
    permission: view
    resource_member: orderId
    route: GET /orders/{orderId}
    method: orders.v1.Orders/GetOrder
    fill: get-order
workers:
  - name: settle-orders
    trigger: consumes order-payments
    writes: [Order]
    resource_type: order
    permission: settle
    fill: settle-orders
subscriptions:
  - name: order-payments
    source: payments
    events: [payments.payment.created]
idempotency:
  required_on: [create]
  retention: 24h
`, `name: tickets
base_path: /tickets
error_type_base: https://example.org/problems/
tenancy: {kind: pooled}
authorization: {provider: spicedb, schema_path: policy/tickets.zed, subject_from_identity: member}
entities:
  - name: Ticket
    resource_type: ticket
    permissions: {read: read, list: read}
    fields:
      - {name: subject, type: string}
      - {name: status, type: string}
commands:
  - name: close-ticket
    writes: [Ticket]
    resource_type: ticket
    permission: close
    resource_member: ticketId
    route: POST /tickets/{ticketId}/closures
    method: tickets.v2.Desk/CloseTicket
    fill: close-ticket
queries:
  - name: read-ticket
    reads: [Ticket]
    resource_type: ticket
    permission: read
    resource_member: ticketId
    route: GET /tickets/{ticketId}
    method: tickets.v2.Desk/ReadTicket
    fill: read-ticket
workers:
  - name: escalate-tickets
    trigger: consumes ticket-escalations
    writes: [Ticket]
    resource_type: ticket
    permission: escalate
    fill: escalate-tickets
subscriptions:
  - name: ticket-escalations
    source: support
    events: [support.case.updated, support.case.closed]
idempotency:
  required_on: [create]
  retention: 72h
`}

// contrastProtos and contrastSchemas are the captured proto file of the command messages and the authorization
// schema of each contrast service.
var (
	contrastProtos = [2][2]string{{"proto/orders.proto", `syntax = "proto3";

package orders.v1;

message PlaceOrderRequest {
  string order_id = 1;
  int64 total = 2;
}

message PlaceOrderResponse {
  string placement_id = 1;
}
`}, {"api/tickets.proto", `syntax = "proto3";

package tickets.v2;

message CloseTicketRequest {
  string ticket_id = 1;
  string reason = 2;
  bool notify = 3;
}

message CloseTicketResponse {
  bool closed = 1;
}
`}}
	contrastSchemas = [2][2]string{{"authz/schema.zed", `definition user {}

definition service_account {}

definition tenant {
	relation worker_settle_orders: service_account
	permission settle = worker_settle_orders
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}

definition order {
	relation owner: user
	permission place = owner
	permission view = owner
}
`}, {"policy/tickets.zed", `definition member {}

definition service_account {}

definition tenant {
	relation worker_escalate_tickets: service_account
	permission escalate = worker_escalate_tickets
}

definition outbox_destination {
	relation operator: member
	permission resolve = operator
}

definition ticket {
	relation assignee: member
	relation reader: member
	permission close = assignee
	permission read = assignee + reader
}
`}}
)

// contrastService gives the contrast service i on the runtime data path to the context: its entities, tenancy,
// authorization and commands, and the captured files they name.
func contrastService(i int, ctx *gen.Context) {
	var service types.ServiceDeclaration
	if err := yaml.Unmarshal([]byte(contrastServiceYAML[i]), &service); err != nil {
		panic(fmt.Sprintf("the contrast service %d does not parse: %v", i, err))
	}
	ctx.ServiceName, ctx.BasePath, ctx.ErrorTypeBase = service.Name, service.BasePath, service.ErrorTypeBase
	ctx.Entities, ctx.Authorization = service.Entities, service.Authorization
	key := "tenant_id"
	if service.Tenancy != nil && service.Tenancy.Key != "" {
		key = service.Tenancy.Key
	}
	ctx.Tenancy = &gen.Tenancy{Key: key}
	ctx.Queries, ctx.Subscriptions, ctx.Idempotency = service.Queries, service.Subscriptions, service.Idempotency
	ctx.Commands, ctx.Workers, ctx.Emitters, ctx.Destinations = nil, nil, nil, nil
	ctx.FillSlots = map[string]string{}
	for _, command := range service.Commands {
		ctx.Commands = append(ctx.Commands, gen.Command{Command: command, FillSlot: "command.command"})
		ctx.FillSlots[command.Fill[0]] = "command.command"
		ctx.Emitters = append(ctx.Emitters, gen.Emitter{Name: command.Name, Kind: gen.EmitterCommand})
	}
	for _, query := range service.Queries {
		ctx.FillSlots[query.Fill[0]] = "query.query"
		ctx.Emitters = append(ctx.Emitters, gen.Emitter{Name: query.Name, Kind: gen.EmitterQuery})
	}
	for _, worker := range service.Workers {
		ctx.Workers = append(ctx.Workers, gen.Worker{Worker: worker, FillSlot: "worker.worker"})
		ctx.FillSlots[worker.Fill[0]] = "worker.worker"
		ctx.Emitters = append(ctx.Emitters, gen.Emitter{Name: worker.Name, Kind: gen.EmitterWorker})
	}
	for _, subscription := range service.Subscriptions {
		ctx.Destinations = append(ctx.Destinations, gen.Destination{Name: subscription.Name, Component: "worker", MustLand: &contrastYes, Idempotent: &contrastYes})
	}
	if ctx.Inputs == nil {
		ctx.Inputs = map[string][]byte{}
	}
	ctx.Inputs[contrastProtos[i][0]] = []byte(contrastProtos[i][1])
	ctx.Inputs[contrastSchemas[i][0]] = []byte(contrastSchemas[i][1])
}
