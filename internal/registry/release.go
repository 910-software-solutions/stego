package registry

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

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
	return record, nil
}

// The two contrast declarations differ in every input that a component reads (ST-SUP-TD04, ST-SUP-SP06): the module
// path, the service name, which is the Go package name of the service, the entities and their fields, each setting
// of the config schema and the component that answers each port.
var (
	contrastModules  = [2]string{"example.com/alpha/orders", "example.org/beta/tickets"}
	contrastServices = [2]string{"orders", "tickets"}
	contrastWords    = [2]string{"alpha", "beta"}
	contrastEntities = [2][]types.Entity{
		{{Name: "Order", Fields: []types.Field{{Name: "total", Type: "integer"}}}},
		{{Name: "Ticket", Fields: []types.Field{{Name: "subject", Type: "string"}, {Name: "open", Type: "boolean"}}}},
	}
)

// ContrastContexts gives the contexts of the two contrast declarations for a component, with its template data.
func ContrastContexts(component *Component, templates map[string][]byte) [2]gen.Context {
	var contexts [2]gen.Context
	for i := range contexts {
		config := map[string]any{}
		for key, field := range component.Config {
			config[key] = contrastValue(key, field, i)
		}
		bindings := map[string]string{}
		for _, port := range slices.Concat(component.Requires, component.Provides) {
			bindings[port.Name] = contrastWords[i] + "-" + port.Name
		}
		contexts[i] = gen.Context{
			ModuleName:      contrastModules[i],
			ServiceName:     contrastServices[i],
			GoVersion:       "1.26",
			Entities:        contrastEntities[i],
			ComponentConfig: config,
			PortBindings:    bindings,
			OutputNamespace: component.OutputNamespace,
			Templates:       templates,
		}
	}
	return contexts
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
// emits, by its path.
func render(component *Component, generator gen.Generator, templates map[string][]byte) ([2]map[string][]byte, error) {
	var renders [2]map[string][]byte
	for i, ctx := range ContrastContexts(component, templates) {
		files, _, err := generator.Generate(ctx)
		if err != nil {
			return renders, fmt.Errorf("the generator of %s refused the %s contrast declaration: %v", component.Name, [2]string{"first", "second"}[i], err)
		}
		renders[i] = map[string][]byte{}
		for _, file := range files {
			renders[i][file.Path] = file.Content
		}
	}
	return renders, nil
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

// componentFaults runs the checks that stego registry add and release share on a component of a loaded registry
// checkout, in order, and gives the digest of each file it emits. The checks before the render run before the
// generator does, so a component refused by one of them never runs its generator.
func componentFaults(reg *Registry, component *Component, generators map[string]gen.Generator) ([]string, map[string]string, error) {
	name := component.Name
	var faults []string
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
	// No setting and no slot input of a component is a bypass (ST-SUP-UC01-R07).
	contracts := map[string][]byte{}
	for _, slot := range component.Slots {
		if data, err := reg.ReadFile(path.Join("components", name, "slots", slot.Name+".proto")); err == nil {
			contracts[slot.Name] = data
		}
	}
	for _, mark := range BypassMarks(component, contracts) {
		faults = append(faults, fmt.Sprintf("%s of the component %s is marked as a bypass; a component may not offer a way to turn off a check of the service", mark, name))
	}
	generator := generators[name]
	if generator == nil {
		faults = append(faults, fmt.Sprintf("this stego binary holds no generator for the component %s: a component's generator code is part of stego, selected by the component's name, so build stego with the generator first", name))
		return faults, nil, nil
	}
	templates := reg.ComponentTemplates(name)
	// A generator reads only what its component declares (ST-SUP-UC01-R01).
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
	}
	// One output namespace is claimed by one component of the registry (ST-SUP-UC01-R02).
	faults = append(faults, NamespaceClaims(name, reg.components)...)
	if len(faults) > 0 {
		return faults, nil, nil
	}
	renders, err := render(component, generator, templates)
	if err != nil {
		return []string{err.Error()}, nil, nil
	}
	for _, files := range renders {
		if err := WritesOwnNamespace(name, reg.components, slices.Sorted(maps.Keys(files))); err != nil {
			return []string{err.Error()}, nil, nil
		}
	}
	// A file that is the same for two declarations that differ in everything the component reads is static, and
	// belongs in the runtime library (ST-SUP-UC01-R06, ST-SUP-SP06).
	for _, file := range slices.Sorted(maps.Keys(renders[0])) {
		second, both := renders[1][file]
		if both && fileIsStatic(renders[0][file], second, contrastModules, contrastServices) {
			faults = append(faults, fmt.Sprintf("the component %s emits the static file %s, which is the same for two declarations that differ in everything it reads; code that is the same for every service belongs in the runtime library (registry/runtime), and the component emits only what varies", name, file))
		}
	}
	return faults, emittedDigests(renders), nil
}

// CheckAdd is the check of stego registry add (ST-SUP-CMD01, ST-SUP-UC01): the component of the folder name in the
// loaded registry checkout, which holds no release record yet, passes every check of componentFaults. It gives the
// release record of its first version, which the caller writes.
func CheckAdd(reg *Registry, name string, generators map[string]gen.Generator) (*ReleaseRecord, error) {
	component := reg.Component(name)
	if component == nil {
		return nil, fmt.Errorf("the registry checkout holds no component %s", name)
	}
	if !semver.IsValid("v"+component.Version) || strings.Count(component.Version, ".") != 2 {
		return nil, &AuthoringError{Command: "add", Component: name, Version: component.Version, Faults: []string{"the version is not a version of the form major.minor.patch"}}
	}
	existing, err := reg.ReleaseRecordOf(name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, &AuthoringError{Command: "add", Component: name, Version: component.Version, Faults: []string{fmt.Sprintf("the component %s is added already: %s holds the version %s; release a new version with stego registry release", name, path.Join("components", name, ReleaseFile), existing.Releases[len(existing.Releases)-1].Version)}}
	}
	faults, emitted, err := componentFaults(reg, component, generators)
	if err != nil {
		return nil, err
	}
	if len(faults) > 0 {
		return nil, &AuthoringError{Command: "add", Component: name, Version: component.Version, Faults: faults}
	}
	return &ReleaseRecord{Kind: "releases", Component: name, Releases: []Release{{Version: component.Version, Emitted: emitted}}}, nil
}

// CheckRelease is the check of stego registry release (ST-SUP-CMD02): the component, with its new version, passes
// every check of componentFaults, and a change of its emitted code comes with a new version, later than each version
// it was released at (ST-SUP-UC01-R03). It gives the release record with the new release last, and whether the
// version was released already with the same emitted code, so that nothing changes.
func CheckRelease(reg *Registry, name, version string, generators map[string]gen.Generator) (*ReleaseRecord, bool, error) {
	component := reg.Component(name)
	if component == nil {
		return nil, false, fmt.Errorf("the registry checkout holds no component %s", name)
	}
	refuse := func(faults ...string) error {
		return &AuthoringError{Command: "release", Component: name, Version: version, Faults: faults}
	}
	if !semver.IsValid("v"+version) || strings.Count(version, ".") != 2 || strings.ContainsAny(version, "-+") {
		return nil, false, refuse("the version is not a version of the form major.minor.patch")
	}
	record, err := reg.ReleaseRecordOf(name)
	if err != nil {
		return nil, false, err
	}
	if record == nil {
		return nil, false, refuse(fmt.Sprintf("the component %s has no release record; add it first with stego registry add", name))
	}
	faults, emitted, err := componentFaults(reg, component, generators)
	if err != nil {
		return nil, false, err
	}
	if len(faults) > 0 {
		return nil, false, refuse(faults...)
	}
	last := record.Releases[len(record.Releases)-1]
	if version == last.Version {
		if changed := changedFiles(last.Emitted, emitted); len(changed) > 0 {
			return nil, false, refuse(fmt.Sprintf("the component %s is released at %s with other emitted code: the emitted code of %s changed; release the change at a new version", name, version, strings.Join(changed, ", ")))
		}
		return record, true, nil
	}
	for _, release := range record.Releases {
		if release.Version == version {
			return nil, false, refuse(fmt.Sprintf("the component %s was released at %s already, before %s", name, version, last.Version))
		}
	}
	if semver.Compare("v"+version, "v"+last.Version) <= 0 {
		return nil, false, refuse(fmt.Sprintf("the version %s is not later than %s, the last version the component %s was released at", version, last.Version, name))
	}
	released := &ReleaseRecord{Kind: record.Kind, Component: name, Releases: append(slices.Clone(record.Releases), Release{Version: version, Emitted: emitted})}
	return released, false, nil
}

// CheckReleases is the check of stego registry compose and stego plan (ST-SUP-UC01-R03): each component of the
// loaded registry with a release record and a generator in this binary still emits, for both contrast declarations,
// the code its record holds for its version. It refuses a component whose emitted code moved under its version, or
// whose version its record does not hold, naming the component, the version and each file.
func CheckReleases(reg *Registry, generators map[string]gen.Generator) error {
	for _, name := range slices.Sorted(maps.Keys(reg.components)) {
		component := reg.components[name]
		record, err := reg.ReleaseRecordOf(name)
		if err != nil {
			return err
		}
		generator := generators[name]
		if record == nil || generator == nil {
			continue
		}
		index := slices.IndexFunc(record.Releases, func(release Release) bool { return release.Version == component.Version })
		if index < 0 {
			return fmt.Errorf("the component %s is at version %s, which its release record does not hold; release it with stego registry release %s --version %s", name, component.Version, name, component.Version)
		}
		renders, err := render(component, generator, reg.ComponentTemplates(name))
		if err != nil {
			return fmt.Errorf("the component %s %s: %w", name, component.Version, err)
		}
		if changed := changedFiles(record.Releases[index].Emitted, emittedDigests(renders)); len(changed) > 0 {
			return fmt.Errorf("the component %s %s is released with other emitted code: the emitted code of %s changed under the version %s; release the change at a new version with stego registry release", name, component.Version, strings.Join(changed, ", "), component.Version)
		}
	}
	return nil
}

// componentVersionLine is the line of component.yaml that states the component's version.
var componentVersionLine = regexp.MustCompile(`(?m)^version:[ \t]*\S+[ \t]*$`)

// WriteRelease writes the release record of a component into its folder in the registry checkout root and sets the
// version of its component.yaml to the last release, each file through a new file that replaces it.
func WriteRelease(root string, record *ReleaseRecord) error {
	folder := filepath.Join(root, "components", record.Component)
	data, err := yaml.Marshal(record)
	if err != nil {
		return err
	}
	declaration := filepath.Join(folder, "component.yaml")
	text, err := os.ReadFile(declaration)
	if err != nil {
		return err
	}
	if lines := componentVersionLine.FindAllIndex(text, -1); len(lines) != 1 {
		return fmt.Errorf("%s holds %d version lines at the top level, want 1", declaration, len(lines))
	}
	version := record.Releases[len(record.Releases)-1].Version
	text = componentVersionLine.ReplaceAll(text, []byte("version: "+version))
	header := []byte("# The release record of the component " + record.Component + ", which stego registry add and stego registry\n# release write: for each version, the digest of each file it emits for the two contrast declarations.\n")
	if err := replaceFile(filepath.Join(folder, ReleaseFile), append(header, data...)); err != nil {
		return err
	}
	return replaceFile(declaration, text)
}

// replaceFile writes data to a new file beside name and renames it over name.
func replaceFile(name string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".*")
	if err != nil {
		return err
	}
	_, err = temporary.Write(data)
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(temporary.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(temporary.Name(), name)
	}
	if err != nil {
		_ = os.Remove(temporary.Name())
	}
	return err
}

// BypassMark is the comment that marks a slot input as a bypass: a field of a message of the slot's contract whose
// comment, on its line or on the line before it, holds this word (ST-SUP-UC01-R07).
const BypassMark = "stego:bypass"

// BypassMarks gives each setting of the component's config schema that is marked as a bypass, at any depth of
// lists, as the setting <path>, and each slot input marked as a bypass, as the input <field> of the slot <slot>, in
// that order (ST-SUP-UC01-R07). contracts holds the contract of each slot by its name. stego registry add and
// release refuse a component with any.
func BypassMarks(component *Component, contracts map[string][]byte) []string {
	var marks []string
	marks = append(marks, settingBypassMarks(component.Config, "")...)
	for _, slot := range component.Slots {
		for _, field := range contractBypassFields(contracts[slot.Name]) {
			marks = append(marks, fmt.Sprintf("the input %s of the slot %s", field, slot.Name))
		}
	}
	return marks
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

// contractBypassFields gives the name of each field of a message of a contract whose comment, at the end of its
// line or on the comment lines just before it, holds BypassMark.
func contractBypassFields(contract []byte) []string {
	var fields []string
	scanner := bufio.NewScanner(bytes.NewReader(contract))
	depth, inMessage, marked := 0, 0, false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		code, comment, _ := strings.Cut(line, "//")
		code = strings.TrimSpace(code)
		if code == "" {
			marked = marked || strings.Contains(comment, BypassMark)
			continue
		}
		if strings.HasPrefix(code, "message ") && strings.HasSuffix(code, "{") {
			depth++
			inMessage = depth
			marked = false
			continue
		}
		if strings.HasSuffix(code, "{") {
			depth++
			marked = false
			continue
		}
		if strings.HasPrefix(code, "}") {
			if depth == inMessage {
				inMessage = 0
			}
			depth--
			marked = false
			continue
		}
		if inMessage != 0 && strings.Contains(code, "=") && (marked || strings.Contains(comment, BypassMark)) {
			if parts := strings.Fields(strings.TrimSpace(strings.SplitN(code, "=", 2)[0])); len(parts) >= 2 {
				fields = append(fields, parts[len(parts)-1])
			}
		}
		marked = false
	}
	return fields
}
