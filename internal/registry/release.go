package registry

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/bufbuild/protocompile/ast"
	protoparser "github.com/bufbuild/protocompile/parser"
	"github.com/bufbuild/protocompile/reporter"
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
	renders, err := render(component, generator, templates)
	if err != nil {
		return []string{err.Error()}, nil, warnings
	}
	for _, files := range renders {
		if err := WritesOwnNamespace(name, reg.components, slices.Sorted(maps.Keys(files))); err != nil {
			return []string{err.Error()}, nil, warnings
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
	return faults, emittedDigests(renders), warnings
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
// every check of componentFaults, and a change of its emitted code comes with a new version, later than each version
// it was released at (ST-SUP-UC01-R03). It gives the release record with the new release last, whether the version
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
