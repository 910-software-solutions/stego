// Package registry implements loading and indexing of stego registry artifacts
// (archetypes, components, mixins) from a local directory structure.
package registry

import (
	"bytes"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// Registry holds indexed archetypes, components, and mixins loaded from a
// registry directory.
type Registry struct {
	source     *registrySnapshot
	captured   []*registrySnapshot
	archetypes map[string]*Archetype
	components map[string]*Component
	mixins     map[string]*Mixin
	ports      map[string]*PortDefinition
	sources    []SourceParts
	// loaded is each source as it was loaded, and componentSource the index in loaded of the source that supplies
	// each component, so that the release check reads a pinned source's history (ST-SUP-UC01-R03).
	loaded          []Source
	componentSource map[string]int
}

// Archetypes returns all loaded archetypes.
func (r *Registry) Archetypes() map[string]*Archetype {
	return r.archetypes
}

// Components returns all loaded components.
func (r *Registry) Components() map[string]*Component {
	return r.components
}

// Mixins returns all loaded mixins.
func (r *Registry) Mixins() map[string]*Mixin {
	return r.mixins
}

// Archetype looks up an archetype by name. Returns nil if not found.
func (r *Registry) Archetype(name string) *Archetype {
	return r.archetypes[name]
}

// Component looks up a component by name. Returns nil if not found.
func (r *Registry) Component(name string) *Component {
	return r.components[name]
}

// Mixin looks up a mixin by name. Returns nil if not found.
func (r *Registry) Mixin(name string) *Mixin {
	return r.mixins[name]
}

// Load reads a registry directory and indexes all archetypes, components, and
// mixins it contains. The expected layout is:
//
//	<dir>/archetypes/<name>/archetype.yaml
//	<dir>/components/<name>/component.yaml
//	<dir>/components/<name>/slots/*.proto
//	<dir>/mixins/<name>/mixin.yaml
func Load(dir string) (*Registry, error) {
	return LoadDirectories(dir)
}

// LoadDirectories combines distinct artifacts. A later source cannot replace
// an artifact or input path from an earlier source, even with identical bytes.
// A refusal names each source by its folder.
func LoadDirectories(dirs ...string) (*Registry, error) {
	sources := make([]Source, len(dirs))
	for i, dir := range dirs {
		sources[i] = Source{Name: dir, Dir: dir}
	}
	return LoadSources(sources...)
}

// Source is one registry source to load: the folder it was resolved to and
// the name a refusal gives it, such as its location and its commit.
type Source struct {
	Name string
	Dir  string
	// Commit is the commit a source in version control is pinned at (a Git address or a vendored copy, whose
	// folder is a checkout of that commit), and empty for a plain folder and for STEGO_REGISTRY.
	Commit string
}

// partCategories are the folders whose children are parts of the registry:
// one part per child folder, which no two sources may both supply.
var partCategories = map[string]string{"components": "component", "archetypes": "archetype", "mixins": "mixin", "ports": "port"}

// LoadSources captures every source before it validates any, then refuses a
// part or an input path that two sources supply, even as identical copies,
// naming the part and both sources, and indexes every archetype, component
// and mixin.
func LoadSources(sources ...Source) (*Registry, error) {
	if len(sources) < 1 || len(sources) > maxRegistrySources {
		return nil, fmt.Errorf("registry composition has %d sources; the limit is %d", len(sources), maxRegistrySources)
	}
	captured := make([]*registrySnapshot, 0, len(sources))
	var total int64
	files := 0
	for _, src := range sources {
		current, err := captureRegistryBounded(src.Dir, true, maxRegistryBytes-total, maxRegistryFiles-files)
		if err != nil {
			return nil, fmt.Errorf("registry source %s: %w", src.Name, err)
		}
		for _, file := range current.files {
			total += file.size
		}
		files += len(current.files)
		captured = append(captured, current)
	}
	source := &registrySnapshot{files: map[string]registryFile{}, directories: map[string]bool{}}
	partOwner := map[string]int{}
	fileOwner := map[string]int{}
	for i, current := range captured {
		for _, name := range slices.Sorted(maps.Keys(current.directories)) {
			if kind, isPart := partCategories[path.Dir(name)]; isPart {
				if first, exists := partOwner[name]; exists {
					return nil, fmt.Errorf("registry %s %q occurs in more than one source: it is supplied by both %s and %s; a later source may add parts but not replace one", kind, path.Base(name), sources[first].Name, sources[i].Name)
				}
				partOwner[name] = i
			}
			source.directories[name] = true
		}
		for _, name := range slices.Sorted(maps.Keys(current.files)) {
			if first, exists := fileOwner[name]; exists {
				return nil, fmt.Errorf("registry input %s occurs in more than one source: it is supplied by both %s and %s", name, sources[first].Name, sources[i].Name)
			}
			fileOwner[name] = i
			source.files[name] = current.files[name]
		}
	}
	source.hash = registryDigest(source.files)
	r := &Registry{source: source, captured: captured, archetypes: make(map[string]*Archetype), components: make(map[string]*Component), mixins: make(map[string]*Mixin),
		loaded: slices.Clone(sources), componentSource: map[string]int{}}
	for name, owner := range partOwner {
		if path.Dir(name) == "components" {
			r.componentSource[path.Base(name)] = owner
		}
	}
	for i, src := range sources {
		parts := SourceParts{Name: src.Name, Trust: TrustOf(i)}
		for name, owner := range partOwner {
			if owner == i {
				parts.Parts = append(parts.Parts, partCategories[path.Dir(name)]+" "+path.Base(name))
			}
		}
		slices.Sort(parts.Parts)
		r.sources = append(r.sources, parts)
	}
	for _, name := range r.childDirectories("archetypes") {
		file := path.Join("archetypes", name, archetypeFile)
		data, err := r.ReadFile(file)
		if err != nil {
			return nil, err
		}
		item, err := ParseArchetypeFromBytes(data, file)
		if err != nil {
			return nil, err
		}
		if item.Name != name {
			return nil, fmt.Errorf("archetype name mismatch: directory %q but YAML name %q in %s", name, item.Name, file)
		}
		if err := checkRuntimePin(item); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if err := checkGoSDKPin(item); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if item.Example, err = r.archetypeExample(name); err != nil {
			return nil, err
		}
		r.archetypes[name] = item
	}
	runtimeFolder := r.RuntimeFolder()
	for _, name := range r.childDirectories("components") {
		file := path.Join("components", name, componentFile)
		data, err := r.ReadFile(file)
		if err != nil {
			return nil, err
		}
		item, err := ParseComponentFromBytes(data, file)
		if err != nil {
			return nil, err
		}
		if item.Name != name {
			return nil, fmt.Errorf("component name mismatch: directory %q but YAML name %q in %s", name, item.Name, file)
		}
		if err := r.checkSlots("components", name, item.Slots); err != nil {
			return nil, err
		}
		if err := checkStage(item); err != nil {
			return nil, err
		}
		if err := checkAuthorSupplied(name, item.Config, ""); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if err := checkRuntimeProvider(item, runtimeFolder); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		r.components[name] = item
	}
	if err := r.checkHandsWork(); err != nil {
		return nil, err
	}
	for _, name := range r.childDirectories("mixins") {
		file := path.Join("mixins", name, mixinFile)
		data, err := r.ReadFile(file)
		if err != nil {
			return nil, err
		}
		item, err := ParseMixinFromBytes(data, file)
		if err != nil {
			return nil, err
		}
		if item.Name != name {
			return nil, fmt.Errorf("mixin name mismatch: directory %q but YAML name %q in %s", name, item.Name, file)
		}
		if err := r.checkSlots("mixins", name, item.AddsSlots); err != nil {
			return nil, err
		}
		if len(item.AliasOf) > 0 && (len(item.AddsComponents) > 0 || len(item.AddsSlots) > 0 || len(item.RequiresMixins) > 0) {
			return nil, fmt.Errorf("mixin %s is an alias and adds or requires nothing of its own, in %s", name, file)
		}
		r.mixins[name] = item
	}
	if err := LoadPorts(r); err != nil {
		return nil, err
	}
	if err := loadEvidence(r); err != nil {
		return nil, err
	}
	if err := r.checkNamespaceClaims(sources, partOwner); err != nil {
		return nil, err
	}
	if err := r.checkReadWith(); err != nil {
		return nil, err
	}
	// An alias names mixins that are no aliases, so an alias never leads to itself or to another alias.
	for name, item := range r.mixins {
		for _, target := range item.AliasOf {
			resolved, ok := r.mixins[target]
			if !ok {
				return nil, fmt.Errorf("mixin %s is an alias of the mixin %s, which the registry does not hold", name, target)
			}
			if len(resolved.AliasOf) > 0 {
				return nil, fmt.Errorf("mixin %s is an alias of the mixin %s, which is an alias too", name, target)
			}
		}
		for _, required := range item.RequiresMixins {
			if _, ok := r.mixins[required]; !ok {
				return nil, fmt.Errorf("mixin %s requires the mixin %s, which the registry does not hold", name, required)
			}
		}
	}
	if err := r.checkAliases(); err != nil {
		return nil, err
	}
	// Each mixin that an archetype names as compatible only adds to it (ST-SUP-INV04).
	for _, name := range slices.Sorted(maps.Keys(r.archetypes)) {
		archetype := r.archetypes[name]
		for _, compatible := range archetype.CompatibleMixins {
			if err := r.CheckExtension(archetype, r.mixins[compatible]); err != nil {
				return nil, err
			}
		}
	}
	if err := checkGoldenPaths(r); err != nil {
		return nil, err
	}
	if err := checkExperimentPorts(r); err != nil {
		return nil, err
	}
	return r, nil
}

// LowestSuccessorVersion is the lowest version at which a component version that takes work away from its factory
// names each component of requiredSuccessors in hands_work_to (ST-SUP-INV21).
const LowestSuccessorVersion = "0.1.0"

// requiredSuccessors are the component versions that take work away from their factory, and the components each
// must name in hands_work_to, each at LowestSuccessorVersion or later (ST-SUP-INV21): every version of component
// from the version from on. http-application from 2.0.0 gives its factory no storage (ST-SUP-RC10-OC31,
// ST-SUP-RC10-OC32); http-application from 3.0.0 (ST-SUP-RC10-OC35), grpc-application from 2.0.0 (ST-SUP-RC07-OC18)
// and grpc-processes from 2.0.0 (ST-SUP-RC08-OC09) have no factory.
var requiredSuccessors = []struct {
	component, from string
	names           []string
}{
	{"http-application", "2.0.0", []string{"command", "query"}},
	{"http-application", "3.0.0", []string{"command", "query", "worker", "domain-probe"}},
	{"grpc-application", "2.0.0", []string{"command", "query", "worker", "domain-probe"}},
	{"grpc-processes", "2.0.0", []string{"command", "query", "worker", "domain-probe"}},
}

// checkHandsWork holds each component version to the components that take over its work (ST-SUP-INV21). It refuses
// a hands_work_to entry with no name, with the component's own name, with a name given twice, or with a version that
// is not major.minor.patch; a component that hands_work_to names and that the registry does not hold at that version
// or later; and a version of requiredSuccessors that does not name each of its components at LowestSuccessorVersion
// or later. The refusal names each component version and each missing component or missing name, in name order.
func (r *Registry) checkHandsWork() error {
	var faults []string
	for _, name := range slices.Sorted(maps.Keys(r.components)) {
		component := r.components[name]
		version := name + " " + component.Version
		named := map[string]string{}
		var missing []string
		for _, successor := range component.HandsWorkTo {
			switch {
			case successor.Name == "":
				faults = append(faults, fmt.Sprintf("the component version %s: hands_work_to holds an entry with no name", version))
				continue
			case successor.Name == name:
				faults = append(faults, fmt.Sprintf("the component version %s: hands_work_to names the component itself", version))
				continue
			case named[successor.Name] != "":
				faults = append(faults, fmt.Sprintf("the component version %s: hands_work_to names %s twice", version, successor.Name))
				continue
			case !ReleaseVersion(successor.Version):
				faults = append(faults, fmt.Sprintf("the component version %s: hands_work_to gives %s the version %q, which is not major.minor.patch", version, successor.Name, successor.Version))
				continue
			}
			named[successor.Name] = successor.Version
			held := r.components[successor.Name]
			switch {
			case held == nil:
				missing = append(missing, fmt.Sprintf("%s %s (the registry does not hold %s)", successor.Name, successor.Version, successor.Name))
			case !ReleaseVersion(held.Version) || semver.Compare("v"+held.Version, "v"+successor.Version) < 0:
				missing = append(missing, fmt.Sprintf("%s %s (the registry holds %s %s)", successor.Name, successor.Version, successor.Name, held.Version))
			}
		}
		if len(missing) > 0 {
			faults = append(faults, fmt.Sprintf("the component version %s hands work to components that the registry does not hold at that version or later, so it cannot ship before them: %s", version, strings.Join(missing, ", ")))
		}
		var unnamed []string
		for _, rule := range requiredSuccessors {
			if rule.component != name || !ReleaseVersion(component.Version) || semver.Compare("v"+component.Version, "v"+rule.from) < 0 {
				continue
			}
			for _, successor := range rule.names {
				if slices.Contains(unnamed, successor) {
					continue
				}
				if lowest := named[successor]; lowest == "" || semver.Compare("v"+lowest, "v"+LowestSuccessorVersion) < 0 {
					unnamed = append(unnamed, successor)
				}
			}
		}
		if len(unnamed) > 0 {
			faults = append(faults, fmt.Sprintf("the component version %s takes work away from its factory and must name in hands_work_to each component that takes it over, at %s or later; it does not name: %s", version, LowestSuccessorVersion, strings.Join(unnamed, ", ")))
		}
	}
	if len(faults) > 0 {
		return fmt.Errorf("registry refuses component versions whose work has no successor (ST-SUP-INV21):\n  - %s", strings.Join(faults, "\n  - "))
	}
	return nil
}

// policyFile is the registry policy file, at the root of the registry.
const policyFile = "policy.yaml"

// The files of a registry folder that LoadSources reads, each in its part's own folder: archetypeFile, the
// archetype.yaml table (ST-SUP-EN03-TB); componentFile, the component.yaml table (ST-SUP-EN09-TB), which also
// holds the output namespace that LoadSources reads (ST-SUP-EN02-TB); and mixinFile, the mixin.yaml table
// (ST-SUP-EN05-TB).
const (
	archetypeFile = "archetype.yaml"
	componentFile = "component.yaml"
	mixinFile     = "mixin.yaml"
)

// checkAliases holds each deprecated alias to its dates and its slot contracts (ST-SUP-INV17, decision on
// ST-SUP-Q117 (b)). An alias states deprecated_on and sunset, and sunset is deprecated_on plus the ga window of the
// registry policy file in months, so the date that a notice names cannot drift. A mixin that is no alias states no
// dates. An alias keeps, at its own path, each slot contract of the mixins it names, byte for byte the same as the
// contract of the mixin, so a fill that names the slot by the alias is held to the same contract.
func (r *Registry) checkAliases() error {
	ga := -1
	for _, name := range slices.Sorted(maps.Keys(r.mixins)) {
		item := r.mixins[name]
		if len(item.AliasOf) == 0 {
			if item.DeprecatedOn != "" || item.Sunset != "" {
				return fmt.Errorf("mixin %s states deprecated_on or sunset, and only a deprecated alias states them", name)
			}
			continue
		}
		if ga < 0 {
			window, err := r.gaWindow()
			if err != nil {
				return fmt.Errorf("mixin %s is a deprecated alias: %w", name, err)
			}
			ga = window
		}
		deprecated, err := time.Parse(time.DateOnly, item.DeprecatedOn)
		if err != nil {
			return fmt.Errorf("mixin %s is a deprecated alias and states no deprecated_on date as YYYY-MM-DD: %q", name, item.DeprecatedOn)
		}
		sunset, err := time.Parse(time.DateOnly, item.Sunset)
		if err != nil {
			return fmt.Errorf("mixin %s is a deprecated alias and states no sunset date as YYYY-MM-DD: %q", name, item.Sunset)
		}
		if want := addMonths(deprecated, ga); !sunset.Equal(want) {
			return fmt.Errorf("mixin %s has the sunset %s, and the registry policy gives deprecated_on %s plus the ga window of %d months: %s", name, item.Sunset, item.DeprecatedOn, ga, want.Format(time.DateOnly))
		}
		for _, target := range item.AliasOf {
			for _, slot := range r.mixins[target].AddsSlots {
				own := "mixins/" + name + "/slots/" + slot.Name + ".proto"
				contract := "mixins/" + target + "/slots/" + slot.Name + ".proto"
				ownFile, present := r.source.files[own]
				if !present || !bytes.Equal(ownFile.data, r.source.files[contract].data) {
					return fmt.Errorf("mixin %s is an alias of %s and keeps no copy of the slot contract %s at %s that is the same, byte for byte", name, target, contract, own)
				}
			}
		}
	}
	return nil
}

// addMonths gives the date the months after a date, on the same day of the month, or on the last day of the month
// when that month is shorter: 2026-08-31 plus 6 months is 2027-02-28.
func addMonths(date time.Time, months int) time.Time {
	year, month, day := date.Date()
	first := time.Date(year, month+time.Month(months), 1, 0, 0, 0, 0, time.UTC)
	return first.AddDate(0, 0, min(day, first.AddDate(0, 1, -1).Day())-1)
}

// gaWindow gives the ga window, in months, of the registry policy file.
func (r *Registry) gaWindow() (int, error) {
	data, err := r.ReadFile(policyFile)
	if err != nil {
		return 0, fmt.Errorf("the registry policy file %s: %w", policyFile, err)
	}
	policy, err := parser.ParseKind(data, policyFile, "policy", func(p *Policy) string { return p.Kind })
	if err != nil {
		return 0, err
	}
	ga, ok := policy.Windows["ga"]
	if !ok || ga < 0 {
		return 0, fmt.Errorf("the registry policy file %s states no ga window of zero or more months", policyFile)
	}
	return ga, nil
}

// SourceParts is one source of the active registry: its name, its trust and
// the parts it adds, each as its kind and its name.
type SourceParts struct {
	Name  string
	Trust Trust
	Parts []string
}

// Sources gives each source of the active registry with the parts it adds,
// in the order of composition.
func (r *Registry) Sources() []SourceParts {
	return r.sources
}

func (r *Registry) checkSlots(category, name string, slots []SlotDefinition) error {
	for _, definition := range slots {
		file := category + "/" + name + "/slots/" + definition.Name + ".proto"
		if err := gen.ValidatePath(file); err != nil {
			return err
		}
		record, present := r.source.files[file]
		if !present {
			return fmt.Errorf("%s %s slot %q: proto file missing at %s", category, name, definition.Name, file)
		}
		// A slot's contract is the protobuf service it declares (ST-SUP-INV11): a file that holds only messages
		// gives a fill no typed contract.
		if !declaresService(record.data) {
			return fmt.Errorf("%s %s slot %q: contract %s holds no service; a slot's contract is the protobuf service it declares", category, name, definition.Name, file)
		}
	}
	return nil
}

// serviceDeclaration is the start of a protobuf service definition: the keyword service, its name and its body.
var serviceDeclaration = regexp.MustCompile(`(^|[^A-Za-z0-9_.])service\s+[A-Za-z_][A-Za-z0-9_]*\s*\{`)

// declaresService tells if a protobuf file declares a service. Comments and string literals are removed first, so a
// service named only in a comment or a string does not count.
func declaresService(contract []byte) bool {
	var code strings.Builder
	text := string(contract)
	for i := 0; i < len(text); i++ {
		switch {
		case strings.HasPrefix(text[i:], "//"):
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				i = len(text)
			} else {
				i += end
				code.WriteByte('\n')
			}
		case strings.HasPrefix(text[i:], "/*"):
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				i = len(text)
			} else {
				i += end + 3
			}
			code.WriteByte(' ')
		case text[i] == '"' || text[i] == '\'':
			quote := text[i]
			for i++; i < len(text) && text[i] != quote; i++ {
				if text[i] == '\\' {
					i++
				}
			}
			code.WriteByte(' ')
		default:
			code.WriteByte(text[i])
		}
	}
	return serviceDeclaration.MatchString(code.String())
}

// LoadConfig reads and parses a .stego/config.yaml file.
func LoadConfig(path string) (*RegistryConfig, error) {
	data, err := parser.ReadDocument(path)
	if err != nil {
		return nil, fmt.Errorf("reading registry config: %w", err)
	}
	return ParseConfig(data, path)
}

// ParseConfig validates an already captured configuration without another file read.
func ParseConfig(data []byte, path string) (*RegistryConfig, error) {
	var cfg RegistryConfig
	if err := parser.DecodeStrict(data, path, &cfg); err != nil {
		return nil, fmt.Errorf("parsing registry config %s: %w", path, err)
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, fmt.Errorf("invalid registry config %s: %w", path, err)
	}
	return &cfg, nil
}

// validateConfig checks that a parsed RegistryConfig has required fields.
func validateConfig(cfg *RegistryConfig) error {
	if len(cfg.Pins) != 0 {
		return fmt.Errorf("per-component pins are not supported; pin each Git registry source with ref; remove the pins entry for %s", strings.Join(slices.Sorted(maps.Keys(cfg.Pins)), ", "))
	}
	if len(cfg.Registry) == 0 {
		return fmt.Errorf("at least one registry source is required")
	}
	if len(cfg.Registry) > maxRegistrySources {
		return fmt.Errorf("%d registry sources are configured; the limit is %d", len(cfg.Registry), maxRegistrySources)
	}
	for i, src := range cfg.Registry {
		if len(src.URL) > 2048 || len(src.Ref) > 128 || len(src.Path) > 1024 || len(src.Vendor) > 1024 {
			return fmt.Errorf("registry[%d]: source setting exceeds its length limit", i)
		}
		if src.Vendor != "" {
			if err := gen.ValidatePath(src.Vendor); err != nil || !commitID.MatchString(src.Ref) {
				return fmt.Errorf("registry[%d]: vendor requires a relative path and full commit SHA", i)
			}
		}
		if src.Path != "" {
			if err := gen.ValidatePath(src.Path); err != nil {
				return fmt.Errorf("registry[%d]: invalid path: %w", i, err)
			}
		}
		if src.URL == "" {
			return fmt.Errorf("registry[%d]: url is required", i)
		}
		if src.Ref == "" {
			return fmt.Errorf("registry[%d]: ref is required", i)
		}
	}
	return nil
}

// exampleSuffix ends the name of each file of an archetype's example content, so that no tool of the registry
// takes a template as a source file.
const exampleSuffix = ".tmpl"

// exampleFile tells whether a registry path is a file of an archetype's example content:
// archetypes/<name>/example/<path>.tmpl.
func exampleFile(name string) bool {
	parts := strings.SplitN(name, "/", 4)
	return len(parts) == 4 && parts[0] == "archetypes" && parts[2] == "example" && strings.HasSuffix(parts[3], exampleSuffix) && len(parts[3]) > len(exampleSuffix)
}

// templateFile tells whether a registry path is a file of a component's template data:
// components/<name>/templates/<path>.tmpl (ST-SUP-EN09, decision of 2026-12-01 on the registry authoring commands).
func templateFile(name string) bool {
	parts := strings.SplitN(name, "/", 4)
	return len(parts) == 4 && parts[0] == "components" && parts[2] == "templates" && strings.HasSuffix(parts[3], exampleSuffix) && len(parts[3]) > len(exampleSuffix)
}

// ComponentTemplates gives the template data of a component: each captured file under its templates folder, by its
// path in the component's folder, such as templates/store.go.tmpl. A component with none gives nil.
func (r *Registry) ComponentTemplates(name string) map[string][]byte {
	prefix := "components/" + name + "/"
	var templates map[string][]byte
	for file, record := range r.source.files {
		if strings.HasPrefix(file, prefix) && templateFile(file) {
			if templates == nil {
				templates = map[string][]byte{}
			}
			templates[strings.TrimPrefix(file, prefix)] = bytes.Clone(record.data)
		}
	}
	return templates
}

// exampleFolders are the folders of a project that example content may write into, beside the declaration: the
// fills, the proto files, the authorization schema and the browser assets. No example file may write the generated
// code, the module files, the state of STEGO or a CI workflow.
var exampleFolders = map[string]bool{"fills": true, "proto": true, "authz": true, "ui": true}

// checkExamplePath refuses a path of example content that is not the declaration or a file in exampleFolders, or
// that has a part that starts with a dot.
func checkExamplePath(target string) error {
	if err := gen.ValidatePath(target); err != nil {
		return err
	}
	parts := strings.Split(target, "/")
	for _, part := range parts {
		if strings.HasPrefix(part, ".") {
			return fmt.Errorf("a path part starts with a dot; example content may not write a hidden file or folder")
		}
	}
	switch {
	case target == ExampleDeclaration:
		return nil
	case len(parts) == 1 && (target == "go.mod" || target == "go.sum"):
		return fmt.Errorf("example content may not write the module files; generation writes them")
	case parts[0] == "out":
		return fmt.Errorf("example content may not write into out/, which generation writes")
	case len(parts) < 2 || !exampleFolders[parts[0]]:
		return fmt.Errorf("example content writes only %s and files under %s", ExampleDeclaration, strings.Join(slices.Sorted(maps.Keys(exampleFolders)), "/, ")+"/")
	}
	return nil
}

// checkAuthorSupplied refuses a setting of a component's config schema that is marked author supplied and also
// secret, a bypass, optional or with a default: a declaration must give an author-supplied setting, so it has no
// default and may be left out nowhere, and a secret or a bypass is never a value the declaration must give
// (ST-SUP-EN09 field Config schema). Settings of list items are checked too.
func checkAuthorSupplied(component string, config map[string]types.ConfigField, path string) error {
	for _, setting := range slices.Sorted(maps.Keys(config)) {
		field := config[setting]
		place := path + setting
		if field.AuthorSupplied {
			var conflicts []string
			if field.Secret {
				conflicts = append(conflicts, "secret")
			}
			if field.Bypass {
				conflicts = append(conflicts, "bypass")
			}
			if field.Optional {
				conflicts = append(conflicts, "optional")
			}
			if field.Default != nil {
				conflicts = append(conflicts, "default")
			}
			if len(conflicts) > 0 {
				return fmt.Errorf("component %s: the setting %s is marked author_supplied and also %s; an author-supplied setting is one that every declaration must give", component, place, strings.Join(conflicts, " and "))
			}
		}
		if field.Items != nil {
			items := field.Items.Fields
			if field.Items.Inline != nil {
				items = map[string]types.ConfigField{"[]": *field.Items.Inline}
			}
			if err := checkAuthorSupplied(component, items, place+"."); err != nil {
				return err
			}
		}
	}
	return nil
}

// archetypeExample reads the example content of an archetype (ST-SUP-EN03 field Example content) from the files
// of its example folder, in path order, each at its path in the project without the suffix. Content that holds no
// declaration text is refused, because stego init writes the declaration from it.
func (r *Registry) archetypeExample(name string) ([]ExampleFile, error) {
	prefix := path.Join("archetypes", name, "example") + "/"
	var files []ExampleFile
	declared := false
	for _, file := range slices.Sorted(maps.Keys(r.source.files)) {
		if !strings.HasPrefix(file, prefix) || !exampleFile(file) {
			continue
		}
		target := strings.TrimSuffix(strings.TrimPrefix(file, prefix), exampleSuffix)
		if err := checkExamplePath(target); err != nil {
			return nil, fmt.Errorf("archetype %s: example file %s: %w", name, target, err)
		}
		declared = declared || target == ExampleDeclaration
		files = append(files, ExampleFile{Path: target, Text: bytes.Clone(r.source.files[file].data)})
	}
	if len(files) > 0 && !declared {
		return nil, fmt.Errorf("archetype %s: the example content holds no %s%s, the declaration that stego init writes", name, ExampleDeclaration, exampleSuffix)
	}
	return files, nil
}
