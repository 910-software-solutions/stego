package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/910-software-solutions/stego/internal/buildidentity"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/registry"
	"gopkg.in/yaml.v3"
)

// State represents the contents of .stego/state.yaml, tracking the last
// successful apply for change detection.
type State struct {
	// FormatVersion is zero for legacy state, and 1 or StateFormatVersion for
	// state that names its version.
	FormatVersion int `yaml:"format_version,omitempty"`

	// LastApplied records the state of the last successful apply.
	LastApplied *AppliedState `yaml:"last_applied,omitempty"`

	// RecordSHA256 is the digest of the record (ST-GEN-UC09-R04): the SHA-256 of every byte of the file before its
	// last line, which is "record_sha256: <digest>". Format version 7 adds it; SaveState writes it and decodeState
	// refuses a record of format version 7 or later whose last line is not that line, or whose digest does not
	// match, so a record cut at any line end, or edited by hand, is broken.
	RecordSHA256 string `yaml:"record_sha256,omitempty"`
}

// StateFormatVersion identifies the state format written by this compiler.
// Version 2 adds service_name, and makes the sha of each component its
// component digest (ComponentDigest) where version 1 held the registry
// reference. Version 3 adds archetype: the archetype's name, version and
// runtime library pin (ST-GEN-EN01). Version 4 added data_path, the data path
// of the run, runtime or store (ST-SUP-RC01-OC41), and version 5 removes it
// again: the runtime data path is the only data path (ST-SUP-RC20-OC39).
// Version 6 adds project_files: the digest of each generated file that apply
// places in the project folder out of the generated output, the platform
// requirements (ST-DLV-REPO01). Version 7 adds record_sha256, the digest of the
// record in its last line (ST-GEN-UC09-R04). This compiler reads versions 0 to
// 7, and the next apply writes version 7.
const StateFormatVersion = 7

// formatWithRecordDigest is the first format version whose record ends with its own digest.
const formatWithRecordDigest = 7

// formatWithArchetype is the first format version that records the archetype; every record of it or later is
// written by a compiler that also records the input manifest, the files and the component digests.
const formatWithArchetype = 3

// recordDigestKey starts the last line of a record of format version 7 or later.
const recordDigestKey = "record_sha256: "

// formatWithDataPath is the one format version whose last_applied held the
// data path. The compiler drops that key when it reads such a record, and its
// next apply writes the record without it.
const formatWithDataPath = 4

// oldestNamedStateFormat is the first state format that names its version.
const oldestNamedStateFormat = 1

// UnmarshalYAML requires an integer when a format version is present.
// DecodeStrict checks field names before this method runs.
func (state *State) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("state must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == "format_version" && (node.Content[i+1].Kind != yaml.ScalarNode || node.Content[i+1].Tag != "!!int") {
			return fmt.Errorf("state format version must be an integer")
		}
	}
	type plainState State
	return node.Decode((*plainState)(state))
}

// AppliedState captures the details of a single apply operation.
type AppliedState struct {
	// Inputs records captured project files and supplied generation options.
	Inputs *InputManifest `yaml:"inputs,omitempty"`

	// CompilerBuild records selected metadata of the compiler executable.
	// Old state can omit this record.
	CompilerBuild *buildidentity.Record `yaml:"compiler_build,omitempty"`

	// ServiceName is the name that the declaration gives the service.
	// State before format version 2 omits it.
	ServiceName string `yaml:"service_name,omitempty"`

	// ServiceHash is the SHA-256 hash of the service.yaml content at apply time.
	ServiceHash string `yaml:"service_hash"`

	// RegistrySHA is the registry ref from .stego/config.yaml.
	RegistrySHA string `yaml:"registry_sha,omitempty"`

	// RegistryContentSHA256 identifies captured registry YAML and protobuf files.
	// An absent hash in old state means that registry content was not recorded.
	RegistryContentSHA256 string `yaml:"registry_content_sha256,omitempty"`

	// Components records the version and the component digest of each
	// component used.
	Components map[string]ComponentState `yaml:"components,omitempty"`

	// Entities records the entity names and their field snapshots at apply time,
	// enabling plan to show entity field changes including type and constraint
	// modifications.
	Entities map[string][]EntityFieldState `yaml:"entities,omitempty"`

	// Files records the SHA-256 hash of each generated file.
	Files map[string]string `yaml:"files,omitempty"`

	// ProjectFiles records the SHA-256 hash of each generated file that apply places in the project folder out of
	// the generated output, by its path in the project folder: the platform requirements (ST-DLV-REPO01).
	ProjectFiles map[string]string `yaml:"project_files,omitempty"`

	// Archetype records the archetype of the run with its runtime library pin.
	// State before format version 3 omits it.
	Archetype *ArchetypeState `yaml:"archetype,omitempty"`

	// DeclarationVersion records the declaration version the service was built from, when the declaration states
	// one; a record without it was built from version 1 (ST-GEN-UC10-R04, ST-GEN-Q56).
	DeclarationVersion string `yaml:"declaration_version,omitempty"`
}

// legacyRecord is a record as the strict decoder reads it before the compiler decodes it as State: the record with
// the key data_path that format version 4 held in last_applied. The strict decoder refuses a second document, an
// alias, a deep nesting and an unknown field, so the key is removed only from a record that holds nothing else
// that State does not read (ST-SUP-RC20-OC39).
type legacyRecord struct {
	FormatVersion int               `yaml:"format_version,omitempty"`
	LastApplied   *legacyAppliedRun `yaml:"last_applied,omitempty"`
}

// legacyAppliedRun is last_applied with the key data_path of format version 4.
type legacyAppliedRun struct {
	AppliedState   `yaml:",inline"`
	LegacyDataPath string `yaml:"data_path,omitempty"`
}

// withoutDataPath removes the key data_path from the last_applied mapping of a record of format version 4, the one
// version that held it, after the strict decoder accepted the whole record with it. The key told the data path of
// the run, runtime or store; every run is on the runtime data path now, and the migration job of the service, not
// the record, refuses a database that holds tables its ledger does not record (ST-SUP-RC20-OC39). A record of
// another version with the key, or with another value of it, is refused.
func withoutDataPath(data []byte, path string) ([]byte, error) {
	var legacy legacyRecord
	if err := parser.DecodeStrict(data, path, &legacy); err != nil {
		// The strict decoder of State reports what is wrong with the record.
		return data, nil
	}
	if legacy.LastApplied == nil || legacy.LastApplied.LegacyDataPath == "" {
		return data, nil
	}
	if legacy.FormatVersion != formatWithDataPath {
		return nil, fmt.Errorf("the record of format version %d has data_path, which only format version %d held", legacy.FormatVersion, formatWithDataPath)
	}
	if value := legacy.LastApplied.LegacyDataPath; value != "runtime" && value != "store" {
		return nil, fmt.Errorf("the record has the data path %q, which is not runtime or store", value)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 || !dropDataPath(document.Content[0]) {
		return nil, fmt.Errorf("the record of format version %d cannot be read without its data path", formatWithDataPath)
	}
	return yaml.Marshal(&document)
}

// dropDataPath removes the key data_path from the last_applied mapping of the record's mapping, and tells whether
// it removed it.
func dropDataPath(node *yaml.Node) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	var applied *yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "last_applied" {
			applied = node.Content[i+1]
		}
	}
	if applied == nil || applied.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(applied.Content); i += 2 {
		if applied.Content[i].Value == "data_path" {
			applied.Content = append(applied.Content[:i:i], applied.Content[i+2:]...)
			return true
		}
	}
	return false
}

// ArchetypeState records the archetype of one run: its name, its version and
// its runtime library pin, so a later run refuses a pin that moved within one
// archetype version (ST-SUP-INV10), and whether generated code imports the
// runtime library, so drift checks go.mod against the pin (ST-GEN-INV13).
type ArchetypeState struct {
	Name           string               `yaml:"name"`
	Version        string               `yaml:"version"`
	Runtime        *registry.RuntimePin `yaml:"runtime,omitempty"`
	ImportsRuntime bool                 `yaml:"imports_runtime,omitempty"`
	// GoSDK is the Go SDK pin of the archetype (ST-SUP-INV08), which stego build reads from the source revision to
	// check the SDK it builds with (ST-BLD-INV05). A record written before the archetype pinned its SDK omits it.
	GoSDK *registry.GoSDKPin `yaml:"go_sdk,omitempty"`
}

// EntityFieldState captures a field's name, type, and a hash of its full
// definition for change detection (type changes, constraint changes, etc.).
type EntityFieldState struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`
	Hash string `yaml:"hash"` // SHA-256 of the serialized field definition
}

// ComponentState records a component's version and its component digest.
// In state before format version 2, SHA holds the registry reference.
type ComponentState struct {
	Version string `yaml:"version"`
	SHA     string `yaml:"sha,omitempty"`
}

// LoadState reads and parses a .stego/state.yaml file.
// Returns a zero State (no LastApplied) if the file does not exist.
func LoadState(path string) (*State, error) {
	data, err := parser.ReadDocument(path)
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}
	return decodeState(data, path)
}

func decodeState(raw []byte, path string) (*State, error) {
	data, err := withoutDataPath(raw, path)
	if err != nil {
		return nil, fmt.Errorf("invalid state; restore or migrate the state file: %w", err)
	}
	var s State
	if err := parser.DecodeStrict(data, path, &s); err != nil {
		return nil, fmt.Errorf("invalid state; restore or migrate the state file: %w", err)
	}
	if err := validateStatePaths(&s); err != nil {
		return nil, fmt.Errorf("invalid state in %s: %w", path, err)
	}
	if err := validateRecordParts(&s); err != nil {
		return nil, fmt.Errorf("invalid state in %s: %w", path, err)
	}
	if err := checkRecordDigest(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid state in %s: %w", path, err)
	}
	// The digest belongs to the file, not to what it records: a record read and the same record planned again are
	// equal, and SaveState writes the digest anew.
	s.RecordSHA256 = ""
	return &s, nil
}

// validateRecordParts checks the parts that every compiler since format version 3 writes into a record, so a record
// that lost one, cut short or edited by hand, is broken (ST-GEN-UC09-R04): the input manifest, a service hash and
// the hash of each entity field that are SHA-256 digests, at least one generated file, the archetype, and from
// format version 2 a component digest for each component. A record of an older format version is read as before.
func validateRecordParts(state *State) error {
	applied := state.LastApplied
	if applied == nil {
		return nil
	}
	if state.FormatVersion >= 2 {
		for _, name := range sortedKeys(applied.Components) {
			if !isFileDigest(applied.Components[name].SHA) {
				return fmt.Errorf("the record holds a component digest that is not a lowercase SHA-256 digest")
			}
		}
	}
	if state.FormatVersion < formatWithArchetype {
		return nil
	}
	switch {
	case applied.Inputs == nil:
		return fmt.Errorf("the record of format version %d holds no input manifest", state.FormatVersion)
	case !isFileDigest(applied.ServiceHash):
		return fmt.Errorf("the record holds a service hash that is not a lowercase SHA-256 digest")
	case len(applied.Files) == 0:
		return fmt.Errorf("the record of format version %d lists no generated file", state.FormatVersion)
	case applied.Archetype == nil || applied.Archetype.Name == "" || applied.Archetype.Version == "":
		return fmt.Errorf("the record of format version %d names no archetype", state.FormatVersion)
	}
	for _, entity := range sortedKeys(applied.Entities) {
		for _, field := range applied.Entities[entity] {
			if !isFileDigest(field.Hash) {
				return fmt.Errorf("the record holds a hash of an entity field that is not a lowercase SHA-256 digest")
			}
		}
	}
	return nil
}

// checkRecordDigest checks the digest of a record of format version 7 or later: its last line must be
// "record_sha256: <digest>", the digest of every byte before that line. A record of an older format version holds
// no digest. The digest has no key: it detects a record that was cut short, damaged or edited without it, not one
// that someone rewrote on purpose with a digest of its own, or turned into an older format version; Git history and
// review guard against that (security review sec-88, Y6).
func checkRecordDigest(raw []byte, state *State) error {
	if state.FormatVersion < formatWithRecordDigest {
		if state.RecordSHA256 != "" {
			return fmt.Errorf("the record of format version %d holds record_sha256, which format version %d adds", state.FormatVersion, formatWithRecordDigest)
		}
		return nil
	}
	if bytes.Contains(raw, []byte("\r\n")) {
		// A checkout that turns LF into CRLF changes the bytes the digest covers (security review sec-88, Y7).
		return fmt.Errorf("the record has CRLF line ends, which change the bytes its digest covers: check it out with LF line ends, such as with the line \".stego/state.yaml -text\" in .gitattributes")
	}
	text := string(raw)
	start := strings.LastIndex(text, "\n"+recordDigestKey)
	if start < 0 || text[start+1:] != recordDigestKey+state.RecordSHA256+"\n" || !isFileDigest(state.RecordSHA256) {
		return fmt.Errorf("the record does not end with its digest line %s<digest>", recordDigestKey)
	}
	if HashBytes(raw[:start+1]) != state.RecordSHA256 {
		return fmt.Errorf("the digest of the record does not match its content")
	}
	return nil
}

// SaveState writes a State to the given path, creating parent directories
// as needed.
func SaveState(path string, state *State) error {
	data, err := encodeState(state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating state directory: %w", err)
	}
	// The record goes to a new file beside it, synced, and then takes its place, so a crash leaves the old record
	// or the new one, never a part of either.
	temp, err := os.CreateTemp(filepath.Dir(path), ".state-*.yaml")
	if err != nil {
		return fmt.Errorf("writing state file: %w", err)
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("writing state file: %w", err)
	}
	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		return fmt.Errorf("writing state file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("writing state file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("writing state file: %w", err)
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return fmt.Errorf("writing state file: %w", err)
	}
	return nil
}

// Validate before any write. Upgrade a copy so reads and caller state stay unchanged.
func encodeState(state *State) ([]byte, error) {
	if err := validateStatePaths(state); err != nil {
		return nil, err
	}
	current := *state
	current.FormatVersion = StateFormatVersion
	current.RecordSHA256 = ""
	data, err := yaml.Marshal(&current)
	if err != nil {
		return nil, fmt.Errorf("marshaling state: %w", err)
	}
	// The last line is the digest of every byte before it (ST-GEN-UC09-R04).
	data = append(data, []byte(recordDigestKey+HashBytes(data)+"\n")...)
	if len(data) > parser.MaxDocumentBytes {
		return nil, fmt.Errorf("state exceeds the %d-byte document limit", parser.MaxDocumentBytes)
	}
	return data, nil
}

func validateStatePaths(state *State) error {
	if state == nil {
		return fmt.Errorf("state must not be nil")
	}
	if state.FormatVersion != 0 && (state.FormatVersion < oldestNamedStateFormat || state.FormatVersion > StateFormatVersion) {
		return fmt.Errorf("unsupported state format version %d; this compiler reads legacy version 0 and versions %d to %d", state.FormatVersion, oldestNamedStateFormat, StateFormatVersion)
	}
	if state.LastApplied == nil {
		return nil
	}
	if manifest := state.LastApplied.Inputs; manifest != nil {
		if err := manifest.validate(); err != nil {
			return err
		}
		if manifest.Files["service.yaml"].SHA256 != state.LastApplied.ServiceHash {
			return fmt.Errorf("input manifest does not match the applied service: the record names declaration digest %q and its input manifest %q", state.LastApplied.ServiceHash, manifest.Files["service.yaml"].SHA256)
		}
		if manifest.Options.RegistryRef != state.LastApplied.RegistrySHA {
			return fmt.Errorf("input manifest does not match the registry reference: the record names registry reference %q and its input manifest %q", state.LastApplied.RegistrySHA, manifest.Options.RegistryRef)
		}
	}
	if record := state.LastApplied.CompilerBuild; record != nil {
		if err := record.Validate(); err != nil {
			return err
		}
	}
	if digest := state.LastApplied.RegistryContentSHA256; digest != "" {
		if len(digest) != sha256.Size*2 {
			return fmt.Errorf("registry content hash must be a lowercase SHA-256 digest")
		}
		decoded, err := hex.DecodeString(digest)
		if err != nil || len(decoded) != sha256.Size || digest != strings.ToLower(digest) {
			return fmt.Errorf("registry content hash must be a lowercase SHA-256 digest")
		}
	}
	for _, path := range sortedKeys(state.LastApplied.Files) {
		if err := gen.ValidatePath(path); err != nil {
			return err
		}
		if isProjectGeneratedFile(path) {
			return fmt.Errorf("the record names %s as generated output, which is a file of the project folder", path)
		}
		if !isFileDigest(state.LastApplied.Files[path]) {
			return fmt.Errorf("the record holds a hash of a generated file that is not a lowercase SHA-256 digest")
		}
	}
	for _, path := range sortedKeys(state.LastApplied.ProjectFiles) {
		if !isProjectGeneratedFile(path) {
			return fmt.Errorf("the record names %s as a generated file of the project folder, which it is not", path)
		}
		if !isFileDigest(state.LastApplied.ProjectFiles[path]) {
			return fmt.Errorf("the record holds a hash of a project file that is not a lowercase SHA-256 digest")
		}
	}
	return nil
}

// isFileDigest tells whether the hash of a file in the record is a lowercase SHA-256 digest, as HashBytes gives it.
// A record cut short, or edited by hand, can hold a hash that is not one; the record is then broken, so drift names
// it instead of reporting the file as modified and the other files as current (ST-GEN-UC09-R04). The fault names no
// file, since no file of a broken record is reported.
func isFileDigest(hash string) bool {
	if len(hash) != sha256.Size*2 {
		return false
	}
	for _, c := range hash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// HashBytes returns the hex-encoded SHA-256 hash of data.
func HashBytes(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h)
}

// archetype gives the recorded archetype, or nil for no record or state from an older release.
func (s *AppliedState) archetype() *ArchetypeState {
	if s == nil {
		return nil
	}
	return s.Archetype
}

// stateDiffers says whether two states give different records.
func stateDiffers(old, new *State) (bool, error) {
	oldData, err := yaml.Marshal(old)
	if err != nil {
		return false, err
	}
	newData, err := yaml.Marshal(new)
	if err != nil {
		return false, err
	}
	return string(oldData) != string(newData), nil
}
