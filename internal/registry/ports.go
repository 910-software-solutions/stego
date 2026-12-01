package registry

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/parser"
)

// PortFile is the definition of a port, in its folder ports/<name> of a registry.
const PortFile = "port.yaml"

// PortDefinition is a port as the registry defines it (ST-SUP-EN06): its name, what a provider undertakes to
// supply, the meaning of each field a provider fills, and the folder of the conformance test suite that every
// provider runs (ST-SUP-UC07).
type PortDefinition struct {
	Kind        string      `yaml:"kind"`
	Name        string      `yaml:"name"`
	Undertakes  string      `yaml:"undertakes"`
	Fields      []PortField `yaml:"fields"`
	Conformance string      `yaml:"conformance"`
}

// PortField is one field a provider of a port fills, with its meaning.
type PortField struct {
	Name    string `yaml:"name"`
	Meaning string `yaml:"meaning"`
}

// ParsePortFromBytes decodes a port definition strictly and checks its kind; file names it in a refusal.
func ParsePortFromBytes(data []byte, file string) (*PortDefinition, error) {
	return parser.ParseKind(data, file, "port", func(port *PortDefinition) string { return port.Kind })
}

// Ports gives every port the registry defines, by its name.
func (r *Registry) Ports() map[string]*PortDefinition {
	return r.ports
}

// Port gives the definition of a port, or nil when the registry defines none of that name.
func (r *Registry) Port(name string) *PortDefinition {
	return r.ports[name]
}

// LoadPorts decodes ports/<name>/port.yaml of each port folder of the loaded registry, whose name must be its
// folder's, and keeps each for Registry.Port and Registry.Ports (ST-SUP-REPO03).
func LoadPorts(r *Registry) error {
	r.ports = map[string]*PortDefinition{}
	for _, name := range r.childDirectories("ports") {
		file := path.Join("ports", name, PortFile)
		data, err := r.ReadFile(file)
		if err != nil {
			return err
		}
		port, err := ParsePortFromBytes(data, file)
		if err != nil {
			return err
		}
		if port.Name != name {
			return fmt.Errorf("port name mismatch: directory %q but YAML name %q in %s", name, port.Name, file)
		}
		if !PortName(name) {
			return fmt.Errorf("%s: %s", file, portNameFault(name))
		}
		r.ports[name] = port
	}
	return nil
}

// portNamePattern is the form of a port name: the characters of a component name (sec-80 F6).
var portNamePattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// PortName tells whether a name may name a port: lower-case letters, digits and single hyphens between them, which is
// also a folder name of the registry (sec-80 F6).
func PortName(name string) bool {
	return portNamePattern.MatchString(name)
}

// portNameFault is the fault of a port name that PortName refuses.
func portNameFault(name string) string {
	return fmt.Sprintf("the port name %q is not a port name: lower-case letters, digits and single hyphens between them", name)
}

// ConformanceFolder holds the conformance suites of the ports of a registry, one folder each.
const ConformanceFolder = "conformance"

// hasFolder tells whether the registry holds a folder of that path.
func (r *Registry) hasFolder(name string) bool {
	return name != "" && r.source.directories[path.Clean(name)]
}

// SuiteMissing gives why the conformance suite of a port is missing from the registry, or "" when the port names a
// suite folder under conformance/ that the registry holds and that holds at least one file (ST-SUP-UC07-R02, sec-80
// F5): an empty folder, or a folder elsewhere in the registry such as a component's, is no suite.
func (r *Registry) SuiteMissing(port *PortDefinition) string {
	suite := strings.TrimSpace(port.Conformance)
	if suite == "" {
		return fmt.Sprintf("the port %s names no conformance suite; a port carries the conformance tests every provider runs", port.Name)
	}
	if !strings.HasPrefix(path.Clean(suite), ConformanceFolder+"/") {
		return fmt.Sprintf("the conformance suite %s of the port %s is not a folder under %s/; a port's suite is a suite folder of the registry", suite, port.Name, ConformanceFolder)
	}
	if !r.hasFolder(suite) {
		return fmt.Sprintf("the conformance suite %s of the port %s is missing: the registry holds no folder %s", suite, port.Name, suite)
	}
	if len(r.filesUnder(suite)) == 0 {
		return fmt.Sprintf("the conformance suite %s of the port %s is missing: the folder %s holds no file", suite, port.Name, suite)
	}
	return ""
}

// hasFile tells whether the registry holds a file of that path.
func (r *Registry) hasFile(name string) bool {
	_, ok := r.source.files[name]
	return ok
}

// filesUnder gives the path of each file of the registry under a folder, in byte order.
func (r *Registry) filesUnder(folder string) []string {
	prefix := path.Clean(folder) + "/"
	var files []string
	for _, file := range slices.Sorted(maps.Keys(r.source.files)) {
		if strings.HasPrefix(file, prefix) {
			files = append(files, file)
		}
	}
	return files
}

// treeDigest is the digest of the files under a folder of the registry, each by its path below the folder and the
// sha256 of its bytes, in byte order of the paths, after a domain that separates it from every other digest.
func (r *Registry) treeDigest(domain, folder string) string {
	prefix := path.Clean(folder) + "/"
	digest := sha256.New()
	io.WriteString(digest, domain)
	var length [8]byte
	for _, file := range r.filesUnder(folder) {
		relative := strings.TrimPrefix(file, prefix)
		sum := sha256.Sum256(r.source.files[file].data)
		binary.BigEndian.PutUint64(length[:], uint64(len(relative)))
		digest.Write(length[:])
		io.WriteString(digest, relative)
		digest.Write(sum[:])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// suiteDomain separates the digest of a conformance suite from every other digest STEGO writes.
const suiteDomain = "stego-conformance-suite-v1\x00"

// SuiteDigest is the digest of the conformance suite of a port: each file of its suite folder, as ContractSetDigest
// takes the files of a contract set. A conformance pass records it, so a change of the suite makes the pass stale
// (sec-80 F5). Only the files the registry reads (YAML, protobuf and template data) are in it.
func (r *Registry) SuiteDigest(port *PortDefinition) string {
	return r.treeDigest(suiteDomain, port.Conformance)
}

// portDomain separates the digest of a port definition from every other digest STEGO writes.
const portDomain = "stego-port-v1\x00"

// PortDigest is the digest of the definition of a port, ports/<name>/port.yaml. A conformance pass records it, so a
// definition edited in place makes the pass of every provider stale (sec-80 F6).
func (r *Registry) PortDigest(name string) string {
	data := r.source.files[path.Join("ports", name, PortFile)].data
	sum := sha256.Sum256(append([]byte(portDomain), data...))
	return hex.EncodeToString(sum[:])
}

// PortError is a port that stego registry define-port refuses, with each fault.
type PortError struct {
	Port   string
	Faults []string
}

func (e *PortError) Error() string {
	return fmt.Sprintf("stego registry define-port refuses the port %s:\n  - %s", e.Port, strings.Join(e.Faults, "\n  - "))
}

// DefinePort is the check of stego registry define-port (ST-SUP-CMD09, ST-SUP-UC07): the port definition data, read
// from file, may join the loaded registry checkout. It refuses, naming each fault at once, a port name that the
// registry defines already, even with the same content, because a changed meaning is a new port name (R03); a port
// that does not say what a provider undertakes, and each field whose meaning is empty (R01); and a port that names no
// conformance suite, or a suite folder that the checkout does not hold (R02). It gives the port, which the caller
// writes to ports/<name>/port.yaml.
func DefinePort(reg *Registry, data []byte, file string) (*PortDefinition, error) {
	port, err := ParsePortFromBytes(data, file)
	if err != nil {
		return nil, err
	}
	if !PortName(port.Name) {
		return nil, &PortError{Port: port.Name, Faults: []string{portNameFault(port.Name)}}
	}
	var faults []string
	if reg.Port(port.Name) != nil || reg.hasFolder(path.Join("ports", port.Name)) {
		faults = append(faults, fmt.Sprintf("the port %s is already defined in ports/%s; a change to what a port's providers undertake or to the meaning of a field is a new port name", port.Name, port.Name))
	}
	if strings.TrimSpace(port.Undertakes) == "" {
		faults = append(faults, fmt.Sprintf("the port %s does not say what a provider undertakes to supply (undertakes is missing)", port.Name))
	}
	var seen []string
	for _, field := range port.Fields {
		if slices.Contains(seen, field.Name) {
			faults = append(faults, fmt.Sprintf("the port %s names the field %s twice", port.Name, field.Name))
		}
		seen = append(seen, field.Name)
		if strings.TrimSpace(field.Name) == "" {
			faults = append(faults, fmt.Sprintf("the port %s has a field with no name", port.Name))
		} else if strings.TrimSpace(field.Meaning) == "" {
			faults = append(faults, fmt.Sprintf("the field %s of the port %s has no meaning; every field a provider fills states its meaning", field.Name, port.Name))
		}
	}
	if missing := reg.SuiteMissing(port); missing != "" {
		faults = append(faults, missing)
	}
	if len(faults) > 0 {
		return nil, &PortError{Port: port.Name, Faults: faults}
	}
	return port, nil
}
