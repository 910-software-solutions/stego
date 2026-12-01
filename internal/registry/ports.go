package registry

import (
	"fmt"
	"path"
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
		r.ports[name] = port
	}
	return nil
}

// hasFolder tells whether the registry holds a folder of that path.
func (r *Registry) hasFolder(name string) bool {
	return name != "" && r.source.directories[path.Clean(name)]
}

// SuiteMissing gives why the conformance suite of a port is missing from the registry, or "" when the port names a
// suite folder that the registry holds (ST-SUP-UC07-R02).
func (r *Registry) SuiteMissing(port *PortDefinition) string {
	if strings.TrimSpace(port.Conformance) == "" {
		return fmt.Sprintf("the port %s names no conformance suite; a port carries the conformance tests every provider runs", port.Name)
	}
	if !r.hasFolder(port.Conformance) {
		return fmt.Sprintf("the conformance suite %s of the port %s is missing: the registry holds no folder %s", port.Conformance, port.Name, port.Conformance)
	}
	return ""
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
	if port.Name == "" || strings.ContainsAny(port.Name, "/\\ ") || port.Name == "." || port.Name == ".." {
		return nil, &PortError{Port: port.Name, Faults: []string{fmt.Sprintf("the port name %q is not a registry folder name", port.Name)}}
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
