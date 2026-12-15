package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/ports"
	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryCurate implements `stego registry curate <archetype folder>` (ST-SUP-CLI13). The folder is
// archetypes/<name> of a registry checkout. It loads the checkout, which refuses a component of the archetype that is
// not ga, checks the default providers and the default concerns with registry.Curate (ST-SUP-CMD07-H), and checks
// that each required port of the archetype's component set has exactly one provider with ports.Resolve
// (ST-SUP-UC03-R01). It names every fault at once and, on acceptance, prints the archetype with the provider of each
// port and its default concerns. It writes nothing.
func runRegistryCurate(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("registry curate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("usage: stego registry curate <archetype folder>")
	}
	folder, err := filepath.Abs(flags.Arg(0))
	if err != nil {
		return err
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		return fmt.Errorf("the archetype folder %s is not a folder", flags.Arg(0))
	}
	if filepath.Base(filepath.Dir(folder)) != "archetypes" {
		return fmt.Errorf("the archetype folder %s is not a folder archetypes/<name> of a registry checkout", flags.Arg(0))
	}
	root, name := filepath.Dir(filepath.Dir(folder)), filepath.Base(folder)
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		return fmt.Errorf("stego registry curate refuses the archetype %s: %w", name, err)
	}
	if reg.Archetype(name) == nil {
		return fmt.Errorf("stego registry curate refuses the archetype %s: the registry checkout holds no archetype %s", name, name)
	}
	var faults []string
	archetype, err := registry.Curate(reg, name)
	var curateErr *registry.CurateError
	switch {
	case errors.As(err, &curateErr):
		faults = append(faults, curateErr.Faults...)
		archetype = reg.Archetype(name)
	case err != nil:
		return err
	}
	resolution, portFaults := archetypePorts(reg, archetype)
	faults = append(faults, portFaults...)
	if len(faults) > 0 {
		return &registry.CurateError{Archetype: name, Faults: faults}
	}
	fmt.Fprintf(stdout, "Accepted the archetype %s at version %s\n", name, archetype.Version)
	answered := map[string]string{}
	for _, bindings := range resolution.Bindings {
		maps.Copy(answered, bindings)
	}
	for _, port := range slices.Sorted(maps.Keys(answered)) {
		fmt.Fprintf(stdout, "  port %s: provided by %s\n", port, answered[port])
	}
	if len(archetype.DefaultConcerns) > 0 {
		fmt.Fprintf(stdout, "  default concerns: %s\n", strings.Join(archetype.DefaultConcerns, ", "))
	}
	return nil
}

// archetypePorts resolves the ports of the archetype's component set, its components, its default_auth and its
// default concerns, with its default providers, and gives a fault for each required port with no provider or with
// more than one, naming the port and every component involved (ST-SUP-UC03-R01).
func archetypePorts(reg *registry.Registry, archetype *registry.Archetype) (*ports.Resolution, []string) {
	set := map[string]*registry.Component{}
	var faults []string
	for _, name := range slices.Concat(archetype.Components, []string{archetype.DefaultAuth}, archetype.DefaultConcerns) {
		if name == "" {
			continue
		}
		component := reg.Component(name)
		if component == nil {
			faults = append(faults, fmt.Sprintf("the archetype %s names the component %s, which the registry does not hold", archetype.Name, name))
			continue
		}
		set[name] = component
	}
	resolution, err := ports.Resolve(ports.ResolveInput{Components: set, ArchetypeBindings: archetype.Bindings})
	var resolveErr *ports.ResolutionError
	switch {
	case errors.As(err, &resolveErr):
		for _, binding := range resolveErr.InvalidBinding {
			if _, held := set[binding.BoundTo]; !held && binding.Component != "" {
				faults = append(faults, fmt.Sprintf("the port %s, which %s requires, has no provider in the archetype %s: its default provider %s is not a component of the archetype", binding.Port, binding.Component, archetype.Name, binding.BoundTo))
				continue
			}
			faults = append(faults, binding.Error())
		}
		for _, unresolved := range resolveErr.Unresolved {
			if len(unresolved.Providers) == 0 {
				faults = append(faults, fmt.Sprintf("the port %s, which %s requires, has no provider in the archetype %s", unresolved.Port, unresolved.Component, archetype.Name))
				continue
			}
			faults = append(faults, fmt.Sprintf("the port %s, which %s requires, has no default provider in the archetype %s; %s provides it, so name it under bindings", unresolved.Port, unresolved.Component, archetype.Name, strings.Join(unresolved.Providers, ", ")))
		}
		for _, ambiguous := range resolveErr.Ambiguous {
			faults = append(faults, fmt.Sprintf("the port %s, which %s requires, has more than one provider in the archetype %s and no default provider: %s", ambiguous.Port, ambiguous.Component, archetype.Name, strings.Join(ambiguous.Providers, ", ")))
		}
	case err != nil:
		faults = append(faults, err.Error())
	}
	if resolution == nil {
		resolution = &ports.Resolution{}
	}
	return resolution, faults
}
