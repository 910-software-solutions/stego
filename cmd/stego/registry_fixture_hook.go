//go:build stegotesthook

package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"text/template"
	"text/template/parse"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/registry"
)

// A test build of stego (go build -tags stegotesthook) holds the generator code of the fixture components of
// ST-SUP-TD01, as the product build holds the generator code of the shipped components: one template generator,
// selected by each fixture component's name, renders the template data of the component's folder. A product build
// holds no part of this file.

// fixtureComponents are the names of the fixture components whose generator the test build holds.
var fixtureComponents = []string{"store-a", "auth-a", "api-a", "new-a", "new-b", "static-gen", "bypass-a", "plain-a", "beta-x", "st\u00f6re-a", "authz-copy", "authz-b"}

// opaqueComponent is the fixture component whose generator does not declare what it reads, as no product generator
// does yet: add and release warn that its reads were not checked (sec-78 F3).
const opaqueComponent = "opaque-a"

func init() {
	testGenerators = func(generators map[string]gen.Generator) {
		for _, name := range fixtureComponents {
			generators[name] = &templateGenerator{name: name}
		}
		generators[opaqueComponent] = &opaqueGenerator{inner: templateGenerator{name: opaqueComponent}}
	}
	// STEGO_TEST_GA_BEFORE_THE_BAR adds entries to the compiled-in list of the ga components of before the quality
	// bar, as a reviewed change of ladder.go would: name=digest, separated by commas (fix80e). A product build does
	// not compile this file, so it ignores the variable (sec-80f G3).
	for _, entry := range strings.Split(os.Getenv("STEGO_TEST_GA_BEFORE_THE_BAR"), ",") {
		if name, digest, found := strings.Cut(entry, "="); found {
			registry.AddGABeforeTheBar(name, digest)
		}
	}
}

// opaqueGenerator renders as templateGenerator does and has no Reads method (no gen.ReadsDeclarer).
type opaqueGenerator struct{ inner templateGenerator }

func (g *opaqueGenerator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	return g.inner.Generate(ctx)
}

// templateGenerator renders each file templates/<path>.tmpl of its component's template data to <namespace>/<path>
// with Go templates and the functions setting, port, slot, module, service and entity. When
// STEGO_TEST_GENERATOR_MARKER names a file, it appends its component's name to that file each time it runs, so that
// a test sees whether it ran.
type templateGenerator struct{ name string }

// templateFunctions are the functions a fixture template calls; reads gives none of their values.
func templateFunctions(ctx gen.Context) template.FuncMap {
	return template.FuncMap{
		"setting": func(name string) (string, error) {
			value, ok := ctx.ComponentConfig[name]
			if !ok {
				return "", fmt.Errorf("the setting %s is not in the context", name)
			}
			return fmt.Sprint(value), nil
		},
		"port":    func(name string) string { return ctx.PortBindings[name] },
		"slot":    func(name string) string { return name },
		"module":  func() string { return ctx.ModuleName },
		"service": func() string { return ctx.ServiceName },
		"entity": func() string {
			if len(ctx.Entities) == 0 {
				return ""
			}
			return ctx.Entities[0].Name
		},
	}
}

func (g *templateGenerator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if marker := os.Getenv("STEGO_TEST_GENERATOR_MARKER"); marker != "" {
		file, err := os.OpenFile(marker, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, nil, err
		}
		_, err = file.WriteString(g.name + "\n")
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, nil, err
		}
	}
	var files []gen.File
	wiring := &gen.Wiring{GoModRequires: map[string]string{}}
	for _, name := range slices.Sorted(maps.Keys(ctx.Templates)) {
		parsed, err := template.New(name).Funcs(templateFunctions(ctx)).Option("missingkey=error").Parse(string(ctx.Templates[name]))
		if err != nil {
			return nil, nil, err
		}
		var output bytes.Buffer
		if err := parsed.Execute(&output, nil); err != nil {
			return nil, nil, err
		}
		target := strings.TrimSuffix(strings.TrimPrefix(name, "templates/"), ".tmpl")
		if path.Base(target) == requirementsFile {
			for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
				required, version, found := strings.Cut(strings.TrimSpace(line), " ")
				if !found {
					return nil, nil, fmt.Errorf("%s: the line %q is not a module path and a version", name, line)
				}
				wiring.GoModRequires[required] = strings.TrimSpace(version)
			}
			continue
		}
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, target), Content: output.Bytes()})
	}
	return files, wiring, nil
}

// requirementsFile is the name of a rendered template that the template generator does not emit: each of its lines
// is a module path and a version that the component's code requires (gen.Wiring GoModRequires), as a product
// generator states them. The fixture authz-b requires the runtime library with it (ST-SUP-UC11-R04-T01).
const requirementsFile = "go.mod.require"

// Reads gives each setting, port and slot that the templates name in a call of setting, port or slot with a string
// literal, from their parse trees, without rendering them (gen.ReadsDeclarer).
func (g *templateGenerator) Reads(templates map[string][]byte) (gen.Reads, error) {
	found := map[string]map[string]bool{"setting": {}, "port": {}, "slot": {}}
	for _, name := range slices.Sorted(maps.Keys(templates)) {
		parsed, err := template.New(name).Funcs(templateFunctions(gen.Context{})).Parse(string(templates[name]))
		if err != nil {
			return gen.Reads{}, err
		}
		for _, tree := range parsed.Templates() {
			if tree.Tree != nil {
				collectReads(tree.Tree.Root, found)
			}
		}
	}
	return gen.Reads{
		Settings: slices.Sorted(maps.Keys(found["setting"])),
		Ports:    slices.Sorted(maps.Keys(found["port"])),
		Slots:    slices.Sorted(maps.Keys(found["slot"])),
	}, nil
}

// collectReads walks a template parse tree for calls of setting, port and slot with a string literal.
func collectReads(node parse.Node, found map[string]map[string]bool) {
	switch node := node.(type) {
	case *parse.ListNode:
		if node != nil {
			for _, child := range node.Nodes {
				collectReads(child, found)
			}
		}
	case *parse.ActionNode:
		collectReads(node.Pipe, found)
	case *parse.PipeNode:
		if node != nil {
			for _, command := range node.Cmds {
				collectReads(command, found)
			}
		}
	case *parse.CommandNode:
		if len(node.Args) == 2 {
			if function, ok := node.Args[0].(*parse.IdentifierNode); ok {
				if literal, ok := node.Args[1].(*parse.StringNode); ok && found[function.Ident] != nil {
					found[function.Ident][literal.Text] = true
				}
			}
		}
		for _, argument := range node.Args {
			collectReads(argument, found)
		}
	case *parse.IfNode:
		collectReads(node.Pipe, found)
		collectReads(node.List, found)
		if node.ElseList != nil {
			collectReads(node.ElseList, found)
		}
	case *parse.RangeNode:
		collectReads(node.Pipe, found)
		collectReads(node.List, found)
		if node.ElseList != nil {
			collectReads(node.ElseList, found)
		}
	case *parse.WithNode:
		collectReads(node.Pipe, found)
		collectReads(node.List, found)
		if node.ElseList != nil {
			collectReads(node.ElseList, found)
		}
	}
}
