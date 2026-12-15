// Package controller generates the part of the controller component that varies with the declaration: Main with
// the service name, its probes and health endpoint, Monitor, and, when the service declares otel-tracing, the
// recorder that records the controller work through the service's tracing package. The reconciliation runtime, which
// is the same for every declaration, is the runtime library's package registry/runtime/controller
// (ST-SUP-RP02, ST-STD-RUNTIME-R05).
package controller

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"path"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
)

//go:embed telemetry.go.tmpl
var telemetrySource string

//go:embed process.go.tmpl
var processSource string

type Generator struct{}

func (*Generator) MinimumGoVersion() string { return "1.26.12" }

func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	if len(ctx.ComponentConfig) != 0 {
		return fmt.Errorf("controller has no component settings")
	}

	if tracing := ctx.PeerNamespaces["otel-tracing"]; tracing != "" {
		if err := gen.ValidateGoPackageNamespace(tracing); err != nil {
			return err
		}
		if ctx.ModuleName == "" {
			return fmt.Errorf("controller telemetry requires a module name")
		}
		if err := gen.ValidateTracingService(ctx.ServiceName); err != nil {
			return err
		}
	}
	return nil
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	var files []gen.File
	tracing := ""
	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		tracing = gen.TracingRuntimePackage
	}
	entries := []struct{ name, source string }{{"process.go", processSource + gen.EnvironmentGuardSource}}
	if tracing != "" {
		entries = append(entries, struct{ name, source string }{"telemetry.go", telemetrySource})
	}
	for _, entry := range entries {
		tmpl, err := template.New(entry.name).Parse(entry.source)
		if err != nil {
			return nil, nil, err
		}
		var output bytes.Buffer
		if err := tmpl.Execute(&output, struct{ Package, Tracing, Service string }{path.Base(ctx.OutputNamespace), tracing, ctx.ServiceName}); err != nil {
			return nil, nil, err
		}
		code, err := format.Source(output.Bytes())
		if err != nil {
			return nil, nil, err
		}
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, entry.name), Content: code})
	}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	return files, &gen.Wiring{}, nil
}
