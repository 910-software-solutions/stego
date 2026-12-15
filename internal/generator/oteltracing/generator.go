// Package oteltracing generates the part of the otel-tracing component that varies with the declaration: runtime.go,
// the constructor of the service's telemetry runtime with the declared service name, which the compiler wires into
// the process. The telemetry runtime itself (bounded HTTP and gRPC tracing, the client, command, database,
// controller, startup, outbox and browser-relay signals, OTLP export and the local lines) is the same for every
// declaration, so it is the runtime library's package registry/runtime/tracing (ST-SUP-RC17, ST-STD-RUNTIME-R05).
package oteltracing

import (
	"bytes"
	_ "embed"
	"fmt"
	"github.com/910-software-solutions/stego/internal/gen"
	"go/format"
	"path"
	"text/template"
)

//go:embed runtime.go.tmpl
var source string

type Generator struct{}

// MinimumGoVersion is the Go version of the runtime library, whose package tracing the emitted runtime.go imports.
func (*Generator) MinimumGoVersion() string { return "1.26.12" }
func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	if len(ctx.ComponentConfig) != 0 {
		return fmt.Errorf("otel-tracing has no component settings")
	}
	return gen.ValidateTracingService(ctx.ServiceName)
}
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	tmpl, err := template.New("runtime.go").Parse(source)
	if err != nil {
		return nil, nil, err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, struct{ Package, Service, Constructor string }{path.Base(ctx.OutputNamespace), ctx.ServiceName, serviceConstructor(ctx)}); err != nil {
		return nil, nil, err
	}
	code, err := format.Source(output.Bytes())
	if err != nil {
		return nil, nil, err
	}
	files := []gen.File{{Path: path.Join(ctx.OutputNamespace, "runtime.go"), Content: code}}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	loggerIndex := 0
	wiring := &gen.Wiring{HTTPErrorLogger: &loggerIndex, Imports: []string{ctx.OutputNamespace}, Constructors: []string{path.Base(ctx.OutputNamespace) + ".NewTracingRuntime()"}, ConstructorResources: map[int][]gen.Resource{0: {gen.OptionalSQLDatabase}}, ConstructorReturnsError: map[int]bool{0: true}, ConstructorDeferCalls: map[int]string{0: "Close()"}, Middlewares: []gen.MiddlewareSpec{{ConstructorIndex: 0, WrapExpr: "%s.Route(%s)"}}, OuterMiddlewares: []gen.MiddlewareSpec{{ConstructorIndex: 0, WrapExpr: "%s.Handler(%s)"}}, GoModRequires: map[string]string{
		"go.opentelemetry.io/otel/metric": "v1.47.0", "go.opentelemetry.io/otel/sdk/metric": "v1.47.0", "go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc": "v1.47.0",
		"go.opentelemetry.io/otel/log": "v1.47.0", "go.opentelemetry.io/otel/sdk/log": "v1.47.0", "go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc": "v0.23.0",
		"go.opentelemetry.io/otel": "v1.47.0", "go.opentelemetry.io/otel/trace": "v1.47.0", "go.opentelemetry.io/otel/sdk": "v1.47.0", "go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc": "v1.47.0", "google.golang.org/grpc": "v1.83.2", "github.com/felixge/httpsnoop": "v1.0.4", "go.opentelemetry.io/proto/otlp": "v1.11.0", "google.golang.org/protobuf": "v1.36.12",
	}}
	serviceEvents(wiring, 0)
	return files, wiring, nil
}
