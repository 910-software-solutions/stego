// Package httpapplication connects domain HTTP handlers to the generated runtime. The application factory gets
// the verifier alone and no storage (ST-SUP-RC10-OC31).
package httpapplication

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"path"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
)

// bodySource is the package body that the component emits: JSONBody over the runtime library's ReadJSONObject.
//
//go:embed body.go.tmpl
var bodySource string

type Generator struct{}

const mountPattern = "/"

func (*Generator) HTTPRoutes(gen.Context) ([]gen.HTTPRoute, error) {
	return []gen.HTTPRoute{{Pattern: mountPattern}}, nil
}

func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := validateApplicationContext(ctx); err != nil {
		return err
	}
	_, err := prepareResponses(ctx)
	return err
}

func validateApplicationContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	factory, ok := ctx.ComponentConfig["factory_package"].(string)
	if !ok || gen.ValidateGoImportNamespace(factory) != nil || factory == "" {
		return fmt.Errorf("http-application requires a module-relative factory_package")
	}
	if ctx.ModuleName == "" || ctx.AuthPackage == "" || ctx.PeerNamespaces["jwt-auth"] == "" {
		return fmt.Errorf("http-application requires the module name and the JWT verifier of jwt-auth")
	}
	// A factory must remain outside generated output to prevent an import cycle.
	if ctx.OutDirName != "" && (factory == ctx.OutDirName || strings.HasPrefix(factory, ctx.OutDirName+"/")) {
		return fmt.Errorf("application factory must be outside generated output")
	}

	if tracing := ctx.PeerNamespaces["otel-tracing"]; tracing != "" {
		if err := gen.ValidateGoPackageNamespace(tracing); err != nil {
			return err
		}
	}
	return nil
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := validateApplicationContext(ctx); err != nil {
		return nil, nil, err
	}
	responses, err := prepareResponses(ctx)
	if err != nil {
		return nil, nil, err
	}
	factory := ctx.ComponentConfig["factory_package"].(string)
	data := struct{ Package, Factory string }{path.Base(ctx.OutputNamespace), path.Join(ctx.ModuleName, factory)}
	// The bridge passes the application factory the verifier alone: no repository, no transactor, no resource
	// locker and no database handle, so hand-written code reaches storage only through command and query fills
	// (ST-SUP-RC10-OC31).
	bridge := `package {{.Package}}
import (
 "context"
 "sync"
 "errors"
 "net/http"
 application {{printf "%q" .Factory}}
 jwtauth "github.com/910-software-solutions/stego/registry/runtime/jwtauth"
)
// ManagedHandler adds application tasks and cleanup to the generated supervisor.
type ManagedHandler interface {http.Handler;Run(context.Context)error;Close()}
type Runtime struct {http.Handler;managed ManagedHandler;closeOnce sync.Once}
func(r *Runtime)Run(ctx context.Context)error{if r.managed!=nil{return r.managed.Run(ctx)};<-ctx.Done();return nil}
func(r *Runtime)Close(){r.closeOnce.Do(func(){if r.managed!=nil{r.managed.Close()}})}
// NewHandler connects application code to the verifier of the service. The factory gets no storage.
func NewHandler(verifier *jwtauth.Verifier) (*Runtime,error) {
 handler,err:=application.New(verifier)
 if err!=nil{return nil,err};if handler==nil{return nil,errors.New("application returned no handler")}
 managed,_:=any(handler).(ManagedHandler)
 _,hasRun:=any(handler).(interface{Run(context.Context)error})
 closer,hasClose:=any(handler).(interface{Close()})
 if hasRun!=hasClose{if hasClose{closer.Close()};return nil,errors.New("application lifecycle requires both Run and Close")}
 return &Runtime{Handler:handler,managed:managed},nil
}

`
	// The endpoint transport and the HTTPS client are the runtime library's packages httptransport and httpclient
	// (ST-STD-RUNTIME-R05): the component emits only the bridge and the response mappings, which vary with the
	// declaration.
	var files []gen.File
	tmpl, err := template.New("bridge.go").Parse(bridge)
	if err != nil {
		return nil, nil, err
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return nil, nil, err
	}
	code, err := format.Source(out.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("formatting HTTP application: %w", err)
	}
	files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "bridge.go"), Content: code})
	// JSONBody maps a request object onto its Go type with reflection, which the runtime library does not use
	// (ST-STD-RUNTIME-R01, ST-STD-RUNTIME-R02), so it stays emitted, in the package body, over ReadJSONObject of the
	// runtime library.
	jsonBody, err := format.Source([]byte(bodySource))
	if err != nil {
		return nil, nil, fmt.Errorf("formatting HTTP application body: %w", err)
	}
	files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "body", "body.go"), Content: jsonBody})
	responseFiles, err := renderResponses(ctx, responses)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, responseFiles...)
	ns := path.Base(ctx.OutputNamespace)
	wiring := &gen.Wiring{Imports: []string{ctx.OutputNamespace}, Constructors: []string{ns + ".NewHandler(verifierFromEnvironment)"}, ConstructorDeps: map[int][]string{0: {"verifierFromEnvironment"}}, ConstructorReturnsError: map[int]bool{0: true}, ConstructorDeferCalls: map[int]string{0: "Close()"}, BackgroundTasks: []int{0}, Routes: []string{fmt.Sprintf("mux.Handle(%q, handler)", mountPattern)}}
	if responses != nil {
		wiring.GoModRequires = map[string]string{"github.com/oapi-codegen/runtime": "v1.7.0", "github.com/oapi-codegen/nullable": "v1.1.0", "github.com/google/uuid": "v1.6.0"}
	}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	return files, wiring, nil
}
