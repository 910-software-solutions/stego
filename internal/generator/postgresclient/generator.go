// Package postgresclient generates the part of the postgres-client component that varies with the declaration: with
// an otel-tracing peer, telemetry.go, whose Traced gives the client Options the peer's operation tracer. The client
// itself (verified reads, the database lifecycle, the schema callback and the credential helpers) is the same for every
// declaration, so it is the runtime library's package registry/runtime/pgconn/pgclient (ST-SUP-RC19, ST-STD-RUNTIME-R05).
package postgresclient

import (
	"bytes"
	_ "embed"
	"github.com/910-software-solutions/stego/internal/gen"
	"go/format"
	"path"
	"text/template"
)

//go:embed telemetry.go.tmpl
var telemetrySource string

type Generator struct{}

// MinimumGoVersion is the Go version of the runtime library, whose package pgconn/pgclient a service of the
// component imports (it also covers the pinned pgx dependency).
func (*Generator) MinimumGoVersion() string { return "1.26.12" }

func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}

	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		return gen.ValidateGoPackageNamespace(peer)
	}
	return nil
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	tracing := ""
	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		tracing = path.Join(ctx.ModuleName, ctx.OutDirName, peer)
	}
	var files []gen.File
	if tracing != "" {
		tmpl, err := template.New("telemetry.go").Parse(telemetrySource)
		if err != nil {
			return nil, nil, err
		}
		var output bytes.Buffer
		if err = tmpl.Execute(&output, struct{ Package, Tracing string }{path.Base(ctx.OutputNamespace), tracing}); err != nil {
			return nil, nil, err
		}
		code, err := format.Source(output.Bytes())
		if err != nil {
			return nil, nil, err
		}
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "telemetry.go"), Content: code})
	}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	wiring := &gen.Wiring{GoModRequires: map[string]string{"github.com/jackc/pgx/v5": "v5.11.0"}}
	// The provisioning ledger and server identity move with the database
	// they describe. A backup that skips them loses the provisioned
	// resource records and the marker that detects a replaced server.
	wiring.BackupObjects = []gen.BackupObject{
		{Schema: "stego_provisioning", Name: "resources", Kind: "table"},
		{Schema: "stego_provisioning", Name: "server_identity", Kind: "table"},
	}
	return files, wiring, nil
}
