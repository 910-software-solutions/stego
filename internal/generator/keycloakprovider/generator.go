// Package keycloakprovider generates the part of the keycloak-provider component that varies with the declaration:
// client.go, whose New opens the provider of the runtime library's package registry/runtime/keycloak with the
// platform of the service (the HTTPS client of its http-application component and the JWT verifier of its auth
// component), and, for declared managed-client kinds, managed_clients.go with their identity and binding helpers. The
// provider itself is the same for every declaration, so it is the runtime library's package (ST-SUP-RP19,
// ST-STD-RUNTIME-R05).
package keycloakprovider

import (
	"bytes"
	"embed"
	"fmt"
	"github.com/910-software-solutions/stego/internal/gen"
	"go/format"
	"path"
	"text/template"
)

//go:embed *.tmpl
var sources embed.FS

type Generator struct{}

// MinimumGoVersion is the Go version of the runtime library, whose package keycloak a service of the component
// imports.
func (*Generator) MinimumGoVersion() string { return "1.26.12" }
func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	_, err := parseManagedKinds(ctx)
	if err != nil {
		return err
	}
	peer := ctx.PeerNamespaces["http-application"]
	if ctx.ModuleName == "" || peer == "" || gen.ValidateGoPackageNamespace(peer) != nil {
		return fmt.Errorf("keycloak-provider requires the generated HTTP application client")
	}
	if ns := ctx.PeerNamespaces["controller"]; ns != "" {
		if err := gen.ValidateGoPackageNamespace(ns); err != nil {
			return err
		}
	}
	trusted := false
	for _, name := range []string{"jwt-auth", "rh-sso-auth"} {
		ns := ctx.PeerNamespaces[name]
		if ns != "" && gen.ValidateGoPackageNamespace(ns) == nil && ctx.AuthPackage == path.Join(ctx.ModuleName, ctx.OutDirName, ns) {
			trusted = true
		}
	}
	if !trusted {
		return fmt.Errorf("keycloak-provider requires the generated JWT verifier")
	}
	return nil
}
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	kinds, err := parseManagedKinds(ctx)
	if err != nil {
		return nil, nil, err
	}
	// The HTTPS client is the runtime library's package httpclient; with a telemetry peer, it reports the client
	// signals of each provider request, as the generated client of the http-application peer did.
	data := struct {
		Package, Auth string
		Tracing       bool
		Managed       []managedKind
	}{path.Base(ctx.OutputNamespace), ctx.AuthPackage, ctx.PeerNamespaces["otel-tracing"] != "", kinds}
	var files []gen.File
	names := []string{"client.go"}
	if len(kinds) != 0 {
		names = append(names, "managed_clients.go")
	}
	for _, name := range names {
		code, err := render(name, data)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, name), Content: code})
	}
	return files, &gen.Wiring{}, gen.ValidateNamespace(ctx.OutputNamespace, files)
}

// render executes the template of one emitted file with the data and formats the Go source.
func render(name string, data any) ([]byte, error) {
	input, err := sources.ReadFile(name + ".tmpl")
	if err != nil {
		return nil, err
	}
	t, err := template.New(name).Parse(string(input))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err = t.Execute(&out, data); err != nil {
		return nil, err
	}
	code, err := format.Source(out.Bytes())
	if err != nil {
		return nil, fmt.Errorf("keycloak-provider %s: %w", name, err)
	}
	return code, nil
}
