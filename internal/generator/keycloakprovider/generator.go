// Package keycloakprovider generates a realm-bound Keycloak provider.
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
	data := struct {
		Package, Transport, UnicodeValidation, Auth, Controller string
		Managed                                                 []managedKind
		LegacyKinds                                             bool
	}{path.Base(ctx.OutputNamespace), path.Join(ctx.ModuleName, ctx.OutDirName, ctx.PeerNamespaces["http-application"], "client"), gen.UnicodeEscapeValidation, ctx.AuthPackage, "", kinds, false}
	for _, kind := range kinds {
		if kind.LegacyClientID {
			data.LegacyKinds = true
		}
	}
	var files []gen.File
	names := []string{"client.go", "models.go", "clients.go", "service_accounts.go", "roles.go", "scopes.go", "mappers.go", "client_configuration.go", "native_clients.go", "native_access.go", "browser_clients.go", "browser_access.go", "service_account_tokens.go", "access_lifecycle.go", "service_account_access.go", "ownership_migration.go"}
	if len(kinds) != 0 {
		names = append(names, "managed_clients.go")
	}
	if ns := ctx.PeerNamespaces["controller"]; ns != "" {
		// The controller runtime that the lifecycle files use is the runtime library's package (ST-STD-RUNTIME-R05).
		data.Controller = "github.com/910-software-solutions/stego/registry/runtime/controller"
		names = append(names, "client_cursor.go", "client_lifecycle.go", "lifecycle_gate.go", "native_lifecycle.go", "browser_lifecycle.go", "service_account_lifecycle.go")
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
