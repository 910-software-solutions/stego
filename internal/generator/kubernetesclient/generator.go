// Package kubernetesclient is the generator of the kubernetes-client component. The bounded Kubernetes resource client
// is the runtime library's package registry/runtime/kubernetes (ST-STD-RUNTIME-R05), so the component emits no code: a
// fill or another component's code imports the runtime package and gives New the Trace option of a service with
// otel-tracing.
package kubernetesclient

import (
	"fmt"

	"github.com/910-software-solutions/stego/internal/gen"
)

type Generator struct{}

// ValidateContext requires a Go-safe output namespace and the http-application peer whose HTTPS client the
// component's contracts were written for.
func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return err
	}
	peer := ctx.PeerNamespaces["http-application"]
	if ctx.ModuleName == "" || peer == "" || gen.ValidateGoPackageNamespace(peer) != nil {
		return fmt.Errorf("kubernetes-client requires the generated HTTP application client")
	}
	return nil
}

// Generate validates the context and emits no file: the client is the runtime package gen.KubernetesRuntimePackage.
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	return nil, &gen.Wiring{}, nil
}
