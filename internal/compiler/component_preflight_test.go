package compiler

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/controller"
	"github.com/910-software-solutions/stego/internal/generator/jwtauth"
	"github.com/910-software-solutions/stego/internal/generator/kafkaproducer"
	"github.com/910-software-solutions/stego/internal/generator/keycloakprovider"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesclient"
	"github.com/910-software-solutions/stego/internal/generator/outbox"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/generator/postgresclient"
	"github.com/910-software-solutions/stego/internal/generator/restapi"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestComponentPreflightMatchesDirectGeneration(t *testing.T) {
	t.Run("ST-GEN-INV20-T each component's input check refuses what its generator refuses, with the same fault", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			generator gen.Generator
			ctx       gen.Context
			want      string
		}{
			{"controller settings", new(controller.Generator), gen.Context{OutputNamespace: "controller", ComponentConfig: map[string]any{"unexpected": true}}, "no component settings"},
			{"Keycloak transport", new(keycloakprovider.Generator), gen.Context{OutputNamespace: "keycloak", ModuleName: "example.com/service"}, "requires the generated HTTP"},
			{"Kubernetes transport", new(kubernetesclient.Generator), gen.Context{OutputNamespace: "kube", ModuleName: "example.com/service"}, "requires the generated HTTP"},
			{"PostgreSQL client path", new(postgresclient.Generator), gen.Context{OutputNamespace: "../client"}, "canonical relative path"},
			{"outbox path", new(outbox.Generator), gen.Context{OutputNamespace: "../outbox"}, "canonical relative path"},
			{"storage without commands and queries", new(postgresadapter.Generator), gen.Context{Entities: []types.Entity{{Name: "Record"}}}, "ST-SUP-RC20-OC39"},
			{"JWT header", new(jwtauth.Generator), gen.Context{ComponentConfig: map[string]any{"header": "Bad Header"}}, "invalid authentication header"},
			{"JWT claim", new(jwtauth.Generator), gen.Context{ComponentConfig: map[string]any{"roles_claim": "roles..name"}}, "dotted claim path"},
			{"REST observation owner", new(restapi.Generator), gen.Context{Entities: []types.Entity{{Name: "Record", Observations: map[string][]string{"worker": {"status"}}}}, Collections: []types.Collection{{Name: "records", Entity: "Record"}}}, "observation ownership"},
			{"Kafka without the outbox", new(kafkaproducer.Generator), gen.Context{OutputNamespace: "publisher"}, "outbox component"},
		} {
			t.Run(test.name, func(t *testing.T) {
				validator, ok := test.generator.(gen.ContextValidator)
				if !ok {
					t.Fatal("component has no preflight check")
				}
				checked := validator.ValidateContext(test.ctx)
				if checked == nil || !strings.Contains(checked.Error(), test.want) {
					t.Fatal("preflight accepted invalid inputs", checked)
				}
				files, wiring, err := test.generator.Generate(test.ctx)
				if err == nil || err.Error() != checked.Error() || files != nil || wiring != nil {
					t.Fatal("direct generation did not use the same input check", err)
				}
			})
		}
	})
}
