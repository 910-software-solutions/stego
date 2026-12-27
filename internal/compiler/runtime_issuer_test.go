package compiler

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// The issuer need of an auth provider names the variable that the verifier of the service reads: the setting of the
// runtime library on the runtime data path, and the variable that the component states off it, where the service
// runs the verifier that the component emits (ST-DLV-Q26 (A)).
func TestIssuerNeedOfEachDataPath(t *testing.T) {
	const name = "ST-DLV-UC01-R01-T06 The issuer need of an auth provider names the variable that the verifier of the service reads, on the runtime data path and off it"
	t.Run(name, func(t *testing.T) {
		reg, err := registry.Load(filepath.Join("..", "..", "registry"))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			provider    string
			runtimeData bool
			want        string
		}{
			{"jwt-auth", true, "STEGO_AUTHN_ISSUER"}, {"jwt-auth", false, "STEGO_AUTH_ISSUER"},
			{"rh-sso-auth", true, "STEGO_AUTHN_ISSUER"}, {"rh-sso-auth", false, "STEGO_AUTH_ISSUER"},
			{"oidc-auth", true, "STEGO_AUTHN_ISSUER"},
		} {
			component := reg.Components()[c.provider]
			if component == nil {
				t.Fatalf("the shipped registry holds no %s", c.provider)
			}
			before := slices.Clone(component.Needs)
			var stated []ComponentNeeds
			write := func(_ string, components []ComponentNeeds) (RequirementsFiles, error) {
				stated = components
				return RequirementsFiles{}, nil
			}
			if _, err := requirementsFiles(write, &types.ServiceDeclaration{Name: "orders"}, []string{c.provider},
				map[string]*registry.Component{c.provider: component}, map[string]gen.Generator{}, map[string]gen.Context{}, nil, c.runtimeData); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, need := range stated[0].Needs {
				if need.Kind == "identity issuer" {
					got = append(got, need.Variable)
				}
			}
			if !slices.Equal(got, []string{c.want}) {
				t.Errorf("%s with the runtime data path %t: the issuer need names %v, want %s", c.provider, c.runtimeData, got, c.want)
			}
			for i := range before {
				if component.Needs[i].Variable != before[i].Variable {
					t.Errorf("%s: the need %s of the registry changed", c.provider, before[i].Name)
				}
			}
		}
	})
}
