package postgresadapter_test

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestPublicBodies holds the ledger digests over the move of the tables of the runtime from public to the schema stego
// (ST-SUP-RC01-OC51): a database where a release before applied a migration keeps the digest of its body.
func TestPublicBodies(t *testing.T) {
	t.Run("ST-SUP-RC01-OC51-T02 Each migration whose body names a table of the runtime accepts the digest of the body that named it in public, and no other migration changes", func(t *testing.T) {
		seal := sealSteps("seal", "sealtenancy", false)
		seal.SchemaChanges = append(seal.SchemaChanges, types.SchemaChange{ID: "vault-title-drop", Kind: "drop", Entity: "Vault", Field: "title", Definition: "string, first"})
		seal.SchemaHistory = append(seal.SchemaHistory, types.SchemaStep{Change: "vault-title-drop", Phase: "expand"}, types.SchemaStep{Change: "vault-title-drop", Phase: "contract"})
		seal.Entities[0].Fields = seal.Entities[0].Fields[1:]
		services := append([]gen.Context{boardSteps("steps", "stepstenancy"), seal, boardCodeContract("codecontract", "codecontracttenancy"),
			boardRetypeContract("rcontract", "rcontracttenancy"), dropContract("dropc", "dropctenancy"), invariantContract("invc", "invctenancy"),
			unfollowsRelease("unf", "unftenancy", "expand", "contract")}, markReleases()...)
		// The digests that the generator gave these migrations at 53a261479, the last one with the tables in public.
		want := map[string]string{
			"seal step_0004_vault-title-drop_contract":              "9a320017f645ce422c885454ee16b02f8259362d4969b5a941ea76808cdb5262",
			"codecontract step_0001_board-code-retype_expand_sync":  "2bff9aa6ca33e3d0a57d4918c1c304c239a91ae2274e88d1e4d7d3d9eafe0246",
			"rcontract step_0001_board-revision-retype_expand_sync": "f4d66e87fb6fac11b54361ea303a22734572659192ac44b54f488466290d38ab",
			"rcontract step_0002_tag-level-retype_expand_sync":      "cdbcfdf77c892a84afb2a48fa2ef0aac98ae67bef074219bcee5174be751a723",
			"dropc step_0004_board-legacy-drop_contract":            "c8178bd39ce12b01b9eb597f424ffdd441d5d99e3f7822323938f8723b5f253d",
			"dropc step_0005_board-rank-drop_contract":              "3ebdaf6db939ccacc9b701266ff3c844eeef05b3a22f08a835abe540c064690b",
			"dropc step_0006_pin-drop_contract":                     "6e16d4474998a4a9a967c00b330372f24c8d345bf7760496bb8efbb620358c9c",
			"invc step_0001_site-name-eu-unique_expand":             "fcedd2597ddd7931ac46ce598b3ab9160218620f7ee86421bc28d252cdfdfe55",
			"unf step_0006_leaf-ends_contract":                      "dd7a466f42a1d0dd9e4dd8da7f03dcf3f070940c7f56181793e9de44679c9af3",
			"unf step_0004_task-ends_contract":                      "831ac1aecbb73ca1eb71b2e0d4bc6ced5a70f787a7e8002fb449175a8db5c6bb",
			"unf step_0005_check-ends_contract":                     "56014d18aaa14ea15787395811cea2c50a8dacd02f7a8402b571317e7e1fd560",
			"marksdrop step_0001_label-scan_expand":                 "7e11fb906cc12ae8f755e4ce3fc5ba1c2186e3cf6344ae81ff3f3c8736289ef2",
		}
		runtime := regexp.MustCompile(`\b(public|stego)\.(stego_\w+|leases|attempt_counts|idempotency_\w+|audit_\w+|authz_\w+)\b`)
		for _, service := range services {
			service.PeerConfigs = map[string]map[string]any{gen.TenancyComponent: {"runtime_role": "probe_runtime", "owner_role": "probe_owner"}}
			files, _, err := new(postgresadapter.Generator).Generate(service)
			if err != nil {
				t.Fatal(err)
			}
			earlier, err := postgresadapter.EarlierDigests([]byte(generated(t, files, service.OutputNamespace+"/migrate.go")))
			if err != nil {
				t.Fatal(err)
			}
			for name, body := range migrationBodies(t, service) {
				key := service.OutputNamespace + " " + name
				names := runtime.FindAllStringSubmatch(body, -1)
				if slices.ContainsFunc(names, func(m []string) bool { return m[1] == "public" }) {
					t.Errorf("the body of %s names a table of the runtime in public:\n%s", key, body)
				}
				digest, listed := want[key]
				if listed != (len(names) > 0) {
					t.Errorf("the body of %s names the tables %v of the runtime, and the test holds its digest: %v", key, names, listed)
				}
				if before := postgresadapter.PublicSchemaBody(body); (before != body) != listed {
					t.Errorf("PublicSchemaBody changes the body of %s: %v, want %v", key, before != body, listed)
				}
				if sum := sha256.Sum256([]byte(body)); listed && (!slices.Contains(earlier[name], digest) || hex.EncodeToString(sum[:]) == digest) {
					t.Errorf("%s accepts the earlier digests %v, want %s among them", key, earlier[name], digest)
				}
				delete(want, key)
			}
		}
		for key := range want {
			t.Errorf("no service of the test has the migration %s", key)
		}
	})
}
