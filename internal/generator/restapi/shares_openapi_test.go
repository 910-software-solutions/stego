package restapi

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/cliapplication"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
	"github.com/910-software-solutions/stego/internal/types"
)

// shareOperationIDs are the operations of the shares, and whether each selects a tenant.
var shareOperationIDs = map[string]bool{"shareRow": true, "withdrawShareInvitation": true, "acceptShare": false, "listShares": true, "endShare": true,
	"leaveShare": true, "listMyShares": false, "getGuestSharing": true, "setGuestSharing": true}

func TestShareDocument(t *testing.T) {
	var entity string
	document := func(t *testing.T, guests *types.TenantGuests) []byte {
		t.Helper()
		ctx := todoIdempotencyContext(types.OpCreate)
		ctx.Tenancy = &gen.Tenancy{Key: "tenant_id", Guests: guests,
			Provisioning: &types.TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "retire", Admin: "owner"}}
		if guests != nil {
			ctx.Entities = slices.Clone(ctx.Entities)
			entity = ctx.Entities[0].Name
			ctx.Entities[0].Shares = map[string]types.Share{"reader": {GivenBy: "manage"}, "partner": {GivenBy: types.ShareGivenByNobody}}
		}
		data, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data := document(t, &types.TenantGuests{Permission: "see_guests"})
	t.Run("ST-SUP-RC27-OC39-T05 The document gives the operations of the shares only when the declaration has guests, and each client is made from it", func(t *testing.T) {
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err == nil {
			err = doc.Validate(context.Background())
		}
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]*openapi3.Operation{}
		for path, item := range doc.Paths.Map() {
			for method, op := range item.Operations() {
				selected, ok := shareOperationIDs[op.OperationID]
				if !ok {
					continue
				}
				found[op.OperationID] = op
				selects := slices.ContainsFunc(op.Parameters, func(p *openapi3.ParameterRef) bool { return p.Value.Name == "Stego-Tenant" && p.Value.Required })
				keyed := slices.ContainsFunc(op.Parameters, func(p *openapi3.ParameterRef) bool { return p.Value.Name == "Idempotency-Key" && p.Value.Required })
				if selects != selected || keyed != (method == "POST" && op.OperationID != "acceptShare") {
					t.Errorf("%s %s: the tenant is required %t and the key %t", method, path, selects, keyed)
				}
				recent := strings.Contains(*op.Responses.Value("401").Value.Description, "auth.sign_in_not_recent")
				if want := op.OperationID == "shareRow" || op.OperationID == "endShare" || op.OperationID == "setGuestSharing"; recent != want {
					t.Errorf("%s states a recent sign-in %t, want %t", op.OperationID, recent, want)
				}
			}
		}
		if len(found) != len(shareOperationIDs) {
			t.Fatalf("the document has %d operations of the shares, want %d", len(found), len(shareOperationIDs))
		}
		body := func(id string) *openapi3.Schema {
			return found[id].RequestBody.Value.Content.Get("application/json").Schema.Value
		}
		if secret := body("acceptShare").Properties["secret"].Value; !secret.WriteOnly || secret.Extensions["x-sensitive"] != true {
			t.Error("the secret of the acceptance is not write-only")
		}
		if secret := found["shareRow"].Responses.Value("201").Value.Content.Get("application/json").Schema.Value.Properties["secret"].Value; secret.Extensions["x-sensitive"] != true {
			t.Error("the secret of the answer of an invitation is not marked")
		}
		// A share that nobody gives any more can be ended and not given.
		if got := body("shareRow").Properties["as"].Value.Enum; len(got) != 1 || got[0] != "reader" {
			t.Errorf("an invitation takes the shares %v", got)
		}
		if got := body("endShare").Properties; len(got["as"].Value.Enum) != 2 || got["entity"].Value.Enum[0] != entity || got["account"] == nil {
			t.Errorf("the end takes %v", got)
		}
		if text := string(data); !strings.Contains(text, "share.list_too_large") || !strings.Contains(text, "rate.search_limited") {
			t.Error("a list does not state the refusals of a guest")
		}
		if text := string(document(t, nil)); strings.Contains(text, "hareInvitation") || strings.Contains(text, "/stego/shares") || strings.Contains(text, "my-shares") || strings.Contains(text, "guest-sharing") || strings.Contains(text, "share.list_too_large") || strings.Contains(text, "rate.search_limited") {
			t.Error("the document of a service with no guests names an operation of the shares or a refusal of a guest")
		}
		client := gen.Context{ModuleName: "example.com/todo", OutDirName: "out", OutputNamespace: "sdk", ServiceName: "todo", ServiceOpenAPI: data, ComponentConfig: map[string]any{}}
		for _, g := range []gen.Generator{new(typescriptsdk.Generator), new(gosdk.Generator), new(cliapplication.Generator)} {
			files, _, err := g.Generate(client)
			if err != nil {
				t.Errorf("%T: %v", g, err)
				continue
			}
			var all strings.Builder
			for _, f := range files {
				all.Write(f.Bytes())
			}
			if !strings.Contains(all.String(), "/stego/share-invitations") {
				t.Errorf("%T makes no client of the shares", g)
			}
			if _, browser := g.(*typescriptsdk.Generator); browser {
				for _, want := range []string{"share.exists", "share.limit", "share.list_too_large", "share.guests_not_allowed", `"setGuestSharing"(input`, `"shareRow"(input`, `"listMyShares"(input`} {
					if !strings.Contains(all.String(), want) {
						t.Errorf("the TypeScript client has no %s", want)
					}
				}
			}
		}
	})
}
