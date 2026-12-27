package restapi

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestTenantDocument(t *testing.T) {
	document := func(t *testing.T, tenancy *gen.Tenancy) *openapi3.T {
		t.Helper()
		ctx := todoIdempotencyContext(types.OpCreate)
		ctx.Tenancy = tenancy
		data, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err == nil {
			err = doc.Validate(context.Background())
		}
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	pooled := func(self *types.SelfService) *gen.Tenancy {
		return &gen.Tenancy{Key: "tenant_id", Membership: true, Provisioning: &types.TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "retire", Admin: "admin", SelfService: self}}
	}
	t.Run("ST-SUP-RC20-OC35-T05 In a service with memberships each operation requires Stego-Tenant and gives its two refusals, and the document of a service with a claim has none of it", func(t *testing.T) {
		claim := pooled(&types.SelfService{Permission: "open_tenant"})
		claim.Membership = false
		if text, err := json.Marshal(document(t, claim)); err != nil || strings.Contains(string(text), "Stego-Tenant") || strings.Contains(string(text), "tenants") {
			t.Errorf("the document of a service with a claim names the header or the own tenants (%v)", err)
		}
		doc, operations := document(t, pooled(nil)), 0
		for path, item := range doc.Paths.Map() {
			for method, op := range item.Operations() {
				if path == "/api/todo/v1/stego/my-tenants" {
					continue
				}
				operations++
				i := slices.IndexFunc(op.Parameters, func(p *openapi3.ParameterRef) bool { return p.Value.Name == "Stego-Tenant" })
				if i < 0 || op.Parameters[i].Value.In != "header" || !op.Parameters[i].Value.Required {
					t.Errorf("%s %s does not require the header Stego-Tenant", method, path)
				}
				for code, want := range map[string]string{"400": "tenant.required", "403": "tenant.not_provisioned"} {
					if r := op.Responses.Value(code); r == nil || !strings.Contains(*r.Value.Description, want) {
						t.Errorf("%s %s has no answer %s with %s", method, path, code, want)
					}
				}
			}
		}
		// The six operations of the collection and the status of a revocation.
		if operations != 7 {
			t.Errorf("%d operations were checked, want 7", operations)
		}
	})
	t.Run("ST-SUP-RC20-OC35-T06 The document of a service with memberships gives the list of the own tenants, and the opening of one only with self-service, with no Stego-Tenant", func(t *testing.T) {
		const path = "/api/todo/v1/stego/my-tenants"
		if item := document(t, pooled(nil)).Paths.Value(path); item == nil || item.Get == nil || item.Get.OperationID != "listMyTenants" || item.Post != nil {
			t.Fatalf("with no self-service the document gives %+v, want the list alone", item)
		}
		item := document(t, pooled(&types.SelfService{Permission: "open_tenant"})).Paths.Value(path)
		if item == nil || item.Get == nil || item.Post == nil || item.Post.OperationID != "openMyTenant" {
			t.Fatalf("with self-service the document gives %+v, want the list and the opening", item)
		}
		for _, op := range item.Operations() {
			for _, p := range op.Parameters {
				if p.Value.Name == "Stego-Tenant" {
					t.Errorf("%s takes the header Stego-Tenant", op.OperationID)
				}
			}
		}
		for _, code := range []string{"201", "400", "404", "409", "503"} {
			if item.Post.Responses.Value(code) == nil {
				t.Errorf("the opening has no answer %s", code)
			}
		}
	})
	t.Run("ST-SUP-RC20-OC35-T07 The CORS default lets a page of a listed origin name the tenant only in a service with memberships", func(t *testing.T) {
		for membership, want := range map[bool]string{false: `allowedHeaders = "Content-Type,Authorization"`, true: `allowedHeaders = "Content-Type,Authorization,Stego-Tenant"`} {
			file, err := generateCORS("internal/api", membership)
			if err != nil || !strings.Contains(string(file.Bytes()), want) {
				t.Errorf("with the membership %t the default is not %s (%v)", membership, want, err)
			}
		}
	})
}
