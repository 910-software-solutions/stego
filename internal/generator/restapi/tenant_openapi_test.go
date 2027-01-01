package restapi

import (
	"context"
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
		ctx = onRuntime(ctx)
		ctx.Tenancy = tenancy
		data, err := new(Generator).OpenAPIDocument(ctx)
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
		return &gen.Tenancy{Key: "tenant_id", Provisioning: &types.TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "retire", Admin: "admin", SelfService: self}}
	}
	t.Run("ST-SUP-RC20-OC35-T05 Each operation requires Stego-Tenant and gives its two refusals", func(t *testing.T) {
		doc, operations := document(t, pooled(nil)), 0
		for path, item := range doc.Paths.Map() {
			for method, op := range item.Operations() {
				if strings.HasPrefix(path, "/api/todo/v1/stego/my-") {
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
	t.Run("ST-SUP-RC20-OC35-T06 The document gives the list of the own tenants, and the opening of one only with self-service, with no Stego-Tenant", func(t *testing.T) {
		const path = "/api/todo/v1/stego/my-tenants"
		if item := document(t, pooled(nil)).Paths.Value(path); item == nil || item.Get == nil || item.Get.OperationID != "listMyTenants" || item.Post != nil {
			t.Fatalf("with no self-service the document gives %+v, want the list alone", item)
		}
		item := document(t, pooled(&types.SelfService{Permission: "open_tenant"})).Paths.Value(path)
		if item == nil || item.Get == nil || item.Post == nil || item.Post.OperationID != "openMyTenant" {
			t.Fatalf("with self-service the document gives %+v, want the list and the opening", item)
		}
		if account := item.Get.Responses.Value("200").Value.Content.Get("application/json").Schema.Value.Properties["account"]; account == nil || !account.Value.Nullable {
			t.Errorf("the list describes the account of the caller as %+v, want a member that can be null", account)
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
	t.Run("ST-SUP-RC20-OC35-T10 The document gives the caller's own account and the changes of its sign-ins, with no Stego-Tenant and the token as a secret", func(t *testing.T) {
		doc := document(t, pooled(nil))
		for route, want := range map[string]struct{ id, codes string }{
			"GET /my-account":                             {"getMyAccount", "200 401 429 500 503"},
			"POST /my-account/sign-ins":                   {"addMySignIn", "200 201 400 401 409 429 500 503"},
			"POST /my-account/sign-ins/{signInId}/detach": {"detachMySignIn", "200 401 404 409 429 500 503"},
		} {
			method, path, _ := strings.Cut(route, " ")
			item := doc.Paths.Value("/api/todo/v1/stego" + path)
			if item == nil || item.GetOperation(method) == nil {
				t.Fatalf("the document has no %s", route)
			}
			op := item.GetOperation(method)
			var codes []string
			for code := range op.Responses.Map() {
				codes = append(codes, code)
			}
			if slices.Sort(codes); op.OperationID != want.id || strings.Join(codes, " ") != want.codes {
				t.Errorf("%s is %s with the answers %v, want %s with %s", route, op.OperationID, codes, want.id, want.codes)
			}
			for _, p := range op.Parameters {
				if p.Value.Name == "Stego-Tenant" {
					t.Errorf("%s takes the header Stego-Tenant", route)
				}
			}
			if op.RequestBody != nil && !op.RequestBody.Value.Content.Get("application/json").Schema.Value.Properties["token"].Value.WriteOnly {
				t.Errorf("%s does not mark the token as a secret", route)
			}
		}
	})
	t.Run("ST-SUP-RC20-OC35-T07 The CORS default lets a page of a listed origin name the tenant, and not in a service with one tenant", func(t *testing.T) {
		for pooled, want := range map[bool]string{false: `allowedHeaders = "Content-Type,Authorization,If-Match,If-None-Match"`, true: `allowedHeaders = "Content-Type,Authorization,If-Match,If-None-Match,Stego-Tenant"`} {
			file, err := generateCORS("internal/api", pooled, false)
			if err != nil || !strings.Contains(string(file.Bytes()), want) {
				t.Errorf("with pooled tenancy %t the default is not %s (%v)", pooled, want, err)
			}
		}
	})
}
