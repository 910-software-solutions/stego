package compiler

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestArchitectureFeed(t *testing.T) {
	t.Run("ST-SUP-RC20-OC70-T15 The architecture page shows who may see the activity and the viewers of a row, and names neither for a service that serves none", func(t *testing.T) {
		in := archFixture(t)
		schema, err := declaration.CompileAuthzSchema("authz/schema.zed", []byte(strings.Replace(archFixtureSchema, "definition doc {",
			"definition service {\n\trelation auditor: user\n\tpermission see_deleted = auditor\n\tpermission see_erased = auditor\n}\n\ndefinition doc {\n\trelation historian: user\n\tpermission see_history = historian\n\tpermission see_viewers = historian", 1)))
		if err != nil {
			t.Fatal(err)
		}
		in.Schema = schema
		in.Service.Entities[0].Permissions["activity"], in.Service.Entities[0].Permissions["viewers"] = "see_history", "see_viewers"
		in.Service.Entities[0].ActivityAfterDelete, in.Service.Entities[0].ViewersAfterErasure = "see_deleted", "see_erased"
		in.Service.Tenancy = &types.Tenancy{Provisioning: &types.TenantProvisioning{ResourceType: "service", Provision: "see_deleted", Retire: "see_deleted"}}
		in.Service.Collections[0].Operations = append(in.Service.Collections[0].Operations, types.OpActivity, types.OpViewers)
		model, data := deriveFixture(t, in)
		for op, permission := range map[string]string{"activity": "doc#see_history", "viewers": "doc#see_viewers"} {
			subject := "operation:docs." + op
			if i := slices.IndexFunc(model.Access.Checks, func(c ArchCheck) bool { return c.Subject == subject }); i < 0 || model.Access.Checks[i].Grants != "permission:"+permission {
				t.Errorf("the access matrix does not decide %s on %s: %+v", subject, permission, model.Access.Checks)
			}
			i := slices.IndexFunc(model.AuthzPoints, func(p ArchPoint) bool { return p.Element == subject })
			if i < 0 || strings.Contains(model.AuthzPoints[i].Text, "see_deleted on the service") != (op == "activity") {
				t.Errorf("the point of %s names the permission of a deleted row: %+v, want it on the activity only", subject, model.AuthzPoints)
			}
			if i >= 0 && strings.Contains(model.AuthzPoints[i].Text, "see_erased on the service") != (op == "viewers") {
				t.Errorf("the point of %s names the permission of the erased viewers: %+v, want it on the viewers only", subject, model.AuthzPoints)
			}
			f := slices.IndexFunc(model.Flows, func(f ArchFlow) bool { return f.ID == "flow:docs."+op })
			if f < 0 || !slices.ContainsFunc(model.Flows[f].Exits, func(e ArchExit) bool { return strings.HasPrefix(e.Result, "404") }) {
				t.Errorf("the flow of %s does not give 404 on a deny", subject)
			}
		}
		view, err := RenderArchitectureView(data)
		if err != nil {
			t.Fatal(err)
		}
		_, none := deriveFixture(t, archFixture(t))
		plain, err := RenderArchitectureView(none)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []string{"activity", "viewers"} {
			if !bytes.Contains(view, []byte("data-op=\"operation:docs."+op+"\"")) || !bytes.Contains(view, []byte(">"+op+"</th>")) {
				t.Errorf("the page does not show that docs offers %s", op)
			}
			if bytes.Contains(plain, []byte(">"+op+"</th>")) {
				t.Errorf("the page of a service that serves no %s has a column for it", op)
			}
		}
	})
}
