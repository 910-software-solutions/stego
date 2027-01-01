package main

import (
	"os"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/parser"
)

// guestsService is a service whose owner shares an engagement with a guest, and guestsSchema is its schema.
const (
	guestsService = `kind: service
name: tuner
archetype: rest-crud
language: go
base_path: /api/tuner/v1
authorization: {provider: spicedb, schema_path: schema.zed, subject_from_identity: user}
tenancy: {kind: pooled, key: tenant_id, provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}, guests: {permission: see_guests}}
entities:
  - name: Engagement
    resource_type: engagement
    permissions: {create: public, read: view, list: view, update: manage}
    public_reasons: {create: each member may start an engagement}
    relationships:
      - {relation: owner, subject_source: caller, subject_type: user}
    shares: {partner: {given_by: manage}}
    fields: [{name: title, type: string}]
collections:
  engagements: {entity: Engagement, operations: [create, read, list, update]}
`
	guestsSchema = `definition user {}
definition guest {}
definition service {
	relation admin: user
	relation operator: user
	permission provision = operator
	permission retire = operator
	permission see_guests = admin
}
definition engagement {
	relation owner: user
	relation partner: user | guest
	permission manage = owner
	permission view = owner + partner
}
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
`
)

func TestCompatGuestReach(t *testing.T) {
	// The declared schema of the head is on disk, and the one of the base comes with the base.
	warned := func(t *testing.T, baseSchema []byte, headSchema string) (string, error) {
		t.Helper()
		t.Chdir(t.TempDir())
		if err := os.WriteFile("schema.zed", []byte(headSchema), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("service.yaml", []byte(guestsService), 0o644); err != nil {
			t.Fatal(err)
		}
		head, err := parser.ParseServiceDeclaration("service.yaml")
		if err != nil {
			t.Fatal(err)
		}
		var stderr strings.Builder
		err = warnGuestReach(compiler.BaseCheck{Released: true}, compiler.BaseSource{Ref: "main", Declaration: []byte(guestsService), Schema: baseSchema}, head, &stderr)
		return stderr.String(), err
	}
	wider := strings.Replace(guestsSchema, "permission manage = owner\n", "permission manage = owner + partner\n", 1)
	t.Run("ST-DECL-INV134-T stego compat warns of a schema that opens more to the guests of today, and of nothing else", func(t *testing.T) {
		got, err := warned(t, []byte(guestsSchema), wider)
		if err != nil || strings.Count(got, "warning: ") != 1 || !strings.Contains(got, "the share partner of Engagement now opens update of Engagement too") {
			t.Errorf("want one warning of the update, got %q, %v", got, err)
		}
		for _, head := range []string{guestsSchema, wider} {
			if got, err := warned(t, []byte(wider), head); err != nil || got != "" {
				t.Errorf("want no warning, got %q, %v", got, err)
			}
		}
	})
	t.Run("ST-DECL-INV134-T stego compat stops when the base does not hold the schema that says what its guests reach", func(t *testing.T) {
		if _, err := warned(t, nil, guestsSchema); err == nil || !strings.Contains(err.Error(), "schema.zed") {
			t.Errorf("want an error that names schema.zed, got %v", err)
		}
	})
}

func TestValidateGuests(t *testing.T) {
	t.Run("ST-DECL-INV134-T stego validate gives what a share opens, and finds no fault in the guests", func(t *testing.T) {
		project := td02Project(t, guestsService)
		putFile(t, project, "schema.zed", guestsSchema)
		document, _ := validateJSON(t, project)
		for _, fault := range document.Faults {
			if strings.HasPrefix(fault.Path, "tenancy") || strings.HasPrefix(fault.Path, "entities") || strings.HasPrefix(fault.Path, "authorization") {
				t.Errorf("the guests give the fault %+v", fault)
			}
		}
		if got := reportedSetting(t, document, "entities[0].shares.partner.opens"); got.Value != "list of Engagement, read of Engagement" {
			t.Errorf("the share opens %q", got.Value)
		}
	})
}
