package declaration

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
)

func TestTenancyKey(t *testing.T) {
	t.Run("ST-DECL-UC05-R03-T05 A stated pooled tenancy with no key is refused, and one tenant needs no key", func(t *testing.T) {
		service, schema := td03Files(t)
		fault := expectOneFault(t, checkTD03(t, change(t, service, "  key: tenant_id\n", ""), schema), "tenancy-key", "must name the key")
		if fault.Path != "tenancy.key" {
			t.Errorf("want the fault at tenancy.key, got %+v", fault)
		}
		expectAccepted(t, faultsOf(readTD02(t, "tenancy: {kind: single, reason: one customer per deployment}\n")))
	})
	t.Run("ST-DECL-UC05-R03-T02 A tenancy that says how a request gives its tenant is refused, because there is one way", func(t *testing.T) {
		for key, value := range map[string]string{"claim": "org_id", "source": "membership", "members_from": "subject", "header": "X-Tenant-ID"} {
			_, undeclared, err := parser.ReadServiceDeclaration([]byte(td02+"tenancy: {kind: pooled, key: tenant_id, "+key+": "+value+"}\n"), "service.yaml")
			if err != nil || len(undeclared) != 1 || !strings.Contains(undeclared[0].Path, key) {
				t.Errorf("want the key %s refused as one that the declaration does not have, got %v and %v", key, undeclared, err)
			}
		}
	})
}

// provisioner is the controller of ST-DECL-INV20-T, complete in each field but its tenants.
func provisioner(tenants string) string {
	return "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: " + tenants + "}\n"
}

// withEntity adds an entity with the tenant given, and a collection over it with the operations given, to TD02.
func withEntity(entity, tenant, collection, operations string) string {
	service := strings.Replace(td02, "collections:\n", "  - name: "+entity+"\n    tenant: "+tenant+"\n    fields:\n      - {name: label, type: string}\ncollections:\n", 1)
	return service + "  " + collection + ":\n    entity: " + entity + "\n    operations: [" + operations + "]\n"
}

// plansBinding is a binding on plans at before_create that runs as the principal given.
func plansBinding(runsAs string) string {
	return "slots:\n  - collection: plans\n    slot: before_create\n    gate: [policy]\n    runs_as: " + runsAs + "\n"
}

func TestTenantlessPaths(t *testing.T) {
	t.Run("ST-DECL-INV20-T a controller with tenants none is refused, naming the controller", func(t *testing.T) {
		faults := built(faultsOf(readTD02(t, provisioner("none"))))
		if len(faults) != 1 || faults[0].Found != "none" || !strings.Contains(faults[0].Message, `"provisioner"`) {
			t.Fatalf("want one fault that names the controller provisioner, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV20-T a collection over a system entity is refused, naming the collection and the entity", func(t *testing.T) {
		faults := faultsOf(readDeclaration(t, withEntity("Region", "system", "regions", "read, list")))
		if len(faults) != 1 || !strings.Contains(faults[0].Message, `"regions"`) || !strings.Contains(faults[0].Message, `"Region"`) {
			t.Fatalf("want one fault that names regions and Region, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV20-T a tenant binding that writes a shared entity is refused, naming the binding", func(t *testing.T) {
		faults := faultsOf(readDeclaration(t, withEntity("Plan", "shared", "plans", "create")+plansBinding("tenant")))
		if len(faults) != 1 || faults[0].Path != "slots[0].runs_as" || !strings.Contains(faults[0].Message, `"plans"`) {
			t.Fatalf("want one fault that names the binding on plans, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV20-T the form of a controller with tenants each is accepted", func(t *testing.T) {
		if faults := built(faultsOf(readTD02(t, provisioner("each")))); len(faults) != 0 {
			t.Fatalf("want no fault, got %+v", faults)
		}
	})
	t.Run("ST-DECL-INV20-T the binding on plans that runs as system is accepted", func(t *testing.T) {
		if faults := faultsOf(readDeclaration(t, withEntity("Plan", "shared", "plans", "create")+plansBinding("system"))); len(faults) != 0 {
			t.Fatalf("want no fault, got %+v", faults)
		}
	})
}

func TestTenantlessPath(t *testing.T) {
	cases := []struct {
		name, service string
		satisfies     bool
	}{
		{"a controller with tenants none", td02 + provisioner("none"), true},
		{"a collection over a system entity", withEntity("Region", "system", "regions", "read"), true},
		{"a tenant binding on a collection with create over a shared entity", withEntity("Plan", "shared", "plans", "create") + plansBinding("tenant"), true},
		{"a controller with tenants each", td02 + provisioner("each"), false},
		{"a collection over an owned entity", withEntity("Region", "owned", "regions", "read"), false},
		{"the binding run as system", withEntity("Plan", "shared", "plans", "create") + plansBinding("system"), false},
	}
	for _, c := range cases {
		t.Run("ST-DECL-SP03-T "+c.name, func(t *testing.T) {
			if got := TenantlessPath(readDeclaration(t, c.service)); got != c.satisfies {
				t.Fatalf("TenantlessPath = %v, want %v", got, c.satisfies)
			}
		})
	}
}
