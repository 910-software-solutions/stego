package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestDecideWithNoTenant(t *testing.T) {
	ctx := context.Background()
	service := Resource{Type: "service", ID: "shop"}
	runtime := func(t *testing.T, provider Decision, floor Floor) *Runtime {
		t.Helper()
		queue, err := outbox.New(fakeDB(t), outbox.Options{})
		if err != nil {
			t.Fatal(err)
		}
		rt, err := New(Config{Provider: provider, DB: fakeDB(t), Schema: "public", Outbox: queue, Floor: floor})
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	t.Run("ST-SUP-RP06-LC17-T03 A Decision for open or admins serves no other action and no other tenant", func(t *testing.T) {
		rt := runtime(t, &recorder{allow: func(EvaluationRequest) bool { return true }}, &floorSeq{})
		actions := []tenant.RequestAction{tenant.ProvisionAction, tenant.RetireAction, tenant.AdminsAction, tenant.OpenAction}
		for _, action := range actions {
			decision, ok, err := rt.DecideTenantFor(ctx, mustPerson(t, "u-1"), action, "manage", "ta", service)
			if err != nil || !ok {
				t.Fatalf("the allowed %s gave %v, %t, %v", action, decision, ok, err)
			}
			for _, asked := range actions {
				if _, err := tenant.New(tenant.Requested(asked, "ta", decision)); (err == nil) != (asked == action) {
					t.Errorf("the Decision for %s asked for %s gave %v", action, asked, err)
				}
			}
			if _, err := tenant.New(tenant.Requested(action, "tb", decision)); err == nil {
				t.Errorf("the Decision for %s of ta serves tb", action)
			}
		}
		if _, _, err := rt.DecideTenantFor(ctx, mustPerson(t, "u-1"), "delete", "manage", "ta", service); err == nil {
			t.Error("an action that is none of the four was decided")
		}
	})
	t.Run("ST-SUP-RP06-LC17-T04 A caller with no tenant is decided at the floor of the port, on the service-level resource only", func(t *testing.T) {
		operator := mustPerson(t, "operator")
		fake := &recorder{allow: func(r EvaluationRequest) bool { return r.Subject == operator.Subject() }}
		// The database of the runtime serves no statement, so a read of a table fails the decision.
		floor := &floorSeq{tokens: []Token{tok(9)}}
		rt := runtime(t, fake, floor)
		if _, ok, err := rt.DecideTenantFor(ctx, operator, tenant.ProvisionAction, "add_tenant", "ta", service); err != nil || !ok {
			t.Fatalf("the operator got %t, %v", ok, err)
		}
		if ok, err := rt.DecideServiceFor(ctx, operator, "list_tenants", service); err != nil || !ok {
			t.Fatalf("the list of the operator gave %t, %v", ok, err)
		}
		for i, permission := range []string{"add_tenant", "list_tenants"} {
			got := fake.evaluations[i]
			if got.Action.Name != permission || got.Resource != service || atLeast(t, got.Consistency) != tok(9) {
				t.Errorf("the provider got %+v, want %s on the service at the floor t-9", got, permission)
			}
		}
		if decision, ok, err := rt.DecideTenantFor(ctx, mustPerson(t, "member"), tenant.ProvisionAction, "add_tenant", "ta", service); err != nil || ok || decision != nil {
			t.Errorf("another person got %v, %t, %v, want a deny with no Decision", decision, ok, err)
		}
		if ok, err := rt.DecideServiceFor(ctx, mustPerson(t, "member"), "list_tenants", service); err != nil || ok {
			t.Errorf("another person got %t, %v on the list, want a deny", ok, err)
		}
		asked := len(fake.evaluations)
		qualified, err := NewResource(mustTenant(t, "ta"), "service", "shop")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := rt.DecideTenantFor(ctx, operator, tenant.ProvisionAction, "add_tenant", "ta", qualified); !errors.Is(err, ErrQualifiedService) {
			t.Errorf("the resource of one tenant gave %v, want ErrQualifiedService", err)
		}
		if _, err := rt.DecideServiceFor(ctx, operator, "list_tenants", qualified); !errors.Is(err, ErrQualifiedService) {
			t.Errorf("the list on the resource of one tenant gave %v, want ErrQualifiedService", err)
		}
		if _, _, err := rt.DecideTenantFor(ctx, Principal{}, tenant.ProvisionAction, "add_tenant", "ta", service); err == nil {
			t.Error("a zero principal was decided")
		}
		if _, _, err := rt.DecideTenantFor(ctx, operator, tenant.OpenAction, "add_tenant", "", service); err == nil {
			t.Error("a request with no tenant ID was decided")
		}
		if len(fake.evaluations) != asked {
			t.Error("a refused request reached the provider")
		}
		// With no floor yet the decision is fully consistent.
		if _, ok, err := runtime(t, fake, &floorSeq{}).DecideTenantFor(ctx, operator, tenant.RetireAction, "remove_tenant", "ta", service); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if got := fake.evaluations[len(fake.evaluations)-1]; !got.Consistency.IsFresh() {
			t.Errorf("with a zero floor the consistency is %s, want fresh", got.Consistency)
		}
	})
}

func TestSubjectsOf(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP06-LC05-T09 The provider reads the subjects of one relation of one resource, at full consistency, and tells when it cannot name each", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		of := func(name string) Tuple { return Tuple{Resource: doc("1"), Relation: "viewer", Subject: user(name)} }
		read := func(limit int) ([]string, bool) {
			t.Helper()
			subjects, whole, err := db.provider.SubjectsOf(ctx, doc("1"), "viewer", limit)
			if err != nil {
				t.Fatal(err)
			}
			names := make([]string, len(subjects))
			for i, subject := range subjects {
				names[i] = subject.String()
			}
			slices.Sort(names)
			return names, whole
		}
		// The server takes the largest limit.
		if names, whole := read(MaxSubjects); len(names) != 0 || !whole {
			t.Fatalf("with no tuple the read gave %v, %t", names, whole)
		}
		// Each write is read at once with no token, and the tuple of another resource and relation is not.
		if _, err := db.provider.Touch(ctx, []Tuple{of("alice"), of("bob"),
			{Resource: doc("2"), Relation: "viewer", Subject: user("carol")}, {Resource: doc("1"), Relation: "owner", Subject: user("dave")}}, nil); err != nil {
			t.Fatal(err)
		}
		if names, whole := read(2); !slices.Equal(names, []string{"user:alice", "user:bob"}) || !whole {
			t.Errorf("the read gave %v, %t, want alice and bob", names, whole)
		}
		if names, whole := read(1); len(names) != 1 || whole {
			t.Errorf("a read past its limit gave %v, %t, want one subject and not the whole", names, whole)
		}
		// The members of a group are holders that no list of persons names.
		group := Tuple{Resource: doc("1"), Relation: "viewer", Subject: Subject{Type: "group", ID: "staff"}, SubjectRelation: "member"}
		if _, err := db.provider.Touch(ctx, []Tuple{group}, nil); err != nil {
			t.Fatal(err)
		}
		if names, whole := read(10); !slices.Equal(names, []string{"user:alice", "user:bob"}) || whole {
			t.Errorf("with a group the read gave %v, %t, want the two persons and not the whole", names, whole)
		}
		for _, bad := range []struct {
			resource Resource
			relation string
			limit    int
		}{{doc("1"), "", 1}, {Resource{Type: "document", ID: "plain"}, "viewer", 1}, {doc("1"), "viewer", 0},
			{doc("1"), "viewer", MaxSubjects + 1}} {
			if _, _, err := db.provider.SubjectsOf(ctx, bad.resource, bad.relation, bad.limit); !IsRefused(err) {
				t.Errorf("the read of %+v gave %v, want a refusal", bad, err)
			}
		}
	})
}
