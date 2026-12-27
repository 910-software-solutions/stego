package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// granting is a recorder that is a GrantReader too: it answers each read of grants with the next of its pages.
type granting struct {
	recorder
	reads []GrantRequest
	pages []GrantResult
}

func (g *granting) Grants(_ context.Context, request GrantRequest) (GrantResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reads = append(g.reads, request)
	return g.pages[min(len(g.reads), len(g.pages))-1], nil
}

func TestGrants(t *testing.T) {
	ctx := context.Background()
	alice := mustPerson(t, "alice")
	grant := func(resource Resource, relation string, subject Subject) Tuple {
		return Tuple{Resource: resource, Relation: relation, Subject: subject}
	}

	t.Run("ST-SUP-RP06-LC28-T01 The grants of a principal are the rows of its tenant that name it on the relation itself, and no row of a group, of its own delegates, of a condition, of another relation, subject or tenant", func(t *testing.T) {
		// The schema of the tests, in which the delegates of a user can be viewers too.
		db := startSpiceDB(t, strings.Replace(fixtureSchema, "relation viewer: user | group#member\n\trelation banned", "relation viewer: user | user#delegate | group#member\n\trelation banned", 1))
		me, other := alice.Subject(), mustPerson(t, "bob").Subject()
		if _, err := db.provider.Touch(ctx, []Tuple{
			grant(doc("direct"), "viewer", me),
			grant(doc("both"), "viewer", me),
			grant(doc("both"), "owner", me),
			grant(doc("owned"), "owner", me),
			grant(doc("of-bob"), "viewer", other),
			// Alice is a member of the group, and the group is a viewer.
			grant(Resource{Type: "group", ID: qualify("t1", "team")}, "member", me),
			{Resource: doc("of-group"), Relation: "viewer", Subject: Subject{Type: "group", ID: qualify("t1", "team")}, SubjectRelation: "member"},
			{Resource: doc("of-delegates"), Relation: "viewer", Subject: me, SubjectRelation: "delegate"},
			// The same key and another one in a second tenant, and a tenant whose ID starts with that of the first.
			grant(docIn("t2", "direct"), "viewer", me),
			grant(docIn("t2", "other"), "viewer", me),
			grant(docIn("t11", "other"), "viewer", me),
			// A row of another type.
			grant(Resource{Type: "order", ID: qualify("t1", "order")}, "viewer", me),
		}, nil); err != nil {
			t.Fatal(err)
		}
		// A relationship with a caveat holds only in a context.
		if _, err := db.perms.WriteRelationships(ctx, &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{
			Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
			Relationship: &v1.Relationship{Resource: spiceObject("document", doc("in-region").ID), Relation: "reader",
				Subject: spiceSubject(me, ""), OptionalCaveat: &v1.ContextualizedCaveat{CaveatName: "has_region"}},
		}}}); err != nil {
			t.Fatal(err)
		}
		rt := newUnitRuntime(t, db.provider)
		handle := bindUnit(t, rt, nil, alice)
		for relation, want := range map[string][]string{"viewer": {"both", "direct"}, "owner": {"both", "owned"}, "reader": nil, "banned": nil} {
			found, err := handle.Grants(ctx, "document", relation, Page{})
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(found.Keys)
			if !slices.Equal(found.Keys, want) || !found.Next.IsZero() {
				t.Errorf("the grants of %s are %v (more %t), want %v and the end", relation, found.Keys, !found.Next.IsZero(), want)
			}
		}
		// The provider reads the rows of the tenant only, so there is no result to drop.
		if n := rt.DroppedResults(); n != 0 {
			t.Errorf("the handle dropped %d results, want none: the provider filters on the prefix of the tenant", n)
		}
		if _, err := handle.Grants(ctx, "document", "no_such_relation", Page{}); err == nil {
			t.Error("a relation that the schema does not declare gave no error")
		}
	})

	t.Run("ST-SUP-RP06-LC28-T02 A later page of the grants leaves out a grant that was removed after the first page, and takes only a page token of the provider", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		me := alice.Subject()
		var tuples []Tuple
		for i := range 5 {
			tuples = append(tuples, grant(doc(fmt.Sprintf("d%d", i)), "viewer", me))
		}
		if _, err := db.provider.Touch(ctx, tuples, nil); err != nil {
			t.Fatal(err)
		}
		handle := bindUnit(t, newUnitRuntime(t, db.provider), nil, alice)
		var keys []string
		page := Page{Limit: 2}
		for n := 1; ; n++ {
			found, err := handle.Grants(ctx, "document", "viewer", page)
			if err != nil {
				t.Fatalf("page %d: %v", n, err)
			}
			if len(found.Keys) > 2 || len(found.Keys) != len(found.Resources) {
				t.Fatalf("page %d holds %d keys of %d resources, want at most 2", n, len(found.Keys), len(found.Resources))
			}
			keys = append(keys, found.Keys...)
			if n == 1 {
				if _, err := db.provider.Delete(ctx, []Filter{FilterOf(tuples[3])}, nil); err != nil {
					t.Fatal(err)
				}
			}
			if found.Next.IsZero() {
				break
			}
			if n > 5 {
				t.Fatal("the grants do not end")
			}
			page.Token = found.Next
		}
		if want := []string{"d0", "d1", "d2", "d4"}; !slices.Equal(keys, want) {
			t.Errorf("the pages hold %v, want %v: d3 was removed after the first page", keys, want)
		}
		if _, err := handle.Grants(ctx, "document", "viewer", Page{Limit: 2, Token: NewPageToken("another", "c", Fresh())}); err == nil {
			t.Error("the provider took the page token of another provider")
		}
	})

	t.Run("ST-SUP-RP06-LC28-T06 The limit of a page can change during a read of the grants, and each row comes once", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		var tuples []Tuple
		var want []string
		for i := range 9 {
			key := fmt.Sprintf("d%d", i)
			want = append(want, key)
			tuples = append(tuples, grant(doc(key), "viewer", alice.Subject()), grant(docIn("t2", key), "viewer", alice.Subject()))
		}
		if _, err := db.provider.Touch(ctx, tuples, nil); err != nil {
			t.Fatal(err)
		}
		handle := bindUnit(t, newUnitRuntime(t, db.provider), nil, alice)
		for _, limits := range [][]int{{1}, {9}, {2, 1, 5, 3}, {4, MaxGrantPage}} {
			var got []string
			var token PageToken
			for n := 0; n == 0 || !token.IsZero(); n++ {
				limit := limits[min(n, len(limits)-1)]
				page, err := handle.Grants(ctx, "document", "viewer", Page{Token: token, Limit: limit})
				if err != nil {
					t.Fatalf("the limits %v: page %d with the limit %d: %v", limits, n+1, limit, err)
				}
				if len(page.Keys) > limit || len(page.Keys) < limit && !page.Next.IsZero() {
					t.Fatalf("the limits %v: page %d holds %v with a next page %t, want %d keys before the end", limits, n+1, page.Keys, !page.Next.IsZero(), limit)
				}
				got, token = append(got, page.Keys...), page.Next
			}
			if slices.Sort(got); !slices.Equal(got, want) {
				t.Errorf("the limits %v: the pages hold %v, want each of %v once", limits, got, want)
			}
		}
	})

	t.Run("ST-SUP-RP06-LC28-T03 A provider that reads no grants gives ErrNoSearch, and a request that is not complete does not reach a provider", func(t *testing.T) {
		if _, err := bindUnit(t, newUnitRuntime(t, &recorder{}), nil, alice).Grants(ctx, "document", "viewer", Page{}); !errors.Is(err, ErrNoSearch) {
			t.Errorf("a provider with no Grants gave %v, want ErrNoSearch", err)
		}
		fake := &granting{pages: []GrantResult{{}}}
		handle := bindUnit(t, newUnitRuntime(t, fake), nil, alice)
		for name, read := range map[string]func() error{
			"a relation that is no name": func() error { _, err := handle.Grants(ctx, "document", "viewer; x", Page{}); return err },
			"no relation":                func() error { _, err := handle.Grants(ctx, "document", "", Page{}); return err },
			"a type that is no name":     func() error { _, err := handle.Grants(ctx, "Document", "viewer", Page{}); return err },
			"a page over the most": func() error {
				_, err := handle.Grants(ctx, "document", "viewer", Page{Limit: MaxGrantPage + 1})
				return err
			},
			"a page below zero": func() error { _, err := handle.Grants(ctx, "document", "viewer", Page{Limit: -1}); return err },
			"no consistency": func() error {
				_, err := handle.runtime.port.grants(ctx, GrantRequest{ResourceType: "document", ResourceIDPrefix: "p/", Relation: "viewer", Subject: alice.Subject()})
				return err
			},
			"no prefix of a tenant": func() error {
				_, err := handle.runtime.port.grants(ctx, GrantRequest{ResourceType: "document", Relation: "viewer", Subject: alice.Subject(), Consistency: Fresh()})
				return err
			},
		} {
			if err := read(); err == nil {
				t.Errorf("%s gave no error", name)
			}
		}
		if len(fake.reads) != 0 {
			t.Errorf("the provider got %d refused reads", len(fake.reads))
		}
		if _, err := handle.Grants(ctx, "document", "viewer", Page{}); err != nil || fake.reads[0].Page.Limit != MaxGrantPage {
			t.Errorf("a page with no limit gave %v and the limit %d, want %d", err, fake.reads[0].Page.Limit, MaxGrantPage)
		}
		// The SpiceDB provider refuses a read of a whole type itself too.
		if _, err := (&SpiceDB{}).Grants(ctx, GrantRequest{ResourceType: "document", Relation: "viewer", Subject: alice.Subject(), Consistency: Fresh(), Page: Page{Limit: 1}}); !IsRefused(err) {
			t.Errorf("SpiceDB with no prefix gave %v, want a refusal", err)
		}
	})

	t.Run("ST-SUP-RP06-LC28-T04 Each page of the grants runs at least as fresh as the floor at that page, and drops and counts a result of another tenant or type", func(t *testing.T) {
		next := NewPageToken("fake", "c", Fresh())
		fake := &granting{pages: []GrantResult{
			{Resources: []Resource{docIn("t2", "a"), {Type: "order", ID: doc("a").ID}, {Type: "document", ID: "bare"}}, Next: next},
			{Resources: []Resource{doc("a")}, Next: next},
			{Resources: []Resource{doc("b")}},
		}}
		rt := newUnitRuntime(t, fake)
		handle := bindUnit(t, rt, &floorSeq{tokens: []Token{{}, tok(4)}}, alice)
		first, err := handle.Grants(ctx, "document", "viewer", Page{Limit: 2})
		if err != nil || !slices.Equal(first.Keys, []string{"a"}) || first.Next.IsZero() {
			t.Fatalf("the first page gave %v, %v; want the row a, read after the page that the drop emptied", first.Keys, err)
		}
		second, err := handle.Grants(ctx, "document", "viewer", Page{Limit: 2, Token: first.Next})
		if err != nil || !slices.Equal(second.Keys, []string{"b"}) {
			t.Fatalf("the second page gave %v, %v; want the row b", second.Keys, err)
		}
		if n := rt.DroppedResults(); n != 3 {
			t.Errorf("the handle counted %d dropped results, want 3", n)
		}
		for i, want := range []string{"fresh", "fresh", "at_least"} {
			read := fake.reads[i]
			if read.Consistency.String() != want || read.Page.Limit != 2 || read.ResourceIDPrefix != TenantPrefix(mustTenant(t, "t1")) || read.Subject != alice.Subject() {
				t.Errorf("read %d is %+v at %s, want %s, the limit 2, the prefix of t1 and alice", i, read, read.Consistency, want)
			}
		}
		if got := atLeast(t, fake.reads[2].Consistency); got != tok(4) {
			t.Errorf("the last page ran at least as fresh as %q, want the floor t-4", got.Text())
		}
		// A provider that never gives a row of the tenant ends the read with an error, never with an empty page.
		endless := &granting{pages: []GrantResult{{Resources: []Resource{docIn("t2", "a")}, Next: next}}}
		if _, err := bindUnit(t, newUnitRuntime(t, endless), nil, alice).Grants(ctx, "document", "viewer", Page{}); !errors.Is(err, ErrSearchExhausted) || len(endless.reads) != maxSearchCalls {
			t.Errorf("a provider with no row of the tenant gave %v after %d reads, want ErrSearchExhausted after %d", err, len(endless.reads), maxSearchCalls)
		}
	})

	t.Run("ST-SUP-RP06-LC28-T05 The conformance suite runs the grants of a provider that reads them", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		report, err := Conform(ctx, Suite{Decision: db.provider, Relationships: db.provider, Permissions: suitePermissions})
		if err != nil || !report.Passed() || len(report.Grants) != len(suitePermissions) {
			t.Fatalf("SpiceDB gave %+v, %v; want each case passed and one case of grants for each permission", report, err)
		}
		mem := newMem()
		if report, err = Conform(ctx, Suite{Decision: mem, Relationships: mem, Permissions: suitePermissions}); err != nil || len(report.Grants) != 0 || !report.Passed() {
			t.Fatalf("a provider that reads no grants gave %+v, %v; want no case of grants", report.Grants, err)
		}
		deaf := struct {
			*memProvider
			GrantReader
		}{newMem(), &granting{pages: []GrantResult{{}}}}
		if report, err = Conform(ctx, Suite{Decision: deaf, Relationships: deaf, Permissions: suitePermissions}); err != nil || report.Passed() {
			t.Fatalf("a provider that never gives a grant passed: %+v, %v", report.Grants, err)
		}
	})
}
