package authz

import (
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// relationships reads every relationship of the resource type from the server, each as type:id#relation@type:id,
// sorted.
func (e *spiceEnv) relationships(t *testing.T, resourceType string) []string {
	t.Helper()
	stream, err := e.perms.ReadRelationships(context.Background(), &v1.ReadRelationshipsRequest{
		Consistency:        &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: resourceType},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for {
		response, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			slices.Sort(out)
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		r := response.GetRelationship()
		out = append(out, r.GetResource().GetObjectType()+":"+r.GetResource().GetObjectId()+"#"+r.GetRelation()+"@"+
			r.GetSubject().GetObject().GetObjectType()+":"+r.GetSubject().GetObject().GetObjectId())
	}
}

// name gives the tuple as relationships gives it.
func name(tuple Tuple) string {
	return tuple.Resource.String() + "#" + tuple.Relation + "@" + tuple.Subject.Type + ":" + tuple.Subject.ID
}

func TestFilteredDelete(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP10-LC05-T16 The filter of a filtered delete names one resource type, one resource ID and one relation, and the handle refuses any other", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			resource Resource
			relation string
		}{
			{"no resource type", Resource{ID: doc("d1").ID}, "owner"},
			{"no resource ID", Resource{Type: "document"}, "owner"},
			{"no relation", doc("d1"), ""},
			{"a bare key", Resource{Type: "document", ID: "d1"}, "owner"},
		} {
			if _, err := RelationFilter(c.resource, c.relation); err == nil {
				t.Errorf("RelationFilter took a filter with %s", c.name)
			}
		}
		filter, err := RelationFilter(doc("d1"), "owner")
		if err != nil || !filter.OfRelation() || filter.Exact() || filter.SubjectType != "" {
			t.Fatalf("RelationFilter gave %+v, %v; want the filter of one resource and one relation", filter, err)
		}
		env := newPG(t)
		rt := env.runtimeOf(t, &recorder{}, nil)
		tx, handle := env.begin(t, rt, "t1", mustPerson(t, "alice"), rel("document#owner"))
		for _, c := range []struct {
			name     string
			resource Resource
			relation string
		}{
			{"a relation the handle is not bound with", doc("d1"), "viewer"},
			{"no resource ID", Resource{Type: "document"}, "owner"},
			{"a resource of another tenant", docIn("t2", "d1"), "owner"},
			{"a bare key", Resource{Type: "document", ID: "d1"}, "owner"},
		} {
			if _, err := handle.UnrelateAll(ctx, c.resource, c.relation); err == nil {
				t.Errorf("UnrelateAll took %s", c.name)
			}
		}
		if n := env.scalar(t, "SELECT count(*) FROM stego_outbox.messages WHERE destination = 'authz'"); n != "0" {
			t.Fatalf("the refused filtered deletes enqueued %s messages", n)
		}
		viewer := Tuple{Resource: doc("d1"), Relation: "owner", Subject: user("bob")}
		first, err := handle.Relate(ctx, viewer)
		if err != nil {
			t.Fatal(err)
		}
		second, err := handle.UnrelateAll(ctx, doc("d1"), "owner")
		if err != nil {
			t.Fatal(err)
		}
		if first.ID() != second.ID() {
			t.Error("the filtered delete does not join the transaction's revocation")
		}
		env.commit(t, tx, "t1")
		ids := env.ids(t)
		if len(ids) != 2 {
			t.Fatalf("%d outbox rows for authz, want 2", len(ids))
		}
		d := env.delivery(t, ids[1])
		message, err := readPayload(d.Payload, d.Tenant)
		if err != nil || message.Operation != OperationDeleteRelation || d.Kind != "authz.delete_relation" ||
			message.Tuple.tuple() != (Tuple{Resource: doc("d1"), Relation: "owner"}) || d.ResourceKey != "document:d1" {
			t.Fatalf("the entry is %+v (%s, %s), %v; want the filtered delete of document:d1#owner", message, d.Kind, d.ResourceKey, err)
		}
		// A payload of a filtered delete that names a subject, or no resource ID, or of version 1, is refused by the
		// relay.
		for _, body := range []string{
			`{"v":2,"op":"delete_relation","revocation":"` + uuid.NewString() + `","tuple":{"resource_type":"document","resource_id":"` + doc("d1").ID + `","relation":"owner","subject_type":"user","subject_id":"bob"}}`,
			`{"v":2,"op":"delete_relation","revocation":"` + uuid.NewString() + `","tuple":{"resource_type":"document","resource_id":"","relation":"owner","subject_type":"","subject_id":""}}`,
			// A version 1 payload holds bare keys, which the relay would qualify with the delivery's tenant: a filtered
			// delete exists only at version 2, so it is refused (L2 of the security review of PR #272).
			`{"v":1,"op":"delete_relation","revocation":"` + uuid.NewString() + `","tuple":{"resource_type":"document","resource_id":"d1","relation":"owner","subject_type":"","subject_id":""}}`,
		} {
			if _, err := readPayload([]byte(body), d.Tenant); err == nil {
				t.Errorf("the relay read the payload %s", body)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC05-T17 The SpiceDB adapter refuses a filtered delete with an empty resource ID or relation and deletes nothing", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		tuples := []Tuple{
			{Resource: doc("d1"), Relation: "owner", Subject: user("u1")},
			{Resource: doc("d2"), Relation: "owner", Subject: user("u1")},
			{Resource: doc("d1"), Relation: "viewer", Subject: user("u1")},
		}
		if _, err := db.provider.Touch(ctx, tuples, nil); err != nil {
			t.Fatal(err)
		}
		before := db.relationships(t, "document")
		for _, filter := range []Filter{
			{ResourceType: "document"},
			{ResourceType: "document", Relation: "owner"},
			{ResourceType: "document", ResourceID: doc("d1").ID},
			{ResourceType: "document", Relation: "owner", SubjectType: "user", SubjectID: "u1"},
			{ResourceType: "document", ResourceID: doc("d1").ID, Relation: "owner", SubjectType: "user"},
		} {
			_, err := db.provider.Delete(ctx, []Filter{filter}, nil)
			if err == nil || !IsRefused(err) {
				t.Errorf("Delete of %+v gave %v, want a refusal", filter, err)
			}
		}
		if after := db.relationships(t, "document"); !slices.Equal(before, after) {
			t.Fatalf("the refused deletes changed the relationships from %v to %v", before, after)
		}
	})

	t.Run("ST-SUP-RP10-LC05-T18 A filtered delete of row A, landed through the relay, leaves every tuple of row B", func(t *testing.T) {
		env, db := newPG(t), startSpiceDB(t, fixtureSchema)
		rt, relay := env.runtimeOf(t, db.provider, nil), env.relay(t, db.provider)
		suffix := uuid.NewString()[:8]
		a, b := "d-"+suffix, "d-"+suffix+"0" // B's key starts with A's key.
		kept := []Tuple{
			{Resource: doc(a), Relation: "viewer", Subject: user("u1")},
			{Resource: doc(b), Relation: "owner", Subject: user("u1")},
			{Resource: doc(b), Relation: "owner", Subject: user("u2")},
			{Resource: doc(b), Relation: "viewer", Subject: user("u1")},
			{Resource: docIn("t2", a), Relation: "owner", Subject: user("u1")},
		}
		gone := []Tuple{
			{Resource: doc(a), Relation: "owner", Subject: user("u1")},
			{Resource: doc(a), Relation: "owner", Subject: user("u2")},
		}
		if _, err := db.provider.Touch(ctx, append(slices.Clone(kept), gone...), nil); err != nil {
			t.Fatal(err)
		}
		tx, handle := env.begin(t, rt, "t1", mustPerson(t, "alice"), rel("document#owner"))
		if _, err := handle.UnrelateAll(ctx, doc(a), "owner"); err != nil {
			t.Fatal(err)
		}
		env.commit(t, tx, "t1")
		env.startWorker(t, relay)
		env.waitAll(t, outbox.Done)
		var want []string
		for _, tuple := range kept {
			want = append(want, name(tuple))
		}
		slices.Sort(want)
		if got := db.relationships(t, "document"); !slices.Equal(got, want) {
			t.Fatalf("after the filtered delete of %s#owner the relationships are %v, want %v", a, got, want)
		}
		if token := env.scalar(t, "SELECT token FROM "+env.schema+".authz_floor"); strings.TrimSpace(token) == "" {
			t.Error("the filtered delete did not raise the floor")
		}
	})
	t.Run("ST-SUP-RC27-OC15-T01 The delete of a retired tenant, landed through the relay in bounded parts, removes the tuples of that tenant only", func(t *testing.T) {
		env, db := newPG(t), startSpiceDB(t, fixtureSchema)
		// Each delete call checks that the floor row is not locked, so the deliveries of the other tenants do not wait
		// for the delete (security review of PR #437, L2), and counts the floor sequence it sees.
		probe := &unlockedDeleter{SpiceDB: db.provider, check: func() error {
			tx, err := env.admin.BeginTx(context.Background(), nil)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			// Another delivery may hold the lock for its short floor raise; the delete's own attempt held it for
			// the whole delete before, which this wait never outlasts.
			if _, err := tx.ExecContext(context.Background(), "SET LOCAL lock_timeout = '2s'"); err != nil {
				return err
			}
			_, err = tx.ExecContext(context.Background(), "SELECT token FROM "+env.schema+".authz_floor WHERE only_row FOR UPDATE")
			return err
		}}
		rt, relay := env.runtimeOf(t, db.provider, nil), env.relay(t, probe)
		floorBefore := env.scalar(t, "SELECT sequence FROM "+env.schema+".authz_floor")
		// Parts of 2 and 2 calls of an attempt: the 6 tuples of document need two attempts.
		relay.deleteLimit, relay.deleteCalls = 2, 2
		orderIn := func(tenantID, id string) Resource {
			r := docIn(tenantID, id)
			r.Type = "order"
			return r
		}
		var gone []Tuple
		for _, id := range []string{"d1", "d2", "d3", "d4", "d5"} {
			gone = append(gone, Tuple{Resource: doc(id), Relation: "owner", Subject: user("u1")})
		}
		gone = append(gone, Tuple{Resource: doc("d1"), Relation: "viewer", Subject: user("u2")},
			Tuple{Resource: orderIn("t1", "o1"), Relation: "viewer", Subject: user("u1")})
		// The tenant t10, whose tenant part starts as t1's does, and the tenant t2 keep their tuples.
		kept := []Tuple{
			{Resource: docIn("t2", "d1"), Relation: "owner", Subject: user("u1")},
			{Resource: docIn("t10", "d1"), Relation: "owner", Subject: user("u1")},
			{Resource: orderIn("t10", "o1"), Relation: "viewer", Subject: user("u1")},
		}
		if _, err := db.provider.Touch(ctx, append(slices.Clone(kept), gone...), nil); err != nil {
			t.Fatal(err)
		}
		tx, handle := env.begin(t, rt, "t1", mustPerson(t, "alice"))
		for _, resourceType := range []string{"document", "order", "user"} {
			if _, err := handle.UnrelateTenant(ctx, resourceType); err != nil {
				t.Fatal(err)
			}
		}
		env.commit(t, tx, "t1")
		ids := env.ids(t)
		d := env.delivery(t, ids[0])
		message, err := readPayload(d.Payload, d.Tenant)
		if err != nil || message.Operation != OperationDeleteTenant || d.Kind != "authz.delete_tenant" ||
			message.Tuple.tuple() != (Tuple{Resource: Resource{Type: "document", ID: TenantPrefix(d.Tenant)}}) || d.ResourceKey != "document:" {
			t.Fatalf("the entry is %+v (%s, %s), %v; want the delete of the tenant t1 of document", message, d.Kind, d.ResourceKey, err)
		}
		// A payload of the delete of a tenant that names a relation or a subject, or of version 1, is refused.
		for _, body := range []string{
			`{"v":2,"op":"delete_tenant","revocation":"` + uuid.NewString() + `","tuple":{"resource_type":"document","resource_id":"dDE/","relation":"owner","subject_type":"","subject_id":""}}`,
			`{"v":2,"op":"delete_tenant","revocation":"` + uuid.NewString() + `","tuple":{"resource_type":"document","resource_id":"dDE/","relation":"","subject_type":"user","subject_id":"u1"}}`,
			`{"v":1,"op":"delete_tenant","revocation":"` + uuid.NewString() + `","tuple":{"resource_type":"document","resource_id":"dDE/","relation":"","subject_type":"","subject_id":""}}`,
		} {
			if _, err := readPayload([]byte(body), d.Tenant); err == nil {
				t.Errorf("the relay read the payload %s", body)
			}
		}
		env.startWorker(t, relay)
		env.waitAll(t, outbox.Done)
		var want []string
		for _, tuple := range kept {
			if tuple.Resource.Type == "document" {
				want = append(want, name(tuple))
			}
		}
		slices.Sort(want)
		if got := db.relationships(t, "document"); !slices.Equal(got, want) {
			t.Fatalf("after the delete of the tenant t1 the documents are %v, want %v", got, want)
		}
		if got := db.relationships(t, "order"); !slices.Equal(got, []string{name(kept[2])}) {
			t.Fatalf("after the delete of the tenant t1 the orders are %v, want only the order of t10", got)
		}
		if attempts := env.scalar(t, "SELECT max(attempts) FROM stego_outbox.messages WHERE destination = 'authz'"); attempts != "2" {
			t.Errorf("the most attempts of a delete are %s, want 2: the delete of document needs two attempts of two parts", attempts)
		}
		if token := env.scalar(t, "SELECT token FROM "+env.schema+".authz_floor"); strings.TrimSpace(token) == "" {
			t.Error("the delete of the tenant did not raise the floor")
		}
		if probe.locked.Load() != 0 || probe.calls.Load() == 0 {
			t.Errorf("%d of %d delete calls found the floor row locked, want none", probe.locked.Load(), probe.calls.Load())
		}
		// The floor rises after each attempt, also after the first attempt of document, which leaves more: two
		// attempts of document, one of order, one of user.
		if after := env.scalar(t, "SELECT sequence FROM "+env.schema+".authz_floor"); after == floorBefore {
			t.Error("the floor sequence did not rise")
		} else if a, b := mustInt(t, after), mustInt(t, floorBefore); a-b < 4 {
			t.Errorf("the floor rose %d times, want at least 4: once after each attempt, also one that leaves more", a-b)
		}
	})
}

// unlockedDeleter is the SpiceDB adapter whose prefix delete first runs check, and counts the calls and the calls
// that check refused.
type unlockedDeleter struct {
	*SpiceDB
	check         func() error
	calls, locked atomic.Int64
}

func (d *unlockedDeleter) DeletePrefix(ctx context.Context, resourceType, prefix string, limit uint32) (uint64, bool, error) {
	d.calls.Add(1)
	if d.check() != nil {
		d.locked.Add(1)
	}
	return d.SpiceDB.DeletePrefix(ctx, resourceType, prefix, limit)
}

func mustInt(t *testing.T, text string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUnrelateDeleted(t *testing.T) {
	t.Run("ST-SUP-RP06-LC30-T01 Only the removal of the relationships of a deleted row yields", func(t *testing.T) {
		ctx := context.Background()
		env := newPG(t)
		rt := env.runtimeOf(t, &recorder{}, nil)
		tx, handle := env.begin(t, rt, "t1", mustPerson(t, "alice"), rel("document#owner"))
		tuple := func(key string) Tuple { return Tuple{Resource: doc(key), Relation: "owner", Subject: user("bob")} }
		for name, write := range map[string]func() error{
			"Relate":          func() error { _, err := handle.Relate(ctx, tuple("relate")); return err },
			"Unrelate":        func() error { _, err := handle.Unrelate(ctx, tuple("unrelate")); return err },
			"UnrelateAll":     func() error { _, err := handle.UnrelateAll(ctx, doc("all"), "owner"); return err },
			"UnrelateDeleted": func() error { _, err := handle.UnrelateDeleted(ctx, doc("gone-one"), "owner"); return err },
			"WriteAll": func() error {
				_, err := handle.WriteAll(ctx, []TupleWrite{{Operation: OperationTouch, Tuple: tuple("many-touch")},
					{Operation: OperationDeleteRelation, Tuple: tuple("many-all")}, {Operation: OperationDeleteRelation, Tuple: tuple("gone-many"), Deleted: true}})
				return err
			},
		} {
			if err := write(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		for _, operation := range []Operation{OperationTouch, OperationDelete} {
			if _, err := handle.WriteAll(ctx, []TupleWrite{{Operation: operation, Tuple: tuple("x"), Deleted: true}}); err == nil {
				t.Errorf("WriteAll took a %s that says its row is deleted", operation)
			}
		}
		if _, err := handle.UnrelateDeleted(ctx, docIn("t2", "d1"), "owner"); err == nil {
			t.Error("UnrelateDeleted took a resource of another tenant")
		}
		env.commit(t, tx, "t1")
		if got := env.scalar(t, "SELECT string_agg(resource_key, ',' ORDER BY resource_key) FROM stego_outbox.messages WHERE yields"); got != "document:gone-many,document:gone-one" {
			t.Errorf("the messages of %s yield", got)
		}
		if n := env.scalar(t, "SELECT count(*) FROM stego_outbox.messages WHERE NOT yields"); n != "5" {
			t.Errorf("%s messages do not yield, want 5", n)
		}
		if d := env.relay(t, &roundPort{}).Destination(); !d.Ahead || d.Slots < 2 {
			t.Errorf("the relay asks for %d slots, ahead %t", d.Slots, d.Ahead)
		}
	})
}
