package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// resourcePort is a relationships port that also deletes whole resources: onResource runs for each and gives its error.
type resourcePort struct {
	*roundPort
	mu         sync.Mutex
	deleted    []string
	onResource func(ctx context.Context, name string) error
}

func (p *resourcePort) DeleteResource(ctx context.Context, resource Resource) error {
	if p.onResource != nil {
		if err := p.onResource(ctx, short(resource.ID)); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deleted = append(p.deleted, short(resource.ID))
	return nil
}

// got gives the resources that the port deleted, sorted.
func (p *resourcePort) got() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Sorted(slices.Values(p.deleted))
}

// cleanUpByHand runs the clean-up on the message id as the worker does, as deliverByHand runs the relay.
func (e *pgEnv) cleanUpByHand(t *testing.T, relay *Relay, id uuid.UUID) error {
	t.Helper()
	ctx, d := context.Background(), e.delivery(t, id)
	tx, err := tenant.Begin(ctx, e.workerDB, d.Tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := relay.CleanUp(ctx, tx, d); err != nil {
		return err
	}
	return tenant.Commit(ctx, tx, d.Tenant)
}

// removeRows stages the clean-up of the documents with the keys in tenant id, and gives its messages in their order.
func (e *pgEnv) removeRows(t *testing.T, id string, keys ...string) []uuid.UUID {
	t.Helper()
	before := len(e.ids(t))
	tx, handle := e.begin(t, e.runtimeOf(t, &recorder{}, nil), id, mustPerson(t, "alice"), rel("document#viewer"))
	if err := handle.RemoveRows(context.Background(), "document", keys); err != nil {
		t.Fatal(err)
	}
	e.commit(t, tx, id)
	return e.ids(t)[before:]
}

// setDone ends the message id with no delivery.
func (e *pgEnv) setDone(t *testing.T, id uuid.UUID) {
	t.Helper()
	if _, err := e.admin.ExecContext(context.Background(), "UPDATE stego_outbox.messages SET state = 'done', done_at = pg_catalog.now() WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
}

func TestCleanup(t *testing.T) {
	ctx := context.Background()
	names := func(tenantID string, keys []string) []string {
		out := make([]string, len(keys))
		for i, key := range keys {
			out[i] = tenantID + "/" + key
		}
		return slices.Sorted(slices.Values(out))
	}

	t.Run("ST-SUP-RP06-LC29-T01 The relationships of removed rows go through a destination of their own, whatever their relation, and those of each other row and tenant stay", func(t *testing.T) {
		env, db := newPG(t), startSpiceDB(t, fixtureSchema)
		var tuples, stay []Tuple
		var keys []string
		for i := range CleanupRows + 50 {
			key := uuid.NewString()
			keys = append(keys, key)
			tuples = append(tuples, Tuple{Resource: doc(key), Relation: "viewer", Subject: user("u1")},
				Tuple{Resource: doc(key), Relation: "owner", Subject: user("u2")})
			if i == 0 {
				stay = append(stay, Tuple{Resource: docIn("t2", key), Relation: "viewer", Subject: user("u1")},
					Tuple{Resource: doc(uuid.NewString()), Relation: "viewer", Subject: user("u1")})
			}
		}
		for batch := range slices.Chunk(append(tuples, stay...), 200) {
			if _, err := db.provider.Touch(ctx, batch, nil); err != nil {
				t.Fatal(err)
			}
		}
		if ids := env.removeRows(t, "t1", keys...); len(ids) != 2 {
			t.Fatalf("%d rows make %d messages, want 2", len(keys), len(ids))
		}
		if n := env.scalar(t, "SELECT count(*) FROM {s}.authz_revocations"); n != "0" {
			t.Errorf("the clean-up made %s revocations, and a caller would wait for them", n)
		}
		relay := env.relay(t, db.provider)
		worker := env.newWorker(t, relay, nil)
		if err := worker.Register(relay.Cleanup()); err != nil {
			t.Fatal(err)
		}
		run(t, worker)
		env.waitAll(t, outbox.Done)
		got := slices.DeleteFunc(db.relationships(t, "document"), func(tuple string) bool {
			return !slices.ContainsFunc(append(tuples, stay...), func(of Tuple) bool { return name(of) == tuple })
		})
		if want := slices.Sorted(slices.Values([]string{name(stay[0]), name(stay[1])})); !slices.Equal(got, want) {
			t.Errorf("the relationships are %v, want %v", got, want)
		}
		if floorText(t, env) == "" {
			t.Error("the clean-up did not raise the floor")
		}
	})

	t.Run("ST-SUP-RP06-LC29-T02 While a clean-up runs, a grant and a revocation of a row that is there land", func(t *testing.T) {
		env := newPG(t)
		release := make(chan struct{})
		port := &resourcePort{roundPort: &roundPort{}, onResource: func(ctx context.Context, _ string) error {
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		relay := env.relay(t, port)
		var keys []string
		for range 3 * CleanupRows {
			keys = append(keys, uuid.NewString())
		}
		waiting := env.removeRows(t, "t1", keys...)
		worker := env.newWorker(t, relay, nil)
		if err := worker.Register(relay.Cleanup()); err != nil {
			t.Fatal(err)
		}
		run(t, worker)
		grant := env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "new"))
		revocation := env.enqueue(t, "t1", OperationDelete, viewerOf("t1", "other"))
		env.waitState(t, grant, outbox.Done)
		env.waitState(t, revocation, outbox.Done)
		if n := env.scalar(t, "SELECT count(*) FROM stego_outbox.messages WHERE destination = 'authz.cleanup' AND state = 'done'"); n != "0" {
			t.Fatalf("%s of %d clean-ups ended before the grant", n, len(waiting))
		}
		close(release)
		env.waitAll(t, outbox.Done)
		if got := port.got(); !slices.Equal(got, names("t1", keys)) {
			t.Errorf("the port deleted %d resources, want the %d rows, each once", len(got), len(keys))
		}
	})

	t.Run("ST-SUP-RP06-LC29-T03 A row with a message of the relay that is not done waits, and nothing of its message is deleted", func(t *testing.T) {
		env := newPG(t)
		port := &resourcePort{roundPort: &roundPort{}}
		relay := env.relay(t, port)
		keys := []string{uuid.NewString(), uuid.NewString()}
		late := env.enqueue(t, "t1", OperationTouch, viewerOf("t1", keys[1]))
		env.enqueue(t, "t2", OperationTouch, viewerOf("t2", keys[0]))
		id := env.removeRows(t, "t1", keys...)[0]
		if err := env.cleanUpByHand(t, relay, id); !outbox.IsConflict(err) {
			t.Fatalf("the clean-up before the earlier grant gave %v, want a conflict", err)
		}
		if got := port.got(); len(got) != 0 {
			t.Fatalf("the clean-up deleted %v before the earlier grant landed", got)
		}
		env.setDone(t, late)
		if err := env.cleanUpByHand(t, relay, id); err != nil {
			t.Fatal(err)
		}
		if got := port.got(); !slices.Equal(got, names("t1", keys)) {
			t.Errorf("the clean-up deleted %v, want both rows of t1", got)
		}
	})

	t.Run("ST-SUP-RP06-LC29-T04 A row with the ID of a removed one keeps its own grants alone, whichever goes first, and its create waits for a clean-up that runs", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		again := func(env *pgEnv, key string) {
			t.Helper()
			tx, handle := env.begin(t, env.runtimeOf(t, &recorder{}, nil), "t1", mustPerson(t, "alice"), rel("document#viewer"))
			if _, err := tx.ExecContext(ctx, "INSERT INTO "+env.schema+".documents (tenant_id, id) VALUES ('t1', $1)", key); err != nil {
				t.Fatal(err)
			}
			removed, err := handle.Removed(ctx, "document", []string{uuid.NewString(), key})
			if err != nil {
				t.Fatal(err)
			}
			if other, err := handle.Removed(ctx, "folder", []string{key}); err != nil || len(other) != 0 {
				t.Errorf("the removed rows of another type are %v, %v", other, err)
			}
			for _, key := range removed {
				if _, err := handle.UnrelateAll(ctx, doc(key), "viewer"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := handle.Relate(ctx, Tuple{Resource: doc(key), Relation: "viewer", Subject: user("new")}); err != nil {
				t.Fatal(err)
			}
			env.commit(t, tx, "t1")
		}
		for _, first := range []string{"the clean-up", "the create", "both"} {
			env, key, other := newPG(t), uuid.NewString(), uuid.NewString()
			if _, err := db.provider.Touch(ctx, []Tuple{{Resource: doc(key), Relation: "viewer", Subject: user("old")}, {Resource: doc(other), Relation: "viewer", Subject: user("old")}}, nil); err != nil {
				t.Fatal(err)
			}
			held, reached := make(chan struct{}), make(chan struct{}, 2)
			port := &resourceWait{SpiceDB: db.provider, wait: func() {
				if first == "both" {
					reached <- struct{}{}
					<-held
				}
			}}
			relay := env.relay(t, port)
			id := env.removeRows(t, "t1", key, other)[0]
			switch first {
			case "the clean-up":
				if err := env.cleanUpByHand(t, relay, id); err != nil {
					t.Fatal(err)
				}
				env.setDone(t, id)
				again(env, key)
			case "the create":
				again(env, key)
			case "both":
				cleaned, created := make(chan error, 1), make(chan struct{})
				go func() { cleaned <- env.cleanUpByHand(t, relay, id) }()
				<-reached
				go func() { defer close(created); again(env, key) }()
				waitFor(t, func() bool {
					return env.scalar(t, "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = current_database() AND wait_event = 'advisory'") == "1"
				})
				close(held)
				if err := <-cleaned; err != nil {
					t.Fatal(err)
				}
				<-created
			}
			relay = env.relay(t, db.provider)
			worker := env.newWorker(t, relay, nil)
			if err := worker.Register(relay.Cleanup()); err != nil {
				t.Fatal(err)
			}
			run(t, worker)
			env.waitAll(t, outbox.Done)
			got := slices.DeleteFunc(db.relationships(t, "document"), func(tuple string) bool {
				return !strings.HasPrefix(tuple, doc(key).String()+"#") && !strings.HasPrefix(tuple, doc(other).String()+"#")
			})
			if want := []string{name(Tuple{Resource: doc(key), Relation: "viewer", Subject: user("new")})}; !slices.Equal(got, want) {
				t.Errorf("%s first: the relationships are %v, want %v", first, got, want)
			}
		}
	})

	t.Run("ST-SUP-RP06-LC29-T05 A key that is no row ID, a type that the handle may not write, a payload that is not valid and a refusal are refused, a newer payload waits, and a failed delete raises no floor", func(t *testing.T) {
		env := newPG(t)
		failure := map[string]error{}
		port := &resourcePort{roundPort: &roundPort{}, onResource: func(_ context.Context, name string) error { return failure[name] }}
		relay := env.relay(t, port)
		tx, handle := env.begin(t, env.runtimeOf(t, &recorder{}, nil), "t1", mustPerson(t, "alice"), rel("document#viewer"))
		for resourceType, key := range map[string]string{"document": "d1", "folder": uuid.NewString()} {
			if err := handle.RemoveRows(ctx, resourceType, []string{key}); err == nil {
				t.Errorf("RemoveRows took the row %s of %s", key, resourceType)
			}
		}
		if err := handle.RemoveRows(ctx, "document", []string{strings.ToUpper("a0000000-0000-4000-8000-00000000000a")}); err == nil {
			t.Error("RemoveRows took an ID in another form, which is the ID of another resource")
		}
		if err := handle.RemoveRows(ctx, "document", nil); err != nil {
			t.Error(err)
		}
		_ = tx.Rollback()
		if n := len(env.ids(t)); n != 0 {
			t.Fatalf("%d messages were staged", n)
		}
		key := uuid.NewString()
		id := env.removeRows(t, "t1", key)[0]
		many, err := json.Marshal(slices.Repeat([]string{key}, CleanupRows+1))
		if err != nil {
			t.Fatal(err)
		}
		for body, newer := range map[string]bool{
			`{"v":2,"resource_type":"document","keys":["` + key + `"]}`: true,
			`{"v":2,"rows":7}`: true,
			`{"v":1,"resource_type":"document","keys":["` + key + `"],"since":"x"}`: true,
			`{"v":1,"resource_type":"invoice","keys":["` + key + `"]}`:              true,
			`{"v":0,"resource_type":"document","keys":["` + key + `"]}`:             false,
			`{"v":1,"resource_type":"document","keys":[]}`:                          false,
			`{"v":1,"resource_type":"document","keys":["d1"]}`:                      false,
			`{"v":1,"resource_type":"stego_floor","keys":["` + key + `"]}`:          false,
			`{"v":1,"resource_type":"document","keys":` + string(many) + `}`:        false,
			`{"v":1`: false,
		} {
			d := env.delivery(t, id)
			d.Payload = []byte(body)
			tx, err := tenant.Begin(ctx, env.workerDB, d.Tenant, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = relay.CleanUp(ctx, tx, d)
			_ = tx.Rollback()
			if outbox.IsNotUnderstood(err) != newer || outbox.IsPermanent(err) == newer {
				t.Errorf("%.80s gave %v, want newer %v", body, err, newer)
			}
		}
		for want, err := range map[string]error{"refused": Refused(errors.New("no")), "failed": errors.New("away")} {
			failure["t1/"+key] = err
			if err := env.cleanUpByHand(t, relay, id); err == nil || outbox.IsPermanent(err) != (want == "refused") {
				t.Errorf("a delete that %s gave %v", want, err)
			}
		}
		if got := floorText(t, env); got != "" || len(port.sent()) != 0 {
			t.Errorf("a clean-up that failed raised the floor to %q with %v", got, port.sent())
		}
		if err := env.cleanUpByHand(t, env.relay(t, port.roundPort), id); !outbox.IsPermanent(err) {
			t.Errorf("a port that deletes no resource gave %v", err)
		}
	})

	t.Run("ST-SUP-RP06-LC29-T06 The delete of a resource reaches the relationships of that resource alone", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		key := uuid.NewString()
		stays := Tuple{Resource: doc(key + "0"), Relation: "viewer", Subject: user("u1")}
		if _, err := db.provider.Touch(ctx, []Tuple{{Resource: doc(key), Relation: "viewer", Subject: user("u1")}, stays}, nil); err != nil {
			t.Fatal(err)
		}
		for _, resource := range []Resource{{}, {Type: "document"}, {Type: "document", ID: key}, {ID: doc(key).ID}} {
			if err := db.provider.DeleteResource(ctx, resource); !IsRefused(err) {
				t.Errorf("the delete of %+v gave %v, want a refusal", resource, err)
			}
		}
		if err := db.provider.DeleteResource(ctx, doc(key)); err != nil {
			t.Fatal(err)
		}
		got := db.relationships(t, "document")
		if slices.ContainsFunc(got, func(tuple string) bool { return strings.HasPrefix(tuple, doc(key).String()+"#") }) || !slices.Contains(got, name(stays)) {
			t.Errorf("the relationships are %v", got)
		}
	})
}

// resourceWait is the provider whose delete of a resource waits first.
type resourceWait struct {
	*SpiceDB
	wait func()
}

func (p *resourceWait) DeleteResource(ctx context.Context, resource Resource) error {
	p.wait()
	if err := p.SpiceDB.DeleteResource(ctx, resource); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	return nil
}
