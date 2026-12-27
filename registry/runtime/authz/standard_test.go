package authz

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// setRelationships is a provider of relationships with the semantics of SpiceDB's TOUCH and DELETE: a touch of a
// tuple it holds and a delete of a tuple it lacks change nothing and succeed. It logs each tuple operation in the order
// it applies them, per resource ID, and can lose the answer of one write after applying it.
type setRelationships struct {
	mu     sync.Mutex
	held   map[Tuple]bool
	log    map[string][]string
	tokens map[string][]Token
	writes int
	// slow, when set, is the resource ID whose first write is answered late.
	slow string
	// lose, when set, is the resource ID whose first write is applied and then answered with an error.
	lose  string
	seen  map[string]int
	calls int
}

func (s *setRelationships) Touch(context.Context, []Tuple, []Precondition) (Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	return named("m", s.writes), nil
}

func (s *setRelationships) Delete(context.Context, []Filter, []Precondition) (Token, error) {
	return Token{}, errors.New("the relay sends an exact delete in a write")
}

// Write applies one request, which can hold the tuples of several resources (ST-SUP-RP06-LC13), and logs each operation
// under its own resource ID. A lost answer is lost for the whole request.
func (s *setRelationships) Write(_ context.Context, touches []Tuple, deletes []Filter, _ []Precondition) (Token, error) {
	resources := map[string]bool{}
	for _, tuple := range touches {
		if tuple != DefaultMarker {
			resources[tuple.Resource.ID] = true
		}
	}
	for _, filter := range deletes {
		resources[filter.ResourceID] = true
	}
	s.mu.Lock()
	first := func(resource string) bool { return resources[resource] && s.seen[resource] == 0 }
	slow, lose := first(s.slow), first(s.lose)
	for resource := range resources {
		s.seen[resource]++
	}
	s.mu.Unlock()
	if slow {
		time.Sleep(200 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	for _, tuple := range touches {
		if tuple == DefaultMarker {
			continue
		}
		s.held[tuple] = true
		s.log[tuple.Resource.ID] = append(s.log[tuple.Resource.ID], "touch "+tuple.Subject.ID)
	}
	for _, filter := range deletes {
		for tuple := range s.held {
			if tuple.Resource.Type == filter.ResourceType && tuple.Resource.ID == filter.ResourceID &&
				tuple.Relation == filter.Relation && tuple.Subject.Type == filter.SubjectType && tuple.Subject.ID == filter.SubjectID {
				delete(s.held, tuple)
			}
		}
		s.log[filter.ResourceID] = append(s.log[filter.ResourceID], "delete "+filter.SubjectID)
	}
	if lose {
		return Token{}, errors.New("the answer was lost")
	}
	token := named("w", s.writes)
	for resource := range resources {
		s.tokens[resource] = append(s.tokens[resource], token)
	}
	return token, nil
}

// TestRelationshipsStandard proves ST-STD-TXN-R10 as one scenario: every part of the rule.
func TestRelationshipsStandard(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-STD-TXN-R10-T01 A tuple is enqueued in the transaction of its row, the relay writes it with idempotent touch and delete in order per key and stores the token on the row, and a handler has no way to write a tuple", func(t *testing.T) {
		env := newPG(t)
		rt := env.runtimeOf(t, &recorder{}, nil)
		tuple := func(id, subject string) Tuple {
			return Tuple{Resource: doc(id), Relation: "viewer", Subject: user(subject)}
		}
		// A rollback takes the row and its tuple together.
		tx, handle := env.begin(t, rt, "t1", mustPerson(t, "alice"), rel("document#viewer"))
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+env.schema+".documents (tenant_id, id) VALUES ('t1', '1')"); err != nil {
			t.Fatal(err)
		}
		if _, err := handle.Relate(ctx, tuple("1", "a")); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if n := env.scalar(t, "SELECT (SELECT count(*) FROM {s}.documents) + (SELECT count(*) FROM stego_outbox.messages)"); n != "0" {
			t.Fatalf("%s rows after the rollback, want none", n)
		}

		// The handler writes its rows and its tuples in one transaction: touch a, delete a, touch b on 1, touch c on 2.
		tx, handle = env.begin(t, rt, "t1", mustPerson(t, "alice"), rel("document#viewer"))
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+env.schema+".documents (tenant_id, id) VALUES ('t1', '1'), ('t1', '2')"); err != nil {
			t.Fatal(err)
		}
		for _, step := range []struct {
			write func(context.Context, Tuple) (Revocation, error)
			tuple Tuple
		}{{handle.Relate, tuple("1", "a")}, {handle.Unrelate, tuple("1", "a")}, {handle.Relate, tuple("1", "b")}, {handle.Relate, tuple("2", "c")}} {
			if _, err := step.write(ctx, step.tuple); err != nil {
				t.Fatal(err)
			}
		}
		// The runtime role of the handler cannot store a token itself: only the relay's transaction does.
		if _, err := tx.ExecContext(ctx, "SAVEPOINT token"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE "+env.schema+".documents SET authz_token = 'forged'"); err == nil || stateOf(err) != "42501" {
			t.Fatalf("the handler's token update gave %v, want SQLSTATE 42501", err)
		}
		if _, err := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT token"); err != nil {
			t.Fatal(err)
		}
		env.commit(t, tx, "t1")
		if n := env.scalar(t, `SELECT count(*) FROM stego_outbox.messages m, `+env.schema+`.documents d
WHERE m.destination = 'authz' AND m.idempotent AND m.must_land AND m.xmin = d.xmin AND d.id = '1'`); n != "4" {
			t.Fatalf("%s idempotent authz messages share the transaction of the rows, want 4", n)
		}

		// The relay lands them: the first write of 1 is slow, and the answer of the first write of 2 is lost.
		fake := &setRelationships{held: map[Tuple]bool{}, log: map[string][]string{}, tokens: map[string][]Token{},
			seen: map[string]int{}, slow: doc("1").ID, lose: doc("2").ID}
		env.startWorker(t, env.relay(t, fake))
		env.waitAll(t, outbox.Done)
		fake.mu.Lock()
		// The lost answer of 2 can be the answer of a request that also held a tuple of 1, which then goes again: the same
		// operation twice in a row is one operation, because it is idempotent.
		got1, got2 := strings.Join(slices.Compact(slices.Clone(fake.log[doc("1").ID])), ","), strings.Join(fake.log[doc("2").ID], ",")
		held := map[Tuple]bool{}
		for tuple := range fake.held {
			held[tuple] = true
		}
		last1, last2 := fake.tokens[doc("1").ID], fake.tokens[doc("2").ID]
		fake.mu.Unlock()
		if got1 != "touch a,delete a,touch b" {
			t.Fatalf("the provider applied %q on 1, want touch a, delete a, touch b in order", got1)
		}
		if got2 != "touch c,touch c" {
			t.Fatalf("the provider applied %q on 2, want the touch again after its lost answer", got2)
		}
		if want := map[Tuple]bool{tuple("1", "b"): true, tuple("2", "c"): true}; !reflect.DeepEqual(held, want) {
			t.Fatalf("the provider holds %v, want %v", held, want)
		}
		if got := env.scalar(t, "SELECT authz_token FROM {s}.documents WHERE id = '1'"); len(last1) != 3 || got != last1[len(last1)-1].Text() {
			t.Fatalf("row 1 holds the token %q, want the token of its last write of %v", got, last1)
		}
		if got := env.scalar(t, "SELECT authz_token FROM {s}.documents WHERE id = '2'"); len(last2) != 1 || got != last2[0].Text() {
			t.Fatalf("row 2 holds the token %q, want the token of the write that answered, of %v", got, last2)
		}

		// On SpiceDB the relay's writes are TOUCH and DELETE, never CREATE.
		wire := newPG(t)
		server, provider := startFake(t)
		wire.enqueue(t, "t1", OperationTouch, tuple("1", "a"))
		wire.enqueue(t, "t1", OperationDelete, tuple("1", "a"))
		wire.startWorker(t, wire.relay(t, provider))
		wire.waitAll(t, outbox.Done)
		server.mu.Lock()
		var ops []string
		for _, write := range server.writes {
			for _, update := range write.GetUpdates() {
				if update.GetRelationship().GetResource().GetObjectType() == DefaultMarker.Resource.Type {
					continue
				}
				ops = append(ops, update.GetOperation().String())
			}
		}
		server.mu.Unlock()
		if got := strings.Join(ops, ","); got != v1.RelationshipUpdate_OPERATION_TOUCH.String()+","+v1.RelationshipUpdate_OPERATION_DELETE.String() {
			t.Fatalf("the relay sent %s, want one TOUCH then one DELETE", got)
		}

		// A handler gets no port to the provider's relationships: neither the handle nor the runtime's
		// configuration gives one.
		relationships := reflect.TypeOf((*Relationships)(nil)).Elem()
		handleType := reflect.TypeOf(&Handle{})
		for i := 0; i < handleType.NumMethod(); i++ {
			method := handleType.Method(i)
			for j := 0; j < method.Type.NumOut(); j++ {
				if out := method.Type.Out(j); out.Kind() != reflect.Interface && out.Implements(relationships) || out == relationships {
					t.Errorf("Handle.%s gives %s, a relationships port", method.Name, out)
				}
			}
		}
		config := reflect.TypeOf(Config{})
		for i := 0; i < config.NumField(); i++ {
			field := config.Field(i).Type
			if field == relationships || (field.Kind() != reflect.Interface && field.Implements(relationships)) {
				t.Errorf("Config.%s is a relationships port", config.Field(i).Name)
			}
		}
	})
}

// stateOf gives the SQLSTATE of a database error, or empty.
func stateOf(err error) string {
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		return coded.SQLState()
	}
	return ""
}
