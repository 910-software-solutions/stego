package authz

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// holdFloor locks the floor row as another relay does, and gives the function that lets it go. Until then no round
// takes its tuples.
func (e *pgEnv) holdFloor(t *testing.T) func() {
	t.Helper()
	tx, err := e.admin.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), "SELECT 1 FROM "+e.schema+".authz_floor WHERE only_row FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { _ = tx.Rollback() }) }
	t.Cleanup(release)
	return release
}

// line gives the number of tuples that wait for a round of relay.
func line(relay *Relay) int {
	relay.rounds.mu.Lock()
	defer relay.rounds.mu.Unlock()
	return len(relay.rounds.waiting)
}

// request is one write of the provider: its tuples by name, with + for a touch and - for a delete.
type request struct {
	tuples []string
	marker bool
}

// roundPort is a relationships port that records its requests and answers each with the next token. onWrite, when set,
// runs for each request in it and can fail it.
type roundPort struct {
	Relationships
	mu       sync.Mutex
	requests []request
	onWrite  func(ctx context.Context, n int, tuples []string) error
	// onDelete runs for each filtered delete, and gives its error.
	onDelete func(ctx context.Context, name string) error
}

// endLeases ends the lease of each message that a stopped worker still held, so the test does not wait for its time.
func (e *pgEnv) endLeases(t *testing.T) {
	t.Helper()
	if _, err := e.admin.ExecContext(context.Background(), "UPDATE stego_outbox.messages SET lease_until = pg_catalog.now() WHERE lease_until IS NOT NULL"); err != nil {
		t.Fatal(err)
	}
}

// stoppingPort is a real port whose write fails before it, after its filtered deletes, or after it.
type stoppingPort struct {
	Relationships
	before, after func() error
}

func (p *stoppingPort) Write(ctx context.Context, touches []Tuple, deletes []Filter, preconditions []Precondition) (Token, error) {
	if p.before != nil {
		return Token{}, p.before()
	}
	token, err := p.Relationships.Write(ctx, touches, deletes, preconditions)
	if err == nil && p.after != nil {
		return Token{}, p.after()
	}
	return token, err
}

func (p *roundPort) Delete(ctx context.Context, filters []Filter, _ []Precondition) (Token, error) {
	if len(filters) != 1 || filters[0].Exact() {
		return Token{}, errors.New("a filtered delete names one relation of one resource")
	}
	if err := p.onDelete(ctx, short(filters[0].ResourceID)); err != nil {
		return Token{}, err
	}
	return named("d", 1), nil
}

func (p *roundPort) Write(ctx context.Context, touches []Tuple, deletes []Filter, _ []Precondition) (Token, error) {
	var got request
	for _, tuple := range touches {
		if tuple == DefaultMarker {
			got.marker = true
			continue
		}
		got.tuples = append(got.tuples, "+"+short(tuple.Resource.ID))
	}
	for _, filter := range deletes {
		got.tuples = append(got.tuples, "-"+short(filter.ResourceID))
	}
	p.mu.Lock()
	p.requests = append(p.requests, got)
	n := len(p.requests)
	p.mu.Unlock()
	if p.onWrite != nil {
		if err := p.onWrite(ctx, n, got.tuples); err != nil {
			return Token{}, err
		}
	}
	return named("r", n), nil
}

// short gives the tenant and the key of a tenant-qualified resource ID, such as t1/a.
func short(id string) string {
	tenantID, key, ok := splitResourceID(id)
	if !ok {
		return id
	}
	return tenantID + "/" + key
}

// sent gives the requests so far, each as its sorted tuples.
func (p *roundPort) sent() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var all []string
	for _, r := range p.requests {
		tuples := slices.Sorted(slices.Values(r.tuples))
		all = append(all, strings.Join(tuples, " "))
	}
	return all
}

// goDeliver runs the relay's handler on the message id in its own tenant transaction with ctx, as a slot of the worker
// does, and gives its result. A panic of the handler is the error errPanicked.
func (e *pgEnv) goDeliver(ctx context.Context, t *testing.T, relay *Relay, id uuid.UUID) <-chan error {
	t.Helper()
	d, result := e.delivery(t, id), make(chan error, 1)
	go func() {
		result <- func() (err error) {
			defer func() {
				if recover() != nil {
					err = errPanicked
				}
			}()
			tx, err := tenant.Begin(context.Background(), e.workerDB, d.Tenant, nil)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			if err := relay.Deliver(ctx, tx, d); err != nil {
				return err
			}
			return tenant.Commit(context.Background(), tx, d.Tenant)
		}()
	}()
	return result
}

var errPanicked = errors.New("the handler panicked")

func viewerOf(tenantID, key string) Tuple {
	return Tuple{Resource: docIn(tenantID, key), Relation: "viewer", Subject: user("bob")}
}

// formerRelay is the relay of the release before the rounds: it writes one tuple and the marker in each request, under
// the lock of the floor row (its function writeWithFloor). The test of mixed releases runs it beside the rounds.
type formerRelay struct {
	relationships Relationships
	db            *sql.DB
	schema        string
}

func (r *formerRelay) deliver(ctx context.Context, tx *sql.Tx, delivery outbox.Delivery) error {
	message, err := readPayload(delivery.Payload, delivery.Tenant)
	if err != nil {
		return outbox.PermanentRefusal(err)
	}
	tuple := message.Tuple.tuple()
	floorTx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = floorTx.Rollback() }()
	var current string
	if err := floorTx.QueryRowContext(ctx, "SELECT token FROM "+r.schema+".authz_floor WHERE only_row FOR UPDATE").Scan(&current); err != nil {
		return err
	}
	touches, deletes := []Tuple{DefaultMarker}, []Filter(nil)
	if message.Operation == OperationTouch {
		touches = append([]Tuple{tuple}, DefaultMarker)
	} else {
		deletes = []Filter{FilterOf(tuple)}
	}
	token, err := r.relationships.Write(ctx, touches, deletes, nil)
	if err != nil {
		return err
	}
	if _, err := floorTx.ExecContext(ctx, "UPDATE "+r.schema+".authz_floor SET token = $1, sequence = sequence + 1 WHERE only_row", token.Text()); err != nil {
		return err
	}
	return floorTx.Commit()
}

func TestRounds(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP06-LC13-T11 The deliveries that wait for the floor lock land in one request, and each row gets its token", func(t *testing.T) {
		env := newPG(t)
		if _, err := env.admin.ExecContext(ctx, "INSERT INTO "+env.schema+".documents (tenant_id, id) VALUES ('t1', 'a'), ('t1', 'b'), ('t2', 'a'), ('t2', 'late')"); err != nil {
			t.Fatal(err)
		}
		port := &roundPort{}
		relay := env.relay(t, port)
		release := env.holdFloor(t)
		results := []<-chan error{
			env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "a"))),
			env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationDelete, viewerOf("t1", "b"))),
			env.goDeliver(ctx, t, relay, env.enqueue(t, "t2", OperationTouch, viewerOf("t2", "a"))),
		}
		waitFor(t, func() bool { return line(relay) == 3 })
		// A round takes its tuples only once the lock is granted, so one that comes while the round waits joins it.
		results = append(results, env.goDeliver(ctx, t, relay, env.enqueue(t, "t2", OperationDelete, viewerOf("t2", "late"))))
		waitFor(t, func() bool { return line(relay) == 4 })
		if sent := port.sent(); len(sent) != 0 {
			t.Fatalf("the provider got %q while another relay held the floor lock", sent)
		}
		release()
		for _, result := range results {
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		}
		if sent := port.sent(); !slices.Equal(sent, []string{"+t1/a +t2/a -t1/b -t2/late"}) || !port.requests[0].marker {
			t.Fatalf("the provider got %q, want the four tuples and the marker in one request", sent)
		}
		if got := floorText(t, env); got != "r-1" {
			t.Fatalf("the floor is %q, want the token r-1 of the round", got)
		}
		if got := env.scalar(t, "SELECT string_agg(DISTINCT authz_token, ',') FROM {s}.documents"); got != "r-1" {
			t.Fatalf("the rows hold %q, want r-1 on each", got)
		}
		// A tuple that is alone goes at once, in a round of its own.
		if err := <-env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "b"))); err != nil {
			t.Fatal(err)
		}
		if sent := port.sent(); len(sent) != 2 || sent[1] != "+t1/b" || floorText(t, env) != "r-2" {
			t.Fatalf("the provider got %q and the floor is %s, want one more request and r-2", sent, floorText(t, env))
		}
	})

	t.Run("ST-SUP-RP06-LC13-T12 A round holds at most one tuple of a resource and at most the round bound", func(t *testing.T) {
		env := newPG(t)
		port := &roundPort{}
		relay := env.relay(t, port)
		release := env.holdFloor(t)
		// Two deliveries of one resource wait together only after a lease expired; the order of the resource holds.
		var results []<-chan error
		for i, m := range []struct {
			operation Operation
			key       string
		}{{OperationTouch, "a"}, {OperationDelete, "a"}, {OperationTouch, "b"}, {OperationTouch, "a"}} {
			results = append(results, env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", m.operation, viewerOf("t1", m.key))))
			waitFor(t, func() bool { return line(relay) == i+1 })
		}
		release()
		for _, result := range results {
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		}
		if sent := port.sent(); !slices.Equal(sent, []string{"+t1/a +t1/b", "-t1/a", "+t1/a"}) {
			t.Fatalf("the provider got %q, want one operation of t1/a in each request, in order", sent)
		}
		var q rounds
		for i := range RoundBound + 3 {
			q.waiting = append(q.waiting, &landing{ctx: ctx, operation: OperationTouch, tuple: viewerOf("t1", fmt.Sprint(i))})
		}
		first, second := q.take(), q.take()
		if len(first) != RoundBound || len(second) != 3 || first[0].tuple != viewerOf("t1", "0") || second[2].tuple != viewerOf("t1", fmt.Sprint(RoundBound+2)) {
			t.Fatalf("the rounds hold %d and %d tuples, want %d and 3, in order", len(first), len(second), RoundBound)
		}
		if RoundBound > RoundCeiling || RoundCeiling > 500 {
			t.Fatalf("the round bound is %d with the ceiling %d, want at most 500", RoundBound, RoundCeiling)
		}
		// A delivery whose filtered delete landed goes in the round of the others, and in the order of its resource.
		q = rounds{}
		for i, operation := range []Operation{OperationTouch, OperationDeleteRelation, OperationDeleteRelation, OperationDeleteRelation} {
			q.waiting = append(q.waiting, &landing{ctx: ctx, operation: operation, tuple: viewerOf("t1", fmt.Sprint(i%3))})
		}
		if first, second := q.take(), q.take(); len(first) != 3 || len(second) != 1 || second[0].operation != OperationDeleteRelation || second[0].tuple != viewerOf("t1", "0") {
			t.Fatalf("the rounds are %+v and %+v, want three resources and then the filtered delete behind the touch of its resource", first, second)
		}
	})

	t.Run("ST-SUP-RP06-LC13-T13 A delivery that ended before the lock is never sent, and the end of one delivery does not end its round", func(t *testing.T) {
		env := newPG(t)
		entered, gate := make(chan struct{}, 4), make(chan struct{})
		port := &roundPort{onWrite: func(ctx context.Context, n int, _ []string) error {
			entered <- struct{}{}
			select {
			case <-gate:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		relay := env.relay(t, port)
		release := env.holdFloor(t)
		firstCtx, endFirst := context.WithCancel(ctx)
		secondCtx, endSecond := context.WithCancel(ctx)
		defer endSecond()
		// The first delivery leads the wait for the lock, and ends in it: its tuple is never sent, and the others stay.
		first := env.goDeliver(firstCtx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "gone")))
		waitFor(t, func() bool { return line(relay) == 1 })
		second := env.goDeliver(secondCtx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "b")))
		third := env.goDeliver(ctx, t, relay, env.enqueue(t, "t2", OperationDelete, viewerOf("t2", "c")))
		waitFor(t, func() bool { return line(relay) == 3 })
		endFirst()
		if err := <-first; !errors.Is(err, context.Canceled) || outbox.IsPermanent(err) {
			t.Fatalf("the ended delivery gave %v, want its canceled context and no refusal", err)
		}
		release()
		<-entered
		// The second delivery ends while its tuple is in the round: its outcome is not known, and the round goes on.
		endSecond()
		if err := <-second; !errors.Is(err, context.Canceled) {
			t.Fatalf("the delivery that ended in the round gave %v", err)
		}
		close(gate)
		if err := <-third; err != nil {
			t.Fatalf("the delivery that stayed gave %v", err)
		}
		if sent := port.sent(); !slices.Equal(sent, []string{"+t1/b -t2/c"}) || floorText(t, env) != "r-1" {
			t.Fatalf("the provider got %q and the floor is %q", sent, floorText(t, env))
		}
		// The end of every delivery of a round ends it and gives the lock back.
		gate = make(chan struct{})
		lastCtx, endLast := context.WithCancel(ctx)
		last := env.goDeliver(lastCtx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "d")))
		<-entered
		endLast()
		if err := <-last; !errors.Is(err, context.Canceled) {
			t.Fatalf("the last delivery gave %v", err)
		}
		env.holdFloor(t)()
		if got := floorText(t, env); got != "r-1" {
			t.Fatalf("the floor is %q after a round that landed nothing", got)
		}
	})

	t.Run("ST-SUP-RP06-LC13-T14 A relay that stops after the provider write or after the floor commit loses no tuple and marks none done", func(t *testing.T) {
		for _, stage := range []string{"after the provider write", "after the floor commit"} {
			env := newPG(t)
			stopCtx, stop := context.WithCancel(ctx)
			defer stop()
			var stopped atomic.Int64
			stopping := func() error { stopped.Add(1); stop(); return context.Canceled }
			// The provider applies each request before it answers, so the stop loses only the answer.
			port := &roundPort{}
			relay := env.relay(t, port)
			if stage == "after the provider write" {
				port.onWrite = func(_ context.Context, _ int, tuples []string) error { return stopping() }
			} else {
				relay.afterFloor = stopping
			}
			release := env.holdFloor(t)
			var ids []uuid.UUID
			for i := range 5 {
				ids = append(ids, env.enqueue(t, "t1", OperationDelete, viewerOf("t1", fmt.Sprint(i))))
			}
			worker := env.newWorker(t, relay, func(c *outbox.WorkerConfig) { c.Concurrency = 5 })
			done := make(chan struct{})
			go func() { defer close(done); _ = worker.Run(stopCtx) }()
			waitFor(t, func() bool { return line(relay) == 5 })
			release()
			<-done
			if n := env.scalar(t, "SELECT count(*) FROM stego_outbox.messages WHERE state = 'done'"); n != "0" || stopped.Load() == 0 {
				t.Fatalf("%s: %s messages are done when the relay stopped", stage, n)
			}
			wantFloor := ""
			if stage == "after the floor commit" {
				wantFloor = "r-1"
			}
			if got := floorText(t, env); got != wantFloor {
				t.Fatalf("%s: the floor is %q, want %q", stage, got, wantFloor)
			}
			env.endLeases(t)
			again := &roundPort{}
			env.startWorker(t, env.relay(t, again))
			env.waitAll(t, outbox.Done)
			sent := slices.Sorted(slices.Values(strings.Fields(strings.Join(again.sent(), " "))))
			if !slices.Equal(sent, []string{"-t1/0", "-t1/1", "-t1/2", "-t1/3", "-t1/4"}) {
				t.Fatalf("%s: the next relay sent %q, want each of the %d tuples again", stage, sent, len(ids))
			}
		}
	})

	t.Run("ST-SUP-RP06-LC13-T15 Relays with rounds and a relay of the release before share the lock, and every revocation that is done is denied at every later floor", func(t *testing.T) {
		env, db := newPG(t), startPostgresSpiceDB(t, fixtureSchema)
		rt := env.runtimeOf(t, db.provider, nil)
		tag := uuid.NewString()
		key := func(kind string, i int) string { return fmt.Sprintf("%s-%s-%d", kind, tag, i) }
		bob := person(t, "bob")
		view := func(tenantID, k string) Tuple {
			return Tuple{Resource: docIn(tenantID, k), Relation: "viewer", Subject: bob}
		}
		const n = 40
		var before []Tuple
		for i := range n {
			before = append(before, view(fmt.Sprintf("t%d", 1+i%3), key("revoked", i)))
		}
		if _, err := db.provider.Touch(ctx, before, nil); err != nil {
			t.Fatal(err)
		}
		// Grants and revocations of three tenants, mixed.
		revoked := map[uuid.UUID]int{}
		for i := range n {
			tenantID := fmt.Sprintf("t%d", 1+i%3)
			env.enqueue(t, tenantID, OperationTouch, view(tenantID, key("granted", i)))
			revoked[env.enqueue(t, tenantID, OperationDelete, before[i])] = i
		}
		// Two processes run the rounds and one runs the relay of the release before, on one queue.
		for range 2 {
			run(t, env.newWorker(t, env.relay(t, db.provider), func(c *outbox.WorkerConfig) { c.Concurrency = 8 }))
		}
		former := &formerRelay{relationships: db.provider, db: env.relayDB, schema: env.schema}
		old, err := outbox.NewWorker(env.wqueue, workerConfig())
		if err != nil {
			t.Fatal(err)
		}
		destination := env.relay(t, db.provider).Destination()
		destination.Handler = former.deliver
		if err := old.Register(destination); err != nil {
			t.Fatal(err)
		}
		run(t, old)
		can := func(tenantID, k string) bool {
			t.Helper()
			tx, handle := env.begin(t, rt, tenantID, mustPerson(t, "bob"))
			defer func() { _ = tx.Rollback() }()
			result, err := handle.Evaluate(ctx, "view", docIn(tenantID, k), Token{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			return result.Allowed
		}
		// Each revocation that is done is denied at once, at the floor of that time, and again at the end.
		checked := map[int]bool{}
		waitFor(t, func() bool {
			rows, err := env.admin.QueryContext(ctx, "SELECT id FROM stego_outbox.messages WHERE state = 'done' AND kind = 'authz.delete'")
			if err != nil {
				t.Fatal(err)
			}
			var landed []int
			for rows.Next() {
				var id uuid.UUID
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				landed = append(landed, revoked[id])
			}
			_ = rows.Close()
			for _, i := range landed {
				if !checked[i] && can(fmt.Sprintf("t%d", 1+i%3), key("revoked", i)) {
					t.Fatalf("the revocation %d is done and bob is still allowed at the floor", i)
				}
				checked[i] = true
			}
			return len(checked) == n
		})
		env.waitAll(t, outbox.Done)
		for i := range n {
			tenantID := fmt.Sprintf("t%d", 1+i%3)
			if can(tenantID, key("revoked", i)) || !can(tenantID, key("granted", i)) {
				t.Fatalf("at the last floor the document %d is wrong", i)
			}
		}
		if old.Stats().Delivered == 0 {
			t.Fatal("the relay of the release before delivered nothing, so the releases did not mix")
		}
		if rounds := mustInt(t, env.scalar(t, "SELECT sequence FROM {s}.authz_floor")); rounds >= 2*n {
			t.Fatalf("%d floor commits for %d messages, so no round held two tuples", rounds, 2*n)
		}
	})

	t.Run("ST-SUP-RP06-LC13-T16 Rounds move on when every slot waits and the relay's pool holds one connection", func(t *testing.T) {
		env := newPG(t)
		const slots = 8
		env.relayDB.SetMaxOpenConns(1)
		env.workerDB.SetMaxOpenConns(slots + 2)
		port := &deletingPort{roundPort: &roundPort{}}
		relay := env.relay(t, port)
		release := env.holdFloor(t)
		for i := range 3 * slots {
			env.enqueue(t, fmt.Sprintf("t%d", 1+i%3), OperationTouch, viewerOf(fmt.Sprintf("t%d", 1+i%3), fmt.Sprint(i)))
		}
		worker := env.newWorker(t, relay, func(c *outbox.WorkerConfig) { c.Concurrency = slots })
		run(t, worker)
		// Every slot holds its tenant transaction and waits, and the one connection of the relay waits for the lock.
		waitFor(t, func() bool { return line(relay) == slots })
		// The delete of a retired tenant raises the floor on a connection of the same pool.
		tn := mustTenant(t, "t9")
		body := []byte(`{"v":2,"op":"delete_tenant","revocation":"` + uuid.NewString() +
			`","tuple":{"resource_type":"document","resource_id":"` + TenantPrefix(tn) + `","relation":"","subject_type":"","subject_id":""}}`)
		env.enqueueRaw(t, "t9", "document:", "authz.delete_tenant", body, uuid.NewString())
		release()
		env.waitAll(t, outbox.Done)
		if port.prefixes.Load() != 1 {
			t.Fatalf("the delete of the tenant ran %d times", port.prefixes.Load())
		}
		if sent := port.sent(); len(strings.Fields(sent[0])) != slots {
			t.Fatalf("the first round holds %q, want the tuples of all %d slots", sent[0], slots)
		}
	})

	t.Run("ST-SUP-RP06-LC13-T18 A filtered delete lands before its delivery joins a round, and one that fails ends its own delivery alone", func(t *testing.T) {
		env := newPG(t)
		together := make(chan struct{})
		var arrived sync.WaitGroup
		arrived.Add(3)
		go func() { arrived.Wait(); close(together) }()
		port := &roundPort{}
		port.onDelete = func(ctx context.Context, name string) error {
			switch name {
			case "t1/a", "t1/b", "t1/c":
				// The three wait for each other, so none of them went after another one.
				arrived.Done()
				select {
				case <-together:
				case <-ctx.Done():
					return ctx.Err()
				}
			case "t1/bad":
				return Refused(errors.New("no such relation"))
			case "t1/down":
				return errors.New("the provider does not answer")
			case "t1/panics":
				panic("the provider client panicked on " + name)
			}
			return nil
		}
		relay := env.relay(t, port)
		// deliver runs a delivery for each key while the floor is held, waits until joined of them wait for a round, and
		// gives their results.
		deliver := func(joined int, keys ...string) (errs []error) {
			release, before := env.holdFloor(t), len(port.sent())
			var results []<-chan error
			for _, key := range keys {
				operation, tuple := OperationDeleteRelation, Tuple{Resource: docIn("t1", key), Relation: "viewer"}
				if key == "new" {
					operation, tuple = OperationTouch, viewerOf("t1", key)
				}
				results = append(results, env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", operation, tuple)))
			}
			waitFor(t, func() bool { return line(relay) == joined })
			if len(port.sent()) != before {
				t.Error("a request went before the floor was free")
			}
			release()
			for _, result := range results {
				errs = append(errs, <-result)
			}
			return errs
		}
		if err := errors.Join(deliver(4, "a", "b", "c", "new")...); err != nil {
			t.Fatal(err)
		}
		if sent := port.sent(); !slices.Equal(sent, []string{"+t1/new"}) || !port.requests[0].marker || floorText(t, env) != "r-1" {
			t.Fatalf("the provider got %q and the floor is %s, want one request with the touch and the marker", sent, floorText(t, env))
		}
		// Each delete that fails ends its own delivery, and the others land in one round.
		errs := deliver(2, "d", "bad", "down", "panics", "e")
		if errs[0] != nil || errs[4] != nil {
			t.Fatalf("the deliveries whose delete landed gave %v and %v", errs[0], errs[4])
		}
		if !outbox.IsPermanent(errs[1]) || errs[2] == nil || outbox.IsPermanent(errs[2]) || !errors.Is(errs[3], errPanicked) {
			t.Fatalf("the refused, the failed and the panicked delete gave %v, %v and %v", errs[1], errs[2], errs[3])
		}
		if sent := port.sent(); len(sent) != 2 || floorText(t, env) != "r-2" {
			t.Fatalf("the provider got %q and the floor is %s, want one marker for the two that landed", sent, floorText(t, env))
		}
		// Deletes that all fail send no marker and leave the floor.
		for i, err := range deliver(0, "bad", "down", "panics") {
			if err == nil {
				t.Errorf("the failed delete %d ended its delivery as landed", i)
			}
		}
		if sent := port.sent(); len(sent) != 2 || floorText(t, env) != "r-2" {
			t.Fatalf("after deletes that all failed the provider got %q and the floor is %s", sent, floorText(t, env))
		}
	})

	t.Run("ST-SUP-RP06-LC13-T20 While one filtered delete never ends, every other tuple write lands at its first attempt", func(t *testing.T) {
		env := newPG(t)
		stands, free := make(chan struct{}, 100), make(chan struct{})
		port := &roundPort{onDelete: func(ctx context.Context, name string) error {
			if name != "t1/huge" {
				return nil
			}
			stands <- struct{}{}
			select {
			case <-free:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		relay := env.relay(t, port)
		huge := env.enqueue(t, "t1", OperationDeleteRelation, Tuple{Resource: docIn("t1", "huge"), Relation: "viewer"})
		env.startWorker(t, relay)
		<-stands
		var others []uuid.UUID
		for i := range 30 {
			tenantID := fmt.Sprintf("t%d", 1+i%2)
			operation, tuple := OperationTouch, viewerOf(tenantID, fmt.Sprint(i))
			switch i % 3 {
			case 1:
				operation = OperationDelete
			case 2:
				operation, tuple = OperationDeleteRelation, Tuple{Resource: docIn(tenantID, fmt.Sprint(i)), Relation: "viewer"}
			}
			others = append(others, env.enqueue(t, tenantID, operation, tuple))
		}
		for _, id := range others {
			env.waitState(t, id, outbox.Done)
		}
		if got := env.scalar(t, "SELECT max(attempts) FROM stego_outbox.messages WHERE resource_key <> 'document:huge'"); got != "1" {
			t.Errorf("a tuple write beside the delete that stands took %s attempts, want 1", got)
		}
		if got := env.state(t, huge); got == string(outbox.Done) {
			t.Error("the delete that stands is done")
		}
		// It lands once the provider ends it.
		close(free)
		env.waitState(t, huge, outbox.Done)
	})

	t.Run("ST-SUP-RP06-LC13-T19 A grant after the filtered delete of its resource and relation stays, also when the relay stops between the two", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		for _, stage := range []string{"no stop", "after the filtered delete", "after the marker write", "after the floor commit"} {
			env := newPG(t)
			key := "d-" + uuid.NewString()[:8]
			viewer := func(who string) Tuple { return Tuple{Resource: doc(key), Relation: "viewer", Subject: user(who)} }
			if _, err := db.provider.Touch(ctx, []Tuple{viewer("alice"), viewer("bob")}, nil); err != nil {
				t.Fatal(err)
			}
			env.enqueue(t, "t1", OperationDeleteRelation, Tuple{Resource: doc(key), Relation: "viewer"})
			env.enqueue(t, "t1", OperationTouch, viewer("bob"))
			// Work on other resources goes in the same rounds.
			for i := range 4 {
				env.enqueue(t, "t1", OperationDeleteRelation, Tuple{Resource: doc(fmt.Sprint(key, "-", i)), Relation: "viewer"})
			}
			stopCtx, stop := context.WithCancel(ctx)
			defer stop()
			port := &stoppingPort{Relationships: db.provider}
			relay := env.relay(t, port)
			stopping := func() error { stop(); return context.Canceled }
			switch stage {
			case "after the filtered delete":
				port.before = stopping
			case "after the marker write":
				port.after = stopping
			case "after the floor commit":
				relay.afterFloor = stopping
			}
			if stage != "no stop" {
				if err := env.newWorker(t, relay, nil).Run(stopCtx); err != nil && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if n := env.scalar(t, "SELECT count(*) FROM stego_outbox.messages WHERE state = 'done' AND kind = 'authz.touch'"); n != "0" {
					t.Fatalf("%s: the grant is done before the relay stopped", stage)
				}
				env.endLeases(t)
			}
			env.startWorker(t, env.relay(t, db.provider))
			env.waitAll(t, outbox.Done)
			got := slices.DeleteFunc(db.relationships(t, "document"), func(tuple string) bool { return !strings.HasPrefix(tuple, doc(key).String()+"#") })
			if !slices.Equal(got, []string{name(viewer("bob"))}) {
				t.Errorf("%s: the relationships of the document are %v, want the later grant alone", stage, got)
			}
		}
		// Both wait in one line, as after a lease that expired: the grant goes in the round after the delete.
		env := newPG(t)
		key := "d-" + uuid.NewString()[:8]
		grant := Tuple{Resource: doc(key), Relation: "viewer", Subject: user("bob")}
		if _, err := db.provider.Touch(ctx, []Tuple{grant}, nil); err != nil {
			t.Fatal(err)
		}
		relay, release := env.relay(t, db.provider), env.holdFloor(t)
		first := env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationDeleteRelation, Tuple{Resource: doc(key), Relation: "viewer"}))
		waitFor(t, func() bool { return line(relay) == 1 })
		second := env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationTouch, grant))
		waitFor(t, func() bool { return line(relay) == 2 })
		release()
		if err := errors.Join(<-first, <-second); err != nil {
			t.Fatal(err)
		}
		if got := db.relationships(t, "document"); !slices.Contains(got, name(grant)) {
			t.Errorf("with both in one line the relationships are %v, want the grant", got)
		}
	})

	t.Run("ST-SUP-RP06-LC13-T17 A panic in a round gives the floor lock back and reaches each of its deliveries", func(t *testing.T) {
		env := newPG(t)
		port := &roundPort{onWrite: func(_ context.Context, n int, _ []string) error {
			if n == 1 {
				panic("the provider client panicked on t1/a")
			}
			return nil
		}}
		relay := env.relay(t, port)
		release := env.holdFloor(t)
		var ids []uuid.UUID
		var results []<-chan error
		for i := range 3 {
			ids = append(ids, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", fmt.Sprint(i))))
			results = append(results, env.goDeliver(ctx, t, relay, ids[i]))
		}
		waitFor(t, func() bool { return line(relay) == 3 })
		release()
		for i, result := range results {
			if err := <-result; !errors.Is(err, errPanicked) {
				t.Fatalf("the delivery %d gave %v, want the panic, which the worker takes as an outcome that is not known", i, err)
			}
		}
		// The lock is free at once, and the floor did not move.
		if _, err := env.admin.ExecContext(ctx, "SELECT 1 FROM "+env.schema+".authz_floor WHERE only_row FOR UPDATE NOWAIT"); err != nil {
			t.Fatalf("the floor lock is not free after the panic: %v", err)
		}
		if got := floorText(t, env); got != "" {
			t.Fatalf("the floor is %q after a round that panicked", got)
		}
		// The relay goes on: a worker lands the same messages.
		env.startWorker(t, relay)
		env.waitAll(t, outbox.Done)
	})

	t.Run("ST-SUP-RP06-LC06-T10 One tuple that the provider refuses parks alone, and each message of its round has one attempt", func(t *testing.T) {
		env, db := newPG(t), startSpiceDB(t, fixtureSchema)
		relay := env.relay(t, db.provider)
		release := env.holdFloor(t)
		var good []uuid.UUID
		var bad uuid.UUID
		for i := range 8 {
			if i == 3 {
				// The schema has no relation tenant on order, and the relay may write it.
				bad = env.enqueue(t, "t1", OperationTouch, Tuple{Resource: Resource{Type: "order", ID: qualify("t1", "bad")}, Relation: "tenant", Subject: user("bob")})
				continue
			}
			good = append(good, env.enqueue(t, fmt.Sprintf("t%d", 1+i%2), OperationTouch, viewerOf(fmt.Sprintf("t%d", 1+i%2), fmt.Sprintf("lc06-t10-%d", i))))
		}
		run(t, env.newWorker(t, relay, func(c *outbox.WorkerConfig) { c.Concurrency = 8 }))
		waitFor(t, func() bool { return line(relay) == 8 })
		release()
		env.waitState(t, bad, outbox.Parked)
		for _, id := range good {
			env.waitState(t, id, outbox.Done)
		}
		if got := env.scalar(t, "SELECT string_agg(DISTINCT attempts::text, ',') FROM stego_outbox.messages"); got != "1" {
			t.Fatalf("the messages have the attempts %s, want 1 each", got)
		}
	})

	t.Run("ST-SUP-RP06-LC06-T11 Between the single rounds after a refusal, the tuples that wait land", func(t *testing.T) {
		for _, c := range []struct {
			name string
			err  error
		}{{"a refusal", Refused(errors.New("no such relation"))}, {"a failure that one tuple can cause", errors.New("the provider failed on one tuple")}} {
			env := newPG(t)
			var relay *Relay
			var revoke <-chan error
			port := &roundPort{}
			port.onWrite = func(_ context.Context, n int, tuples []string) error {
				if n == 1 {
					// A revocation comes while the provider refuses the round of three.
					revoke = env.goDeliver(ctx, t, relay, env.enqueue(t, "t2", OperationDelete, viewerOf("t2", "revoked")))
					waitFor(t, func() bool { return line(relay) == 1 })
				}
				if slices.Contains(tuples, "+t1/bad") {
					return c.err
				}
				return nil
			}
			relay = env.relay(t, port)
			release := env.holdFloor(t)
			var results []<-chan error
			for i, k := range []string{"bad", "b", "c"} {
				results = append(results, env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", k))))
				waitFor(t, func() bool { return line(relay) == i+1 })
			}
			release()
			if err := <-results[0]; err == nil || outbox.IsPermanent(err) != IsRefused(c.err) {
				t.Fatalf("%s: the refused delivery gave %v", c.name, err)
			}
			for _, result := range append(results[1:], revoke) {
				if err := <-result; err != nil {
					t.Fatalf("%s: another delivery gave %v", c.name, err)
				}
			}
			if sent := port.sent(); !slices.Equal(sent, []string{"+t1/b +t1/bad +t1/c", "+t1/bad", "-t2/revoked", "+t1/b", "+t1/c"}) {
				t.Fatalf("%s: the provider got %q, want the revocation after one single round", c.name, sent)
			}
		}
	})

	t.Run("ST-SUP-RP06-LC22-T09 The error of a round names to a delivery no resource of another", func(t *testing.T) {
		env := newPG(t)
		port := &roundPort{onWrite: func(context.Context, int, []string) error {
			return fmt.Errorf("the write of document:%s failed: %w", qualify("t1", "secret"), context.DeadlineExceeded)
		}}
		relay := env.relay(t, port)
		release := env.holdFloor(t)
		one := env.goDeliver(ctx, t, relay, env.enqueue(t, "t1", OperationTouch, viewerOf("t1", "secret")))
		two := env.goDeliver(ctx, t, relay, env.enqueue(t, "t2", OperationTouch, viewerOf("t2", "other")))
		waitFor(t, func() bool { return line(relay) == 2 })
		release()
		<-one
		err := <-two
		if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), qualify("t1", "secret")) || !strings.Contains(err.Error(), qualify("t2", "other")) {
			t.Fatalf("the delivery of t2 got %v, want its own resource only", err)
		}
		if sent := port.sent(); len(sent) != 1 {
			t.Fatalf("a provider that does not answer got %q, want no single rounds", sent)
		}
	})
}

// deletingPort is a roundPort that also deletes by prefix.
type deletingPort struct {
	*roundPort
	prefixes atomic.Int64
}

func (p *deletingPort) DeletePrefix(context.Context, string, string, uint32) (uint64, bool, error) {
	p.prefixes.Add(1)
	return 1, false, nil
}
