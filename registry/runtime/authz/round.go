package authz

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// RoundBound is the most tuples of one round, besides the marker (ST-SUP-RP06-LC13). Each tuple is of a delivery that
// waits in a claim slot of its own, and a worker has at most outbox.MaxBatchSize slots, so a round takes every tuple
// that waits and a larger bound changes nothing. The relay asks for RelaySlots slots, so at most that many tuples wait
// in a process, and at most that many filtered deletes run at one time.
const RoundBound = outbox.MaxBatchSize

// RoundCeiling is the highest value that RoundBound may have: a round with its marker stays at about half of the 1000
// updates that SpiceDB takes in one request by default (ST-SUP-RP06-LC13).
const RoundCeiling = 500

// A RoundBound past RoundCeiling does not compile.
const _ = uint(RoundCeiling - RoundBound)

// RelaySlots is the number of claim slots that the destination authz asks for (outbox.Destination.Slots), so the
// deliveries of a burst wait together and land in the same rounds. The worker gives them within the connections that
// its pool already has. With CleanupDestination and two more destinations it runs 11 slots and needs 13 connections,
// which the default pool of 16 holds.
const RelaySlots = 8

// landing is one tuple write that a delivery waits for.
type landing struct {
	// ctx is the context of the delivery: when it ends before the tuple is taken for a round, the tuple is never sent.
	ctx       context.Context
	operation Operation
	tuple     Tuple
	// landed is closed when the result is set, once.
	landed chan struct{}
	result roundResult
}

// roundResult is what a round gives each of its deliveries: the token of its one request, or its error.
type roundResult struct {
	token Token
	err   error
	// provider is true when err is an error of the provider, and not of the floor transaction.
	provider bool
	// panicked is true when the round panicked.
	panicked bool
}

// rounds holds the tuples that wait for the floor lock in this process. One goroutine at a time lands them, and it
// ends when none waits.
type rounds struct {
	mu sync.Mutex
	// waiting are the tuples that no round took yet, in the order in which they came.
	waiting []*landing
	// single are the tuples of a round that the provider refused: each goes again in a round of its own.
	single []*landing
	// singleNext tells that the next round is one of single, so the rounds of single and of waiting take turns.
	singleNext bool
	running    bool
}

// land gives the tuple to the rounds of this process and waits for the token of the round that landed it. It returns
// at the end of ctx too: a tuple that no round took by then is never sent, and the outcome of one that is in a round
// is not known, as for a request that ran out of time. An error names only this tuple.
//
// The filtered delete of a relation cannot go in the one request of a round, and one of very many relationships can take
// longer than an attempt. So its delivery makes it before it joins the rounds, without the floor lock, and it joins only
// when the delete landed. The request of its round starts after that, so the token is at least as fresh as the delete. A
// delete that fails or runs out of time ends its own delivery alone: no round waits for it, holds it or confirms it.
func (r *Relay) land(ctx context.Context, operation Operation, tuple Tuple) (Token, error) {
	l := &landing{ctx: ctx, operation: operation, tuple: tuple, landed: make(chan struct{})}
	if operation == OperationDeleteRelation {
		if l.result = r.deleteRelation(ctx, tuple); l.result.panicked || l.result.err != nil {
			return l.outcome()
		}
	}
	r.rounds.mu.Lock()
	r.rounds.waiting = append(r.rounds.waiting, l)
	if !r.rounds.running {
		r.rounds.running = true
		go r.runRounds()
	}
	r.rounds.mu.Unlock()
	select {
	case <-l.landed:
	case <-ctx.Done():
		r.rounds.leave(l)
		select {
		case <-l.landed:
		default:
			return Token{}, fixed("authz: the delivery ended before its round", ctx.Err())
		}
	}
	return l.outcome()
}

// deleteRelation makes the filtered delete of the relation of tuple on its resource. A panic of the provider's client is
// a result too, because its value can hold a name.
func (r *Relay) deleteRelation(ctx context.Context, tuple Tuple) (result roundResult) {
	defer func() {
		if recover() != nil {
			result = roundResult{panicked: true}
		}
	}()
	filter, err := RelationFilter(tuple.Resource, tuple.Relation)
	if err != nil {
		return roundResult{err: Refused(err), provider: true}
	}
	_, err = r.relationships.Delete(ctx, []Filter{filter}, nil)
	return roundResult{err: err, provider: true}
}

// outcome gives the result of the round to the delivery, with its own operation and tuple in the error. The provider
// refused the tuple itself when the error is a refusal, because the refusal of a round of more tuples reaches no
// delivery.
func (l *landing) outcome() (Token, error) {
	name := l.tuple.Name()
	if l.operation == OperationDeleteRelation {
		name = l.tuple.Resource.Type + "#" + l.tuple.Relation
	}
	switch {
	case l.result.panicked:
		// The worker turns the panic of a handler into an outcome that is not known (ST-SUP-RP01-LC27). The value of
		// the first panic is not kept, because it can hold a tuple of another delivery.
		panic("authz: the round of the delivery panicked")
	case l.result.err == nil && l.result.token.IsZero():
		return Token{}, fmt.Errorf("authz: the provider gave no token for the %s of %s", l.operation, name)
	case l.result.err == nil:
		return l.result.token, nil
	case !l.result.provider:
		return Token{}, l.result.err
	case IsRefused(l.result.err):
		return Token{}, outbox.PermanentRefusal(fmt.Errorf("authz: the provider refused the %s of %s: %w", l.operation, name, l.result.err))
	default:
		return Token{}, fmt.Errorf("authz: the %s of %s failed: %w", l.operation, name, l.result.err)
	}
}

// answer gives result to each delivery of members.
func answer(members []*landing, result roundResult) {
	for _, l := range members {
		l.result = result
		close(l.landed)
	}
}

// leave removes the tuple of a delivery that ended, if no round took it.
func (q *rounds) leave(l *landing) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting = without(q.waiting, l)
	q.single = without(q.single, l)
}

func without(all []*landing, l *landing) []*landing {
	for i := range all {
		if all[i] == l {
			return append(all[:i:i], all[i+1:]...)
		}
	}
	return all
}

// alive gives the tuples of all whose delivery did not end.
func alive(all []*landing) []*landing {
	var kept []*landing
	for _, l := range all {
		if l.ctx.Err() == nil {
			kept = append(kept, l)
		}
	}
	return kept
}

// next gives the first tuple of the next round, which stays where it is, or nil when none waits: then the goroutine of
// the rounds ends, and the next tuple starts one again.
func (q *rounds) next() *landing {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting, q.single = alive(q.waiting), alive(q.single)
	switch {
	case len(q.single) > 0 && (q.singleNext || len(q.waiting) == 0):
		return q.single[0]
	case len(q.waiting) > 0:
		return q.waiting[0]
	}
	q.running, q.singleNext = false, false
	return nil
}

// take takes the tuples of a round, once the floor lock is granted (ST-SUP-RP06-LC13): the first tuple of single at
// its turn, alone, or else the tuples that wait, at most RoundBound and at most one of each resource. A tuple of a
// delivery that ended is not taken. A tuple behind another one of its resource stays for a later round, so the order of
// a resource holds, and one request never holds a relationship twice, which the provider refuses.
func (q *rounds) take() []*landing {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting, q.single = alive(q.waiting), alive(q.single)
	if len(q.single) > 0 && (q.singleNext || len(q.waiting) == 0) {
		members := q.single[:1:1]
		q.single, q.singleNext = q.single[1:], false
		return members
	}
	q.singleNext = true
	var members, rest []*landing
	seen := map[Resource]bool{}
	for _, l := range q.waiting {
		if len(members) < RoundBound && !seen[l.tuple.Resource] {
			members = append(members, l)
		} else {
			rest = append(rest, l)
		}
		seen[l.tuple.Resource] = true
	}
	q.waiting = rest
	return members
}

// again puts the tuples of a refused round in line for a round of their own each.
func (q *rounds) again(members []*landing) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.single = append(q.single, members...)
}

// runRounds lands rounds until no tuple waits.
func (r *Relay) runRounds() {
	for first := r.rounds.next(); first != nil; first = r.rounds.next() {
		r.round(first)
	}
}

// round lands one round (ST-SUP-RP06-LC13). It locks the floor row in a short transaction of its own, and only then
// takes the tuples of the round, so its one request commits after the lock is granted. The request holds the tuples
// and a TOUCH of the marker, so its token is at least as fresh as each tuple of the round and as every earlier floor,
// on every datastore: the floor never falls, and no two tokens are compared. No head read is used. It sets the floor
// to the token, commits, which gives the lock back, and only then answers the deliveries.
//
// While it waits for the lock, the round ends with the delivery of first, so a connection that does not answer holds
// no longer than one attempt. Once it took its tuples, it ends when the deliveries of all of them ended: the end of one
// does not fail the others, and the lock is held no longer than the attempt of the newest.
//
// A provider that refuses a round of more than one tuple wrote none of them, and each goes again in a round of its
// own, so only the refused one parks (ST-SUP-RP06-LC06). So does each tuple of a round that failed for a cause that one
// tuple can give; a provider that does not answer fails the round for all of them. A panic rolls the transaction back,
// which gives the lock back, and reaches each delivery.
func (r *Relay) round(first *landing) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(first.ctx))
	defer cancel()
	var members []*landing
	defer func() {
		if recover() != nil {
			if members == nil {
				members = r.rounds.take()
			}
			answer(members, roundResult{panicked: true})
		}
	}()
	stop := context.AfterFunc(first.ctx, cancel)
	defer stop()
	floorTx, err := r.lockFloor(ctx)
	if err != nil {
		if stop() {
			failed := r.rounds.take()
			answer(failed, roundResult{err: err})
		}
		return
	}
	defer func() { _ = floorTx.Rollback() }()
	if !stop() {
		// The delivery of first ended as the lock was granted, so ctx ended too. The next round begins with the next.
		return
	}
	if members = r.rounds.take(); len(members) == 0 {
		return
	}
	var left atomic.Int64
	left.Store(int64(len(members)))
	for _, l := range members {
		defer context.AfterFunc(l.ctx, func() {
			if left.Add(-1) == 0 {
				cancel()
			}
		})()
	}
	token, err := r.write(ctx, members)
	switch {
	case err != nil && len(members) > 1 && oneCanCause(err):
		r.rounds.again(members)
		return
	case err != nil:
		if len(members) > 1 {
			// The text of a provider can name a tuple, and this error reaches the deliveries of others.
			err = fixed("authz: the provider call of the round failed", err)
		}
		answer(members, roundResult{err: err, provider: true})
		return
	case !token.IsZero():
		if err := r.commitFloor(ctx, floorTx, token); err != nil {
			answer(members, roundResult{err: err})
			return
		}
	}
	answer(members, roundResult{token: token})
}

// oneCanCause tells whether one tuple of a round can be the cause of the error err of the provider: a refusal, or a
// failure with no cause that is of the provider as a whole. A provider that does not answer or has no capacity, and a
// call that ran out of time, are not of one tuple.
func oneCanCause(err error) bool {
	if IsRefused(err) {
		return true
	}
	switch Cause(err) {
	case CauseUnavailable, CauseDeadline, CauseCanceled, CauseStoreUnavailable:
		return false
	}
	return true
}

// write sends the tuples of members and a TOUCH of the marker in one request, and gives the token of the request. A
// member with a filtered delete landed it before it joined the round (land), so it adds nothing to the request and takes
// its token.
func (r *Relay) write(ctx context.Context, members []*landing) (Token, error) {
	touches := make([]Tuple, 0, len(members)+1)
	var deletes []Filter
	for _, l := range members {
		switch l.operation {
		case OperationTouch:
			touches = append(touches, l.tuple)
		case OperationDelete:
			deletes = append(deletes, FilterOf(l.tuple))
		}
	}
	return r.relationships.Write(ctx, append(touches, r.marker), deletes, nil)
}

// lockFloor begins a floor transaction and locks the floor row in it. The caller ends the transaction.
func (r *Relay) lockFloor(ctx context.Context) (*sql.Tx, error) {
	floorTx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fixed("authz: the floor transaction cannot begin", err)
	}
	var current string
	if err := floorTx.QueryRowContext(ctx, "SELECT token FROM "+r.schema+".authz_floor WHERE only_row FOR UPDATE").Scan(&current); err != nil {
		_ = floorTx.Rollback()
		return nil, fixed("authz: the floor row cannot be locked", err)
	}
	return floorTx, nil
}

// commitFloor sets the floor to token, which is not zero, in floorTx, which holds the lock of the floor row, and commits.
func (r *Relay) commitFloor(ctx context.Context, floorTx *sql.Tx, token Token) error {
	if _, err := floorTx.ExecContext(ctx, "UPDATE "+r.schema+".authz_floor SET token = $1, sequence = sequence + 1 WHERE only_row",
		token.Text()); err != nil {
		return fixed("authz: the floor cannot be written", err)
	}
	if err := floorTx.Commit(); err != nil {
		return fixed("authz: the floor transaction cannot commit", err)
	}
	return nil
}
