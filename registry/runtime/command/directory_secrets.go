package command

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const (
	// secretBatch is the most secrets of one read, and secretWait the longest time that a request waits for its read.
	secretBatch = 1000
	secretWait  = 5 * time.Second
	// refusedEvery is the shortest time between two lines of DirectoryRefusedEvent.
	refusedEvery = time.Minute
)

// secretReads tells whether a secret is one of a directory, with at most one read at a time on each replica: the secrets
// that come during a read go together into the next one. So a stranger with many wrong secrets holds one connection at
// most, and the right secret of a directory gets its answer and no refusal. A limit by the address of the caller would
// refuse it: behind a proxy each caller has the address of the proxy, and the directories of a provider share theirs.
type secretReads struct {
	mu      sync.Mutex
	waiting []*secretRead
	reading bool
	// reads counts the reads, for the tests.
	reads int
}

type secretRead struct {
	ctx    context.Context
	digest [tenant.SecretDigestSize]byte
	known  bool
	err    error
	done   chan struct{}
}

func (s *secretReads) known(ctx context.Context, db *sql.DB, schema string, digest [tenant.SecretDigestSize]byte) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, secretWait)
	defer cancel()
	ask := &secretRead{ctx: ctx, digest: digest, done: make(chan struct{})}
	s.mu.Lock()
	s.waiting = append(s.waiting, ask)
	if !s.reading {
		s.reading = true
		go s.run(db, schema)
	}
	s.mu.Unlock()
	select {
	case <-ask.done:
		return ask.known, ask.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// run reads until nobody waits.
func (s *secretReads) run(db *sql.DB, schema string) {
	for {
		asks := s.next()
		if asks == nil {
			return
		}
		digests := make([][tenant.SecretDigestSize]byte, len(asks))
		for i, ask := range asks {
			digests[i] = ask.digest
		}
		// The read is of each request of it, so it ends with none of them.
		ctx, cancel := context.WithTimeout(context.Background(), secretWait)
		known, err := tenant.KnownSecrets(ctx, db, schema, digests)
		cancel()
		for _, ask := range asks {
			ask.known, ask.err = known[ask.digest], err
			close(ask.done)
		}
	}
}

// next takes the oldest requests that still wait, or nil at the end.
func (s *secretReads) next() (asks []*secretRead) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.waiting) > 0 && len(asks) < secretBatch {
		if ask := s.waiting[0]; ask.ctx.Err() == nil {
			asks = append(asks, ask)
		}
		s.waiting[0], s.waiting = nil, s.waiting[1:]
	}
	if asks == nil {
		s.reading, s.waiting = false, nil
	} else {
		s.reads++
	}
	return asks
}

// refusedSecrets holds back the lines of the secrets that open nothing, and counts them.
type refusedSecrets struct {
	mu   sync.Mutex
	next time.Time
	held int
}

func (r *refusedSecrets) allow(now time.Time) (held int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Before(r.next) {
		r.held++
		return 0, false
	}
	held, r.held, r.next = r.held, 0, now.Add(refusedEvery)
	return held, true
}
