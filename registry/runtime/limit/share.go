package limit

import (
	"context"
	"slices"
	"sync"
	"time"
)

// The bounds of the line of one tenant (ST-SUP-RP32-LC03).
const (
	// MaxLine is the most calls of one tenant that wait for a place.
	MaxLine = 1000
	// MaxWait is the longest wait of a call for a place.
	MaxWait = 5 * time.Second
)

// ErrBusy is the error of Take when the tenant holds its share and its line is full, or the wait of the call ended.
// It reports Unavailable, so tenant.Unavailable reports it too, and a call that gets it is answered 503 with Retry-After
// as for a database that cannot serve now.
var ErrBusy error = &busyError{}

type busyError struct{}

func (*busyError) Error() string     { return "limit: the tenant holds its share of the places" }
func (*busyError) Unavailable() bool { return true }

// Places are places that the calls of tenants take: a *Share, or a value that reports the calls that a Share refuses.
type Places interface {
	// Take is Share.Take.
	Take(ctx context.Context, tenant string) (func(), error)
}

// Share shares the places of a pool among tenants (ST-SUP-RP32-LC03): one tenant holds at most a given number of them,
// and the last free place goes only to a tenant that holds none, so a tenant that is not busy finds a place. The calls
// of a tenant that wait stand in a line of its own. A nil Share limits nothing. It is safe for concurrent use.
type Share struct {
	mu        sync.Mutex
	free, per int
	wait      time.Duration
	tenants   map[string]*line
	// waiting are the tenants with a call that waits; the one that got a place longest ago is first.
	waiting []*line
}

// line is one tenant with a call that holds a place or waits.
type line struct {
	tenant string
	held   int
	calls  []chan struct{}
}

// NewShare gives the share of a pool of places, of which one tenant holds at most per. With per at or over places there
// is nothing to share, and it gives nil.
func NewShare(places, per int) *Share {
	if per >= places {
		return nil
	}
	return &Share{free: places, per: max(per, 1), wait: MaxWait, tenants: map[string]*line{}}
}

// Take takes a place for a call of the tenant, and gives the function that gives it back, which the caller runs once the
// call no longer needs the pool; more than one run of it gives back one place. It waits in the line of the tenant at
// most MaxWait and at most until ctx ends, and gives ErrBusy or the error of ctx. A caller must not take a second place
// while it holds one.
func (s *Share) Take(ctx context.Context, tenant string) (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	l := s.tenants[tenant]
	if l == nil {
		l = &line{tenant: tenant}
		s.tenants[tenant] = l
	}
	// A line with calls that wait goes first, also when a place is free at this moment.
	if len(l.calls) == 0 && s.may(l) {
		s.free--
		l.held++
		s.mu.Unlock()
		return s.giver(l), nil
	}
	if len(l.calls) >= MaxLine {
		s.mu.Unlock()
		return nil, ErrBusy
	}
	granted := make(chan struct{})
	if len(l.calls) == 0 {
		s.waiting = append(s.waiting, l)
	}
	l.calls = append(l.calls, granted)
	s.mu.Unlock()

	timer := time.NewTimer(s.wait)
	defer timer.Stop()
	err := ErrBusy
	select {
	case <-granted:
		return s.giver(l), nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(l.calls, granted)
	if i < 0 {
		// The place was granted at the moment at which the wait ended: the call has it.
		return s.giver(l), nil
	}
	l.calls = slices.Delete(l.calls, i, i+1)
	if len(l.calls) == 0 {
		s.waiting = slices.DeleteFunc(s.waiting, func(w *line) bool { return w == l })
	}
	s.leave(l)
	return nil, err
}

// may tells whether the tenant of l may take a free place now. The caller holds the lock.
func (s *Share) may(l *line) bool {
	return s.free > 0 && (l.held == 0 || l.held < s.per && s.free > 1)
}

// Try takes places places at one time for one call of the tenant, such as for a request that needs the memory of
// more than one, or takes none and gives nil: it never waits, and never goes before a call of the tenant that waits. The
// rules are those of Take: the tenant holds at most its number, and the last free place goes only to a tenant that
// holds none, so one call can take at most the number of its tenant. The function gives all of them back, one time.
func (s *Share) Try(tenant string, places int) func() {
	if s == nil {
		return func() {}
	}
	places = max(places, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.tenants[tenant]
	if l == nil {
		l = &line{tenant: tenant}
	}
	if len(l.calls) > 0 || places > s.free || l.held+places > s.per || l.held > 0 && places == s.free {
		return nil
	}
	s.tenants[tenant] = l
	s.free -= places
	l.held += places
	return sync.OnceFunc(func() { s.give(l, places) })
}

// giver gives the function that gives back one place of l, one time.
func (s *Share) giver(l *line) func() {
	var once sync.Once
	return func() { once.Do(func() { s.give(l, 1) }) }
}

// give gives back places places of l, and gives each free place to the waiting tenant that holds the fewest and may
// take it; of two that hold as many, to the one that got a place longest ago.
func (s *Share) give(l *line, places int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free += places
	l.held -= places
	for s.free > 0 {
		best := -1
		for i, w := range s.waiting {
			if s.may(w) && (best < 0 || w.held < s.waiting[best].held) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		next := s.waiting[best]
		s.waiting = slices.Delete(s.waiting, best, best+1)
		granted := next.calls[0]
		next.calls = slices.Delete(next.calls, 0, 1)
		if len(next.calls) > 0 {
			s.waiting = append(s.waiting, next)
		}
		s.free--
		next.held++
		close(granted)
	}
	s.leave(l)
}

// leave removes the entry of a tenant with no call that holds or waits. The caller holds the lock.
func (s *Share) leave(l *line) {
	if l.held == 0 && len(l.calls) == 0 {
		delete(s.tenants, l.tenant)
	}
}
