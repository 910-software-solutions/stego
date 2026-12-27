package limit

import (
	"context"
	"math"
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
// of a tenant that wait stand in a line of its own. A share that lends (Lend) keeps to that only while another tenant is
// active. A nil Share limits nothing. It is safe for concurrent use.
type Share struct {
	mu        sync.Mutex
	free, per int
	// lends and kept are as in Lend.
	lends   bool
	kept    int
	active  active
	wait    time.Duration
	tenants map[string]*line
	// waiting are the tenants with a call that waits; the one that got a place longest ago is first.
	waiting []*line
}

// line is one tenant with a call that holds a place or waits.
type line struct {
	tenant string
	held   int
	calls  []*waiter
}

// waiter is a call that waits for places.
type waiter struct {
	places  int
	granted chan struct{}
}

// NewShare gives the share of a pool of places, of which one tenant holds at most per. With per at or over places there
// is nothing to share, and it gives nil.
func NewShare(places, per int) *Share {
	if per >= places {
		return nil
	}
	return &Share{free: places, per: max(per, 1), wait: MaxWait, tenants: map[string]*line{}}
}

// Lend makes the share lend the places that no other tenant needs, before its first call, and gives the share: a tenant
// may hold each place but the kept ones while no other tenant is active. Another tenant is active while a call of it
// holds or waits for a place, and for ActiveFor after its last call. The share ends no call to take a place back, so a
// tenant that comes back waits until a call ends. Kept places are for calls that last long, of which too few end while
// a tenant waits; they go only to a tenant that holds none, also while more tenants are active. They are at most the
// places that one tenant beside others leaves.
func (s *Share) Lend(kept int) *Share {
	if s != nil {
		s.lends, s.kept = true, min(max(kept, 0), s.free-s.per)
	}
	return s
}

// Take takes a place for a call of the tenant, and gives the function that gives it back, which the caller runs once the
// call no longer needs the pool; more than one run of it gives back one place. It waits in the line of the tenant at
// most MaxWait and at most until ctx ends, and gives ErrBusy or the error of ctx. A caller must not take a second place
// while it holds one.
func (s *Share) Take(ctx context.Context, tenant string) (func(), error) {
	return s.TakeSome(ctx, tenant, 1)
}

// TakeSome is Take for a call that needs more than one place, such as a request that needs the memory of more: it gets
// all of them at one time or none (ST-SUP-RP32-LC05), and the function gives all of them back. While it is the next one
// to get places, no tenant that holds a place gets one before it. A call for more than one tenant may hold beside
// others is busy at once.
func (s *Share) TakeSome(ctx context.Context, tenant string, places int) (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	call := &waiter{places: max(places, 1)}
	s.mu.Lock()
	now := time.Now()
	s.active.see(tenant, now)
	l := s.tenants[tenant]
	if call.places > s.per || l != nil && len(l.calls) >= MaxLine {
		s.mu.Unlock()
		return nil, ErrBusy
	}
	if l == nil {
		l = &line{tenant: tenant}
		s.tenants[tenant] = l
	}
	if len(s.waiting) == 0 && s.may(l, call.places, now) {
		s.free -= call.places
		l.held += call.places
		s.mu.Unlock()
		return s.giver(l, call.places), nil
	}
	// Each other call goes in its line, also when a place is free at this moment, and grant finds whose turn it is.
	call.granted = make(chan struct{})
	if len(l.calls) == 0 {
		s.waiting = append(s.waiting, l)
	}
	l.calls = append(l.calls, call)
	s.grant(now)
	s.mu.Unlock()

	timer := time.NewTimer(s.wait)
	defer timer.Stop()
	err := ErrBusy
	select {
	case <-call.granted:
		return s.giver(l, call.places), nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(l.calls, call)
	if i < 0 {
		// The place was granted at the moment at which the wait ended: the call has it.
		return s.giver(l, call.places), nil
	}
	l.calls = slices.Delete(l.calls, i, i+1)
	if len(l.calls) == 0 {
		s.waiting = slices.DeleteFunc(s.waiting, func(w *line) bool { return w == l })
	}
	s.leave(l)
	// Free places may have waited for this call.
	s.grant(time.Now())
	return nil, err
}

// Try is TakeSome for a call that must not wait: it gives nil when the call would wait, and it never goes before a call
// of the tenant that waits.
func (s *Share) Try(tenant string, places int) func() {
	if s == nil {
		return func() {}
	}
	places = max(places, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.active.see(tenant, now)
	l := s.tenants[tenant]
	if l == nil {
		l = &line{tenant: tenant}
	}
	if len(l.calls) > 0 || !s.may(l, places, now) || l.held > 0 && s.next(l, now) {
		return nil
	}
	s.tenants[tenant] = l
	s.free -= places
	l.held += places
	return s.giver(l, places)
}

// next tells whether a call of another tenant waits only for more free places, and that tenant holds no more than l. The
// caller holds the lock.
func (s *Share) next(l *line, now time.Time) bool {
	return slices.ContainsFunc(s.waiting, func(w *line) bool {
		return w != l && w.held <= l.held && s.within(w, w.calls[0].places, now)
	})
}

// alone tells whether the share lends and no other tenant than that of l is active. The caller holds the lock.
func (s *Share) alone(l *line, now time.Time) bool {
	if !s.lends || s.active.other(l.tenant, now) {
		return false
	}
	return len(s.tenants) == 0 || len(s.tenants) == 1 && s.tenants[l.tenant] == l
}

// within tells whether the tenant of l may hold so many places more, if they were free. The caller holds the lock.
func (s *Share) within(l *line, places int, now time.Time) bool {
	return l.held+places <= s.per || s.alone(l, now)
}

// may tells whether the tenant of l may take so many free places now. The caller holds the lock.
func (s *Share) may(l *line, places int, now time.Time) bool {
	if places > s.free || places > s.per || !s.within(l, places, now) {
		return false
	}
	// The kept places, and beside other tenants at least the last one, go only to a tenant that holds none.
	kept := s.kept
	if !s.alone(l, now) {
		kept = max(kept, 1)
	}
	return l.held == 0 || s.free-places >= kept
}

// giver gives the function that gives back the places of a call of l, one time.
func (s *Share) giver(l *line, places int) func() {
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.free += places
		l.held -= places
		now := time.Now()
		s.active.see(l.tenant, now)
		s.leave(l)
		s.grant(now)
	})
}

// grant gives the free places to the calls that wait: to the first call of the waiting tenant that holds the fewest and
// may take them; of two that hold as many, to the one that got a place longest ago. When that call waits only for more
// free places, they collect for it: only a tenant that holds none may take one before it. The caller holds the lock.
func (s *Share) grant(now time.Time) {
	for s.free > 0 {
		best, collect := -1, math.MaxInt
		for _, w := range s.waiting {
			if w.held < collect && !s.may(w, w.calls[0].places, now) && s.within(w, w.calls[0].places, now) {
				collect = w.held
			}
		}
		for i, w := range s.waiting {
			if (w.held == 0 || w.held < collect) && s.may(w, w.calls[0].places, now) && (best < 0 || w.held < s.waiting[best].held) {
				best = i
			}
		}
		if best < 0 {
			return
		}
		next := s.waiting[best]
		s.waiting = slices.Delete(s.waiting, best, best+1)
		call := next.calls[0]
		next.calls = slices.Delete(next.calls, 0, 1)
		if len(next.calls) > 0 {
			s.waiting = append(s.waiting, next)
		}
		s.free -= call.places
		next.held += call.places
		close(call.granted)
	}
}

// leave removes the entry of a tenant with no call that holds or waits. The caller holds the lock.
func (s *Share) leave(l *line) {
	if l.held == 0 && len(l.calls) == 0 {
		delete(s.tenants, l.tenant)
	}
}
