package limit

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Slots shares places that a process gives at one time among tenants, with no line for a busy tenant (ST-SUP-RP32-LC04):
// a call of it that gets none is refused at once.
//
// While no other tenant is active (see Share.Lend), a tenant may take each slot but the kept ones. Beside other tenants
// the last eighth of the slots is a reserve, and a tenant may take a slot while it holds fewer than six times the slots
// that are free outside the reserve. So one busy tenant holds at most three quarters of them, more busy tenants hold
// about equal parts, however many they are, and the reserve stays free. Beside that, a tenant that holds none may take
// each free slot, and one that holds few may while it holds less than a quarter of the free ones. So work that stays,
// such as the streams of some tenants, leaves slots for the tenants that come later. No call is ended to take a slot
// back: a call of a tenant that holds few may wait a short time until another one ends.
//
// It is for work that must not wait long, such as a call that already holds a place of the process. Work that may wait
// takes a place of a Share. A nil Slots limits nothing. It is safe for concurrent use.
type Slots struct {
	mu     sync.Mutex
	size   int
	free   int
	kept   int
	wait   time.Duration
	held   map[string]int
	active active
	// waiting are the calls that wait, the first one first.
	waiting []*slotWaiter
}

type slotWaiter struct {
	tenant  string
	granted chan struct{}
}

// NewSlots gives n slots, a multiple of 8, of which a tenant with no other one beside it takes all but the kept ones,
// at most a quarter. A call of a tenant that holds or waits for less than an eighth of n waits at most the time wait for
// a slot, and at most half of n such calls wait in all; with 0 no call waits.
func NewSlots(n, kept int, wait time.Duration) *Slots {
	return &Slots{size: n, free: n, kept: min(max(kept, 0), n/4), wait: wait, held: map[string]int{}}
}

// Room is the most calls that wait at one time.
func (s *Slots) Room() int {
	if s == nil || s.wait == 0 {
		return 0
	}
	return s.size / 2
}

// Take takes a slot for a call of the tenant, and gives the function that gives it back, of which more than one run
// gives back one slot, or false when the call gets none.
func (s *Slots) Take(ctx context.Context, tenant string) (func(), bool) {
	if s == nil {
		return func() {}, true
	}
	s.mu.Lock()
	now := time.Now()
	s.active.see(tenant, now)
	if s.may(tenant, now) {
		s.hold(tenant)
		s.mu.Unlock()
		return s.giver(tenant), true
	}
	own := s.held[tenant]
	for _, w := range s.waiting {
		if w.tenant == tenant {
			own++
		}
	}
	if len(s.waiting) >= s.Room() || own >= s.size/8 {
		s.mu.Unlock()
		return nil, false
	}
	call := &slotWaiter{tenant: tenant, granted: make(chan struct{})}
	s.waiting = append(s.waiting, call)
	s.mu.Unlock()

	timer := time.NewTimer(s.wait)
	defer timer.Stop()
	select {
	case <-call.granted:
		return s.giver(tenant), true
	case <-ctx.Done():
	case <-timer.C:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(s.waiting, call)
	if i < 0 {
		// The slot was granted at the moment at which the wait ended: the call has it.
		return s.giver(tenant), true
	}
	s.waiting = slices.Delete(s.waiting, i, i+1)
	return nil, false
}

// may tells whether the tenant may take a free slot now. The caller holds the lock.
func (s *Slots) may(tenant string, now time.Time) bool {
	held := s.held[tenant]
	switch {
	case s.free == 0:
		return false
	case held == 0 || 4*held < s.free:
		return true
	case s.alone(tenant, now):
		return s.free > s.kept
	}
	return held < 6*(s.free-s.size/8)
}

// alone tells whether no other tenant than this one is active. The caller holds the lock.
func (s *Slots) alone(tenant string, now time.Time) bool {
	if s.active.other(tenant, now) || len(s.held) > 1 || len(s.held) == 1 && s.held[tenant] == 0 {
		return false
	}
	return !slices.ContainsFunc(s.waiting, func(w *slotWaiter) bool { return w.tenant != tenant })
}

// hold takes a free slot for the tenant. The caller holds the lock.
func (s *Slots) hold(tenant string) {
	s.free--
	s.held[tenant]++
}

// giver gives the function that gives back one slot of the tenant, one time, to the waiting call that may take it and
// whose tenant holds the fewest, the first one of equals.
func (s *Slots) giver(tenant string) func() {
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.free++
		if s.held[tenant]--; s.held[tenant] == 0 {
			delete(s.held, tenant)
		}
		now := time.Now()
		s.active.see(tenant, now)
		for s.free > 0 {
			best := -1
			for i, w := range s.waiting {
				if s.may(w.tenant, now) && (best < 0 || s.held[w.tenant] < s.held[s.waiting[best].tenant]) {
					best = i
				}
			}
			if best < 0 {
				return
			}
			call := s.waiting[best]
			s.waiting = slices.Delete(s.waiting, best, best+1)
			s.hold(call.tenant)
			close(call.granted)
		}
	})
}
