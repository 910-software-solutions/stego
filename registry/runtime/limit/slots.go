package limit

import "sync"

// Slots shares places that a process gives at one time among tenants, with no line (ST-SUP-RP32-LC04): a call that gets
// none is refused at once. A tenant may take a slot only while it holds fewer than three times the slots that are free.
// So one busy tenant holds at most three quarters of them, and with more busy tenants each one holds less and some stay
// free for a tenant that comes later. Nothing needs a setting. A nil Slots limits nothing. It is safe for concurrent use.
//
// It is for work that must not wait, such as a call that already holds a place of the process. Work that may wait takes
// a place of a Share.
type Slots struct {
	mu   sync.Mutex
	free int
	held map[string]int
}

// NewSlots gives n slots.
func NewSlots(n int) *Slots { return &Slots{free: n, held: map[string]int{}} }

// Take takes a slot for the tenant, and gives the function that gives it back, of which more than one run gives back one
// slot, or false when the tenant may take none now.
func (s *Slots) Take(tenant string) (func(), bool) {
	if s == nil {
		return func() {}, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[tenant] >= 3*s.free {
		return nil, false
	}
	s.free--
	s.held[tenant]++
	var once sync.Once
	return func() { once.Do(func() { s.give(tenant) }) }, true
}

func (s *Slots) give(tenant string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free++
	if s.held[tenant]--; s.held[tenant] == 0 {
		delete(s.held, tenant)
	}
}
