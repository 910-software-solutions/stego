package limit

import "sync"

// Slots shares places that a process gives at one time among tenants, with no line (ST-SUP-RP32-LC04): a call that gets
// none is refused at once. The last eighth of the slots is a reserve. A tenant may take a slot while it holds fewer than
// six times the slots that are free outside the reserve. So one busy tenant holds at most three quarters of them, more
// busy tenants hold about equal parts, however many they are, and the reserve stays free. Beside that, a tenant that holds
// none may take each free slot, and one that holds few may while it holds less than a quarter of the free ones. So
// work that stays, such as the streams of some tenants, leaves slots for the tenants that come later. Nothing needs a
// setting. A nil Slots limits nothing. It is safe for concurrent use.
//
// It is for work that must not wait, such as a call that already holds a place of the process. Work that may wait takes
// a place of a Share.
type Slots struct {
	mu            sync.Mutex
	free, reserve int
	held          map[string]int
}

// NewSlots gives n slots, a multiple of 8.
func NewSlots(n int) *Slots { return &Slots{free: n, reserve: n / 8, held: map[string]int{}} }

// Take takes a slot for the tenant, and gives the function that gives it back, of which more than one run gives back one
// slot, or false when the tenant may take none now.
func (s *Slots) Take(tenant string) (func(), bool) {
	if s == nil {
		return func() {}, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	held := s.held[tenant]
	if s.free == 0 || held > 0 && held >= 6*(s.free-s.reserve) && 4*held >= s.free {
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
