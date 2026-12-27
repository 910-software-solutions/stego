package limit

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
)

func TestSlots(t *testing.T) {
	// fill takes slots for the tenant until it gets none, and gives how many it got.
	fill := func(s *Slots, tenant string) []func() {
		var got []func()
		for {
			give, ok := s.Take(tenant)
			if !ok {
				return got
			}
			got = append(got, give)
		}
	}
	t.Run("ST-SUP-RP32-LC04-T01 One tenant holds at most three quarters of the slots, and each later tenant still gets one", func(t *testing.T) {
		for _, c := range []struct{ slots, first, second, third int }{{128, 96, 24, 6}, {32, 24, 6, 2}, {16, 12, 3, 1}} {
			s := NewSlots(c.slots)
			first, second, third := fill(s, "a"), fill(s, "b"), fill(s, "c")
			if len(first) != c.first || len(second) != c.second || len(third) != c.third {
				t.Errorf("of %d slots, three busy tenants hold %d, %d and %d, want %d, %d and %d", c.slots, len(first), len(second), len(third), c.first, c.second, c.third)
			}
		}
	})
	t.Run("ST-SUP-RP32-LC04-T02 A slot comes back one time, and no tenant with no slot keeps an entry", func(t *testing.T) {
		s := NewSlots(16)
		held := fill(s, "a")
		held[0]()
		held[0]()
		if again := fill(s, "a"); len(again) != 1 {
			t.Fatalf("one slot given back two times gave %d slots, want 1", len(again))
		} else {
			again[0]()
		}
		for _, give := range held[1:] {
			give()
		}
		if s.free != 16 || len(s.held) != 0 {
			t.Errorf("after each slot came back, %d are free and %d tenants have an entry", s.free, len(s.held))
		}
		var none *Slots
		if give, ok := none.Take("a"); !ok {
			t.Error("a nil Slots refused a call")
		} else {
			give()
		}
	})
	t.Run("ST-SUP-RP32-LC04-T03 Many calls of many tenants never hold more than the slots", func(t *testing.T) {
		s := NewSlots(32)
		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Go(func() {
				var held []func()
				for range 2000 {
					if give, ok := s.Take(fmt.Sprint("t", rand.IntN(5))); ok {
						held = append(held, give)
					}
					if len(held) > worker%4 {
						held[0]()
						held = held[1:]
					}
					s.mu.Lock()
					total := s.free
					for tenant, n := range s.held {
						total += n
						if n < 1 || n > 24 {
							t.Errorf("the tenant %s holds %d", tenant, n)
						}
					}
					if s.free < 0 || total != 32 {
						t.Errorf("%d slots are free and %d there are in all, want 32", s.free, total)
					}
					s.mu.Unlock()
				}
				for _, give := range held {
					give()
				}
			})
		}
		wg.Wait()
	})
}
