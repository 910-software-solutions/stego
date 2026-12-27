package limit

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestSlots(t *testing.T) {
	// beside gives n slots at a moment at which another tenant was here, so that no tenant is alone.
	beside := func(n int) *Slots {
		s := NewSlots(n, 0, 0)
		s.active.see("other", time.Now())
		return s
	}
	// fill takes slots for the tenant until it gets none, and gives how many it got.
	fill := func(s *Slots, tenant string) []func() {
		var got []func()
		for {
			give, ok := s.Take(t.Context(), tenant)
			if !ok {
				return got
			}
			got = append(got, give)
		}
	}
	t.Run("ST-SUP-RP32-LC04-T01 One tenant holds at most three quarters of the slots, and each later tenant still gets one", func(t *testing.T) {
		for _, c := range []struct{ slots, first, second, third int }{{128, 96, 14, 4}, {32, 24, 4, 1}, {16, 12, 2, 1}} {
			s := beside(c.slots)
			first, second, third := fill(s, "a"), fill(s, "b"), fill(s, "c")
			if len(first) != c.first || len(second) != c.second || len(third) != c.third {
				t.Errorf("of %d slots, three busy tenants hold %d, %d and %d, want %d, %d and %d", c.slots, len(first), len(second), len(third), c.first, c.second, c.third)
			}
		}
	})
	t.Run("ST-SUP-RP32-LC04-T04 Tenants whose work stays leave places for the tenants that come after them", func(t *testing.T) {
		for _, c := range []struct {
			slots, tenants int
			first          []int
		}{{128, 11, []int{96, 14, 4, 3}}, {32, 6, []int{24, 4, 1, 1}}, {16, 4, []int{12, 2, 1, 1}}} {
			s, tenants := beside(c.slots), 0
			var got []int
			for ; ; tenants++ {
				n := len(fill(s, fmt.Sprint("t", tenants)))
				if n == 0 {
					break
				}
				got = append(got, n)
			}
			if tenants != c.tenants || !slices.Equal(got[:min(4, len(got))], c.first) {
				t.Errorf("of %d slots, %d tenants one after the other hold %v, want %d tenants that begin with %v", c.slots, tenants, got, c.tenants, c.first)
			}
		}
	})
	t.Run("ST-SUP-RP32-LC04-T05 As more tenants are busy each one gets about an equal part, and one that asks ten times as often gets no more than twice it", func(t *testing.T) {
		for _, n := range []int{2, 4, 8, 16} {
			// In the rest each busy tenant holds six times the slots that are free over the last eighth: x, with 112 = 6nx + x.
			part := 6 * 112 / (6*n + 1)
			s, r := beside(128), rand.New(rand.NewPCG(1, 2))
			held, sum, rounds := make([][]func(), n), make([]int, n), 4_000
			for round := range 2 * rounds {
				// One place ends, of a tenant by its part of them, and then each tenant asks, the first one ten times and before
				// the others.
				if i := r.IntN(128); true {
					for tenant := range held {
						if i < len(held[tenant]) {
							held[tenant][i]()
							held[tenant] = slices.Delete(held[tenant], i, i+1)
							break
						}
						i -= len(held[tenant])
					}
				}
				for ask := range 10 + n - 1 {
					tenant := max(0, ask-9)
					if give, ok := s.Take(t.Context(), fmt.Sprint("t", tenant)); ok {
						held[tenant] = append(held[tenant], give)
					}
				}
				if give, ok := s.Take(t.Context(), "quiet"); !ok {
					t.Fatalf("beside %d busy tenants, a tenant that holds nothing got no slot", n)
				} else {
					give()
				}
				if round >= rounds {
					for tenant := range held {
						sum[tenant] += len(held[tenant])
					}
				}
			}
			for tenant := range sum {
				// The rule counts whole slots, so with many tenants the part is less exact.
				if mean := sum[tenant] / rounds; mean < part/2 || mean > 2*part {
					t.Errorf("of %d busy tenants, tenant %d holds %d slots in the mean, want about %d", n, tenant, mean, part)
				}
			}
		}
	})
	t.Run("ST-SUP-RP32-LC04-T02 A slot comes back one time, and no tenant with no slot keeps an entry", func(t *testing.T) {
		s := beside(16)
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
		if give, ok := none.Take(t.Context(), "a"); !ok {
			t.Error("a nil Slots refused a call")
		} else {
			give()
		}
	})
	t.Run("ST-SUP-RP32-LC04-T03 Many calls of many tenants never hold more than the slots", func(t *testing.T) {
		s := beside(32)
		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Go(func() {
				var held []func()
				for range 2000 {
					if give, ok := s.Take(t.Context(), fmt.Sprint("t", rand.IntN(5))); ok {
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
	t.Run("ST-SUP-RP32-LC04-T06 A tenant that is alone gets each slot but the kept ones, and has its part again when another one comes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			for _, c := range []struct{ slots, kept, alone int }{{128, 0, 128}, {32, 4, 28}, {32, 0, 32}, {32, 99, 24}} {
				if n := len(fill(NewSlots(c.slots, c.kept, 0), "a")); n != c.alone {
					t.Errorf("a tenant alone holds %d of %d slots with %d kept, want %d", n, c.slots, c.kept, c.alone)
				}
			}
			s := NewSlots(128, 0, 2*time.Second)
			big := fill(s, "big")
			// The next slot that comes free goes to the newcomer, and the large tenant gets none until it holds its part.
			got := make(chan func())
			go func() {
				give, _ := s.Take(t.Context(), "new")
				got <- give
			}()
			synctest.Wait()
			big[0]()
			give := <-got
			if give == nil || s.held["new"] != 1 {
				t.Fatal("the newcomer did not get the first slot that came free")
			}
			give()
			for i, end := range big[1:] {
				if _, ok := s.Take(t.Context(), "big"); ok {
					if s.held["big"] != 96 {
						t.Fatalf("the large tenant got a slot after %d of its calls ended and holds %d, want 96", i+1, s.held["big"])
					}
					break
				}
				end()
			}
			// 5 minutes after the last call of the other tenant it is alone again.
			time.Sleep(ActiveFor - time.Second)
			if n := len(fill(s, "big")); n != 0 {
				t.Errorf("before 5 minutes the large tenant got %d slots more", n)
			}
			time.Sleep(time.Second)
			if n := len(fill(s, "big")); n != 32 {
				t.Errorf("after 5 minutes the large tenant got %d slots more, want 32", n)
			}
		})
	})
	t.Run("ST-SUP-RP32-LC04-T07 Only a call of a tenant that holds few waits, for the given time and within the room", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewSlots(128, 0, 2*time.Second)
			fill(s, "big")
			start := time.Now()
			if _, ok := s.Take(t.Context(), "big"); ok || time.Since(start) != 0 {
				t.Errorf("a call of the large tenant waited %s", time.Since(start))
			}
			// Five tenants send 17 calls each: 16 of a tenant wait, and 64 in all.
			var refused, waited atomic.Int64
			var wg sync.WaitGroup
			for i := range 5 * 17 {
				wg.Go(func() {
					if _, ok := s.Take(t.Context(), fmt.Sprint("t", i/17)); ok {
						t.Error("a call got a slot that is not free")
					} else if time.Since(start) == 0 {
						refused.Add(1)
					} else if time.Since(start) == 2*time.Second {
						waited.Add(1)
					}
				})
				synctest.Wait()
			}
			wg.Wait()
			if waited.Load() != 64 || refused.Load() != 21 || len(s.waiting) != 0 {
				t.Errorf("%d calls waited 2 s and %d were refused at once, want 64 and 21", waited.Load(), refused.Load())
			}
			// A call that ends while it waits leaves the room.
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if _, ok := s.Take(ctx, "t1"); ok || len(s.waiting) != 0 {
				t.Error("a call that ended stays in the room")
			}
		})
	})
}
