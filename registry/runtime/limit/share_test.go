package limit

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// take takes a place.
func take(t *testing.T, s *Share, tenant string) func() {
	t.Helper()
	give, err := s.Take(context.Background(), tenant)
	if err != nil {
		t.Fatalf("%s gets no place: %v", tenant, err)
	}
	return give
}

// lineOf is the count of the calls of the tenant that hold a place and that wait.
func lineOf(s *Share, tenant string) (held, waiting int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.tenants[tenant]; l != nil {
		return l.held, len(l.calls)
	}
	return 0, 0
}

func TestShare(t *testing.T) {
	t.Run("ST-SUP-RP32-LC03-T01 A tenant holds at most its number, and the last place stays for a tenant with none", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(16, 12)
			for range 20 {
				go func() { _, _ = s.Take(context.Background(), "noisy") }()
			}
			synctest.Wait()
			if held, waiting := lineOf(s, "noisy"); held != 12 || waiting != 8 {
				t.Fatalf("noisy holds %d and waits with %d, want 12 and 8", held, waiting)
			}
			for range 20 {
				go func() { _, _ = s.Take(context.Background(), "second") }()
			}
			synctest.Wait()
			if held, _ := lineOf(s, "second"); held != 3 {
				t.Fatalf("second holds %d, want 3: the last free place is for a tenant with none", held)
			}
			give := take(t, s, "quiet")
			if held, _ := lineOf(s, "quiet"); held != 1 || s.free != 0 {
				t.Fatalf("quiet holds %d with %d free, want 1 and 0", held, s.free)
			}
			// The place of quiet goes back to the reserve and not to a busy tenant.
			give()
			give()
			if s.free != 1 {
				t.Fatalf("%d places are free, want 1: a place is given back one time", s.free)
			}
			time.Sleep(MaxWait)
		})
	})
	t.Run("ST-SUP-RP32-LC03-T02 A line is first in, first out, and a free place goes to the waiting tenant that holds the fewest", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(10, 6)
			hold := func(tenant string, n int) (gives []func()) {
				for range n {
					gives = append(gives, take(t, s, tenant))
				}
				return gives
			}
			_, _, c := hold("a", 4), hold("b", 2), hold("c", 3)
			var order []string
			var mu sync.Mutex
			for _, call := range []string{"a1", "a2", "b1", "b2", "b3", "d1"} {
				go func() {
					if _, err := s.Take(context.Background(), call[:1]); err == nil {
						mu.Lock()
						order = append(order, call)
						mu.Unlock()
					}
				}()
				synctest.Wait()
			}
			for _, step := range []struct {
				give func()
				want string
			}{{c[0], "[d1]"}, {c[1], "[d1 b1]"}, {c[2], "[d1 b1 b2]"}} {
				step.give()
				synctest.Wait()
				if got := fmt.Sprint(order); got != step.want {
					t.Errorf("the places went to %s, want %s", got, step.want)
				}
			}
			time.Sleep(MaxWait)
		})
	})
	t.Run("ST-SUP-RP32-LC03-T03 A call that ends while it waits leaves the line, also at the moment of its grant, and loses no place", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(2, 1)
			give := take(t, s, "a")
			ctx, cancel := context.WithCancel(context.Background())
			errs := make(chan error, 2)
			go func() { _, err := s.Take(ctx, "a"); errs <- err }()
			synctest.Wait()
			cancel()
			if err := <-errs; !errors.Is(err, context.Canceled) {
				t.Errorf("a cancelled call gets %v", err)
			}
			start := time.Now()
			go func() { _, err := s.Take(context.Background(), "a"); errs <- err }()
			if err := <-errs; !errors.Is(err, ErrBusy) || time.Since(start) != MaxWait {
				t.Errorf("a call that waits gets %v after %s, want busy after %s", err, time.Since(start), MaxWait)
			}
			if _, waiting := lineOf(s, "a"); waiting != 0 || len(s.waiting) != 0 {
				t.Errorf("%d calls and %d tenants still wait", waiting, len(s.waiting))
			}
			give()
			if s.free != 2 || len(s.tenants) != 0 {
				t.Errorf("%d places are free with %d tenants, want 2 and 0", s.free, len(s.tenants))
			}
			if _, err := s.Take(ctx, "a"); !errors.Is(err, context.Canceled) || len(s.tenants) != 0 {
				t.Errorf("a call that ended before it asked gets %v", err)
			}
		})
	})
	t.Run("ST-SUP-RP32-LC03-T04 A line holds 1,000 calls, and the next one is busy at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(2, 1)
			defer take(t, s, "a")()
			for range MaxLine {
				go func() { _, _ = s.Take(context.Background(), "a") }()
			}
			synctest.Wait()
			start := time.Now()
			if _, err := s.Take(context.Background(), "a"); !errors.Is(err, ErrBusy) || time.Since(start) != 0 {
				t.Errorf("the call past the line gets %v after %s", err, time.Since(start))
			}
			take(t, s, "b")()
			time.Sleep(MaxWait)
		})
	})
	t.Run("ST-SUP-RP32-LC03-T05 Many calls of many tenants never pass the bounds and leave no entry", func(t *testing.T) {
		s := NewShare(16, 12)
		s.wait = 20 * time.Millisecond
		var all atomic.Int64
		var held [6]atomic.Int64
		var served, ended atomic.Int64
		var wg sync.WaitGroup
		for range 8000 {
			wg.Go(func() {
				k := rand.IntN(len(held))
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(40))*time.Millisecond)
				defer cancel()
				give, err := s.Take(ctx, fmt.Sprint(k))
				if err != nil {
					ended.Add(1)
					return
				}
				defer give()
				served.Add(1)
				if all.Add(1) > 16 || held[k].Add(1) > 12 {
					t.Error("more places are held than the bounds allow")
				}
				time.Sleep(time.Duration(rand.IntN(200)) * time.Microsecond)
				held[k].Add(-1)
				all.Add(-1)
			})
		}
		wg.Wait()
		if s.free != 16 || len(s.tenants) != 0 || len(s.waiting) != 0 {
			t.Errorf("%d places are free, with %d tenants and %d that wait", s.free, len(s.tenants), len(s.waiting))
		}
		if served.Load() == 0 || ended.Load() == 0 {
			t.Errorf("the test served %d calls and ended %d, want some of each", served.Load(), ended.Load())
		}
	})
	t.Run("ST-SUP-RP32-LC03-T07 A call that does not wait takes all of its places or none, under the rules of a call that waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(8, 6)
			three := s.Try("noisy", 3)
			if three == nil || s.Try("noisy", 4) != nil || s.free != 5 {
				t.Fatalf("a call of three places left %d of 8 free", s.free)
			}
			if s.Try("quiet", 7) != nil || len(s.tenants) != 1 {
				t.Fatal("a call over the number of a tenant took places, or left an entry")
			}
			four := s.Try("second", 4)
			if four == nil || s.Try("second", 1) != nil || s.Try("noisy", 1) != nil {
				t.Fatal("the last free place went to a tenant that holds one")
			}
			last := s.Try("quiet", 1)
			if last == nil || s.free != 0 || s.Try("late", 1) != nil {
				t.Fatal("a tenant with no place did not get the last one")
			}
			// A call that waits goes before one that does not, and gets a place of the many that come back.
			waited := make(chan func())
			go func() { waited <- take(t, s, "noisy") }()
			synctest.Wait()
			four()
			four()
			give := <-waited
			if s.free != 3 || s.Try("noisy", 3) != nil {
				t.Fatalf("%d places are free, want 3", s.free)
			}
			give()
			three()
			last()
			if s.free != 8 || len(s.tenants) != 0 {
				t.Fatalf("%d of 8 places are free at the end, with %d entries", s.free, len(s.tenants))
			}
			if give := (*Share)(nil).Try("any", 9); give == nil {
				t.Fatal("no share limits a call")
			}
		})
	})

	t.Run("ST-SUP-RP32-LC03-T06 A number at or over the places is no share, and the smallest number is 1", func(t *testing.T) {
		for _, per := range []int{1, 2} {
			if NewShare(1, per) != nil {
				t.Errorf("a pool of one place with the number %d has a share", per)
			}
		}
		give, err := NewShare(16, 16).Take(context.Background(), "a")
		if err != nil {
			t.Fatal(err)
		}
		give()
		if s := NewShare(4, 0); s.per != 1 {
			t.Errorf("a tenant may hold %d places, want 1", s.per)
		}
	})
}
