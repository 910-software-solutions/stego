package limit

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
)

func TestShareTry(t *testing.T) {
	t.Run("ST-SUP-RP32-LC05-T01 A tenant that holds none takes each free place with one call beside a tenant with all of its number", func(t *testing.T) {
		s := NewShare(16, 12)
		if s.Try("busy", 12) == nil {
			t.Fatal("a tenant did not get its number")
		}
		if s.Try("quiet", 5) != nil {
			t.Fatal("a call took more places than are free")
		}
		four := s.Try("quiet", 4)
		if four == nil || s.free != 0 {
			t.Fatalf("a call of a tenant with none did not get the 4 free places, %d are free", s.free)
		}
		four()
		four()
		if s.free != 4 || len(s.tenants) != 1 {
			t.Errorf("%d places are free with %d entries, want 4 and 1", s.free, len(s.tenants))
		}
	})
	t.Run("ST-SUP-RP32-LC05-T02 Calls that wait and calls that do not wait never pass the bounds together", func(t *testing.T) {
		s := NewShare(16, 12).Lend(0)
		var held [4]atomic.Int64
		var all, waited, tried atomic.Int64
		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Go(func() {
				tenant := worker % len(held)
				for range 500 {
					places, give := 1, func() {}
					if rand.IntN(3) == 0 {
						var err error
						places = 1 + rand.IntN(5)
						if give, err = s.TakeSome(context.Background(), fmt.Sprint(tenant), places); err != nil {
							t.Error(err)
							return
						}
						waited.Add(1)
					} else {
						places = 1 + rand.IntN(5)
						if give = s.Try(fmt.Sprint(tenant), places); give == nil {
							continue
						}
						tried.Add(1)
					}
					if own, sum := held[tenant].Add(int64(places)), all.Add(int64(places)); own > 16 || sum > 16 {
						t.Errorf("a tenant holds %d places and all of them %d", own, sum)
					}
					held[tenant].Add(int64(-places))
					all.Add(int64(-places))
					give()
				}
			})
		}
		wg.Wait()
		if s.free != 16 || len(s.tenants) != 0 || waited.Load() == 0 || tried.Load() == 0 {
			t.Errorf("at the end %d places are free with %d entries, after %d calls that waited and %d that did not", s.free, len(s.tenants), waited.Load(), tried.Load())
		}
	})
}
