package limit

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestShareLend(t *testing.T) {
	// fill takes places for the tenant until it gets none, and gives how many it got.
	fill := func(s *Share, tenant string) []func() {
		var got []func()
		for give := s.Try(tenant, 1); give != nil; give = s.Try(tenant, 1) {
			got = append(got, give)
		}
		return got
	}
	// ask asks for places in a goroutine and gives the channel of the answer, once the call has a place or waits.
	type answer struct {
		give func()
		err  error
	}
	ask := func(s *Share, tenant string, places int) <-chan answer {
		got := make(chan answer, 1)
		go func() {
			give, err := s.TakeSome(context.Background(), tenant, places)
			got <- answer{give, err}
		}()
		synctest.Wait()
		return got
	}
	t.Run("ST-SUP-RP32-LC03-T08 A tenant that is alone holds each place, and has its number again while another tenant is active", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(16, 12).Lend(0)
			big := fill(s, "big")
			if len(big) != 16 {
				t.Fatalf("a tenant alone holds %d of 16 places", len(big))
			}
			// The line of the large tenant is long, and the next place still goes to the newcomer.
			waits := ask(s, "big", 1)
			quiet := ask(s, "quiet", 1)
			big[0]()
			(<-quiet).give()
			// The large tenant holds 15, so four calls end before it gets one: the last place stays for another tenant too.
			for i := 1; i <= 3; i++ {
				big[i]()
				synctest.Wait()
				if len(waits) != 0 {
					t.Fatalf("the large tenant got a place while it held %d", 16-i)
				}
			}
			big[4]()
			synctest.Wait()
			if len(waits) != 1 || s.tenants["big"].held != 12 {
				t.Fatalf("the large tenant holds %d places, want 12", s.tenants["big"].held)
			}
			if again := s.Try("quiet", 1); again == nil {
				t.Fatal("the quiet tenant waits at its second call")
			} else {
				again()
			}
			time.Sleep(ActiveFor - time.Second)
			if s.Try("big", 1) != nil {
				t.Error("the large tenant got the places of a tenant that was here 5 minutes ago less a second")
			}
			time.Sleep(time.Second)
			if more := fill(s, "big"); len(more) != 4 {
				t.Errorf("5 minutes after the other tenant the large one got %d places more, want 4", len(more))
			}
		})
	})
	t.Run("ST-SUP-RP32-LC03-T09 Kept places go to no tenant that holds one, alone or not", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(16, 12).Lend(2)
			if big := fill(s, "big"); len(big) != 14 {
				t.Fatalf("a tenant alone holds %d of 16 places with 2 kept, want 14", len(big))
			}
			for _, tenant := range []string{"b", "c"} {
				if got := fill(s, tenant); len(got) != 1 {
					t.Errorf("the tenant %s got %d of the kept places, want 1", tenant, len(got))
				}
			}
			if big := fill(NewShare(16, 12).Lend(99), "big"); len(big) != 12 {
				t.Errorf("with too many kept places a tenant alone holds %d, want its number 12", len(big))
			}
			if NewShare(4, 4).Lend(1) != nil {
				t.Error("no share lends")
			}
		})
	})
	t.Run("ST-SUP-RP32-LC03-T10 The tenants seen last are enough to know whether a tenant is alone", func(t *testing.T) {
		var a active
		now := time.Unix(1_800_000_000, 0)
		at := map[string]time.Time{}
		for i, tenant := range []string{"a", "a", "b", "b", "a", "c", "c", "b", "a", "a", "a", "a"} {
			now = now.Add(time.Duration(i) * 20 * time.Second)
			for _, asks := range []string{"a", "b", "c", "d"} {
				want := false
				for other, seen := range at {
					want = want || other != asks && now.Sub(seen) < ActiveFor
				}
				if got := a.other(asks, now); got != want {
					t.Errorf("before call %d, another tenant than %s is active: %t, want %t", i, asks, got, want)
				}
			}
			a.see(tenant, now)
			at[tenant] = now
		}
	})
	t.Run("ST-SUP-RP32-LC05-T03 Free places collect for the call that is next, and no tenant that holds one passes it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(16, 12).Lend(0)
			big := fill(s, "big")
			one := ask(s, "big", 1)
			four := ask(s, "new", 4)
			for i := range 3 {
				big[i]()
				synctest.Wait()
				if len(four) != 0 || s.free != i+1 {
					t.Fatalf("after %d places came back, %d are free", i+1, s.free)
				}
			}
			// A tenant that holds none may take one before it; one that holds one may not.
			none := s.Try("none", 1)
			if none == nil || s.Try("none", 1) != nil {
				t.Fatal("a tenant that holds a place passed the call that is next, or one with none did not get a place")
			}
			none()
			big[3]()
			got := <-four
			if got.err != nil || s.tenants["new"].held != 4 || len(one) != 0 {
				t.Fatalf("the call for four places got %v", got.err)
			}
			got.give()
			got.give()
			if s.tenants["new"] != nil || s.free != 4 {
				t.Errorf("the four places did not come back together, one time: %d are free", s.free)
			}
			// A call for more places than its tenant may hold is busy at once, and one that waits is busy after 5 s.
			start := time.Now()
			if _, err := s.TakeSome(context.Background(), "new", 13); !errors.Is(err, ErrBusy) || time.Since(start) != 0 {
				t.Errorf("a call for 13 places gave %v after %s", err, time.Since(start))
			}
			if _, err := s.TakeSome(context.Background(), "new", 5); !errors.Is(err, ErrBusy) || time.Since(start) != MaxWait {
				t.Errorf("a call for 5 places with 4 free gave %v after %s", err, time.Since(start))
			}
		})
	})
	t.Run("ST-SUP-RP32-LC05-T04 The places that collected for a call go to the next one when the call ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := NewShare(8, 6)
			if s.Try("a", 4) == nil || s.Try("b", 2) == nil {
				t.Fatal("the tenants got no places")
			}
			// Two places are free and collect for the call of c for four, so b waits behind it.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ended := make(chan error, 1)
			go func() {
				_, err := s.TakeSome(ctx, "c", 4)
				ended <- err
			}()
			synctest.Wait()
			b := ask(s, "b", 1)
			if len(ended) != 0 || len(b) != 0 {
				t.Fatal("a call did not wait")
			}
			cancel()
			synctest.Wait()
			if len(ended) != 1 || len(b) != 1 {
				t.Error("the places that waited for a call that ended went to nobody")
			}
		})
	})
}
