package files

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

func TestTransfers(t *testing.T) {
	// fill takes places for the principal until it gets none, and gives how many it got and what gives them back. A
	// principal with none waits for its first one.
	fill := func(t *testing.T, p *Transfers, tenant, principal string) (n int, releases []func()) {
		for {
			release := p.Take(t.Context(), tenant, principal, 0)
			if release == nil {
				return n, releases
			}
			releases = append(releases, release)
			n++
		}
	}
	made := func(t *testing.T, all, each int, oneTenant bool) *Transfers {
		t.Helper()
		p, err := newTransfers(all, each, math.MaxInt64, oneTenant)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("ST-SUP-RC20-OC65-T05 A tenant that is alone takes 14 of the 16 places and beside another one 12, one principal 4, and the last one only a principal with none", func(t *testing.T) {
		for name, c := range map[string]struct {
			// before is a tenant that had a transfer a moment ago.
			before string
			who    []string
			want   []int
		}{
			"alone":  {"", []string{"t1 a", "t1 b", "t1 c", "t1 d", "t1 e", "t2 a", "t3 a", "t4 a"}, []int{4, 4, 4, 1, 1, 1, 1, 0}},
			"beside": {"t9", []string{"t1 a", "t1 b", "t1 c", "t1 d", "t1 e", "t2 a", "t3 a", "t4 a"}, []int{4, 4, 3, 1, 0, 1, 1, 1}},
		} {
			synctest.Test(t, func(t *testing.T) {
				p := made(t, 0, 0, false)
				if c.before != "" {
					p.Take(t.Context(), c.before, "z", 0)()
				}
				var got []int
				var releases []func()
				for _, who := range c.who {
					n, more := fill(t, p, who[:2], who[3:])
					got, releases = append(got, n), append(releases, more...)
				}
				if !slices.Equal(got, c.want) {
					t.Errorf("%s: the principals got %v places, want %v", name, got, c.want)
				}
				for _, release := range releases {
					release()
					release()
				}
				if len(p.held) != 0 {
					t.Errorf("%s: principals stay after the last release: %v", name, p.held)
				}
			})
		}
	})

	t.Run("ST-SUP-RC20-OC65-T17 A person with no transfer waits at most 5 seconds for a place and gets the next one, one who holds a place never waits, and the wait holds up no other transfer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := made(t, 0, 0, false)
			var first func()
			for i := range 14 {
				if release := p.Take(t.Context(), "t1", fmt.Sprint(i), 0); i == 0 {
					first = release
				}
			}
			start := time.Now()
			if p.Take(t.Context(), "t1", "1", 0) != nil || time.Since(start) != 0 {
				t.Errorf("a person who holds a place got another one, or waited %s", time.Since(start))
			}
			if p.Take(t.Context(), "t1", "late", 0) != nil || time.Since(start) != limit.MaxWait {
				t.Errorf("a person with none got a place or waited %s, want %s", time.Since(start), limit.MaxWait)
			}
			ctx, cancel := context.WithCancel(t.Context())
			got := make(chan bool, 2)
			go func() { got <- p.Take(t.Context(), "t1", "next", 0) != nil }()
			synctest.Wait()
			go func() { got <- p.Take(ctx, "t1", "gone", 0) != nil }()
			synctest.Wait()
			// While two wait, another tenant gets its place at once.
			start = time.Now()
			if p.Take(t.Context(), "t2", "a", 0) == nil || time.Since(start) != 0 {
				t.Errorf("another tenant got no place, or waited %s", time.Since(start))
			}
			cancel()
			if <-got {
				t.Error("a person who went away got a place")
			}
			// Another tenant is active now, so the first one gets a place when it holds fewer than 12.
			first()
			synctest.Wait()
			if len(got) != 0 {
				t.Error("a tenant with 13 places beside another one got a place")
			}
			if <-got || len(p.held) != 14 {
				t.Errorf("%d principals hold places or wait at the end, want 14", len(p.held))
			}
		})
	})

	t.Run("ST-SUP-RC20-OC65-T19 Persons who ask at the same moment get each place that is free for them", func(t *testing.T) {
		for range 300 {
			p := made(t, 0, 0, false)
			var got atomic.Int32
			var wg sync.WaitGroup
			for _, principal := range []string{"a", "b", "c"} {
				if p.Take(t.Context(), "t1", principal, 0) == nil {
					t.Fatal("no first place")
				}
				for range 3 {
					wg.Go(func() {
						if p.Take(t.Context(), "t1", principal, 0) != nil {
							got.Add(1)
						}
					})
				}
			}
			wg.Wait()
			if n := got.Load(); n != 9 {
				t.Fatalf("three persons got %d places more at the same moment, want 9", n)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T18 A command with many bytes gets all of its places or none, and a pod of each size leaves a place to a second person", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := made(t, 0, 0, false)
			many := p.Take(t.Context(), "t1", "a", 9<<20)
			if many == nil || p.held[transferer{"t1", "a"}] != 3 || p.Take(t.Context(), "t1", "a", 9<<20) != nil {
				t.Error("9 MiB do not take 3 of the 4 places of one principal")
			}
			if n, _ := fill(t, p, "t1", "a"); n != 1 {
				t.Errorf("the principal got %d places more, want 1", n)
			}
			for all, want := range map[int][2]int{1: {1, 1}, 2: {1, 1}, 4: {2, 3}, 256: {191, 255}} {
				for i, oneTenant := range []bool{false, true} {
					if n, _ := fill(t, made(t, all, all, oneTenant), "t1", "a"); n != want[i] {
						t.Errorf("one principal got %d places of %d, want %d (one tenant: %v)", n, all, want[i], oneTenant)
					}
				}
			}
			if made(t, 2, 1, false).Take(t.Context(), "t1", "a", 16<<20) == nil {
				t.Error("a command of the largest size never gets a place in a deployment with one place for a principal")
			}
		})
	})

	t.Run("ST-SUP-RC20-OC65-T14 The one tenant of a service has all places of the pod, and the last one goes only to a principal with none", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := made(t, 0, 0, true)
			var got []int
			var releases []func()
			for _, principal := range []string{"a", "b", "c", "d", "e", "f"} {
				n, more := fill(t, p, "t1", principal)
				got, releases = append(got, n), append(releases, more...)
			}
			if want := []int{4, 4, 4, 3, 1, 0}; !slices.Equal(got, want) {
				t.Errorf("the principals got %v places, want %v", got, want)
			}
			for _, release := range releases {
				release()
			}
			if p.Take(t.Context(), "t1", "f", 9<<20) == nil || len(p.held) != 1 {
				t.Error("a principal got no place after the others gave theirs back")
			}
		})
	})

	t.Run("ST-SUP-RC20-OC65-T16 The reads of a store outside have at most half of the places of the pod, shared among the tenants and the principals, and no principal has all of its places there", func(t *testing.T) {
		for _, c := range []struct {
			all  int
			one  bool
			want []int
		}{{0, false, []int{3, 3, 1, 1}}, {0, true, []int{3, 3, 1, 1}}, {2, false, []int{1, 0, 0, 0}}, {1, true, []int{1, 0, 0, 0}}} {
			p, err := newTransfers(c.all, 0, math.MaxInt64, c.one)
			if err != nil {
				t.Fatal(err)
			}
			var got []int
			var releases []func()
			for _, who := range []string{"t1 a", "t1 b", "t2 a", "t3 a"} {
				n := 0
				for release := p.TakeOutside(who[:2], who); release != nil; release = p.TakeOutside(who[:2], who) {
					releases = append(releases, release)
					n++
				}
				got = append(got, n)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%d places, one tenant %v: the principals got %v places, want %v", c.all, c.one, got, c.want)
			}
			for _, release := range releases {
				release()
			}
			if p.TakeOutside("t4", "a") == nil {
				t.Error("no place is free after each one was given back")
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T24 The large files have places of their own, two for one principal, and the memory limit must hold both kinds", func(t *testing.T) {
		p, err := newTransfers(0, 0, math.MaxInt64, false)
		if err != nil {
			t.Fatal(err)
		}
		if p.TakeLarge(t.Context(), "t1", "a") != nil {
			t.Error("a service with no large files gave a place for one")
		}
		if err := p.AddLarge(0, 0); err != nil {
			t.Fatal(err)
		}
		if p.TakeLarge(t.Context(), "t1", "a") == nil || p.TakeLarge(t.Context(), "t1", "a") == nil || p.TakeLarge(t.Context(), "t1", "a") != nil || p.TakeLarge(t.Context(), "t2", "b") == nil {
			t.Error("one principal does not get two places, or takes the one of another tenant")
		}
		if p.Take(t.Context(), "t1", "a", 0) == nil {
			t.Error("the large files took a place of the others")
		}
		for _, c := range []struct {
			all, each int
			memory    int64
			ok        bool
		}{{0, 0, 384 << 20, true}, {5, 0, 384 << 20, false}, {257, 1, math.MaxInt64, false}, {2, 3, math.MaxInt64, false}, {-1, 0, math.MaxInt64, false}} {
			if err := p.addLarge(c.all, c.each, c.memory); (err == nil) != c.ok {
				t.Errorf("%d large places, %d for each, in %d bytes gave %v", c.all, c.each, c.memory, err)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T21 A long transfer gets the time of the next 8 MiB each time, and the client of a store or a service takes the time of the largest file", func(t *testing.T) {
		w := &clock{ResponseRecorder: httptest.NewRecorder()}
		n, err := io.Copy(io.Discard, Steady(w, io.LimitReader(endless{}, 2*GroupBytes+1)))
		if err != nil || n != 2*GroupBytes+1 || len(w.ends) != 3 {
			t.Errorf("%d bytes came with %d times of the connection, %v", n, len(w.ends), err)
		}
		for _, end := range w.ends {
			if left := time.Until(end); left <= 0 || left > TransferTime(GroupBytes) {
				t.Errorf("the connection has %v for the next 8 MiB", left)
			}
		}
		if need := TransferTime(MaxLargeBytes) + time.Minute; need > httpclient.MaxTransferTime {
			t.Errorf("the largest file takes up to %v, and a transfer ends after %v", need, httpclient.MaxTransferTime)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T13 A decision that fails one time ends no long request, one that fails two times ends it, and the answer no ends it at once", func(t *testing.T) {
		for name, c := range map[string]struct {
			fails int
			no    bool
			ends  bool
		}{"one time": {1, false, false}, "two times": {2, false, true}, "the answer no": {1, true, true}} {
			asked, cut := make(chan int, 100), make(chan struct{})
			n := 0
			ctx, stop := Watch(context.Background(), func() { close(cut) }, 5*time.Millisecond, func(context.Context) error {
				n++
				asked <- n
				if n <= c.fails && c.no {
					return Denied(ErrNotFound)
				}
				if n <= c.fails {
					return ErrUnreachable
				}
				return nil
			})
			if c.ends {
				<-cut
				want := ErrUnreachable
				if c.no {
					want = ErrNotFound
				}
				if context.Cause(ctx) != want || len(asked) != c.fails {
					t.Errorf("%s: the request ends with %v after %d decisions", name, context.Cause(ctx), len(asked))
				}
			} else {
				for <-asked < 5 {
				}
				if ctx.Err() != nil {
					t.Errorf("%s: the request ended with %v", name, context.Cause(ctx))
				}
			}
			stop()
		}
	})

	t.Run("ST-SUP-RC20-OC65-T06 A start with a number of transfers that is out of range, or that the memory limit cannot hold, is refused", func(t *testing.T) {
		const pod = 384 << 20
		for _, c := range []struct {
			all, each int
			memory    int64
			ok        bool
		}{{0, 0, pod, true}, {24, 24, pod, true}, {25, 4, pod, false}, {256, 4, math.MaxInt64, true}, {257, 4, math.MaxInt64, false},
			{-1, 0, math.MaxInt64, false}, {4, 5, math.MaxInt64, false}, {4, -1, math.MaxInt64, false}, {2, 0, math.MaxInt64, true}} {
			if _, err := newTransfers(c.all, c.each, c.memory, false); (err == nil) != c.ok {
				t.Errorf("%d places, %d for each, in %d bytes gave %v", c.all, c.each, c.memory, err)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T07 A transfer gets 30 seconds and one second for each 64 KiB, and a body that ends early is no whole piece", func(t *testing.T) {
		for bytes, want := range map[int64]time.Duration{0: 30 * time.Second, 1: 31 * time.Second, 64 << 10: 31 * time.Second, 10 << 20: 190 * time.Second} {
			if got := TransferTime(bytes); got != want {
				t.Errorf("%d bytes get %v, want %v", bytes, got, want)
			}
		}
		buffer := make([]byte, 4)
		if _, err := ReadPiece(bytes.NewReader(nil), buffer, 6); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("no byte gave %v", err)
		}
		if _, err := ReadPiece(bytes.NewReader([]byte("ab")), buffer, 6); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("half a piece gave %v", err)
		}
		if piece, err := ReadPiece(bytes.NewReader([]byte("abc")), buffer, 2); err != nil || string(piece) != "ab" {
			t.Errorf("the last piece is %q, %v", piece, err)
		}
	})
}

// clock is an answer that keeps each time that its connection gets for reads.
type clock struct {
	*httptest.ResponseRecorder
	ends []time.Time
}

func (c *clock) SetReadDeadline(end time.Time) error { c.ends = append(c.ends, end); return nil }

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }
