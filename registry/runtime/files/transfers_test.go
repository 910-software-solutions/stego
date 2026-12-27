package files

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/httpclient"
)

func TestTransfers(t *testing.T) {
	t.Run("ST-SUP-RC20-OC65-T05 A pod has a bounded number of places, one principal a part of them, and a command with many bytes takes more than one", func(t *testing.T) {
		p, err := newTransfers(0, 0, math.MaxInt64, false)
		if err != nil {
			t.Fatal(err)
		}
		var releases []func()
		// take takes places for the principal until it gets none, and gives how many it got.
		take := func(tenant, principal string) (n int) {
			for {
				release := p.Take(tenant, principal, 0)
				if release == nil {
					return n
				}
				releases = append(releases, release)
				n++
			}
		}
		// Of the 12 places that one tenant can hold, the last one goes only to a principal with none; of the 16 of the
		// pod, the last one only to a tenant with none.
		var got []int
		for _, who := range []string{"t1 a", "t1 b", "t1 c", "t1 d", "t1 e", "t2 a", "t3 a", "t4 a"} {
			got = append(got, take(who[:2], who[3:]))
		}
		if want := []int{4, 4, 3, 1, 0, 3, 1, 0}; !slices.Equal(got, want) {
			t.Errorf("the principals got %v places, want %v", got, want)
		}
		releases[0]()
		releases[0]()
		if n := take("t1", "b"); n != 0 {
			t.Errorf("a principal got %d places more than its number", n)
		}
		if n := take("t5", "z"); n != 1 {
			t.Errorf("a place that was given back two times gave %d, want 1", n)
		}
		for _, release := range releases {
			release()
		}
		if len(p.by) != 0 {
			t.Errorf("tenants stay after the last release: %v", p.by)
		}
		if many := p.Take("t1", "a", 9<<20); many == nil || p.Take("t1", "a", 9<<20) != nil || take("t1", "a") != 1 {
			t.Error("9 MiB do not take 3 of the 4 places of one principal")
		}
		// One principal leaves a place to another one of its tenant, with the largest number of the deployment too.
		for all, want := range map[int][2]int{1: {1, 1}, 2: {1, 1}, 4: {2, 3}, 256: {191, 255}} {
			for i, oneTenant := range []bool{false, true} {
				if p, err = newTransfers(all, all, math.MaxInt64, oneTenant); err != nil {
					t.Fatal(err)
				}
				if n := take("t1", "a"); n != want[i] {
					t.Errorf("one principal got %d places of %d, want %d (one tenant: %v)", n, all, want[i], oneTenant)
				}
			}
		}
		if one, err := newTransfers(2, 1, math.MaxInt64, false); err != nil || one.Take("t1", "a", 16<<20) == nil {
			t.Error("a command of the largest size never gets a place in a deployment with one place for a principal")
		}
	})

	t.Run("ST-SUP-RC20-OC65-T14 The one tenant of a service has all places of the pod, and the last one goes only to a principal with none", func(t *testing.T) {
		p, err := newTransfers(0, 0, math.MaxInt64, true)
		if err != nil {
			t.Fatal(err)
		}
		var got []int
		var releases []func()
		for _, principal := range []string{"a", "b", "c", "d", "e", "f"} {
			n := 0
			for release := p.Take("t1", principal, 0); release != nil; release = p.Take("t1", principal, 0) {
				releases = append(releases, release)
				n++
			}
			got = append(got, n)
		}
		if want := []int{4, 4, 4, 3, 1, 0}; !slices.Equal(got, want) {
			t.Errorf("the principals got %v places, want %v", got, want)
		}
		for _, release := range releases {
			release()
		}
		if p.Take("t1", "f", 9<<20) == nil || len(p.by) != 1 {
			t.Error("a principal got no place after the others gave theirs back")
		}
	})

	t.Run("ST-SUP-RC20-OC65-T16 The reads of a store outside have at most half of the places of the pod, shared among the tenants and the principals, and no principal has all of its places there", func(t *testing.T) {
		for _, c := range []struct {
			all  int
			one  bool
			want []int
		}{{0, false, []int{3, 2, 2, 1}}, {0, true, []int{3, 3, 1, 1}}, {2, false, []int{1, 0, 0, 0}}, {1, true, []int{1, 0, 0, 0}}} {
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

	t.Run("ST-SUP-RC20-OC65-T19 The large files have places of their own, two for one principal, and the memory limit must hold both kinds", func(t *testing.T) {
		p, err := newTransfers(0, 0, math.MaxInt64, false)
		if err != nil {
			t.Fatal(err)
		}
		if p.TakeLarge("t1", "a") != nil {
			t.Error("a service with no large files gave a place for one")
		}
		if err := p.AddLarge(0, 0); err != nil {
			t.Fatal(err)
		}
		if p.TakeLarge("t1", "a") == nil || p.TakeLarge("t1", "a") == nil || p.TakeLarge("t1", "a") != nil || p.TakeLarge("t2", "b") == nil {
			t.Error("one principal does not get two places, or takes the one of another tenant")
		}
		if p.Take("t1", "a", 0) == nil {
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

	t.Run("ST-SUP-RC20-OC67-T13 A decision that fails one time ends no long request, and one that fails two times ends it", func(t *testing.T) {
		for name, c := range map[string]struct {
			fails int
			ends  bool
		}{"one time": {1, false}, "two times": {2, true}} {
			asked, cut := make(chan int, 100), make(chan struct{})
			n := 0
			ctx, stop := Watch(context.Background(), func() { close(cut) }, 5*time.Millisecond, func(context.Context) error {
				n++
				asked <- n
				if n <= c.fails {
					return ErrUnreachable
				}
				return nil
			})
			if c.ends {
				<-cut
				if !errors.Is(context.Cause(ctx), ErrUnreachable) {
					t.Errorf("%s: the request ends with %v", name, context.Cause(ctx))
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
