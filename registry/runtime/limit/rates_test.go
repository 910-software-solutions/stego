package limit

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is a clock that a test moves.
type clock struct{ at atomic.Int64 }

func (c *clock) now() time.Duration      { return time.Duration(c.at.Load()) }
func (c *clock) advance(d time.Duration) { c.at.Add(int64(d)) }

func rate(t testing.TB, text string, burst int) Rate {
	t.Helper()
	r, err := ParseRate(text, burst)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// admitted sends n requests of key and gives the count of those that took a token.
func admitted(table *Rates, key string, r Rate, n int) int {
	count := 0
	for range n {
		if _, outcome := table.Take(key, r); outcome == Admitted {
			count++
		}
	}
	return count
}

func TestRates(t *testing.T) {
	t.Run("ST-SUP-RP32-LC01-T01 A bucket gives its burst, then its rate, and the exact time of the next token", func(t *testing.T) {
		for _, c := range []struct {
			text  string
			burst int
			next  time.Duration
		}{{"20/s", 200, 50 * time.Millisecond}, {"60/m", 20, time.Second}, {"10/h", 5, 6 * time.Minute}, {"7/s", 0, time.Second/7 + 1}} {
			at := &clock{}
			table := newRates(10, at.now)
			r := rate(t, c.text, c.burst)
			burst := c.burst
			if burst == 0 {
				burst = 7
			}
			if got := admitted(table, "a", r, 3*burst); got != burst {
				t.Errorf("%s admits %d at once, want %d", c.text, got, burst)
			}
			if wait, outcome := table.Take("a", r); outcome != Over || wait != c.next {
				t.Errorf("%s gives %v and %s, want over and %s", c.text, outcome, wait, c.next)
			}
			at.advance(c.next - 1)
			if _, outcome := table.Take("a", r); outcome != Over {
				t.Errorf("%s admits a request before its token", c.text)
			}
			at.advance(1)
			if got := admitted(table, "a", r, 5); got != 1 {
				t.Errorf("%s admits %d after the time of one token, want 1", c.text, got)
			}
			// After a long rest the bucket holds its burst and no more.
			at.advance(24 * time.Hour)
			if got := admitted(table, "a", r, 3*burst); got != burst {
				t.Errorf("%s admits %d after a day, want %d", c.text, got, burst)
			}
		}
	})
	t.Run("ST-SUP-RP32-LC01-T02 Requests at one moment never take more than the bound, and a key takes nothing from another", func(t *testing.T) {
		at := &clock{}
		table := newRates(10, at.now)
		r := rate(t, "50/s", 100)
		var count [2]atomic.Int64
		var wg sync.WaitGroup
		for worker := range 16 {
			wg.Go(func() {
				for i := range 1000 {
					if _, outcome := table.Take(fmt.Sprint("key", worker%2), r); outcome == Admitted {
						count[worker%2].Add(1)
					}
					if worker == 0 && i%100 == 99 {
						at.advance(100 * time.Millisecond)
					}
				}
			})
		}
		wg.Wait()
		// The clock moved one second in all: at most the burst of 100 and 50 more.
		for i := range count {
			if n := count[i].Load(); n < 100 || n > 150 {
				t.Errorf("key %d got %d tokens, want 100 to 150", i, n)
			}
		}
	})
	t.Run("ST-SUP-RP32-LC01-T03 A refused request takes no token", func(t *testing.T) {
		at := &clock{}
		table := newRates(10, at.now)
		r := rate(t, "1/s", 1)
		admitted(table, "a", r, 1)
		for range 100 {
			at.advance(9 * time.Millisecond)
			if _, outcome := table.Take("a", r); outcome != Over {
				t.Fatal("a request got a token before its time")
			}
		}
		at.advance(100 * time.Millisecond)
		if _, outcome := table.Take("a", r); outcome != Admitted {
			t.Error("100 refused requests moved the time of the next token")
		}
	})
	t.Run("ST-SUP-RP32-LC02-T01 The entry of a full bucket goes, so the keys of the past take no memory", func(t *testing.T) {
		at := &clock{}
		table := newRates(100_000, at.now)
		r := rate(t, "10/s", 10)
		for i := range 200_000 {
			if _, outcome := table.Take(fmt.Sprint("key", i), r); outcome != Admitted {
				t.Fatalf("key %d is not admitted", i)
			}
			at.advance(time.Millisecond)
		}
		// 100 keys have a bucket that is not full: each needs 100 ms.
		if n := table.Keys(); n > 1000 {
			t.Errorf("the table holds %d entries after 200,000 keys, want at most 1,000", n)
		}
	})
	t.Run("ST-SUP-RP32-LC02-T02 A full table admits a new key, tells it, and has room again when buckets are full", func(t *testing.T) {
		at := &clock{}
		at.advance(time.Second)
		const keys = 1000
		table := newRates(keys, at.now)
		r := rate(t, "1/s", 5)
		for i := range keys {
			table.Take(fmt.Sprint("key", i), r)
		}
		for i := range keys {
			if _, outcome := table.Take(fmt.Sprint("new", i), r); outcome != Untracked {
				t.Fatalf("a new key of a full table gets %v, want untracked", outcome)
			}
		}
		if n := table.Keys(); n != keys {
			t.Errorf("the table holds %d entries, want %d", n, keys)
		}
		// A key that the table holds keeps its limit.
		if got := admitted(table, "key7", r, 10); got != 4 {
			t.Errorf("a key of the full table gets %d more tokens, want 4", got)
		}
		at.advance(2 * time.Second)
		for i := range keys / 2 {
			if _, outcome := table.Take(fmt.Sprint("later", i), r); outcome != Admitted {
				t.Fatalf("new key %d gets %v after the buckets are full again, want admitted", i, outcome)
			}
		}
		if n := table.Keys(); n > keys {
			t.Errorf("the table holds %d entries, want at most %d", n, keys)
		}
	})
	t.Run("ST-SUP-RP32-LC02-T03 Many requests on a full table end, and the count of the entries stays right", func(t *testing.T) {
		table := NewRates(500)
		r := rate(t, "1000/s", 1)
		var wg sync.WaitGroup
		for worker := range 8 {
			wg.Go(func() {
				for i := range 20_000 {
					table.Take(fmt.Sprint(worker, "-", i), r)
				}
			})
		}
		wg.Wait()
		held := 0
		for i := range table.shards {
			held += len(table.shards[i].full)
		}
		if held != table.Keys() || held > 500 {
			t.Errorf("the table holds %d entries and counts %d, with a limit of 500", held, table.Keys())
		}
	})
}

func TestParseRate(t *testing.T) {
	t.Run("ST-SUP-RP32-LC01-T04 A rate and a burst out of the bounds are refused, and no text of the caller is in the error", func(t *testing.T) {
		for _, c := range []struct {
			text  string
			burst int
		}{{"", 0}, {"20", 0}, {"20/d", 0}, {"20/ s", 0}, {" 20/s", 0}, {"+20/s", 0}, {"020/s", 0}, {"0/s", 0}, {"-1/s", 0}, {"1.5/s", 0}, {"1e3/s", 0},
			{"100001/s", 0}, {"99999999999999999999/s", 0}, {"20/s", -1}, {"20/s", 100_001}, {"10/h", 11}, {"1/m", 61}, {"secret/s", 0}} {
			if _, err := ParseRate(c.text, c.burst); err == nil {
				t.Errorf("%q with the burst %d is accepted", c.text, c.burst)
			} else if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error holds the text: %v", err)
			}
		}
		for _, c := range []struct {
			text  string
			burst int
		}{{"1/s", 3600}, {"100000/s", 100_000}, {"1/h", 0}, {"100000/h", 0}, {"1/m", 60}} {
			if r, err := ParseRate(c.text, c.burst); err != nil || r.IsZero() {
				t.Errorf("%q with the burst %d is refused: %v", c.text, c.burst, err)
			}
		}
		if _, outcome := NewRates(1).Take("a", Rate{}); outcome != Admitted {
			t.Error("the zero rate is a limit")
		}
	})
}
