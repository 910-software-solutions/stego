package limit

import (
	"errors"
	"fmt"
	"hash/maphash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The bounds of a rate and a burst (ST-DECL-INV124).
const (
	// MaxCount is the highest number of a rate and of a burst.
	MaxCount = 100_000
	// MaxFill is the longest time in which a rate may fill its burst: a restart empties each bucket, so a limit over
	// a longer time would promise more than the memory of a process can hold.
	MaxFill = time.Hour
)

// Rate is a rate and a burst: a bucket holds at most burst tokens and gets one token in each interval. Its zero value
// is no limit.
type Rate struct {
	interval time.Duration
	burst    int
}

// ParseRate reads a rate of the form <number>/s, /m or /h, with a number from 1 to MaxCount with no sign and no zero in
// front, and a burst from 1 to MaxCount; the burst 0 is the number of the rate. The rate must fill the burst in at most
// MaxFill (ST-DECL-INV124). Its error names the fault and never the text.
func ParseRate(text string, burst int) (Rate, error) {
	number, unit, found := strings.Cut(text, "/")
	per, known := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour}[unit]
	count, err := strconv.Atoi(number)
	if !found || !known || err != nil || strconv.Itoa(count) != number || count < 1 || count > MaxCount {
		return Rate{}, fmt.Errorf("limit: a rate is a whole number from 1 to %d and /s, /m or /h, such as 20/s", MaxCount)
	}
	if burst == 0 {
		burst = count
	}
	if burst < 1 || burst > MaxCount {
		return Rate{}, fmt.Errorf("limit: a burst is a whole number from 1 to %d", MaxCount)
	}
	// The fill is compared in whole numbers, before the interval is rounded: burst / (count / per) <= MaxFill.
	if int64(burst)*int64(per/time.Second) > int64(count)*int64(MaxFill/time.Second) {
		return Rate{}, errors.New("limit: the rate needs more than one hour to fill its burst; give a smaller burst")
	}
	// The interval is rounded up, so a bucket never gives more than the rate.
	return Rate{interval: (per + time.Duration(count) - 1) / time.Duration(count), burst: burst}, nil
}

// IsZero tells whether r is no limit.
func (r Rate) IsZero() bool { return r.burst == 0 }

// Outcome is the answer of Take.
type Outcome int

const (
	// Admitted is a request that took a token, or that has no limit.
	Admitted Outcome = iota
	// Over is a request of a key whose bucket holds no token. It took none.
	Over
	// Untracked is a request of a new key while the table is full of other keys: it is admitted and not counted
	// (ST-SUP-RP32-LC02).
	Untracked
)

// shardCount is the count of the parts of a table, each with a lock of its own.
const shardCount = 64

// probes is the most entries that the insert of a new key looks at to find buckets that are full again.
const probes = 4

// sweepEvery is the shortest time between two reads of a whole table that is full.
const sweepEvery = time.Second

// Rates is a table of token buckets by key, in memory only. It is safe for concurrent use. A key is never given to a
// store, a log line or an error.
type Rates struct {
	seed   maphash.Seed
	now    func() time.Duration
	max    int64
	held   atomic.Int64
	shards [shardCount]shard
	// sweeping is held by the one request that reads the whole table, and swept is the time of the last such read.
	sweeping sync.Mutex
	swept    time.Duration
}

// shard is one part of the table. full holds, for each key, the time at which its bucket is full again: the generic cell
// rate algorithm, which needs one number for each key and no timer.
type shard struct {
	mu   sync.Mutex
	full map[string]time.Duration
}

// NewRates gives an empty table of at most keys entries.
func NewRates(keys int) *Rates {
	start := time.Now()
	// time.Since reads the monotonic clock, so a change of the wall clock gives no caller a token (ST-SUP-RP32-LC01).
	return newRates(keys, func() time.Duration { return time.Since(start) })
}

func newRates(keys int, now func() time.Duration) *Rates {
	t := &Rates{seed: maphash.MakeSeed(), now: now, max: int64(max(keys, 1))}
	for i := range t.shards {
		t.shards[i].full = map[string]time.Duration{}
	}
	return t
}

// Take takes one token of the bucket of key at the rate r. For Over it gives the time after which the bucket holds one
// token, and takes none (ST-SUP-RP32-LC01). The caller gives one key always the same rate.
func (t *Rates) Take(key string, r Rate) (time.Duration, Outcome) {
	if r.IsZero() {
		return 0, Admitted
	}
	s := &t.shards[maphash.String(t.seed, key)%shardCount]
	s.mu.Lock()
	defer s.mu.Unlock()
	// The clock is read under the lock, so the times of one key never go back.
	now := t.now()
	full, known := s.full[key]
	next := max(full, now) + r.interval
	if wait := next - now - r.interval*time.Duration(r.burst); wait > 0 {
		return wait, Over
	}
	if !known && !t.room(s, now) {
		return 0, Untracked
	}
	s.full[key] = next
	return 0, Admitted
}

// room makes room for one new key in the part s, whose lock the caller holds, and tells whether the table has it. A
// bucket that is full again equals no entry, so it goes (ST-SUP-RP32-LC02). Each insert looks at a few entries of its
// part, so the table does not keep the keys of the past, and at the whole table only when the table is full.
func (t *Rates) room(s *shard, now time.Duration) bool {
	t.clean(s, now, probes)
	if t.held.Add(1) <= t.max {
		return true
	}
	t.sweep(s, now)
	if t.held.Load() <= t.max {
		return true
	}
	t.held.Add(-1)
	return false
}

// sweep removes each full bucket of the table, at most once in sweepEvery. The caller holds the lock of own. It waits
// for no lock, so it cannot block another request: it leaves out a part that a request holds at this moment.
func (t *Rates) sweep(own *shard, now time.Duration) {
	if !t.sweeping.TryLock() {
		return
	}
	defer t.sweeping.Unlock()
	if t.swept != 0 && now-t.swept < sweepEvery {
		return
	}
	t.swept = now
	for i := range t.shards {
		s := &t.shards[i]
		if s != own && !s.mu.TryLock() {
			continue
		}
		t.clean(s, now, len(s.full))
		if s != own {
			s.mu.Unlock()
		}
	}
}

// clean removes the full buckets among most entries of s, whose lock the caller holds.
func (t *Rates) clean(s *shard, now time.Duration, most int) {
	for key, full := range s.full {
		if most--; most < 0 {
			return
		}
		if full <= now {
			delete(s.full, key)
			t.held.Add(-1)
		}
	}
}

// Keys is the count of the entries of the table.
func (t *Rates) Keys() int { return int(t.held.Load()) }
