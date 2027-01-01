package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

// The bounds of the transfers of one pod (ST-SUP-RC20-OC65).
const (
	// DefaultTransfers is the most transfers of a pod at one time, and DefaultTransfersEach those of one principal, when
	// the deployment sets no other number, which is at most MaxTransfers.
	DefaultTransfers     = 16
	DefaultTransfersEach = 4
	MaxTransfers         = 256
	// TransferMemory is the memory that one transfer can take: the bytes of the client, the sealed pieces of them, and
	// the buffers of the connection and the database. A command with files takes one place for each PlaceBytes that its
	// files may hold.
	TransferMemory = 8 << 20
	PlaceBytes     = 4 << 20
	// DefaultLargeTransfers is the most transfers of files of more than LargeBytes of a pod at one time, and
	// DefaultLargeTransfersEach those of one principal. Each one can take LargeTransferMemory: one object of the file, its
	// sealed piece, and the same buffers.
	DefaultLargeTransfers     = 4
	DefaultLargeTransfersEach = 2
	LargeTransferMemory       = 2 * TransferMemory
	// transferBase, transferStep and answerTime make the deadline of a transfer: 30 seconds and 1 second for each 64
	// KiB, and a little more to write the answer.
	transferBase = 30 * time.Second
	transferStep = 64 << 10
	answerTime   = 10 * time.Second
)

// Transfers holds the places for the transfers of one pod, which its command runtime and its query runtime share. The
// tenants share the places as a limit.Share that lends does: a tenant beside others holds at most three quarters of
// them, and one that is alone all but an eighth, which stays for a tenant that comes, because a transfer can last
// minutes. In a tenant, one principal holds at most its number, and the last place that the tenant may take goes only to
// a principal that holds none. So no tenant, and no few principals, can hold every place. In a service with one tenant,
// that tenant has all places, and its principals share them.
//
// A download that waits for the bytes of a store outside the database takes a second place, of half as many, which are
// shared in the same way, but one principal holds one fewer. So a store that gives no answer leaves places for the
// uploads and for the files that are in the database.
type Transfers struct {
	// one tells that the service has one tenant.
	one bool
	// all are the places, and each is the most of them of one principal.
	all, each int
	// pool holds the places, shared among the tenants, or among the principals in a service with one tenant.
	pool *limit.Share
	mu   sync.Mutex
	// held are the places that each principal holds or waits for.
	held map[transferer]int
	// outside are the places for the reads of a store outside the database.
	outside *Transfers
	// large are the places for the files of more than LargeBytes, in a service that takes them.
	large *Transfers
}

// transferer is a principal of a tenant.
type transferer struct{ tenant, principal string }

// NewTransfers gives all places for the transfers of a pod, at most each of them for one principal, of a service with
// one tenant or with more. Zero is the default number. It refuses a number over MaxTransfers, and one for which half of
// the memory limit of the process cannot hold TransferMemory for each place, when the process has such a limit.
func NewTransfers(all, each int, oneTenant bool) (*Transfers, error) {
	return newTransfers(all, each, memoryLimit(), oneTenant)
}

func newTransfers(all, each int, memory int64, oneTenant bool) (*Transfers, error) {
	if all == 0 {
		all = DefaultTransfers
	}
	if each == 0 {
		each = min(all, DefaultTransfersEach)
	}
	if all < 1 || all > MaxTransfers || each < 1 || each > all {
		return nil, fmt.Errorf("files: a pod takes 1 to %d transfers at one time, and one principal at most as many as the pod", MaxTransfers)
	}
	if most := memory / 2 / TransferMemory; int64(all) > most {
		return nil, fmt.Errorf("files: %d transfers at one time can take %d MiB, and half of the memory limit of the process, %d MiB, holds only %d of them",
			all, all*TransferMemory>>20, memory>>20, most)
	}
	t := shared(all, each, oneTenant)
	t.outside = shared(max(all/2, 1), max(t.each-1, 1), oneTenant)
	return t, nil
}

// shared gives all places, which the tenants and the principals share.
func shared(all, each int, oneTenant bool) *Transfers {
	if oneTenant {
		each = min(each, max(all-1, 1))
		// A pod with one place has a share too, so that it never serves two.
		return &Transfers{one: true, all: all, each: each, pool: limit.NewShare(all, min(each, all-1)), held: map[transferer]int{}}
	}
	per := max(all-(all+3)/4, 1)
	// One principal leaves a place of its tenant to another one.
	each = min(each, max(per-1, 1))
	return &Transfers{all: all, each: each, pool: limit.NewShare(all, min(per, all-1)).Lend((all + 7) / 8), held: map[transferer]int{}}
}

// memoryLimit gives the soft memory limit of the process, such as of GOMEMLIMIT, or math.MaxInt64 for none.
func memoryLimit() int64 {
	sample := []metrics.Sample{{Name: "/gc/gomemlimit:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return math.MaxInt64
	}
	return int64(min(sample[0].Value.Uint64(), math.MaxInt64))
}

// Take takes a place for a transfer of the principal in the tenant, or one for each PlaceBytes of bytes that stay in
// memory at one time, but at most all the places of one principal. A principal with no transfer waits for them at most
// limit.MaxWait and until ctx ends, and one with a transfer never waits. The caller calls release at the end; it is nil
// when it got no place, and the caller then answers 503 with Retry-After. The caller has decided the permission of the
// principal before, so that nobody without it takes a place of the others.
func (t *Transfers) Take(ctx context.Context, tenant, principal string, bytes int64) (release func()) {
	return t.take(ctx, tenant, principal, bytes, true)
}

// TakeOutside takes a place for a read of a store outside the database, for a transfer that holds a place of Take
// already. It never waits, because the transfer would keep its other place from the uploads for that time, and gives nil
// when no such place is free.
func (t *Transfers) TakeOutside(tenant, principal string) (release func()) {
	return t.outside.take(context.Background(), tenant, principal, PlaceBytes, false)
}

// take is Take, where only a call that may wait does so.
func (t *Transfers) take(ctx context.Context, tenant, principal string, bytes int64, wait bool) (release func()) {
	places := max(1, int(min((bytes+PlaceBytes-1)/PlaceBytes, int64(t.each))))
	who, share := transferer{tenant, principal}, tenant
	if t.one {
		share = principal
	}
	t.mu.Lock()
	held := t.held[who]
	if held+places > t.each {
		t.mu.Unlock()
		return nil
	}
	t.held[who] = held + places
	var give func()
	// In a service with one tenant, the share itself keeps the last place for a principal with none. The lock stays for
	// this, because spare holds places for a moment, which another principal would miss.
	if held == 0 && !wait || held > 0 && (t.one || t.spare(tenant, places+1)) {
		give = t.pool.Try(share, places)
	}
	t.mu.Unlock()
	if held == 0 && wait {
		// The lock is free, so a transfer that waits holds up no other one.
		give, _ = t.pool.TakeSome(ctx, share, places)
	}
	release = sync.OnceFunc(func() {
		if give != nil {
			give()
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.held[who] -= places; t.held[who] == 0 {
			delete(t.held, who)
		}
	})
	if give == nil {
		release()
		return nil
	}
	return release
}

// spare tells whether the tenant may take so many places now. A principal that holds places takes more only while one
// more is there for another principal of its tenant.
func (t *Transfers) spare(tenant string, places int) bool {
	give := t.pool.Try(tenant, places)
	if give != nil {
		give()
	}
	return give != nil
}

// AddLarge adds all places for the transfers of files of more than LargeBytes, at most each of them for one principal
// (ST-SUP-RC20-OC65). They are places of their own, so a long transfer keeps no place from the other files. Zero is the
// default number. It refuses numbers that do not fit as NewTransfers does, for the memory of both kinds of transfers.
func (t *Transfers) AddLarge(all, each int) error { return t.addLarge(all, each, memoryLimit()) }

func (t *Transfers) addLarge(all, each int, memory int64) error {
	if all == 0 {
		all = DefaultLargeTransfers
	}
	if each == 0 {
		each = min(all, DefaultLargeTransfersEach)
	}
	if all < 1 || all > MaxTransfers || each < 1 || each > all {
		return fmt.Errorf("files: a pod takes 1 to %d large transfers at one time, and one principal at most as many as the pod", MaxTransfers)
	}
	if need := int64(all)*LargeTransferMemory + int64(t.all)*TransferMemory; need > memory/2 {
		return fmt.Errorf("files: %d large transfers and %d others at one time can take %d MiB, and half of the memory limit of the process is %d MiB", all, t.all, need>>20, memory/2>>20)
	}
	t.large = shared(all, each, t.one)
	return nil
}

// TakeLarge is Take for a file of more than LargeBytes, whose transfer takes one place of its own kind and no other one. It
// gives nil too in a service with no such places.
func (t *Transfers) TakeLarge(ctx context.Context, tenant, principal string) (release func()) {
	if t.large == nil {
		return nil
	}
	return t.large.Take(ctx, tenant, principal, PlaceBytes)
}

// TransferTime is the most time of a transfer of bytes.
func TransferTime(bytes int64) time.Duration {
	return transferBase + time.Duration((bytes+transferStep-1)/transferStep)*time.Second
}

// Extend gives the connection of a request the time of a transfer of bytes, in place of the time that the server gives
// each request, and gives the end of that time. A connection that cannot take a time of its own keeps the one of the
// server, which is shorter.
func Extend(w http.ResponseWriter, bytes int64) time.Time {
	end := time.Now().Add(TransferTime(bytes))
	c := http.NewResponseController(w)
	_ = c.SetReadDeadline(end)
	_ = c.SetWriteDeadline(end.Add(answerTime))
	return end
}

// Steady gives the bytes of r, which is a body that goes to or comes from the connection of w, and gives the connection the
// time of the next 8 MiB each time (Extend). So a file of more than LargeBytes takes as long as it needs, and one whose
// other end stands still ends soon.
func Steady(w http.ResponseWriter, r io.Reader) io.Reader { return &steady{w: w, r: r} }

type steady struct {
	w    http.ResponseWriter
	r    io.Reader
	left int
}

func (s *steady) Read(p []byte) (int, error) {
	if s.left <= 0 {
		Extend(s.w, GroupBytes)
		s.left = GroupBytes
	}
	n, err := s.r.Read(p[:min(len(p), s.left)])
	s.left -= n
	return n, err
}

// ReadPiece reads the next piece of an upload of which left bytes are still to come into buffer, which holds PieceBytes.
// A body that ends before its stated length gives io.ErrUnexpectedEOF.
func ReadPiece(body io.Reader, buffer []byte, left int64) ([]byte, error) {
	piece := buffer[:min(int64(len(buffer)), left)]
	if _, err := io.ReadFull(body, piece); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return piece, nil
}

// DecideEvery is the time after which a request that still sends or takes a file decides its permission again. The
// decision ends before 10 minutes after the one before (ST-SUP-RC20-OC67).
const DecideEvery = 9 * time.Minute

// Watch decides the permission of a long request again, each time after every, while the request runs. When decide gives an
// error, the context that Watch gives ends with it (context.Cause), and cut ends the read or the write that waits for the client. The
// caller calls stop at the end, which waits for a decision that runs. decide can run two times for one answer.
func Watch(ctx context.Context, cut func(), every time.Duration, decide func(ctx context.Context) error) (watched context.Context, stop func()) {
	watched, end := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		next := time.NewTicker(every)
		defer next.Stop()
		for {
			select {
			case <-watched.Done():
				return
			case <-next.C:
			}
			err := errors.New("files: no decision yet")
			var no refusal
			// A decision that fails is asked for one time again, so that a short stop of a server ends no long transfer. The
			// answer no is a decision: a second one could come from an older state and say yes for 9 minutes more.
			for try := 0; err != nil && !errors.As(err, &no) && try < 2 && watched.Err() == nil; try++ {
				if try > 0 {
					select {
					case <-watched.Done():
					case <-time.After(min(every, decideAgain)):
					}
				}
				once, cancel := context.WithTimeout(watched, decideTime)
				err = decide(once)
				cancel()
			}
			if no.error != nil {
				err = no.error
			}
			if err != nil && watched.Err() == nil {
				end(err)
				cut()
				return
			}
		}
	}()
	return watched, func() { end(nil); <-done }
}

// Denied marks err, an error of the function decide of Watch, as the answer no, and not as a failed decision.
func Denied(err error) error { return refusal{err} }

type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

// decideTime is the most time of a decision of Watch, and decideAgain the pause before its second try. With DecideEvery
// they end before 10 minutes.
const (
	decideTime  = 20 * time.Second
	decideAgain = 5 * time.Second
)
