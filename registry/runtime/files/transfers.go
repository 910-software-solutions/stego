package files

import (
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
	// transferBase, transferStep and answerTime make the deadline of a transfer: 30 seconds and 1 second for each 64
	// KiB, and a little more to write the answer.
	transferBase = 30 * time.Second
	transferStep = 64 << 10
	answerTime   = 10 * time.Second
)

// Transfers holds the places for the transfers of one pod, which its command runtime and its query runtime share. The
// tenants share the places, and the principals of a tenant share those of the tenant, each as limit.Share does: one
// tenant holds at most three quarters of them and one principal at most its number, and the last free place goes only
// to a tenant that holds none, or in a tenant to a principal that holds none. So no tenant, and no few principals, can
// hold every place. In a service with one tenant, that tenant has all places, and its principals share them.
//
// A download that waits for the bytes of a store outside the database takes a second place, of half as many, which are
// shared in the same way, but one principal holds one fewer. So a store that gives no answer leaves places for the
// uploads and for the files that are in the database.
type Transfers struct {
	// one tells that the service has one tenant.
	one bool
	// each is the most places of a principal, and per those of a tenant. tenants is nil for one tenant.
	each, per int
	tenants   *limit.Share
	// outside are the places for the reads of a store outside the database.
	outside *Transfers
	mu      sync.Mutex
	by      map[string]*sharers
}

// sharers are the places of one tenant with a transfer.
type sharers struct {
	principals *limit.Share
	transfers  int
}

// NewTransfers gives all places for the transfers of a pod, at most each of them for one principal, of a service with
// one tenant or with more. Zero is the
// default number. It refuses a number over MaxTransfers, and one for which half of the memory limit of the process
// cannot hold TransferMemory for each place, when the process has such a limit.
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
	t := &Transfers{one: oneTenant, per: all, by: map[string]*sharers{}}
	if !oneTenant {
		t.per = max(all-(all+3)/4, 1)
		// A pod with one place has a share too, so that it never serves two.
		t.tenants = limit.NewShare(all, min(t.per, all-1))
	}
	// One principal holds at most all but one of the places of its tenant, so the share of the principals has a bound in
	// a service with one tenant too, where it counts the places of the pod.
	t.each = max(min(each, t.per-1), 1)
	return t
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
// memory at one time, but at most all the places of one principal. It never waits. The caller calls release at the end;
// it is nil when no place is free, and the caller then answers 503 with Retry-After. The caller has decided the
// permission of the principal before, so that nobody without it takes a place of the others.
func (t *Transfers) Take(tenant, principal string, bytes int64) (release func()) {
	places := max(1, int(min((bytes+PlaceBytes-1)/PlaceBytes, int64(t.each))))
	if t.one {
		tenant = ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.by[tenant]
	if s == nil {
		s = &sharers{principals: limit.NewShare(t.per, min(t.each, t.per-1))}
	}
	own := s.principals.Try(principal, places)
	if own == nil {
		return nil
	}
	pod := t.tenants.Try(tenant, places)
	if pod == nil {
		own()
		return nil
	}
	s.transfers++
	t.by[tenant] = s
	return sync.OnceFunc(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		own()
		pod()
		if s.transfers--; s.transfers == 0 {
			delete(t.by, tenant)
		}
	})
}

// TakeOutside takes a place for a read of a store outside the database, for a transfer that holds a place of Take
// already. It never waits, and gives nil when no such place is free, as Take does.
func (t *Transfers) TakeOutside(tenant, principal string) (release func()) {
	return t.outside.Take(tenant, principal, PlaceBytes)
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
