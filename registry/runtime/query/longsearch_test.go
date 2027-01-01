package query

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

// longFixture is lists of the orders of t1 whose search has pages pages: the first one holds o-1, and each other one an
// order of another tenant. later runs in each page after the first one.
type longFixture struct {
	t      *testing.T
	e      *env
	rt     *Runtime
	orders *Entity[Order]
	q      *Query
	pages  atomic.Int64
	later  atomic.Pointer[func(subject string)]
	// first runs in each first page.
	first atomic.Pointer[func()]
	// removed takes the right on o-1 away.
	removed atomic.Bool
}

func newLongLists(t *testing.T, connections, pages int) *longFixture {
	e := newEnv(t)
	e.db.SetMaxOpenConns(connections)
	e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o-1', 1), ('t1', 'o-2', 2)")
	l := &longFixture{t: t, e: e, orders: orderEntity(t, true)}
	l.pages.Store(int64(pages))
	l.q = mustListQuery(t, "list-orders", l.orders, "view")
	l.rt = e.runtimeOf(t, &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return !l.removed.Load() || keyOf(r.Resource) != "o-1" }, search: func(r authz.SearchRequest) authz.SearchResult {
		from, _, _ := r.Page.Token.CursorFor("fake")
		at, _ := strconv.Atoi(from)
		found := authz.SearchResult{Resources: []authz.Resource{resourceIn(t, "t1", "order", "o-1")}}
		if first := l.first.Load(); at == 0 && first != nil {
			(*first)()
		}
		if at > 0 {
			if later := l.later.Load(); later != nil {
				(*later)(r.Subject.String())
			}
			found.Resources[0] = resourceIn(t, "t2", "order", fmt.Sprintf("o-%d", at))
		}
		if at+1 < int(l.pages.Load()) {
			found.Next = authz.NewPageToken("fake", strconv.Itoa(at+1), authz.Fresh())
		}
		return found
	}})
	return l
}

// list runs one list of subject, which reads the order o-2 before and after it.
func (l *longFixture) list(ctx context.Context, subject string) error {
	got, err := Run(ctx, l.rt, l.q, bound(l.t, "t1", subject, "list-orders"), struct{}{}, func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (int, error) {
		r, err := Repo(h, l.orders)
		if err != nil {
			return 0, err
		}
		if _, err := r.Get(ctx, "o-2"); err != nil {
			return 0, err
		}
		page, err := r.List(ctx, ListRequest{})
		if err != nil {
			return 0, err
		}
		_, err = r.Get(ctx, "o-2")
		return len(page.Items), err
	})
	if err == nil && got != 1 {
		err = fmt.Errorf("the list gives %d orders, want 1", got)
	}
	return err
}

// await waits until ok holds.
func await(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(4 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in time: %s", what)
		}
	}
}

func TestLongSearches(t *testing.T) {
	t.Run("ST-SUP-RP11-LC32-T01 The lists of one person run one long search at a time, none is refused, and those that wait hold no connection", func(t *testing.T) {
		// With three connections, three lists that wait with one each would leave none.
		l := newLongLists(t, 3, 4)
		release := make(chan struct{})
		var running, most atomic.Int64
		hold := func(string) {
			most.Store(max(most.Load(), running.Add(1)))
			<-release
			running.Add(-1)
		}
		l.later.Store(&hold)
		var lists sync.WaitGroup
		for range 12 {
			lists.Go(func() {
				if err := l.list(context.Background(), "user:hal"); err != nil {
					t.Errorf("a list of a person with more lists gives %v", err)
				}
			})
		}
		await(t, "one list runs and the others wait without a connection", func() bool {
			return running.Load() == 1 && l.e.db.Stats().InUse == 1 && l.e.db.Stats().WaitCount > 0
		})
		// Another person lists, and a search of one page needs no place.
		l.pages.Store(1)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := l.list(ctx, "user:ann"); err != nil {
			t.Errorf("the short list of ann gives %v beside the lists that wait", err)
		}
		close(release)
		lists.Wait()
		if most.Load() != 1 {
			t.Errorf("%d long searches of one person ran at one time, want 1", most.Load())
		}
	})
	t.Run("ST-SUP-RP11-LC32-T02 A list that waited too long is answered 429 with Retry-After and its code, and RESOURCE_EXHAUSTED over gRPC", func(t *testing.T) {
		l := newLongLists(t, 3, 2)
		give := l.rt.searches.Try("user:hal", 1)
		began := time.Now()
		err := l.list(context.Background(), "user:hal")
		if waited := time.Since(began); !errors.Is(err, ErrSearchBusy) || waited < limit.MaxWait || waited > limit.MaxWait+2*time.Second {
			t.Fatalf("the list gives %v after %v, want ErrSearchBusy after %v", err, waited, limit.MaxWait)
		}
		answer := httptest.NewRecorder()
		httpStatus, code := answerOf(context.Background(), err, nil)
		l.rt.WriteProblem(answer, httpStatus, code)
		if after, _ := strconv.Atoi(answer.Header().Get("Retry-After")); answer.Code != 429 || code != "rate.search_limited" || after < 1 || after > 3 {
			t.Errorf("the answer is %d %s with Retry-After %q", answer.Code, code, answer.Header().Get("Retry-After"))
		}
		if got := status.Convert(rpcError(context.Background(), err, nil)); got.Code() != codes.ResourceExhausted || got.Message() != "rate.search_limited" || len(got.Details()) != 1 {
			t.Errorf("the call answers %v %q", got.Code(), got.Message())
		}
		give()
		if err := l.list(context.Background(), "user:hal"); err != nil {
			t.Errorf("the next list gives %v", err)
		}
	})
	t.Run("ST-SUP-RP11-LC32-T03 The persons share a few places in turn, and a person with many lists delays another one by one search", func(t *testing.T) {
		l := newLongLists(t, 8, 2)
		var running, most atomic.Int64
		var mu sync.Mutex
		var turns []string
		hold := func(subject string) {
			mu.Lock()
			turns = append(turns, subject)
			mu.Unlock()
			most.Store(max(most.Load(), running.Add(1)))
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
		}
		l.later.Store(&hold)
		var lists sync.WaitGroup
		for person := range 3 {
			for range 10 {
				lists.Go(func() {
					if err := l.list(context.Background(), fmt.Sprintf("user:p-%d", person)); err != nil {
						t.Error(err)
					}
				})
			}
		}
		await(t, "the searches run", func() bool { mu.Lock(); defer mu.Unlock(); return len(turns) > 3 })
		before := func() int { mu.Lock(); defer mu.Unlock(); return len(turns) }()
		if err := l.list(context.Background(), "user:ann"); err != nil {
			t.Error(err)
		}
		after := func() int { mu.Lock(); defer mu.Unlock(); return len(turns) }()
		lists.Wait()
		if after-before > 10 {
			t.Errorf("%d searches ran before the list of ann ended, want its turn after those that stood before it", after-before)
		}
		if most.Load() != 2 {
			t.Errorf("%d long searches ran at one time, want 2 of 8 connections", most.Load())
		}
	})
	t.Run("ST-SUP-RP11-LC32-T04 A search that fails or whose caller goes away gives its place back, and so does a list that waits", func(t *testing.T) {
		l := newLongLists(t, 4, 3)
		ctx, cancel := context.WithCancel(context.Background())
		stop := func(string) { cancel() }
		l.later.Store(&stop)
		if err := l.list(ctx, "user:hal"); err == nil {
			t.Fatal("the cancelled list gives no error")
		}
		broken := func(string) { panic("the provider fails") }
		l.later.Store(&broken)
		if err := l.list(context.Background(), "user:hal"); !errors.Is(err, errPanic) {
			t.Fatalf("the broken search gives %v", err)
		}
		l.later.Store(nil)
		give := l.rt.searches.Try("user:hal", 1)
		if give == nil {
			t.Fatal("a search that stopped keeps its place")
		}
		ctx, cancel = context.WithCancel(context.Background())
		waits := make(chan error, 1)
		go func() { waits <- l.list(ctx, "user:hal") }()
		time.Sleep(50 * time.Millisecond)
		cancel()
		if err := <-waits; !errors.Is(err, context.Canceled) || !CallerGone(ctx, err) {
			t.Errorf("a list whose caller went away while it waited gives %v", err)
		}
		give()
		if err := l.list(context.Background(), "user:hal"); err != nil {
			t.Errorf("the next list gives %v", err)
		}
		if n := l.e.db.Stats().InUse; n != 0 {
			t.Errorf("%d connections are in use after the last list", n)
		}
	})
	t.Run("ST-SUP-RP11-LC32-T05 The places follow the size of the pool", func(t *testing.T) {
		for open, want := range map[int]int{0: 8, 1: 2, 4: 2, 16: 4, 32: 8, 1000: 8} {
			places, got := longSearches(open), 0
			for places.Try(fmt.Sprint("user:", got), 1) != nil {
				got++
			}
			if got != want {
				t.Errorf("a pool of %d connections gives %d places, want %d", open, got, want)
			}
		}
	})
	t.Run("ST-SUP-RP11-LC32-T09 A row whose right ends while the list waits, or during a later page of its search, is not in the list", func(t *testing.T) {
		l := newLongLists(t, 4, 3)
		// items gives the rows of one list with no order of its own.
		items := func() (int, error) {
			return Run(context.Background(), l.rt, l.q, bound(t, "t1", "user:hal", "list-orders"), struct{}{}, func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (int, error) {
				r, err := Repo(h, l.orders)
				if err != nil {
					return 0, err
				}
				page, err := r.List(ctx, ListRequest{})
				return len(page.Items), err
			})
		}
		if n, err := items(); n != 1 || err != nil {
			t.Fatalf("the list gives %d rows and %v before the right ends, want 1", n, err)
		}
		firsts := make(chan struct{}, 1)
		first := func() { firsts <- struct{}{} }
		l.first.Store(&first)
		give := l.rt.searches.Try("user:hal", 1)
		type outcome struct {
			rows int
			err  error
		}
		done := make(chan outcome, 1)
		go func() { n, err := items(); done <- outcome{n, err} }()
		<-firsts
		await(t, "the list waits without a connection", func() bool { return l.e.db.Stats().InUse == 0 })
		l.removed.Store(true)
		give()
		if got := <-done; got.rows != 0 || got.err != nil {
			t.Errorf("a list that waited gives %d rows and %v after the right ended, want none", got.rows, got.err)
		}
		l.first.Store(nil)
		l.removed.Store(false)
		later := func(string) { l.removed.Store(true) }
		l.later.Store(&later)
		if n, err := items(); n != 0 || err != nil {
			t.Errorf("a list gives %d rows and %v after the right ended during its search, want none", n, err)
		}
	})
	t.Run("ST-SUP-RP11-LC32-T10 A list that is still there when its handle closes gets no new connection, so the place of the tenant comes back", func(t *testing.T) {
		// The state after a close that came between the two locks of alone: closed, and the call has only its read lock.
		c := &core{life: life{closed: true}, reconnect: func(context.Context) error {
			t.Error("the closed handle gets a new connection")
			return nil
		}}
		c.connection.give = func() { t.Error("the call ends the connection of the closed handle") }
		c.life.mu.RLock()
		if err := c.pause(context.Background(), func() error { t.Error("the call waits for a place"); return nil }); !errors.Is(err, ErrSearchBusy) {
			t.Errorf("the pause on a closed handle gives %v", err)
		}
		if c.life.mu.TryLock() {
			t.Fatal("the call lost its read lock")
		}
		c.life.leave()
		if !c.life.mu.TryLock() {
			t.Error("the call left a lock behind")
		}
	})
	t.Run("ST-SUP-RP11-LC32-T11 A short list waits for no long list of another person, and for none of its own person of another entity", func(t *testing.T) {
		l := newLongLists(t, 8, 1)
		// Long lists of other persons hold each shared place.
		for i := 0; l.rt.searches.Try(fmt.Sprint("user:p-", i), 1) != nil; i++ {
		}
		if give := l.rt.lists.Try("user:ann\x00another entity", 1); give == nil {
			t.Fatal("the place of a list is taken before the first list")
		}
		began := time.Now()
		if err := l.list(context.Background(), "user:ann"); err != nil || time.Since(began) > time.Second {
			t.Errorf("the short list gives %v after %v", err, time.Since(began))
		}
	})
	t.Run("ST-SUP-RP11-LC32-T12 Many lists of one person that start in one moment, also ones that are broken off, give the provider at most three first pages at a time", func(t *testing.T) {
		l := newLongLists(t, 8, 1)
		var running, most, all atomic.Int64
		first := func() {
			all.Add(1)
			now := running.Add(1)
			for seen := most.Load(); now > seen && !most.CompareAndSwap(seen, now); seen = most.Load() {
			}
			time.Sleep(5 * time.Millisecond)
			running.Add(-1)
		}
		l.first.Store(&first)
		var lists sync.WaitGroup
		for i := range 40 {
			lists.Go(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if i%2 == 1 {
					time.AfterFunc(10*time.Millisecond, cancel)
				}
				if err := l.list(ctx, "user:hal"); err != nil && ctx.Err() == nil {
					t.Error(err)
				}
			})
		}
		lists.Wait()
		if most.Load() != 3 || all.Load() < 20 {
			t.Errorf("%d first pages ran at one time and %d in all, want 3 at a time and each list that stayed", most.Load(), all.Load())
		}
	})
	t.Run("ST-SUP-RP11-LC32-T13 The wait for the place of the list and the one for a shared place end in time together, and give everything back", func(t *testing.T) {
		l := newLongLists(t, 8, 2)
		shared := l.rt.searches.Try("user:hal", 1)
		own := "user:hal\x00" + l.orders.e.spec.Name
		give := l.rt.lists.Try(own, listsAtOnce)
		began := time.Now()
		time.AfterFunc(2*time.Second, give)
		if err := l.list(context.Background(), "user:hal"); !errors.Is(err, ErrSearchBusy) || time.Since(began) > limit.MaxWait+time.Second {
			t.Errorf("a long list with no shared place gives %v after %v", err, time.Since(began))
		}
		shared()
		if l.rt.lists.Try(own, listsAtOnce) == nil || l.rt.searches.Try("user:hal", 1) == nil {
			t.Error("the list that got no shared place keeps a place")
		}
	})
	t.Run("ST-SUP-RP11-LC31-T04 A guest has one place for the lists of each tenant, the same one as for their lists as a member, also of an entity of large expected cardinality", func(t *testing.T) {
		l := newLongLists(t, 4, 3)
		l.orders = orderEntity(t, false)
		l.q = mustListQuery(t, "list-orders", l.orders, "view")
		var running, most atomic.Int64
		hold := func(string) {
			most.Store(max(most.Load(), running.Add(1)))
			time.Sleep(5 * time.Millisecond)
			running.Add(-1)
		}
		l.later.Store(&hold)
		small := orderEntity(t, true)
		var lists sync.WaitGroup
		for i := range 10 {
			subject, orders := "guest:hal", l.orders
			if i%2 == 1 {
				subject, orders = "user:hal", small
			}
			lists.Go(func() {
				q := mustListQuery(t, "list-orders", orders, "view")
				_, err := Run(context.Background(), l.rt, q, bound(t, "t1", subject, "list-orders"), struct{}{}, func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (int, error) {
					r, err := Repo(h, orders)
					if err != nil {
						return 0, err
					}
					page, err := r.List(ctx, ListRequest{})
					if err == nil && len(page.Items) != 1 {
						err = fmt.Errorf("the list gives %d orders", len(page.Items))
					}
					return 0, err
				})
				if err != nil {
					t.Errorf("a list of %s gives %v", subject, err)
				}
			})
		}
		lists.Wait()
		if most.Load() != 1 {
			t.Errorf("%d long searches of the person ran at one time, want 1", most.Load())
		}
	})
}
