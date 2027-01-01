package query

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// A resource search costs the provider much, and one person can start many at once, so the searches take places
// (ST-SUP-RP11-LC32). Each search takes one of the listsAtOnce places of its person for its entity: so the lists of one
// entity that one person runs at one time read a few at once, and never wait for another person. A long search, which is not at its end after
// its first page, also takes one of a few shared places before its second page. A person has at most one of these, and the
// persons get them in turn.

// maxLongSearches is the most long searches of a process at one time.
const maxLongSearches = 8

// ErrSearchBusy is the error of a list whose long search got no place within limit.MaxWait, because other long lists of
// its caller, or of the callers before it, still run. The caller gets 429 with the code ErrorCodeSearchBusy and
// Retry-After.
var ErrSearchBusy = errors.New("query: the long lists of the caller hold their place")

// ErrorCodeSearchBusy is the fixed code of the answer of ErrSearchBusy.
const ErrorCodeSearchBusy = "rate.search_limited"

// longSearches gives the places of the long searches of a process, whose store pool has open connections: a quarter of
// them, because a long search holds its connection, but at least 2 and at most maxLongSearches, which is also the number
// for a pool with no bound.
func longSearches(open int) *limit.Share {
	places := maxLongSearches
	if open > 0 {
		places = min(max(open/4, 2), places)
	}
	return limit.NewShare(places, 1)
}

// listsAtOnce is the most searches of one entity that one person runs at one time in a process. A program that lists with
// one account from many requests at once gets through about so many times the lists that one place lets through. With 4, a
// read of another person sometimes took more than half a second beside 5 persons with many rows.
const listsAtOnce = 3

// listPlaces gives each person listsAtOnce places for each entity, for the searches of a process.
func listPlaces() *limit.Share { return limit.NewShare(math.MaxInt32, listsAtOnce) }

// connection is the transaction of a query, with the place of its tenant that it needs.
type connection struct {
	tx   *sql.Tx
	give func()
}

// connect takes the place of the tenant t and begins the transaction of a query.
func (rt *Runtime) connect(ctx context.Context, t tenant.Tenant) (connection, error) {
	give := func() {}
	if rt.share != nil {
		// The place comes before the connection, so a busy tenant waits in a line of its own and not in the line of
		// the pool, where each other tenant waits too (ST-SUP-RP11-LC29).
		var err error
		if give, err = rt.share.Take(ctx, t.ID()); err != nil {
			return connection{}, err
		}
	}
	tx, err := tenant.Begin(ctx, rt.db, t, txOptions)
	if err != nil {
		give()
		return connection{}, err
	}
	// Each statement of the query ends within StatementTimeout, so a list with a filter that matches few rows of a
	// large table cannot hold the connection (ST-SUP-RP11-LC07, ST-SUP-RP11-LC20).
	if _, err := tx.ExecContext(ctx, statementTimeoutSQL); err != nil {
		_ = tx.Rollback()
		give()
		return connection{}, err
	}
	return connection{tx: tx, give: give}, nil
}

// end rolls the transaction back, when it is still open, and then gives the place of the tenant back.
func (c connection) end() {
	_ = c.tx.Rollback()
	c.give()
}

// searchTurn is what one search holds of the places: first one of its person for its entity, and then a shared one.
// Both waits together end within limit.MaxWait.
type searchTurn struct {
	core   *core
	entity *entity
	until  time.Time
	gives  []func()
}

// own takes a place of the person for the entity. A search that holds it delays only the same list of the same person.
func (s *searchTurn) own(ctx context.Context) error {
	return s.take(ctx, s.core.lists, s.person()+"\x00"+s.entity.spec.Name)
}

// shared takes one of the places of all persons.
func (s *searchTurn) shared(ctx context.Context) error {
	return s.take(ctx, s.core.searches, s.person())
}

// person is the key of the person of the search: a guest is the person of the account, whose places as a guest and as a
// member are the same.
func (s *searchTurn) person() string {
	subject := s.core.principal.Subject()
	if s.core.principal.IsGuest() {
		subject.Type = "user"
	}
	return subject.String()
}

// end gives back what the search holds.
func (s *searchTurn) end() {
	for _, give := range s.gives {
		give()
	}
}

// take takes a place of share for holder. A search that must wait holds no connection for that time (pause).
func (s *searchTurn) take(ctx context.Context, share *limit.Share, holder string) error {
	c := s.core
	if give := share.Try(holder, 1); give != nil {
		s.gives = append(s.gives, give)
		return nil
	}
	if s.until.IsZero() {
		s.until = time.Now().Add(limit.MaxWait)
	}
	err := c.pause(ctx, func() error {
		wait, cancel := context.WithDeadline(ctx, s.until)
		defer cancel()
		give, err := share.Take(wait, holder)
		if err == nil {
			s.gives = append(s.gives, give)
		} else if errors.Is(err, limit.ErrBusy) || errors.Is(err, context.DeadlineExceeded) {
			return ErrSearchBusy
		}
		return err
	})
	if errors.Is(err, ErrSearchBusy) && c.searchBusy != nil {
		c.searchBusy.Add(ctx, 1, metric.WithAttributes(attribute.String("entity", s.entity.spec.Name)))
	}
	return err
}

// pause runs wait while the query holds no connection of the pool and no place of its tenant: it ends the transaction,
// and begins another one after wait. That changes nothing that the fill may rely on, because the transaction is READ ONLY
// at READ COMMITTED (txOptions), so no two statements of it share a snapshot. While another call of the handle
// runs, which may read rows, it gives ErrSearchBusy and waits for nothing. When wait or the new transaction fails, the
// query gives no result: lost keeps the error, also when the fill does not return it.
func (c *core) pause(ctx context.Context, wait func() error) error {
	if !c.life.alone() {
		return ErrSearchBusy
	}
	defer c.life.shared()
	c.connection.end()
	err := wait()
	if err == nil {
		err = c.reconnect(ctx)
	}
	if err != nil {
		c.lost, c.life.closed = err, true
	}
	return err
}

// bindTo makes conn the connection of the handle.
func (c *core) bindTo(rt *Runtime, conn connection) error {
	c.connection = conn
	if rt.authz == nil {
		return nil
	}
	handle, err := rt.authz.Bind(conn.tx, c.tenant, c.principal, nil)
	if err != nil {
		return err
	}
	c.authz = handle
	return nil
}

// alone changes the read lock of a call into the write lock and tells whether it has it; shared changes it back. It does
// not wait, because a call that runs inside another one of the handle would wait for itself, and a closed handle is never
// alone. Without the write lock the call has its read lock again.
func (l *life) alone() bool {
	l.mu.RUnlock()
	if l.mu.TryLock() {
		if !l.closed {
			return true
		}
		// The fill returned between the two locks, while a goroutine of it still lists. Nobody would end a connection
		// that the handle gets now.
		l.mu.Unlock()
	}
	l.mu.RLock()
	return false
}

func (l *life) shared() {
	l.mu.Unlock()
	l.mu.RLock()
}
