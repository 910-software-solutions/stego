package lease

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn/cancel"
)

// Each running process of a release reports itself in the database, so that the contract step of a schema change
// can refuse while a release that still needs the old column runs (decision on finding F8 of the schema-change
// research, owner, 2026-11-13; ST-SUP-RP09-LC14). A release is the name of the last migration that its adapter
// registers: the migration names sort in the order of the schema history, so a release whose name sorts before the
// expand migration of a change does not know the change and reads its old column.

// ReleaseEvery is the time between two reports of one process, and ReleaseWindow how many of those times a report
// stays current: a process that stops without its last report stays active for at most ReleaseWindow times
// ReleaseEvery.
const (
	ReleaseEvery  = 10 * time.Second
	ReleaseWindow = 3
)

// releasesText is the text of Releases: the table of the reports, one row for each process, and its two functions.
// %[1]s is the runtime role, quoted.
const releasesText = `CREATE TABLE IF NOT EXISTS stego_schema.releases (
	holder text PRIMARY KEY,
	release text NOT NULL,
	version text NOT NULL,
	every_ms integer NOT NULL,
	seen_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS releases_seen_at ON stego_schema.releases (seen_at);
REVOKE ALL ON TABLE stego_schema.releases FROM PUBLIC;
CREATE OR REPLACE FUNCTION stego_schema.release_beat(text, text, text, integer)
 RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
 AS $stego_release$BEGIN
  IF $1 IS NULL OR $2 IS NULL OR $3 IS NULL OR $4 IS NULL OR $1 !~ '^[0-9a-f]{32}$' OR $2 !~ '^[0-9a-z_-]{1,200}$'
   OR $3 !~ '^[ -~]{0,64}$' OR $4 < 1000 OR $4 > 60000 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'stego release report: an argument is out of range';
  END IF;
  INSERT INTO stego_schema.releases AS r (holder, release, version, every_ms, seen_at)
   VALUES ($1, $2, $3, $4, pg_catalog.clock_timestamp())
   ON CONFLICT (holder) DO UPDATE SET release = EXCLUDED.release, version = EXCLUDED.version, every_ms = EXCLUDED.every_ms,
   seen_at = EXCLUDED.seen_at;
END$stego_release$;
CREATE OR REPLACE FUNCTION stego_schema.release_stop(text)
 RETURNS void LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
 AS $stego_release$DELETE FROM stego_schema.releases r WHERE r.holder = $1$stego_release$;
REVOKE ALL ON FUNCTION stego_schema.release_beat(text, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION stego_schema.release_stop(text) FROM PUBLIC;
GRANT USAGE ON SCHEMA stego_schema TO %[1]s;
GRANT EXECUTE ON FUNCTION stego_schema.release_beat(text, text, text, integer) TO %[1]s;
GRANT EXECUTE ON FUNCTION stego_schema.release_stop(text) TO %[1]s;
`

// releaseRole is the grammar of the runtime role that Releases grants EXECUTE to.
var releaseRole = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Releases gives the text that makes the table of the release reports, stego_schema.releases, with an index on its
// report time, and its two functions, as the owner role (ST-SUP-RP09-LC14): release_beat writes the report of one
// process, with the time of the database, and touches no row of another process, so a session that holds its own
// row cannot stop the reports of the others (security review of PR #316, M1); release_stop deletes the report of one
// process. Both are SECURITY DEFINER functions of the owner role with the search path pg_catalog, pg_temp and a lock
// timeout of 1 s, and the text grants EXECUTE
// on them to the runtime role alone, so the runtime role can report its own process and cannot read the table, set a
// time, or change the report of a process whose random holder it does not know. The migration of a step at expand
// with a sync trigger runs it, so a release before the step reports itself from the time that step ran. Each
// statement runs again with no error on a database that it made.
func Releases(runtimeRole string) (string, error) {
	if !releaseRole.MatchString(runtimeRole) {
		return "", fmt.Errorf("lease: the runtime role %q is not a lower-case SQL name of at most 63 characters", runtimeRole)
	}
	return fmt.Sprintf(releasesText, `"`+runtimeRole+`"`), nil
}

// ServingLabel gives the version label of the release report of a process that serves the features, such as activity:
// the label version, cut so that the whole fits a label, and then the features, so that a later migration job can tell
// that a process still serves one (Serving). With no feature it is version as it is. A release has the name of its
// last migration, and two releases of one schema have the same name, so the name does not tell it.
func ServingLabel(version string, features ...string) string {
	if len(features) == 0 {
		return version
	}
	tail := servingMark + strings.Join(features, ",")
	version = label(version)
	return version[:min(len(version), max(0, maxLabel-len(tail)))] + tail
}

// servingMark is what stands between the version and the features in a label of ServingLabel.
const servingMark = " serves:"

// Serving tells in tx, a transaction of the owner role, whether a process that serves the feature reports itself: a
// report of a label of ServingLabel that names it, within ReleaseWindow of its intervals. It is false on a database
// with no table of the reports, on which no process can report. The label comes from the process, so a label that
// names a feature that the process does not serve only makes the caller wait.
func Serving(ctx context.Context, tx *sql.Tx, feature string) (bool, error) {
	var table bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('stego_schema.releases') IS NOT NULL").Scan(&table); err != nil || !table {
		return false, err
	}
	var serving bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM stego_schema.releases r
 WHERE r.seen_at + r.every_ms * $2::pg_catalog.int4 * interval '1 millisecond' > pg_catalog.clock_timestamp()
 AND $1::pg_catalog.text = ANY (pg_catalog.string_to_array(pg_catalog.substring(r.version, '`+servingMark+`([a-z,]+)$'), ',')))`,
		feature, ReleaseWindow).Scan(&serving)
	return serving, err
}

// EnsureReleases makes in tx, a transaction of the owner role, the table of the release reports and its functions
// for the runtime role when the database lacks them, so that the processes of a release that serves a feature report
// themselves also when no schema step made them (Releases). It leaves functions that are there as they are: an open
// seal change has its own release_stop.
func EnsureReleases(ctx context.Context, tx *sql.Tx, runtimeRole string) error {
	text, err := Releases(runtimeRole)
	if err != nil {
		return err
	}
	var made bool
	if err := tx.QueryRowContext(ctx, beatMade).Scan(&made); err != nil || made {
		return err
	}
	_, err = tx.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS stego_schema;\n"+text)
	return err
}

// releaseName is the grammar of a release: the name of a migration of the ledger.
var releaseName = regexp.MustCompile(`^[0-9a-z_-]{1,200}$`)

// CleanReleases deletes in tx, a transaction of the owner role, the reports older than one day, which processes that
// ended with no Stop left, and passes over each such row that another session holds, so it waits for no row lock of
// the runtime role; on a database with no table of the reports it does nothing. It keeps each report of a release
// that sorts before the expand migration of an open seal change (ST-SUP-RP09-LC15). The migration job runs it on each run
// (ST-SUP-RP09-LC14; security review of PR #316, M1).
func CleanReleases(ctx context.Context, tx *sql.Tx) error {
	var table bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('stego_schema.releases') IS NOT NULL").Scan(&table); err != nil || !table {
		return err
	}
	// A report of a release before the expand migration of an open seal change stays, so the contract of the seal
	// still sees that such a release ran after its pass started (ST-SUP-RP09-LC15).
	var seals bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('stego_schema.seals') IS NOT NULL").Scan(&seals); err != nil {
		return err
	}
	keep := ""
	if seals {
		keep = ` AND NOT EXISTS (SELECT 1 FROM stego_schema.seals s WHERE o.release COLLATE "C" < s.expand COLLATE "C")`
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM stego_schema.releases r WHERE r.holder IN (SELECT o.holder FROM stego_schema.releases o
 WHERE o.seen_at < pg_catalog.clock_timestamp() - interval '1 day'`+keep+` FOR UPDATE SKIP LOCKED)`)
	return err
}

// Beat reports one process of a release in the database until Stop.
type Beat struct {
	db                       *sql.DB
	holder, release, version string
	every                    time.Duration
	stop                     chan struct{}
	done                     chan struct{}
	once                     sync.Once
	failing                  bool
	// made is true once the catalog of the database has shown the function release_beat: until then each report
	// first reads the catalog, and calls the function only when it is there, so a database where no step has made
	// it logs no error in PostgreSQL (walkthrough 3, item 5).
	made bool
	// call is the last call of the reports on the database, or nil: a report or the Stop starts no call while it has
	// not returned, so the reports hold at most one connection of the pool (the ERP outage of 2026-12-04, a stalled
	// report took a new connection at each interval until the role had none left).
	call *beatCall
}

// beatCall is one call of the reports on one connection of the pool: done closes when the connection is back in the
// pool, after the database answered; limit closes when the call passed its time limit, and from then the call asks
// the server to cancel its statement, again each interval, until the server answers.
type beatCall struct {
	done, limit chan struct{}
	made        bool
	err         error
}

// errInFlight is the error of a report or a Stop while the last call of the reports has not returned.
var errInFlight = errors.New("lease: the last call of the release reports has not returned")

// errCallLimit is the error of a call that passed its time limit; the call goes on until the server answers.
var errCallLimit error = callLimit{}

// callLimit is the type of errCallLimit. A database that answers too late can answer in time later, so a start that
// meets it waits and tries again (Transient).
type callLimit struct{}

func (callLimit) Error() string {
	return "lease: the call of the release reports passed its time limit"
}
func (callLimit) Transient() bool    { return true }
func (callLimit) CauseClass() string { return "timeout" }

// beatMade reads the catalog for the two functions of the release reports by their exact signatures, so an overload
// of either name neither stops nor starts the reports (security review of PR #354, L1). It reads pg_proc and
// pg_namespace, which every role may read, so it needs no grant and no schema, and it names each operator in
// pg_catalog (I3). The argument types are text (oid 25) and integer (oid 23).
const beatMade = `SELECT pg_catalog.count(DISTINCT p.proname) OPERATOR(pg_catalog.=) 2
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) p.pronamespace
 WHERE n.nspname OPERATOR(pg_catalog.=) 'stego_schema' AND (
  (p.proname OPERATOR(pg_catalog.=) 'release_beat' AND p.proargtypes::pg_catalog.text OPERATOR(pg_catalog.=) '25 25 25 23')
  OR (p.proname OPERATOR(pg_catalog.=) 'release_stop' AND p.proargtypes::pg_catalog.text OPERATOR(pg_catalog.=) '25'))`

// ready reports on conn whether the functions of the reports are there. It reads the catalog only until it has seen
// them once (made), because no step removes them.
func ready(ctx context.Context, conn *sql.Conn, made bool) (bool, error) {
	if made {
		return true, nil
	}
	err := conn.QueryRowContext(ctx, beatMade).Scan(&made)
	return made, err
}

// StartBeat reports the process as the release release, with the label version (STEGO_SERVICE_VERSION), on db, the
// pool of the runtime role: once before it returns and then every ReleaseEvery (ST-SUP-RP09-LC14). The holder is 16
// random bytes, so no other process can stop the report. A report that fails, such as on a database where no step
// has made the table yet, is logged once with no error text of the database and tried again at the next time; a later
// report never stops the process, and the first one does when the catalog shows the function and its call fails, so
// the process restarts and serves no write unreported (security re-review of PR #443, N2). On a database where no step has made the function the report reads only the catalog, so
// PostgreSQL logs no error, and logs at the debug level only; once the catalog shows the function, it calls it. The label keeps its printable ASCII characters, at most 64.
// Each call of the reports runs on one connection of the pool and is never left while the server has not answered:
// at its time limit of one interval the call asks the server to cancel its statement, again each interval, and keeps
// its connection until the server answers; a report that is due while the last call has not returned starts no call
// and counts as failed. So the reports hold at most one connection of the pool, also while the database stalls
// (ST-SUP-RP09-LC14, the ERP outage of 2026-12-04).
func StartBeat(ctx context.Context, db *sql.DB, release, version string) (*Beat, error) {
	return startBeat(ctx, db, release, version, ReleaseEvery)
}

func startBeat(ctx context.Context, db *sql.DB, release, version string, every time.Duration) (*Beat, error) {
	if db == nil || !releaseName.MatchString(release) {
		return nil, fmt.Errorf("lease: a release report needs the pool and a release that is a migration name, not %q", release)
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	b := &Beat{db: db, holder: hex.EncodeToString(raw), release: release, version: label(version), every: every,
		stop: make(chan struct{}), done: make(chan struct{})}
	// A first report that fails while the function is there stops the start, so the process restarts and never
	// serves a write unreported while a seal is open (security re-review of PR #443, N2).
	if err := b.beat(ctx); err != nil {
		return nil, fmt.Errorf("lease: the first release report of %s failed: %w", release, err)
	}
	go b.run()
	return b, nil
}

// maxLabel is the most characters of a version label.
const maxLabel = 64

// label keeps the printable ASCII characters of the version, at most maxLabel.
func label(version string) string {
	var b strings.Builder
	for _, r := range version {
		if r >= ' ' && r <= '~' && b.Len() < maxLabel {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// returned tells whether the last call of the reports has returned, or there was none.
func (b *Beat) returned() bool {
	if b.call == nil {
		return true
	}
	select {
	case <-b.call.done:
		return true
	default:
		return false
	}
}

// releaseCancels is how many intervals after its limit a call that the server has not answered sends cancel
// requests before it closes its socket: ReleaseWindow less one, so the reports stall at most one window on a
// connection that is dead, as a half-open one after a failover, and leave at most one backend behind each
// ReleaseWindow intervals while the database stalls (security review sec-108, M1).
const releaseCancels = ReleaseWindow - 1

// do runs run as one call of the reports, on one connection of the pool, and waits for it at most limit. The call
// gets the catalog state made and gives it back. At the limit do returns errCallLimit, and the call asks the server
// to cancel its statement, again each interval, and keeps the connection until the server answers, so no backend of
// the call is left behind a closed connection; when the server has not answered releaseCancels intervals after the
// limit, the call closes its socket, or stops its wait for a connection, and ends. While the last call has not
// returned, do starts no call and gives errInFlight. The caller is the one goroutine of the reports at a time: the
// start, then run, then Stop.
func (b *Beat) do(parent context.Context, limit time.Duration, run func(ctx context.Context, conn *sql.Conn, made bool) (bool, error)) (bool, error) {
	if !b.returned() {
		return b.made, errInFlight
	}
	c := &beatCall{done: make(chan struct{}), limit: make(chan struct{})}
	b.call = c
	go b.calling(context.WithoutCancel(parent), c, b.made, run)
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-c.done:
		return c.made, c.err
	case <-timer.C:
		close(c.limit)
		return b.made, errCallLimit
	}
}

// callSession is the session of a call as its watch (watchCall) sees it: the cancel request and the close of its
// socket once the call has its connection, and whether the watch gave the call up.
type callSession struct {
	mu          sync.Mutex
	cancel      func(ctx context.Context) error
	closeSocket func() error
	abandoned   bool
}

// set gives the session its connection's functions, and false when the watch gave the call up already.
func (s *callSession) set(cancel func(ctx context.Context) error, closeSocket func() error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel, s.closeSocket = cancel, closeSocket
	return !s.abandoned
}

// calling is the goroutine of the call c: it takes one connection of the pool and runs run, with a context that ends
// only when the call is given up, and gives the connection back when the server answered. Its watch (watchCall) sends
// the cancel requests after the limit and gives the call up after releaseCancels more intervals. The goroutine waits
// for the watch before it gives the connection back, and the pool closes the connection of a call that passed its
// limit, so no cancel request of the call reaches a later statement on that backend (security review sec-108, L1).
func (b *Beat) calling(ctx context.Context, c *beatCall, made bool, run func(ctx context.Context, conn *sql.Conn, made bool) (bool, error)) {
	defer close(c.done)
	c.made = made
	// The wait for a connection ends only when the call is given up: the pool checks an idle connection with a ping
	// before it gives it, and a ping left at a limit closes that connection and leaves its backend behind, as a call
	// would.
	take, giveUp := context.WithCancel(ctx)
	defer giveUp()
	session := &callSession{}
	returned, watched := make(chan struct{}), make(chan bool, 1)
	go func() { watched <- b.watchCall(c, session, returned, giveUp) }()
	conn, err := b.db.Conn(take)
	if err != nil {
		close(returned)
		<-watched
		c.err = err
		return
	}
	defer conn.Close()
	if !session.set(cancel.Canceler(conn)) {
		close(returned)
		<-watched
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		c.err = errCallLimit
		return
	}
	c.made, c.err = run(ctx, conn, made)
	close(returned)
	sent := <-watched
	select {
	case <-c.limit:
		sent = true
	default:
	}
	if sent {
		// A cancel request of this call can still reach its backend and would cancel a later statement there: the
		// pool closes the connection, whose backend has answered and so ends.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

// watchCall watches the call c until it returned: once the call passed its limit it sends the server a cancel
// request through the session, again each interval; when the server has not answered releaseCancels intervals after
// the limit, it stops the wait for a connection (giveUp) and closes the socket of the session, which ends the call
// with an error. It reports whether it sent a cancel request or closed the socket. A cancel request opens no session,
// so it counts against no connection limit; one that arrives between two statements of the call cancels nothing, and
// the next one cancels the later statement.
func (b *Beat) watchCall(c *beatCall, session *callSession, returned <-chan struct{}, giveUp context.CancelFunc) bool {
	select {
	case <-returned:
		return false
	case <-c.limit:
	}
	sent := false
	ticker := time.NewTicker(b.every)
	defer ticker.Stop()
	for n := 0; ; n++ {
		if n >= releaseCancels {
			session.mu.Lock()
			session.abandoned = true
			closeSocket := session.closeSocket
			session.mu.Unlock()
			giveUp()
			if closeSocket != nil {
				_ = closeSocket()
			}
			return true
		}
		session.mu.Lock()
		cancel := session.cancel
		session.mu.Unlock()
		if cancel != nil {
			ctx, done := context.WithTimeout(context.Background(), b.every)
			_ = cancel(ctx)
			done()
			sent = true
		}
		select {
		case <-returned:
			return sent
		case <-ticker.C:
		}
	}
}

// beat writes one report under a time limit of one interval. It gives the error of a report that failed while the
// catalog shows the function, and nil when no step has made the function yet.
func (b *Beat) beat(parent context.Context) error {
	made, err := b.do(parent, b.every, func(ctx context.Context, conn *sql.Conn, made bool) (bool, error) {
		made, err := ready(ctx, conn, made)
		if err != nil || !made {
			return made, err
		}
		_, err = conn.ExecContext(ctx, "SELECT stego_schema.release_beat($1, $2, $3, $4)", b.holder, b.release, b.version, int(b.every/time.Millisecond))
		return made, err
	})
	b.made = made
	if err == nil && !made {
		// No step has made the function yet: the database has had no rename at expand, and no contract step reads
		// the reports. The report is a quiet no-op until a step makes it.
		slog.Debug("lease: the release report has no function yet", otel.SlogEventKey, "lease.release_report.pending", "release", b.release)
		return nil
	}
	var state interface{ SQLState() string }
	switch {
	case err != nil && errors.As(err, &state) && (state.SQLState() == "42883" || state.SQLState() == "3F000"):
		// No step has made the function yet: the database has had no rename at expand, and no contract step reads
		// the reports.
		slog.Debug("lease: the release report has no function yet", otel.SlogEventKey, "lease.release_report.pending", "release", b.release)
	case err != nil && !b.failing:
		b.failing = true
		slog.Warn("lease: the release report failed; it is tried again", otel.SlogEventKey, "lease.release_report.failed", "release", b.release)
	case err == nil && b.failing:
		b.failing = false
		slog.Info("lease: the release report works again", otel.SlogEventKey, "lease.release_report.recovered", "release", b.release)
	}
	if err != nil && made {
		return err
	}
	return nil
}

func (b *Beat) run() {
	defer close(b.done)
	ticker := time.NewTicker(b.every)
	defer ticker.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-ticker.C:
			b.beat(context.Background())
		}
	}
}

// Holder gives the random holder of the report.
func (b *Beat) Holder() string { return b.holder }

// Stop ends the reports and deletes the report of the process, so that a contract step need not wait for the
// report to age. It runs once; a second call does nothing. It waits at most one interval for the last call of the
// reports to return, and then deletes the report under the same rules as a report, so it too holds at most one
// connection; when that call has not returned, it deletes nothing and gives an error, and the report ages.
func (b *Beat) Stop(ctx context.Context) error {
	var err error
	b.once.Do(func() {
		close(b.stop)
		<-b.done
		limit := time.NewTimer(b.every)
		defer limit.Stop()
		if b.call != nil {
			select {
			case <-b.call.done:
			case <-limit.C:
				err = errors.New("lease: the delete of the release report failed")
				return
			}
		}
		made, stopErr := b.do(ctx, b.every, func(ctx context.Context, conn *sql.Conn, made bool) (bool, error) {
			made, err := ready(ctx, conn, made)
			if err != nil || !made {
				// With no function there is no report to delete.
				return made, err
			}
			_, err = conn.ExecContext(ctx, "SELECT stego_schema.release_stop($1)", b.holder)
			return made, err
		})
		b.made = made
		if stopErr != nil {
			err = errors.New("lease: the delete of the release report failed")
		}
	})
	return err
}
