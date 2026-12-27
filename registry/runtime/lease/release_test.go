package lease

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

// releaseRow is the report of one holder.
type releaseRow struct {
	release, version string
	every            int
	seen             time.Time
}

func readRelease(t *testing.T, d *database, holder string) (releaseRow, bool) {
	t.Helper()
	var r releaseRow
	err := d.other.QueryRowContext(context.Background(), "SELECT release, version, every_ms, seen_at FROM stego_schema.releases WHERE holder = $1", holder).Scan(&r.release, &r.version, &r.every, &r.seen)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return r, true
}

// sqlState gives the SQLSTATE of err, or empty.
func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func TestReleaseReports(t *testing.T) {
	t.Run("ST-SUP-RP09-LC14-T01 A process reports its release until Stop, and the runtime role can only report and stop its own process", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_release_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-release'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		if _, err := Releases("Bad-Role"); err == nil {
			t.Error("Releases accepts a role that is not a lower-case SQL name")
		}
		text, err := Releases(role)
		if err != nil {
			t.Fatal(err)
		}
		// The text runs again with no error on a database that it made.
		for range 2 {
			d.exec(t, text)
		}
		config, err := pgx.ParseConfig(d.dsn)
		if err != nil {
			t.Fatal(err)
		}
		config.User, config.Password = role, "lease-release"
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		// A report older than one day stays at a report of another process, and goes at the cleanup of the owner.
		d.exec(t, "INSERT INTO stego_schema.releases VALUES ('old', 'step_0001_x_expand', 'v0', 10000, now() - interval '25 hours')")
		beat, err := startBeat(ctx, pool, "step_0002_x_expand", "v2\x01é", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		first, ok := readRelease(t, d, beat.Holder())
		if !ok || first.release != "step_0002_x_expand" || first.version != "v2" || first.every != 1000 {
			t.Fatalf("after the start the report is %+v (there %v), want the release, the label v2 and 1000 ms", first, ok)
		}
		if _, old := readRelease(t, d, "old"); !old {
			t.Error("a report of another process deleted the report older than one day")
		}
		clean(t, d)
		if _, old := readRelease(t, d, "old"); old {
			t.Error("the report older than one day is still there after the cleanup")
		}
		if _, ok := readRelease(t, d, beat.Holder()); !ok {
			t.Error("the cleanup deleted a current report")
		}
		if len(beat.Holder()) != 32 {
			t.Errorf("the holder %q is not 16 random bytes in hexadecimal", beat.Holder())
		}
		time.Sleep(2500 * time.Millisecond)
		if again, _ := readRelease(t, d, beat.Holder()); !again.seen.After(first.seen) {
			t.Errorf("the report did not come again: first %v, then %v", first.seen, again.seen)
		}
		// The runtime role can neither read nor change the table, nor report out of range.
		for _, statement := range []string{"SELECT count(*) FROM stego_schema.releases",
			"UPDATE stego_schema.releases SET seen_at = now()", "DELETE FROM stego_schema.releases"} {
			if _, err := pool.ExecContext(ctx, statement); sqlState(err) != "42501" {
				t.Errorf("the runtime role runs %q with %v, want 42501", statement, err)
			}
		}
		for _, args := range [][]any{{"not-hex", "step_0002_x_expand", "v2", 1000}, {strings.Repeat("d", 32), "Step", "v2", 1000},
			{strings.Repeat("d", 32), "step_0002_x_expand", strings.Repeat("v", 65), 1000}, {strings.Repeat("d", 32), "step_0002_x_expand", "v2", 999},
			{strings.Repeat("d", 32), "step_0002_x_expand", "v2", 60001}, {strings.Repeat("d", 32), nil, "v2", 1000}} {
			if _, err := pool.ExecContext(ctx, "SELECT stego_schema.release_beat($1, $2, $3, $4)", args...); sqlState(err) != "22023" {
				t.Errorf("the report %v gives %v, want 22023", args, err)
			}
		}
		// A stop of another holder changes nothing; Stop deletes the process's own report, once.
		if _, err := pool.ExecContext(ctx, "SELECT stego_schema.release_stop($1)", strings.Repeat("e", 32)); err != nil {
			t.Fatal(err)
		}
		if _, ok := readRelease(t, d, beat.Holder()); !ok {
			t.Fatal("the stop of another holder deleted the report")
		}
		if err := beat.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok := readRelease(t, d, beat.Holder()); ok {
			t.Error("the report is there after Stop")
		}
		if err := beat.Stop(ctx); err != nil {
			t.Errorf("a second Stop: %v", err)
		}
		time.Sleep(1500 * time.Millisecond)
		if _, ok := readRelease(t, d, beat.Holder()); ok {
			t.Error("a report came after Stop")
		}
		// On a database where no step made the function, the start does not fail.
		bare := stdlib.OpenDB(*mustConfig(t, pgtest.Database(t, "lease_bare")))
		t.Cleanup(func() { _ = bare.Close() })
		other, err := startBeat(ctx, bare, "001_initial", "v1", time.Second)
		if err != nil {
			t.Fatalf("the start on a database with no report function: %v", err)
		}
		_ = other.Stop(ctx)
		if _, err := StartBeat(ctx, pool, "Not A Migration", "v1"); err == nil {
			t.Error("StartBeat accepts a release that is not a migration name")
		}
	})
}

// clean runs CleanReleases in a transaction of the owner role, as the migration job does, within 2 s.
func clean(t *testing.T, d *database) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx, err := d.other.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = '1s'"); err != nil {
		t.Fatal(err)
	}
	if err := CleanReleases(ctx, tx); err != nil {
		t.Fatalf("the cleanup of the reports: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseHeldRow(t *testing.T) {
	t.Run("ST-SUP-RP09-LC14-T02 A session that holds its own report does not stop the report of another process, and the cleanup passes over it", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_release_held"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-release'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		text, err := Releases(role)
		if err != nil {
			t.Fatal(err)
		}
		d.exec(t, text)
		// Before any table, the cleanup does nothing and does not fail.
		bare := stdlib.OpenDB(*mustConfig(t, pgtest.Database(t, "lease_clean_bare")))
		t.Cleanup(func() { _ = bare.Close() })
		bareTx, err := bare.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := CleanReleases(ctx, bareTx); err != nil {
			t.Errorf("the cleanup on a database with no table of the reports: %v", err)
		}
		_ = bareTx.Rollback()
		config := mustConfig(t, d.dsn)
		config.User, config.Password = role, "lease-release"
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		// The runtime role reports a row of its own that is almost one day old, and holds it in an open transaction
		// until its committed version is older than one day; another old row is not held.
		held, v1 := strings.Repeat("f", 32), strings.Repeat("9", 32)
		if _, err := pool.ExecContext(ctx, "SELECT stego_schema.release_beat($1, 'step_9999_zz', 'x', 10000)", held); err != nil {
			t.Fatal(err)
		}
		d.exec(t, "UPDATE stego_schema.releases SET seen_at = clock_timestamp() - interval '1 day' + interval '2 seconds' WHERE holder = $1", held)
		d.exec(t, "INSERT INTO stego_schema.releases VALUES ('stale', 'step_0001_x_expand', 'v0', 10000, now() - interval '25 hours')")
		if _, err := pool.ExecContext(ctx, "SELECT stego_schema.release_beat($1, 'step_0001_x_expand', 'v1', 1000)", v1); err != nil {
			t.Fatal(err)
		}
		hold, err := pool.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Rollback()
		if _, err := hold.ExecContext(ctx, "SELECT stego_schema.release_beat($1, 'step_9999_zz', 'x', 10000)", held); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		// Each report of the other process, under a time limit of one of its intervals, succeeds.
		for i := range 5 {
			beatCtx, cancel := context.WithTimeout(ctx, time.Second)
			_, err := pool.ExecContext(beatCtx, "SELECT stego_schema.release_beat($1, 'step_0001_x_expand', 'v1', 1000)", v1)
			cancel()
			if err != nil {
				t.Errorf("report %d of another process while a session holds its own row: %v", i+1, err)
			}
		}
		if r, ok := readRelease(t, d, v1); !ok || time.Since(r.seen) > 2*time.Second {
			t.Errorf("the report of the other process is %+v (there %v), want a current one", r, ok)
		}
		// The cleanup of the owner passes over the held row with no wait and deletes the other old row.
		clean(t, d)
		if _, ok := readRelease(t, d, "stale"); ok {
			t.Error("the cleanup left the old row that no session holds")
		}
		if _, ok := readRelease(t, d, held); !ok {
			t.Error("the cleanup deleted the held row")
		}
		_ = hold.Rollback()
		clean(t, d)
		if _, ok := readRelease(t, d, held); ok {
			t.Error("the cleanup left the old row after its session ended")
		}
		// Both functions have a lock timeout of 1 s, and the table an index on the report time.
		var timeouts, indexed int
		if err := d.other.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.pronamespace = 'stego_schema'::regnamespace
 AND p.proname IN ('release_beat', 'release_stop') AND 'lock_timeout=1s' = ANY (p.proconfig)`).Scan(&timeouts); err != nil {
			t.Fatal(err)
		}
		if err := d.other.QueryRowContext(ctx, `SELECT count(*) FROM pg_catalog.pg_indexes WHERE schemaname = 'stego_schema' AND tablename = 'releases'
 AND indexdef LIKE '%(seen_at)'`).Scan(&indexed); err != nil {
			t.Fatal(err)
		}
		if timeouts != 2 || indexed != 1 {
			t.Errorf("%d report functions have the lock timeout of 1 s and %d indexes are on seen_at; want 2 and 1", timeouts, indexed)
		}
	})
}

func mustConfig(t *testing.T, dsn string) *pgx.ConnConfig {
	t.Helper()
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// failedStatements records each statement of a pool and each one that ended with an error.
type failedStatements struct {
	mu           sync.Mutex
	sent, faults []string
}

func (f *failedStatements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, data.SQL)
	return context.WithValue(ctx, failedKey{}, data.SQL)
}

func (f *failedStatements) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	text, _ := ctx.Value(failedKey{}).(string)
	f.faults = append(f.faults, text)
}

func (f *failedStatements) read() (sent, faults []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...), append([]string(nil), f.faults...)
}

type failedKey struct{}

func TestReleaseQuiet(t *testing.T) {
	t.Run("ST-SUP-RP09-LC14-T03 Before a step makes the functions of the reports, the report and Stop send no statement that fails, and the first report after the step calls release_beat", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_quiet_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-quiet'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		config := mustConfig(t, d.dsn)
		config.User, config.Password = role, "lease-quiet"
		trace := &failedStatements{}
		config.Tracer = trace
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		// The interval is the longest that release_beat takes, so the ticker does not run in the test: each report
		// below is one call of beat.
		beat, err := startBeat(ctx, pool, "step_0001_x_expand", "v1", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			beat.beat(ctx)
		}
		// A process that stops before any step made the functions deletes nothing and sends no statement that fails.
		early, err := startBeat(ctx, pool, "step_0001_x_expand", "v1", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := early.Stop(ctx); err != nil {
			t.Fatalf("Stop before the step: %v", err)
		}
		sent, faults := trace.read()
		if len(faults) != 0 {
			t.Fatalf("before the step the reports sent statements that failed: %q", faults)
		}
		for _, statement := range sent {
			if strings.Contains(statement, "release_beat(") || strings.Contains(statement, "release_stop(") {
				t.Fatalf("before the step a report called a function of the reports: %q", statement)
			}
		}
		if len(sent) != 6 {
			t.Errorf("five reports and one Stop sent %d statements, want one catalog read each", len(sent))
		}
		// The step makes the functions; the next report calls release_beat and writes the report.
		text, err := Releases(role)
		if err != nil {
			t.Fatal(err)
		}
		// An overload of release_beat alone does not make the reports start: only the exact signatures count.
		d.exec(t, "CREATE SCHEMA IF NOT EXISTS stego_schema")
		d.exec(t, "GRANT USAGE ON SCHEMA stego_schema TO "+role)
		d.exec(t, "CREATE FUNCTION stego_schema.release_beat(text) RETURNS void LANGUAGE sql AS 'SELECT NULL'")
		d.exec(t, "CREATE FUNCTION stego_schema.release_stop(integer) RETURNS void LANGUAGE sql AS 'SELECT NULL'")
		d.exec(t, "CREATE FUNCTION stego_schema.release_stop(text, text) RETURNS void LANGUAGE sql AS 'SELECT NULL'")
		beat.beat(ctx)
		if sent, faults := trace.read(); len(faults) != 0 || len(sent) != 7 {
			t.Fatalf("with the overloads only, the report sent %d statements and %q failed, want one catalog read and none failed", len(sent), faults)
		}
		// The text makes the exact signatures; with the overloads still there, the next report calls release_beat.
		d.exec(t, text)
		beat.beat(ctx)
		if _, ok := readRelease(t, d, beat.Holder()); !ok {
			t.Fatal("the first report after the step wrote no report")
		}
		if err := beat.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok := readRelease(t, d, beat.Holder()); ok {
			t.Error("the report is there after Stop")
		}
		if _, faults := trace.read(); len(faults) != 0 {
			t.Fatalf("the reports sent statements that failed: %q", faults)
		}
	})
}

func TestReleaseFirstBeat(t *testing.T) {
	t.Run("ST-SUP-RP09-LC14-T04 A first report that fails while the function is there stops the start", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_first_beat_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-first'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		config, err := pgx.ParseConfig(d.dsn)
		if err != nil {
			t.Fatal(err)
		}
		config.User, config.Password = role, "lease-first"
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		// No step has made the function: the start goes on, and the report is a quiet no-op.
		beat, err := startBeat(ctx, pool, "100_tenancy_row_security", "v1", time.Second)
		if err != nil {
			t.Fatalf("a start with no report function gives %v", err)
		}
		beat.Stop(ctx)
		text, err := Releases(role)
		if err != nil {
			t.Fatal(err)
		}
		d.exec(t, text)
		// The function is there and its call fails: the start fails, so the process restarts.
		d.exec(t, "REVOKE EXECUTE ON FUNCTION stego_schema.release_beat(text, text, text, integer) FROM "+role)
		if beat, err := startBeat(ctx, pool, "100_tenancy_row_security", "v1", time.Second); err == nil {
			beat.Stop(ctx)
			t.Fatal("a start whose first report fails gives no error")
		}
		d.exec(t, "GRANT EXECUTE ON FUNCTION stego_schema.release_beat(text, text, text, integer) TO "+role)
		beat, err = startBeat(ctx, pool, "100_tenancy_row_security", "v1", time.Second)
		if err != nil {
			t.Fatalf("a start whose first report works gives %v", err)
		}
		beat.Stop(ctx)
	})
}

// stallProxy forwards the TCP connections of a pool to PostgreSQL. While it stalls it forwards no byte in either
// direction and holds each new connection, as a database that does not answer and acts on no cancel request (the
// ERP outage of 2026-12-04: the cancels of the abandoned calls were acted on only when the stall ended). It counts
// the sessions that connect, each connection whose first message is not a CancelRequest, and the cancel requests.
type stallProxy struct {
	addr, target string
	mu           sync.Mutex
	resume       chan struct{}
	sessions     int
	cancels      int
}

func newStallProxy(t *testing.T, target string) *stallProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{addr: ln.Addr().String(), target: target}
	var open sync.WaitGroup
	conns := make(chan net.Conn, 256)
	t.Cleanup(func() {
		p.unstall()
		_ = ln.Close()
		close(conns)
		for c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				defer open.Done()
				p.serve(c, conns)
			}()
		}
	}()
	return p
}

// gate waits while the proxy stalls.
func (p *stallProxy) gate() {
	p.mu.Lock()
	resume := p.resume
	p.mu.Unlock()
	if resume != nil {
		<-resume
	}
}

func (p *stallProxy) stall() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.resume == nil {
		p.resume = make(chan struct{})
	}
}

func (p *stallProxy) unstall() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.resume != nil {
		close(p.resume)
		p.resume = nil
	}
}

func (p *stallProxy) counts() (sessions, cancels int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions, p.cancels
}

func (p *stallProxy) serve(c net.Conn, conns chan<- net.Conn) {
	defer func() { recover() }() // a send on conns after the cleanup closed it
	conns <- c
	head := make([]byte, 8)
	if _, err := io.ReadFull(c, head); err != nil {
		_ = c.Close()
		return
	}
	p.mu.Lock()
	if binary.BigEndian.Uint32(head[4:]) == 80877102 {
		p.cancels++
	} else {
		p.sessions++
	}
	p.mu.Unlock()
	p.gate()
	up, err := net.Dial("tcp", p.target)
	if err != nil {
		_ = c.Close()
		return
	}
	conns <- up
	if _, err := up.Write(head); err != nil {
		_ = c.Close()
		_ = up.Close()
		return
	}
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				p.gate()
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}
	go pipe(up, c)
	pipe(c, up)
}

func TestReleaseStall(t *testing.T) {
	t.Run("ST-SUP-RP09-LC14-T05 A report that the database does not answer holds one connection at a time, and the reports go on after the stall", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_stall_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-stall'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		text, err := Releases(role)
		if err != nil {
			t.Fatal(err)
		}
		d.exec(t, text)
		config := mustConfig(t, d.dsn)
		proxy := newStallProxy(t, net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))))
		host, port, _ := net.SplitHostPort(proxy.addr)
		portNumber, _ := strconv.Atoi(port)
		config.Host, config.Port, config.Fallbacks = host, uint16(portNumber), nil
		config.User, config.Password = role, "lease-stall"
		reports := new(recorder)
		config.Tracer = reports
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		beat, err := startBeat(ctx, pool, "step_0002_x_expand", "v2", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = beat.Stop(ctx) })
		time.Sleep(1500 * time.Millisecond)
		backends := func() []int64 {
			t.Helper()
			var pids []int64
			rows, err := d.other.QueryContext(ctx, "SELECT pid FROM pg_catalog.pg_stat_activity WHERE usename = $1", role)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var pid int64
				if err := rows.Scan(&pid); err != nil {
					t.Fatal(err)
				}
				pids = append(pids, pid)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			return pids
		}
		stalled := backends()
		if len(stalled) != 1 {
			t.Fatalf("before the long stall the role has the backends %v, want one", stalled)
		}
		before, _ := proxy.counts()
		// The database stalls for 4.5 intervals: each report that is due finds the last call in flight.
		proxy.stall()
		time.Sleep(4500 * time.Millisecond)
		during, _ := proxy.counts()
		// Record each new statement before the proxy releases the bytes
		// of the call in flight. It can finish on its old backend while
		// PostgreSQL processes the close of that connection.
		reports.reset()
		proxy.unstall()
		resumed := time.Now()
		// The call in flight keeps its one connection for its limit and releaseCancels intervals more, 3 intervals,
		// then closes its socket; the next call opens one connection.
		if opened := during - before; opened > 1 {
			t.Errorf("while the database stalled for 4.5 intervals the reports opened %d connections, want at most one: the call in flight keeps its connection for 3 intervals", opened)
		}
		// Require a new report on a new backend and the end of the old
		// session within the original four intervals. A row in releases
		// alone can be the delayed report of the call that timed out.
		// Fail on any new statement on that connection, even if it closes
		// before the next read of pg_stat_activity.
		deadline := resumed.Add(4 * time.Second)
		for {
			r, ok := readRelease(t, d, beat.Holder())
			active := backends()
			fresh := false
			for _, stmt := range reports.all() {
				pid := int64(stmt.conn.PgConn().PID())
				if pid == stalled[0] {
					t.Fatalf("the reports used backend %d again after its call passed the limit", pid)
				}
				if strings.Contains(stmt.sql, "stego_schema.release_beat(") {
					fresh = true
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("no recovery within 4 s of the long stall: last report %+v (there %v), new call %v, old backend %d, active %v", r, ok, fresh, stalled[0], active)
			}
			if ok && r.seen.After(resumed) && fresh && !slices.Contains(active, stalled[0]) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		// A stall of 2.2 intervals: the call due in it passes its limit and sends a cancel request, and the server
		// answers before the call gives up its socket. The pool closes that connection all the same, so the cancel
		// request cannot reach a later statement on its backend. The pool keeps one idle connection, so the backends
		// of the role are that of the call.
		pool.SetMaxIdleConns(1)
		time.Sleep(1500 * time.Millisecond)
		answered := backends()
		if len(answered) != 1 {
			t.Fatalf("before the short stall the role has the backends %v, want one", answered)
		}
		proxy.stall()
		time.Sleep(2200 * time.Millisecond)
		proxy.unstall()
		resumed = time.Now()
		deadline = time.Now().Add(4 * time.Second)
		for {
			r, ok := readRelease(t, d, beat.Holder())
			if ok && r.seen.After(resumed) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no report came within 4 s after the short stall; the last is %+v (there %v)", r, ok)
			}
			time.Sleep(100 * time.Millisecond)
		}
		// The report may be the answer of that call itself, which closes its connection once its watch ended.
		for gone := time.Now().Add(2 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			left := slices.ContainsFunc(backends(), func(pid int64) bool { return slices.Contains(answered, pid) })
			if !left {
				break
			}
			if time.Now().After(gone) {
				t.Errorf("the backend %v of the call that passed its limit and was answered still serves the reports 2 s after the short stall", answered)
				break
			}
		}
		// The pool keeps no idle connection, so each call opens one: a stall now catches a call while it opens its
		// connection, and the wait for that connection holds it too, for 3 intervals.
		pool.SetMaxIdleConns(0)
		time.Sleep(1500 * time.Millisecond)
		before, _ = proxy.counts()
		proxy.stall()
		time.Sleep(3500 * time.Millisecond)
		during, _ = proxy.counts()
		proxy.unstall()
		if opened := during - before; opened > 2 {
			t.Errorf("while the database stalled for 3.5 intervals, with no idle connection, the reports opened %d connections, want at most the one of the call in flight and one after it", opened)
		}
		resumed = time.Now()
		deadline = time.Now().Add(4 * time.Second)
		for {
			r, ok := readRelease(t, d, beat.Holder())
			if ok && r.seen.After(resumed) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no report came within 4 s after the second stall; the last is %+v (there %v)", r, ok)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err := beat.Stop(ctx); err != nil {
			t.Fatalf("Stop after the stall: %v", err)
		}
		if _, ok := readRelease(t, d, beat.Holder()); ok {
			t.Error("the report is there after Stop")
		}
	})
	t.Run("ST-SUP-RP09-LC14-T06 A call of the reports that waits past its time limit is cancelled in the server, and no statement of the reports runs longer", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_cancel_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-cancel'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		config := mustConfig(t, d.dsn)
		config.User, config.Password = role, "lease-cancel"
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		// No step has made the functions, so each report reads the catalog; a session of the owner that holds
		// pg_proc makes that read wait, with no lock timeout, until the session ends.
		beat, err := startBeat(ctx, pool, "step_0002_x_expand", "v2", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = beat.Stop(ctx) })
		monitor := mustConfig(t, d.dsn)
		monitor.Database = "postgres"
		watch := stdlib.OpenDB(*monitor)
		t.Cleanup(func() { _ = watch.Close() })
		hold, err := d.other.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hold.ExecContext(ctx, "LOCK TABLE pg_catalog.pg_proc IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		var longest time.Duration
		most := 0
		for end := time.Now().Add(4500 * time.Millisecond); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			var n int
			var age float64
			if err := watch.QueryRowContext(ctx, `SELECT pg_catalog.count(*), COALESCE(pg_catalog.max(EXTRACT(EPOCH FROM pg_catalog.clock_timestamp() - query_start)), 0)::float8
 FROM pg_catalog.pg_stat_activity WHERE usename = $1 AND state = 'active'`, role).Scan(&n, &age); err != nil {
				t.Fatal(err)
			}
			longest = max(longest, time.Duration(age*float64(time.Second)))
			most = max(most, n)
		}
		_ = hold.Rollback()
		if longest > 2500*time.Millisecond {
			t.Errorf("a statement of the reports ran %v while the catalog was held; want it cancelled at the time limit of 1 s", longest)
		}
		if most > 1 {
			t.Errorf("%d sessions of the reports were active at once, want at most one", most)
		}
		if longest == 0 {
			t.Error("no statement of the reports waited for the held catalog; the test proves nothing")
		}
	})
}

// holeProxy forwards the TCP connections of a pool to PostgreSQL. Its cut makes each connection open at that time drop
// every byte in both directions and never close, as a peer that is gone with no reset (a half-open connection after a
// failover, or a proxy that keeps the socket), while new connections work (security review sec-108, M1).
type holeProxy struct {
	addr string
	mu   sync.Mutex
	open []*holeConn
	// deadNew makes each new connection dead from its start, and accepted counts the connections.
	deadNew  bool
	accepted int
}

type holeConn struct {
	mu   sync.Mutex
	dead bool
}

func (h *holeConn) isDead() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dead
}

func newHoleProxy(t *testing.T, target string) *holeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &holeProxy{addr: ln.Addr().String()}
	var conns []net.Conn
	var connsMu sync.Mutex
	t.Cleanup(func() {
		_ = ln.Close()
		connsMu.Lock()
		defer connsMu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			connsMu.Lock()
			conns = append(conns, c, up)
			connsMu.Unlock()
			p.mu.Lock()
			hc := &holeConn{dead: p.deadNew}
			p.open = append(p.open, hc)
			p.accepted++
			p.mu.Unlock()
			pipe := func(dst, src net.Conn) {
				buf := make([]byte, 32*1024)
				for {
					n, err := src.Read(buf)
					if n > 0 && !hc.isDead() {
						if _, werr := dst.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						if !hc.isDead() {
							_ = dst.Close()
						}
						return
					}
				}
			}
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
	return p
}

// cutAll makes the open connections and each new one dead.
func (p *holeProxy) cutAll() {
	p.mu.Lock()
	p.deadNew = true
	p.mu.Unlock()
	p.cut()
}

func (p *holeProxy) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepted
}

func (p *holeProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.open {
		c.mu.Lock()
		c.dead = true
		c.mu.Unlock()
	}
}

func TestReleaseHalfOpen(t *testing.T) {
	t.Run("ST-SUP-RP09-LC14-T07 A report on a connection that the server never answers gives it up after its limit and two intervals, and the reports go on", func(t *testing.T) {
		ctx := context.Background()
		d := openDatabase(t)
		role := "lease_hole_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-hole'")
		t.Cleanup(func() {
			pgtest.DropRole(t, d.other, role)
		})
		text, err := Releases(role)
		if err != nil {
			t.Fatal(err)
		}
		d.exec(t, text)
		config := mustConfig(t, d.dsn)
		proxy := newHoleProxy(t, net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))))
		host, port, _ := net.SplitHostPort(proxy.addr)
		portNumber, _ := strconv.Atoi(port)
		config.Host, config.Port, config.Fallbacks = host, uint16(portNumber), nil
		config.User, config.Password = role, "lease-hole"
		pool := stdlib.OpenDB(*config)
		t.Cleanup(func() { _ = pool.Close() })
		beat, err := startBeat(ctx, pool, "step_0002_x_expand", "v2", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = beat.Stop(ctx) })
		time.Sleep(1500 * time.Millisecond)
		// The connection of the pool goes dead with no reset; new connections work. The call due next waits its
		// limit and two intervals of cancel requests, closes its socket, and the call after it reports on a new
		// connection: within 6 intervals, less than the 8 of the review.
		cut := time.Now()
		proxy.cut()
		deadline := cut.Add(6 * time.Second)
		for {
			r, ok := readRelease(t, d, beat.Holder())
			if ok && r.seen.After(cut) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no report came within 6 intervals after the connection went dead; the last is %+v (there %v)", r, ok)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err := beat.Stop(ctx); err != nil {
			t.Fatalf("Stop after the reports went on: %v", err)
		}
		if _, ok := readRelease(t, d, beat.Holder()); ok {
			t.Error("the report is there after Stop")
		}
		// Then every connection is dead, also each new one, and the pool keeps no idle connection: a call that
		// waits for its new connection gives the wait up too, after its limit and two intervals, and the next call
		// tries a new connection, so the reports find the database again when it comes back.
		again, err := startBeat(ctx, pool, "step_0002_x_expand", "v2", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = again.Stop(ctx) })
		pool.SetMaxIdleConns(0)
		proxy.cutAll()
		before := proxy.count()
		time.Sleep(7500 * time.Millisecond)
		if tried := proxy.count() - before; tried < 2 {
			t.Errorf("in 7.5 intervals with every connection dead the reports tried %d connections, want at least 2: a wait for a connection is given up after 3 intervals", tried)
		}
	})
	t.Run("ST-SUP-RP09-LC14-T08 The watch of a call that returned at its limit tells whether it sent a cancel request, so the connection of that call is not used again", func(t *testing.T) {
		b := &Beat{every: time.Millisecond}
		for range 200 {
			c := &beatCall{done: make(chan struct{}), limit: make(chan struct{})}
			returned := make(chan struct{})
			// The call returned at its limit: the watch may take either, and sends a cancel request only after the limit.
			close(c.limit)
			close(returned)
			sent := 0
			session := &callSession{cancel: func(context.Context) error { sent++; return nil }}
			if got := b.watchCall(c, session, returned, func() {}); got != (sent > 0) {
				t.Fatalf("the watch sent %d cancel requests and reports %v", sent, got)
			}
		}
	})
}

func TestServing(t *testing.T) {
	t.Run("ST-SUP-RC28-OC10-T05 The release report of a process names what it serves in a label of its limits, and only a current report counts", func(t *testing.T) {
		ctx := context.Background()
		long := strings.Repeat("v", 80)
		for _, c := range []struct {
			version  string
			features []string
			want     string
		}{
			{"v1", nil, "v1"},
			{long, nil, long},
			{"v1", []string{"activity"}, "v1 serves:activity"},
			{"", []string{"activity"}, " serves:activity"},
			{"v1\x01é", []string{"activity", "viewers"}, "v1 serves:activity,viewers"},
			{long, []string{"activity", "viewers"}, long[:64-len(" serves:activity,viewers")] + " serves:activity,viewers"},
		} {
			got := ServingLabel(c.version, c.features...)
			if got != c.want {
				t.Errorf("the label of %q with %v is %q, want %q", c.version, c.features, got, c.want)
			}
			if len(c.features) > 0 && label(got) != got {
				t.Errorf("the report cuts the label %q to %q", got, label(got))
			}
		}

		d := openDatabase(t)
		role := "lease_serving_rt"
		d.exec(t, "DROP ROLE IF EXISTS "+role)
		d.exec(t, "CREATE ROLE "+role+" LOGIN PASSWORD 'lease-serving'")
		t.Cleanup(func() { pgtest.DropRole(t, d.other, role) })
		inTx := func(run func(tx *sql.Tx) error) {
			t.Helper()
			tx, err := d.other.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if err := run(tx); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		serving := func(feature string) (yes bool) {
			t.Helper()
			inTx(func(tx *sql.Tx) (err error) { yes, err = Serving(ctx, tx, feature); return err })
			return yes
		}
		// openDatabase makes the schema of the ledger; a database with no table of the reports has no serving process.
		d.exec(t, "DROP SCHEMA IF EXISTS stego_schema CASCADE")
		if serving("activity") {
			t.Error("a process serves activity on a database with no release reports")
		}
		ensure := func() { inTx(func(tx *sql.Tx) error { return EnsureReleases(ctx, tx, role) }) }
		ensure()
		// Functions that are there stay: the one of an open seal change is not the one of Releases.
		d.exec(t, "COMMENT ON FUNCTION stego_schema.release_stop(text) IS 'of a seal'")
		d.exec(t, "CREATE OR REPLACE FUNCTION stego_schema.release_stop(text) RETURNS void LANGUAGE sql AS 'SELECT'")
		ensure()
		var body string
		if err := d.other.QueryRowContext(ctx, "SELECT prosrc FROM pg_proc WHERE oid = 'stego_schema.release_stop(text)'::regprocedure").Scan(&body); err != nil || body != "SELECT" {
			t.Errorf("a second EnsureReleases changed the function to %q (%v)", body, err)
		}
		for _, c := range []struct {
			version, seen     string
			activity, viewers bool
		}{
			{"v1", "now()", false, false},
			{"v1 activity", "now()", false, false},
			{"v1 serves:viewers", "now()", false, true},
			{"v1 serves:activity,viewers", "now()", true, true},
			{"v1 serves:activity,viewers", "now() - interval '25 seconds'", true, true},
			{"v1 serves:activity,viewers", "now() - interval '35 seconds'", false, false},
			{"v1 serves:activityx", "now()", false, false},
		} {
			d.exec(t, "DELETE FROM stego_schema.releases")
			d.exec(t, "INSERT INTO stego_schema.releases VALUES ('h', '001_initial', '"+c.version+"', 10000, "+c.seen+")")
			if a, v := serving("activity"), serving("viewers"); a != c.activity || v != c.viewers {
				t.Errorf("a report of %q at %s serves activity %v and viewers %v, want %v and %v", c.version, c.seen, a, v, c.activity, c.viewers)
			}
		}
	})
}
