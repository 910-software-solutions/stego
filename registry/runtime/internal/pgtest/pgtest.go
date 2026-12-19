// Package pgtest gives the PostgreSQL tests of one test binary of the runtime module their local server
// (ST-STD-LOCAL-R04). It is test support: only test files import it.
//
// A package's TestMain calls Main. A test calls DSN or Database. The server is one of these:
//   - the server that STEGO_TEST_POSTGRES_DSN names, when the variable is set: a superuser URL, or the URL of a role
//     with CREATEDB and CREATEROLE that is not a superuser (see DSN);
//   - else one container of Image per test binary, which the first test that needs it starts and which Main
//     removes when the tests end. The container runs with podman when podman is on PATH and can start it, else
//     with docker, without privilege, with 512 MiB of memory and one CPU, its data on a tmpfs, published on
//     127.0.0.1 at a free port, and with a time limit (the binary's -test.timeout and one minute, else one
//     hour), so that it stops also when the test binary is killed.
//
// A test that changes the settings of the whole server, as one that turns TLS on with ALTER SYSTEM, calls OwnDSN
// instead: a container of Image for that test alone, whatever the variable names, which the test's cleanup removes;
// Owned lets such a test refuse any other server.
//
// When neither podman nor docker is on PATH, each test that needs the server fails: a missing result is not a
// pass. Only when STEGO_TEST_NO_CONTAINERS=1 is set does such a test skip, and Main then says on standard error
// how many tests skipped.
//
// The package imports no database driver (ST-STD-RUNTIME-R06): Database opens the server through the driver
// name "pgx", which the test files of the package under test register when they import pgx's stdlib package.
package pgtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Image is the pinned PostgreSQL server image: postgres:17.7, by the digest of its multi-platform index.
const Image = "docker.io/library/postgres:17.7@sha256:2006493727bd5277eece187319af1ef82b4cf82cf4fc1ed00da0775b646ac2a4"

const (
	// DSNVariable names an existing server, a superuser URL or the URL of a role with CREATEDB and CREATEROLE; when
	// it is set, no container starts.
	DSNVariable = "STEGO_TEST_POSTGRES_DSN"
	// NoContainersVariable set to 1 makes a test that needs a container skip, instead of fail, when no
	// container can start.
	NoContainersVariable = "STEGO_TEST_NO_CONTAINERS"
	// startLimit is the time the container has to pull its image and become ready.
	startLimit = 3 * time.Minute
	// defaultLife is the time limit of the container when the test binary has no -test.timeout.
	defaultLife = time.Hour
)

var (
	once    sync.Once
	dsn     string
	skipWhy string
	failWhy string
	skipped atomic.Int64

	mu        sync.Mutex
	tool      string
	container string
	// reaped are the containers of other images and the networks that Reap and ReapNetwork took, which remove
	// removes too, the containers first.
	reaped []reapedContainer
	// runRoles are the roles that DropRoleAtEnd took, which Main drops after the tests.
	runRoles []string
)

// The kinds of a reaped object.
const (
	kindContainer = "container"
	kindNetwork   = "network"
)

// reapedContainer is one container or network that Reap or ReapNetwork took: its kind, the path of its tool, its
// name, and its reaper, if one started.
type reapedContainer struct {
	kind, path, name string
	reaper           *reaper
}

// reaperScript removes the object $3 of the kind $1 with the tool $2 when the test binary ends. It reads one line
// from its standard input, a pipe whose write end only the test binary holds: the end of the binary on any path,
// also a kill, closes the pipe and ends the read, so no PID is watched and a reused PID keeps no reaper alive. The
// line done is a clean exit, after which Main removed the object itself: the reaper then ends at once. A network is
// removed after its containers, so its removal is tried again for up to one minute.
const reaperScript = `read -r line
[ "$line" = done ] && exit 0
if [ "$1" = network ]; then
	i=0
	while [ "$i" -lt 60 ]; do
		"$2" network rm "$3" >/dev/null 2>&1 && exit 0
		i=$((i + 1))
		sleep 1
	done
	exit 1
fi
"$2" rm --force "$3" >/dev/null 2>&1
`

// reaper is one reaper process: the write end of the pipe that it reads, and a channel that closes when it ended.
type reaper struct {
	stop  *os.File
	ended chan struct{}
	pid   int
}

// done tells the reaper that the test binary removed its object, so it ends at once and removes nothing.
func (r *reaper) done() {
	_, _ = r.stop.WriteString("done\n")
	_ = r.stop.Close()
}

// Reap makes sure that the container name, which the test binary started with the tool path, is removed when the
// binary ends on any path: remove, which Main calls when the tests end and on SIGINT, removes it, and a reaper
// process that watches the binary removes it when the binary is killed or stops at its -test.timeout. It is for a
// container whose image has no time limit of its own, as the SpiceDB image, which holds no timeout program; such
// containers leaked for days before (followups, 2026-11-17). A reaper that cannot start is reported on standard
// error, and Main still removes the container.
func Reap(path, name string) { take(kindContainer, path, name) }

// ReapNetwork makes sure that the network name, which the test binary made with the tool path for its containers,
// is removed when the binary ends on any path, as Reap does for a container: remove removes it after the containers,
// and a reaper removes it when the binary is killed (security review of PR #417, L1).
func ReapNetwork(path, name string) { take(kindNetwork, path, name) }

// take records the object for remove and starts its reaper.
func take(kind, path, name string) {
	r, err := reap(kind, path, name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: start the reaper of the %s %s: %v\n", kind, name, err)
	}
	mu.Lock()
	reaped = append(reaped, reapedContainer{kind: kind, path: path, name: name, reaper: r})
	mu.Unlock()
}

// reap starts the reaper process that removes the object name of the kind with the tool path once the test binary
// ends. The reaper is in a process group of its own, so a kill of the group of the test binary, as an interrupt of
// the terminal sends, does not take it too (security review of PR #417, L1).
func reap(kind, path, name string) (*reaper, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("sh", "-c", reaperScript, "reaper", kind, path, name)
	cmd.Stdin = read
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = read.Close()
		_ = write.Close()
		return nil, err
	}
	// Only the reaper holds the read end; only this process holds the write end, which no other child inherits.
	_ = read.Close()
	r := &reaper{stop: write, ended: make(chan struct{}), pid: cmd.Process.Pid}
	go func() {
		_ = cmd.Wait()
		close(r.ended)
	}()
	return r, nil
}

// Main runs the tests of m, removes the container that a test started, if any, and each container that Reap took,
// and gives the exit code for os.Exit. It also removes them when the process gets SIGINT. It does not watch SIGTERM, which tests of
// a shutdown send to their own process; the time limit of the container covers a process that is killed.
//
//	func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }
func Main(m *testing.M) int {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	done := make(chan struct{})
	go func() {
		select {
		case s := <-signals:
			remove()
			fmt.Fprintf(os.Stderr, "pgtest: %v: the PostgreSQL container is removed\n", s)
			os.Exit(2)
		case <-done:
		}
	}()
	code := m.Run()
	close(done)
	signal.Stop(signals)
	dropRunRoles()
	remove()
	if n := skipped.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "pgtest: %d tests skipped: %s\n", n, skipWhy)
	}
	return code
}

// DSN gives the admin URL of the server, and starts the container the first time a test of the binary asks. It
// fails the test when the server cannot start, and skips it only as the package comment says.
//
// The admin is a superuser, except when DSNVariable names a role with CREATEDB and CREATEROLE that is not one. On
// PostgreSQL 16 and later such a role gets only ADMIN on a role that it makes: see TakeRole and DropDatabase.
func DSN(t testing.TB) string {
	t.Helper()
	once.Do(start)
	switch {
	case dsn != "":
		return dsn
	case skipWhy != "":
		skipped.Add(1)
		t.Skip("pgtest: " + skipWhy)
	default:
		t.Fatal("pgtest: " + failWhy)
	}
	return ""
}

// Database makes a new, empty database on the server for the test, named prefix and a random suffix, drops it
// when the test ends with DropDatabase, and gives its URL as the admin.
func Database(t testing.TB, prefix string) string {
	t.Helper()
	server := DSN(t)
	admin, err := sql.Open("pgx", server)
	if err != nil {
		t.Fatalf("pgtest: open the server with the driver pgx; does a test file import github.com/jackc/pgx/v5/stdlib? %v", err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := prefix + "_" + suffix()
	ctx := context.Background()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("pgtest: create the database %s: %v", name, err)
	}
	t.Cleanup(func() { DropDatabase(t, admin, name) })
	u, err := url.Parse(server)
	if err != nil {
		t.Fatalf("pgtest: %s must be a postgres:// URL: %v", DSNVariable, err)
	}
	u.Path = "/" + name
	return u.String()
}

// DropDatabase drops the database name of the server that admin opens, in 30 seconds, and logs a drop that fails
// on t: the cleanup alone never fails the test. It tries DROP DATABASE ... WITH (FORCE) first. An admin that is not
// a superuser may terminate only the sessions of the roles that it has the privileges of, so FORCE can fail with
// SQLSTATE 42501. DropDatabase then takes each role with a session on the database that the admin can take
// (TakeRole) and tries FORCE again, and at last drops the database without FORCE, which cancels an autovacuum
// worker, a session that no admin but a superuser can terminate.
func DropDatabase(t testing.TB, admin *sql.DB, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	force := "DROP DATABASE IF EXISTS " + name + " WITH (FORCE)"
	_, err := admin.ExecContext(ctx, force)
	if sqlState(err) == "42501" {
		takeSessionRoles(ctx, t, admin, name)
		if _, err = admin.ExecContext(ctx, force); sqlState(err) == "42501" {
			_, err = admin.ExecContext(ctx, "DROP DATABASE IF EXISTS "+name)
		}
	}
	if err != nil {
		t.Logf("pgtest: cleanup failed: drop the database %s: %v", name, err)
	}
}

// takeSessionRoles takes the roles with a session on the database name that the admin has ADMIN on and not yet the
// privileges of, so that FORCE may terminate their sessions. A role that the admin cannot take is left.
func takeSessionRoles(ctx context.Context, t testing.TB, admin *sql.DB, name string) {
	t.Helper()
	rows, err := admin.QueryContext(ctx, `SELECT DISTINCT a.usename::text FROM pg_catalog.pg_stat_activity AS a
 WHERE a.datname = $1 AND a.usename IS NOT NULL AND pg_catalog.pg_has_role(CURRENT_USER, a.usename, 'MEMBER WITH ADMIN OPTION')
 AND NOT pg_catalog.pg_has_role(CURRENT_USER, a.usename, 'USAGE')`, name)
	if err != nil {
		return
	}
	var roles []string
	for rows.Next() {
		var role string
		if rows.Scan(&role) == nil {
			roles = append(roles, role)
		}
	}
	_ = rows.Close()
	for _, role := range roles {
		if _, err := admin.ExecContext(ctx, "GRANT "+quoteIdent(role)+" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE"); err != nil {
			t.Logf("pgtest: cleanup: take the role %s: %v", role, err)
		}
	}
}

// TakeRole grants role, which the admin made, to the admin WITH INHERIT TRUE, SET TRUE, when the admin is not a
// superuser and the server is PostgreSQL 16 or later; else it does nothing. Such an admin gets only ADMIN on a role
// that it makes, and CREATE DATABASE ... OWNER role and DROP OWNED BY role need SET or the privileges of role. DROP
// ROLE removes the grant. Call it only where the admin acts as the role: a test that reads the members of the role
// sees the admin.
func TakeRole(t testing.TB, admin *sql.DB, role string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var take bool
	if err := admin.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('server_version_num')::int >= 160000 AND NOT r.rolsuper
 FROM pg_catalog.pg_roles AS r WHERE r.rolname = CURRENT_USER`).Scan(&take); err != nil {
		t.Fatalf("pgtest: read the admin role: %v", err)
	}
	if !take {
		return
	}
	if _, err := admin.ExecContext(ctx, "GRANT "+role+" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE"); err != nil {
		t.Fatalf("pgtest: grant the role %s to the admin: %v", role, err)
	}
}

// DropRole drops role, as written in SQL, with what it owns in the database that db opens, in 30 seconds, and logs
// a step that fails on t: the cleanup alone never fails the test. DROP OWNED BY needs the privileges of role, so an
// admin that is not a superuser first takes the role (TakeRole) when it has ADMIN on it. A role that is not there
// is left.
func DropRole(t testing.TB, db *sql.DB, role string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var take bool
	err := db.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('server_version_num')::int >= 160000
 AND NOT (SELECT a.rolsuper FROM pg_catalog.pg_roles AS a WHERE a.rolname = CURRENT_USER)
 AND pg_catalog.pg_has_role(CURRENT_USER, r.oid, 'MEMBER WITH ADMIN OPTION') AND NOT pg_catalog.pg_has_role(CURRENT_USER, r.oid, 'USAGE')
 FROM pg_catalog.pg_roles AS r WHERE r.oid = pg_catalog.to_regrole($1)`, role).Scan(&take)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		t.Logf("pgtest: cleanup failed: drop the role %s: %v", role, err)
		return
	}
	if take {
		if _, err := db.ExecContext(ctx, "GRANT "+role+" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE"); err != nil {
			t.Logf("pgtest: cleanup: take the role %s: %v", role, err)
		}
	}
	if _, err := db.ExecContext(ctx, "DROP OWNED BY "+role); err != nil {
		t.Logf("pgtest: cleanup failed: drop what the role %s owns: %v", role, err)
	}
	if _, err := db.ExecContext(ctx, "DROP ROLE IF EXISTS "+role); err != nil {
		t.Logf("pgtest: cleanup failed: drop the role %s: %v", role, err)
	}
}

// quoteIdent quotes a name for PostgreSQL.
func quoteIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// sqlState gives the SQLSTATE of the PostgreSQL error in err, through the SQLState method of the error of the
// driver, or "". The package imports no driver.
func sqlState(err error) string {
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		return coded.SQLState()
	}
	return ""
}

// DropRoleAtEnd takes a role that the tests of the binary made once for all of them, on the server of DSN, with a
// name of the run (a random suffix), so that two runs on one server do not share it. Main drops it after the tests,
// so after each test dropped its database. A role that a test makes for itself is dropped by that test.
func DropRoleAtEnd(role string) {
	mu.Lock()
	runRoles = append(runRoles, role)
	mu.Unlock()
}

// dropRunRoles drops the roles that DropRoleAtEnd took, in the reverse order. On the container of the binary
// nothing is left to do: remove removes the server with its roles. Each drop gets 30 seconds, and a drop that fails
// is logged on standard error: the cleanup alone never fails the run.
func dropRunRoles() {
	mu.Lock()
	roles := runRoles
	runRoles = nil
	mu.Unlock()
	if len(roles) == 0 || dsn == "" || os.Getenv(DSNVariable) == "" {
		return
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: cleanup failed: drop the roles %s: %v\n", strings.Join(roles, ", "), err)
		return
	}
	defer func() { _ = admin.Close() }()
	for i := len(roles) - 1; i >= 0; i-- {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if _, err := admin.ExecContext(ctx, "DROP ROLE IF EXISTS "+roles[i]); err != nil {
			fmt.Fprintf(os.Stderr, "pgtest: cleanup failed: drop the role %s: %v\n", roles[i], err)
		}
		cancel()
	}
}

// Suffix gives 12 random hexadecimal digits, for the names of the roles and the databases of a test or a run.
func Suffix() string { return suffix() }

// start finds the server: the variable, else a new container. It sets dsn, or skipWhy, or failWhy.
func start() {
	if v := os.Getenv(DSNVariable); v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			failWhy = DSNVariable + " must be a postgres:// URL"
			return
		}
		dsn = v
		return
	}
	var found []string
	for _, name := range []string{"podman", "docker"} {
		if p, err := exec.LookPath(name); err == nil {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		why := "neither podman nor docker is on PATH, so the PostgreSQL container of the test cannot start; install one, or set " +
			DSNVariable + " to a local server"
		if os.Getenv(NoContainersVariable) == "1" {
			skipWhy = why + " (" + NoContainersVariable + "=1)"
			return
		}
		failWhy = why + ". Set " + NoContainersVariable + "=1 to skip these tests instead"
		return
	}
	// podman comes first. When it is there but cannot start the container, as a rootless podman without the
	// cgroup controllers for the limits cannot, docker is tried next.
	var errs []string
	for _, path := range found {
		got, err := run(path)
		if err == nil {
			dsn = got
			return
		}
		remove()
		errs = append(errs, err.Error())
	}
	failWhy = "start the PostgreSQL container: " + strings.Join(errs, "; then: ")
}

// run starts the container with the tool, waits until the server accepts TCP connections inside it, and gives
// the superuser URL on the published port.
func run(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startLimit)
	defer cancel()
	password := suffix() + suffix()
	life := defaultLife
	if f := flag.Lookup("test.timeout"); f != nil {
		if d, err := time.ParseDuration(f.Value.String()); err == nil && d > 0 {
			life = d + time.Minute
		}
	}
	name := fmt.Sprintf("stego-pgtest-%d-%s", os.Getpid(), suffix())
	args := []string{"run", "--detach", "--rm", "--name", name,
		"--memory", "512m", "--cpus", "1",
		"--security-opt", "no-new-privileges",
		"--tmpfs", "/var/lib/postgresql/data:rw,size=384m",
		"--publish", "127.0.0.1::5432",
		"--env", "POSTGRES_PASSWORD=" + password,
		"--entrypoint", "timeout",
		Image,
		fmt.Sprintf("%ds", int(life.Seconds())), "docker-entrypoint.sh", "postgres",
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off"}
	mu.Lock()
	tool = path
	mu.Unlock()
	out, err := command(ctx, path, args...)
	if err != nil {
		return "", err
	}
	mu.Lock()
	container = strings.TrimSpace(out)
	mu.Unlock()
	return ready(ctx, path, name, password)
}

// ready reads the published port of the container name, waits until its server accepts TCP connections inside it,
// and gives the superuser URL with the password on that port.
func ready(ctx context.Context, path, name, password string) (string, error) {
	out, err := command(ctx, path, "port", name, "5432/tcp")
	if err != nil {
		return "", err
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]))
	if err != nil {
		return "", fmt.Errorf("read the published port from %q: %w", out, err)
	}
	// The image's entrypoint first runs a server for initdb that listens only on its socket; a TCP connection
	// inside the container reaches only the final server.
	for {
		if _, err := command(ctx, path, "exec", name, "pg_isready", "--host", "127.0.0.1", "--username", "postgres", "--timeout", "2"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			logs, _ := command(context.Background(), path, "logs", "--tail", "40", name)
			return "", fmt.Errorf("the server is not ready after %v; its last log lines:\n%s", startLimit, logs)
		case <-time.After(200 * time.Millisecond):
		}
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("postgres", password), Host: net.JoinHostPort(host, port),
		Path: "/postgres", RawQuery: "sslmode=disable"}
	return u.String(), nil
}

// remove removes the container, if one started, and each container and then each network that Reap and
// ReapNetwork took, and stops their reapers. It is safe to call more than once.
func remove() {
	mu.Lock()
	path, id := tool, container
	container = ""
	others := reaped
	reaped = nil
	mu.Unlock()
	for _, kind := range []string{kindContainer, kindNetwork} {
		for _, other := range others {
			if other.kind != kind {
				continue
			}
			args := []string{"rm", "--force", other.name}
			if kind == kindNetwork {
				args = []string{"network", "rm", other.name}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			_, err := command(ctx, other.path, args...)
			cancel()
			if err != nil {
				// The reaper stays: it removes the object when the binary ends (security review of PR #429, L3).
				fmt.Fprintf(os.Stderr, "pgtest: remove the %s %s: %v\n", kind, other.name, err)
				continue
			}
			// The object is removed: its reaper ends now, and does not outlive a clean exit.
			if other.reaper != nil {
				other.reaper.done()
			}
		}
	}
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := command(ctx, path, "rm", "--force", id); err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: remove the PostgreSQL container %s: %v\n", id, err)
	}
}

// command runs the tool and gives its standard output, or an error with its standard error.
func command(ctx context.Context, path string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) || stderr.Len() > 0 {
			return "", fmt.Errorf("%s %s: %v: %s", path, args[0], err, strings.TrimSpace(stderr.String()))
		}
		return "", fmt.Errorf("%s %s: %w", path, args[0], err)
	}
	return stdout.String(), nil
}

// ownImageUser is the uid and gid of the user postgres of Image, as whom OwnDSN runs the server.
const ownImageUser = "999:999"

var (
	// owned holds the servers that OwnDSN started, by their superuser URL, with the name of the test that owns each.
	owned sync.Map
	// ownStart is OwnDSN's start of a container with one tool; a test of the package replaces it.
	ownStart = runOwn
)

// OwnDSN starts a container of Image for the test alone and gives the superuser URL of its server, whatever
// DSNVariable names: for a test that changes the settings of the whole server, as one that turns TLS on with ALTER
// SYSTEM does, so that no other test, of this binary or of another package that shares the server of DSNVariable,
// sees the change. The container runs as the user postgres of the image with no capability, with 512 MiB of memory,
// one CPU, shared_buffers of 128 MB, its data on a small tmpfs, published on 127.0.0.1 at a free port, and with the
// time limit of the shared container; Reap takes it, and the cleanup of the test removes it, so a killed binary leaves
// none either. It fails the test when the server cannot start, and skips it only as DSN does. Owned tells whether a
// URL is one that OwnDSN started for a test.
func OwnDSN(t testing.TB) string {
	t.Helper()
	var found []string
	for _, name := range []string{"podman", "docker"} {
		if p, err := exec.LookPath(name); err == nil {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		why := "neither podman nor docker is on PATH, so the PostgreSQL container of the test cannot start; install one"
		if os.Getenv(NoContainersVariable) == "1" {
			skipped.Add(1)
			t.Skip("pgtest: " + why + " (" + NoContainersVariable + "=1)")
		}
		t.Fatal("pgtest: " + why + ". Set " + NoContainersVariable + "=1 to skip these tests instead")
	}
	var errs []string
	for _, path := range found {
		got, name, err := ownStart(path)
		if name != "" {
			t.Cleanup(func() { release(name) })
		}
		if err == nil {
			owned.Store(got, t.Name())
			t.Cleanup(func() { owned.Delete(got) })
			return got
		}
		errs = append(errs, err.Error())
	}
	t.Fatal("pgtest: start the PostgreSQL container of the test: " + strings.Join(errs, "; then: "))
	return ""
}

// Owned gives an error unless server is the superuser URL of a server that OwnDSN started for t and that t still
// holds: never the server of DSN, which other tests and packages share, nor the server of another test. A test that
// changes the settings of the whole server calls it first and stops on the error.
func Owned(t testing.TB, server string) error {
	if owner, ok := owned.Load(server); !ok || owner != t.Name() {
		return fmt.Errorf("pgtest: the server %s is not one that OwnDSN started for %s (started for %v); a server that other tests use must never see a change of its whole settings",
			redact(server), t.Name(), owner)
	}
	return nil
}

// redact gives the URL without its password.
func redact(server string) string {
	if u, err := url.Parse(server); err == nil {
		return u.Redacted()
	}
	return "(not a URL)"
}

// release removes the container name that Reap took, at once, and stops its reaper; Main removes it when the
// removal fails, and the reaper when the binary is killed.
func release(name string) {
	mu.Lock()
	var mine *reapedContainer
	for i, other := range reaped {
		if other.kind == kindContainer && other.name == name {
			mine = &reapedContainer{}
			*mine = other
			reaped = append(reaped[:i:i], reaped[i+1:]...)
			break
		}
	}
	mu.Unlock()
	if mine == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := command(ctx, mine.path, "rm", "--force", mine.name); err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: remove the PostgreSQL container %s: %v\n", mine.name, err)
		mu.Lock()
		reaped = append(reaped, *mine)
		mu.Unlock()
		return
	}
	if mine.reaper != nil {
		mine.reaper.done()
	}
}

// runOwn starts a container of Image for one test with the tool, as OwnDSN says, and gives the superuser URL and the
// name of the container, which is set once Reap took the container, also with an error.
func runOwn(path string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startLimit)
	defer cancel()
	password := suffix() + suffix()
	life := defaultLife
	if f := flag.Lookup("test.timeout"); f != nil {
		if d, err := time.ParseDuration(f.Value.String()); err == nil && d > 0 {
			life = d + time.Minute
		}
	}
	name := fmt.Sprintf("stego-pgtest-own-%d-%s", os.Getpid(), suffix())
	args := []string{"run", "--detach", "--rm", "--name", name,
		"--user", ownImageUser, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--shm-size", "160m",
		// The tmpfs holds the image's data volume; the server's data is a folder of the user postgres in it, which
		// initdb may make with the mode it needs.
		"--tmpfs", "/var/lib/postgresql/data:rw,size=256m,mode=1777",
		"--tmpfs", "/var/run/postgresql:rw,size=8m,mode=1777",
		"--env", "PGDATA=/var/lib/postgresql/data/pgdata",
		"--publish", "127.0.0.1::5432",
		// The password is in the environment of the tool, not in its arguments, which any local user can read.
		"--env", "POSTGRES_PASSWORD",
		"--env", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust",
		"--entrypoint", "timeout",
		Image,
		fmt.Sprintf("%ds", int(life.Seconds())), "docker-entrypoint.sh", "postgres",
		"-c", "shared_buffers=128MB",
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off"}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD="+password)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_, _ = command(context.Background(), path, "rm", "--force", name)
		return "", "", fmt.Errorf("%s run: %v: %s", path, err, strings.TrimSpace(stderr.String()))
	}
	Reap(path, name)
	got, err := ready(ctx, path, name, password)
	return got, name, err
}

// VersionServer is one server of the version tests of the PostgreSQL client of the runtime library: the variable
// that names an existing server, the image of its container, pinned by digest, and the arguments of its initdb.
type VersionServer struct{ Variable, Image, InitdbArgs string }

// versionServers are the servers of the version tests of the PostgreSQL client, package pgconn/pgclient
// (ST-SUP-RC19-OC18-T01, T03, ST-SUP-Q229): PostgreSQL 16 and the newest major version, with data checksums on and
// off, and PostgreSQL 15, which the lifecycle refuses. Each image is the alpine image of its version by digest. The
// list duplicates postgresVersions of internal/localtest/localtest.go in the root module, which gives these servers
// to the generated module of the postgres-client generator test and which the runtime module cannot import: change
// both lists together.
var versionServers = [...]VersionServer{
	{Variable: "STEGO_TEST_POSTGRES16_DSN", InitdbArgs: "--data-checksums", // postgres:16.16-alpine
		Image: "docker.io/library/postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"},
	{Variable: "STEGO_TEST_POSTGRES_NEWEST_DSN", InitdbArgs: "--no-data-checksums", // postgres:19.0-alpine
		Image: "docker.io/library/postgres@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"},
	{Variable: "STEGO_TEST_POSTGRES15_DSN", // postgres:15.20-alpine
		Image: "docker.io/library/postgres@sha256:e18480a22d6e48f4d816a6696769b1ec09ac73a824c5649e49c7d8b684913f3d"},
}

var (
	versionsMu sync.Mutex
	// versionDSNs and versionWhys are the URL, or the reason why there is none, of each version server that a test
	// asked for, by its variable.
	versionDSNs = map[string]string{}
	versionWhys = map[string]string{}
)

// VersionDSN gives the superuser URL of the version server that the variable names, one of versionServers: the
// server that the variable names when it is set, else a container of its pinned image, which the first test that
// asks for it starts and Main removes (through Reap). It fails the test when the server cannot start, as DSN does,
// and skips it only when NoContainersVariable is 1 and neither podman nor docker is on PATH.
func VersionDSN(t testing.TB, variable string) string {
	t.Helper()
	var server *VersionServer
	for i := range versionServers {
		if versionServers[i].Variable == variable {
			server = &versionServers[i]
		}
	}
	if server == nil {
		t.Fatalf("pgtest: %s names no version server", variable)
	}
	versionsMu.Lock()
	defer versionsMu.Unlock()
	if _, done := versionDSNs[variable]; !done {
		versionDSNs[variable], versionWhys[variable] = startVersion(*server)
	}
	if got := versionDSNs[variable]; got != "" {
		return got
	}
	why := versionWhys[variable]
	if strings.HasPrefix(why, "skip: ") {
		skipped.Add(1)
		t.Skip("pgtest: " + strings.TrimPrefix(why, "skip: "))
	}
	t.Fatal("pgtest: " + why)
	return ""
}

// startVersion finds or starts the server: the variable, else a container of its image with podman, then docker.
// It gives the URL, or the reason why there is none; a reason that starts with "skip: " skips the test.
func startVersion(server VersionServer) (string, string) {
	if v := os.Getenv(server.Variable); v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			return "", server.Variable + " must be a postgres:// URL"
		}
		return v, ""
	}
	var found []string
	for _, name := range []string{"podman", "docker"} {
		if p, err := exec.LookPath(name); err == nil {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		why := "neither podman nor docker is on PATH, so the PostgreSQL container of the test cannot start; install one, or set " +
			server.Variable + " to a local server"
		if os.Getenv(NoContainersVariable) == "1" {
			return "", "skip: " + why + " (" + NoContainersVariable + "=1)"
		}
		return "", why + ". Set " + NoContainersVariable + "=1 to skip these tests instead"
	}
	var errs []string
	for _, path := range found {
		got, err := runVersion(path, server)
		if err == nil {
			return got, ""
		}
		errs = append(errs, err.Error())
	}
	return "", "start the PostgreSQL container of " + server.Variable + ": " + strings.Join(errs, "; then: ")
}

// runVersion starts a container of the server's image with the tool, as localtest starts the servers of the version
// tests: as the image's user postgres (uid 70), with no capability, its data on a tmpfs, published on 127.0.0.1 at a
// free port, and with the time limit of run. Reap takes it, so Main removes it and a killed binary leaves none. It
// waits until the server accepts TCP connections inside it, and gives the superuser URL.
func runVersion(path string, server VersionServer) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startLimit)
	defer cancel()
	password := suffix() + suffix()
	life := defaultLife
	if f := flag.Lookup("test.timeout"); f != nil {
		if d, err := time.ParseDuration(f.Value.String()); err == nil && d > 0 {
			life = d + time.Minute
		}
	}
	name := fmt.Sprintf("stego-pgtest-version-%d-%s", os.Getpid(), suffix())
	args := []string{"run", "--detach", "--rm", "--name", name,
		"--user", "70:70", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", "2g", "--cpus", "2", "--pids-limit", "1024", "--shm-size", "256m",
		"--tmpfs", "/var/lib/postgresql:rw,size=1536m,mode=1777",
		"--tmpfs", "/var/run/postgresql:rw,size=8m,mode=1777",
		"--publish", "127.0.0.1::5432",
		// The password is in the environment of the tool, not in its arguments, which any local user can read.
		"--env", "POSTGRES_PASSWORD",
		"--env", strings.TrimSpace("POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust " + server.InitdbArgs),
		"--entrypoint", "timeout",
		server.Image,
		fmt.Sprintf("%ds", int(life.Seconds())), "docker-entrypoint.sh", "postgres",
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off", "-c", "max_connections=300"}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD="+password)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_, _ = command(context.Background(), path, "rm", "--force", name)
		return "", fmt.Errorf("%s run: %v: %s", path, err, strings.TrimSpace(stderr.String()))
	}
	Reap(path, name)
	return ready(ctx, path, name, password)
}

// suffix is 12 random hexadecimal digits.
func suffix() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
