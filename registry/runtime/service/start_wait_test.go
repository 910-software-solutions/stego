package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	runtimehealth "github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// partLink is a loopback port in front of a part of the service. While it is cut, each connection is refused.
type partLink struct {
	addr, target string
	mu           sync.Mutex
	listener     net.Listener
	open         []net.Conn
	accepted     int
}

func newPartLink(t *testing.T, target string) *partLink {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &partLink{addr: listener.Addr().String(), target: target}
	_ = listener.Close()
	t.Cleanup(l.cut)
	return l
}

func (l *partLink) join(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.listener = listener
	l.mu.Unlock()
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", l.target)
			if err != nil {
				_ = client.Close()
				continue
			}
			l.mu.Lock()
			l.open, l.accepted = append(l.open, client, server), l.accepted+1
			l.mu.Unlock()
			go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
			go func() { _, _ = io.Copy(client, server); _ = client.Close() }()
		}
	}()
}

func (l *partLink) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener != nil {
		_ = l.listener.Close()
		l.listener = nil
	}
	for _, c := range l.open {
		_ = c.Close()
	}
	l.open = nil
}

func (l *partLink) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.accepted
}

// at gives the connection string dsn with the address addr.
func at(t *testing.T, dsn, addr string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = addr
	return u.String()
}

// syncBuffer is a log that a test reads while the service writes it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// TestStartWaits proves the wait of NewWaiting and of Start for a part that is away.
func TestStartWaits(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	ctx := context.Background()
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{f.worker, f.relay} {
		if _, err := f.admin.ExecContext(ctx, "ALTER ROLE "+role+" LOGIN PASSWORD '"+rolePassword+"'"); err != nil {
			t.Fatal(err)
		}
	}
	signing := authntest.NewKey(t, "k1")
	settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
	logs := &syncBuffer{}
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	capture := func() { logs = &syncBuffer{}; slog.SetDefault(slog.New(otel.NewSlogHandler(logs))) }
	// waitFor waits until the log holds the line of a wait of the object.
	waitFor := func(t *testing.T, object string) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !strings.Contains(logs.String(), `"stego.object":"`+object+`"`); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no wait for %s:\n%s", object, logs)
			}
		}
	}

	t.Run("ST-SUP-RP14-LC26-T09 An outage of SpiceDB over many tries leaves no session, no goroutine and no release report, and asks the database once", func(t *testing.T) {
		capture()
		dbLink := newPartLink(t, hostOfDSN(t, settings.DatabaseURL))
		dbLink.join(t)
		spiceLink := newPartLink(t, endpoint)
		s := settings
		s.DatabaseURL, s.SpiceDB.Endpoint = at(t, settings.DatabaseURL, dbLink.addr), spiceLink.addr
		type result struct {
			svc *Service
			err error
		}
		goroutines := runtime.NumGoroutine()
		done := make(chan result, 1)
		go func() {
			svc, err := NewWaiting(ctx, s, parts(nil, nil), WorkerSettings{})
			done <- result{svc, err}
		}()
		waitFor(t, "spicedb")
		// The first try ended: each pool that it opened is closed. The later tries ask SpiceDB alone.
		asked := dbLink.count()
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if n := dbLink.count(); n != asked {
				t.Fatalf("an outage of SpiceDB asked the database %d more times", n-asked)
			}
			if n := runtime.NumGoroutine(); n > goroutines+25 {
				t.Fatalf("%d goroutines during the wait, %d before", n, goroutines)
			}
		}
		var sessions int
		if err := f.admin.QueryRow("SELECT count(*) FROM pg_stat_activity WHERE usename = $1 AND datname = current_database()", f.runtime).Scan(&sessions); err != nil {
			t.Fatal(err)
		}
		if sessions != 0 {
			t.Errorf("%d sessions of the runtime role stay open during the wait, want 0", sessions)
		}
		spiceLink.join(t)
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("the start gave %v after SpiceDB is back", r.err)
			}
			if err := r.svc.Close(); err != nil {
				t.Errorf("the service does not close: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("the start does not go on after SpiceDB is back:\n%s", logs)
		}
		if n := strings.Count(logs.String(), `"`+runtimehealth.WaitEvent+`"`); n != 1 {
			t.Errorf("the wait wrote %d lines, want 1", n)
		}
		if strings.Contains(logs.String(), key) || strings.Contains(logs.String(), spiceLink.addr) {
			t.Error("the log holds a value of a setting")
		}
		for deadline := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > goroutines+3; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d goroutines after the service closed, %d before", runtime.NumGoroutine(), goroutines)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC26-T10 The worker database that goes away between the start and the workers makes Start wait and not fail, and Start names the login that stays refused", func(t *testing.T) {
		capture()
		spiceLink := newPartLink(t, endpoint)
		spiceLink.join(t)
		s := settings
		s.SpiceDB.Endpoint = spiceLink.addr
		p := parts(nil, nil)
		p.Workers = workerParts(&recordingSink{}, &deliveries{})
		svc, err := New(ctx, s, p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		spiceLink.cut()
		login := f.loginURL(f.worker)
		link := newPartLink(t, hostOfDSN(t, login))
		config := StartConfig{Selection: modes.Selection{modes.Worker}, Workers: WorkerSettings{WorkerDatabaseURL: at(t, login, link.addr), RelayDatabaseURL: f.loginURL(f.relay)}}
		type result struct {
			workers *Workers
			err     error
		}
		done := make(chan result, 1)
		go func() { w, err := svc.Start(ctx, config); done <- result{w, err} }()
		waitFor(t, "worker_database")
		link.join(t)
		// SpiceDB went away too: the first write of the relay waits for it.
		waitFor(t, "spicedb")
		spiceLink.join(t)
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("Start gave %v after the worker database and SpiceDB are back", r.err)
			}
			if err := r.workers.Shutdown(ctx); err != nil {
				t.Errorf("the workers do not stop: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("Start does not go on after the worker database is back")
		}
		// A login that is refused stops the start at once, and the end of the context ends the wait.
		config.Workers.WorkerDatabaseURL = strings.Replace(login, rolePassword, "other", 1)
		var fault startFault
		if _, err := svc.Start(ctx, config); !errors.As(err, &fault) || fault.FaultObject() != "worker_database" || fault.FaultClass() != DatabaseAuthenticationFault {
			t.Errorf("a refused password of the worker database gave %v, want the fault %s of worker_database", err, DatabaseAuthenticationFault)
		}
		link.cut()
		config.Workers.WorkerDatabaseURL = at(t, login, link.addr)
		ending, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		if _, err := svc.Start(ending, config); !errors.Is(err, runtimehealth.ErrStopped) {
			t.Errorf("Start of a process that stops gave %v, want ErrStopped", err)
		}
	})

	t.Run("ST-SUP-RP14-LC26-T12 A migration that is missing after an outage of the database is named one time in the log", func(t *testing.T) {
		capture()
		link := newPartLink(t, hostOfDSN(t, settings.DatabaseURL))
		s := settings
		s.DatabaseURL = at(t, settings.DatabaseURL, link.addr)
		p := parts(nil, nil)
		p.Release = "zz_of_the_next_release"
		waiting, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := NewWaiting(waiting, s, p, WorkerSettings{}); done <- err }()
		waitFor(t, "database")
		link.join(t)
		waitFor(t, "migration_ledger")
		// The next tries ask the ledger again and again.
		time.Sleep(3 * time.Second)
		cancel()
		if err := <-done; !errors.Is(err, runtimehealth.ErrStopped) {
			t.Errorf("the start gave %v, want ErrStopped", err)
		}
		if n := strings.Count(logs.String(), `"service.start.migration_refused"`); n != 1 || !strings.Contains(logs.String(), p.Release) {
			t.Errorf("%d lines name the missing migration, want 1:\n%s", n, logs)
		}
	})

	t.Run("ST-SUP-RP14-LC26-T13 A list of providers that are all away writes one line for each provider, and the start waits for the one that is down in any order of the list", func(t *testing.T) {
		wrong, down := authntest.NewServer(t), authntest.NewServer(t)
		wrong.Publish(signing)
		wrong.SetDiscovery([]byte(`{"issuer":"https://other.example","jwks_uri":"` + wrong.URL() + `"}`))
		down.Fail(http.StatusServiceUnavailable)
		list := []SignInProvider{{Name: "wrong", Issuer: wrong.Issuer(""), CAFile: wrong.CAFile(t), Audience: "todo"},
			{Name: "down", Issuer: down.Issuer(""), CAFile: down.CAFile(t), Audience: "todo"}}
		for range 2 {
			capture()
			s := settings
			s.Issuer, s.Audience, s.KeysFile, s.Providers = "", "", "", slices.Clone(list)
			waiting, cancel := context.WithTimeout(ctx, 4*time.Second)
			svc, err := NewWaiting(waiting, s, parts(nil, nil), WorkerSettings{})
			cancel()
			if svc != nil || !errors.Is(err, runtimehealth.ErrStopped) {
				t.Errorf("with %s first the start gave %v, want a wait to its end", list[0].Name, err)
			}
			if n := strings.Count(logs.String(), `"`+ProviderAwayEvent+`"`); n != 2 {
				t.Errorf("with %s first the wait wrote %d lines of providers, want one for each of the 2", list[0].Name, n)
			}
			if n := strings.Count(logs.String(), `"`+runtimehealth.WaitEvent+`"`); n != 1 {
				t.Errorf("with %s first the wait wrote %d lines of the wait, want 1", list[0].Name, n)
			}
			slices.Reverse(list)
		}
	})
}

// hostOfDSN gives the address of the connection string dsn.
func hostOfDSN(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}
