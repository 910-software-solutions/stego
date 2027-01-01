package browser

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/health"
	telemetry "github.com/910-software-solutions/stego/registry/runtime/tracing"
)

// link is a loopback port in front of a part of the start, such as the database. While it is cut, nothing listens on
// the port, so each connection is refused, as when the part is down.
type link struct {
	t            *testing.T
	addr, target string
	mu           sync.Mutex
	listener     net.Listener
	open         map[net.Conn]bool
	// taken counts the connections of all time.
	taken int
}

// newLink gives a link to target that is cut.
func newLink(t *testing.T, target string) *link {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer free.Close()
	return &link{t: t, addr: free.Addr().String(), target: target, open: map[net.Conn]bool{}}
}

// join makes the link pass connections.
func (l *link) join() {
	l.t.Helper()
	listener, err := net.Listen("tcp", l.addr)
	if err != nil {
		l.t.Fatal(err)
	}
	l.mu.Lock()
	l.listener = listener
	l.mu.Unlock()
	l.t.Cleanup(l.cut)
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", l.target)
			if err != nil {
				client.Close()
				continue
			}
			l.mu.Lock()
			l.taken++
			l.open[client], l.open[server] = true, true
			l.mu.Unlock()
			pass := func(to, from net.Conn) {
				io.Copy(to, from)
				to.Close()
				l.mu.Lock()
				delete(l.open, to)
				l.mu.Unlock()
			}
			go pass(server, client)
			go pass(client, server)
		}
	}()
}

// count gives the connections of all time and the open ends of connections.
func (l *link) count() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.taken, len(l.open)
}

// cut closes the port and each connection.
func (l *link) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener != nil {
		l.listener.Close()
		l.listener = nil
	}
	for c := range l.open {
		c.Close()
		delete(l.open, c)
	}
}

// behind puts a cut link in front of the provider: each address of its document is that of the link from now on.
func (f *fakeOIDC) behind(t *testing.T) *link {
	t.Helper()
	l := newLink(t, f.server.Listener.Addr().String())
	f.server.URL = "https://" + l.addr
	return l
}

// answers sets what the provider answers in place of its discovery document: answer gets the good document. Nil gives
// the good document again.
func (f *fakeOIDC) answers(answer func(w http.ResponseWriter, document map[string]any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.document = answer
}

func status(code int) func(http.ResponseWriter, map[string]any) {
	return func(w http.ResponseWriter, _ map[string]any) {
		w.WriteHeader(code)
		io.WriteString(w, `{"error":"private-provider-text"}`)
	}
}

// startSettings gives the settings of a backend for the provider and the key, with no backend built.
func startSettings(t *testing.T, oidc *fakeOIDC, key []byte) options {
	t.Helper()
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(upstream.Close)
	return options{Origin: origin, Upstream: upstream.URL, UpstreamCA: trust(t, upstream), Issuer: oidc.server.URL, IssuerCA: trust(t, oidc.server), ClientID: clientID,
		SecretFile: privateFile(t, "secret", []byte(secret)), KeyFile: privateFile(t, "key", []byte(base64.StdEncoding.EncodeToString(key)))}
}

// lockedLog holds the output of a process.
type lockedLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(p)
}
func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.data.String() }

// events gives the attributes of each line of the log with the event.
func events(log, event string) []map[string]any {
	var found []map[string]any
	for _, line := range strings.Split(log, "\n") {
		var record struct {
			Event      string         `json:"event.name"`
			Attributes map[string]any `json:"attributes"`
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.Event == event {
			found = append(found, record.Attributes)
		}
	}
	return found
}

// process is the service binary of the generated project.
type process struct {
	log    *lockedLog
	exited chan error
	cmd    *exec.Cmd
	base   string
	client *http.Client
}

// runService starts the binary with the database at dsn and the provider.
func runService(t *testing.T, dsn string, oidc *fakeOIDC) *process {
	t.Helper()
	binary := os.Getenv("STEGO_TEST_BROWSER_BINARY")
	if binary == "" {
		t.Fatal("STEGO_TEST_BROWSER_BINARY names no binary of the generated service")
	}
	certificate := oidc.server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(newLink(t, "").addr)
	if err != nil {
		t.Fatal(err)
	}
	o := startSettings(t, oidc, bytes.Repeat([]byte{7}, 32))
	p := &process{log: &lockedLog{}, exited: make(chan error, 1), cmd: exec.Command(binary), base: "https://127.0.0.1:" + port, client: &http.Client{Transport: oidc.server.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	p.cmd.Env = []string{"PORT=" + port, "DATABASE_URL=" + dsn, "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1",
		"STEGO_HTTP_TLS_CERT=" + privateFile(t, "tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"STEGO_HTTP_TLS_KEY=" + privateFile(t, "tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		"STEGO_BROWSER_ORIGIN=" + o.Origin, "STEGO_BROWSER_API_URL=" + o.Upstream, "STEGO_BROWSER_API_CA_FILE=" + o.UpstreamCA, "STEGO_BROWSER_ISSUER=" + o.Issuer,
		"STEGO_BROWSER_ISSUER_CA_FILE=" + o.IssuerCA, "STEGO_BROWSER_CLIENT_ID=" + o.ClientID, "STEGO_BROWSER_CLIENT_SECRET_FILE=" + o.SecretFile, "STEGO_BROWSER_SESSION_KEY_FILE=" + o.KeyFile}
	p.cmd.Stdout, p.cmd.Stderr = p.log, p.log
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { p.exited <- p.cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			p.cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("service log:\n%s", p.log)
		}
	})
	return p
}

// ask gets a path of the service at the host of the console; status 0 when it does not answer.
func (p *process) ask(path string) (int, http.Header, string) {
	r, err := http.NewRequest("GET", p.base+path, nil)
	if err != nil {
		return 0, nil, err.Error()
	}
	r.Host, r.Header = strings.TrimPrefix(origin, "https://"), http.Header{"Sec-Fetch-Site": {"same-origin"}}
	response, err := p.client.Do(r)
	if err != nil {
		return 0, nil, err.Error()
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, response.Header, string(body)
}

// kubelet gets a path as the kubelet sends a probe: to the address of the pod, with its own user agent and no check of the
// certificate. It gives the status; 0 when the service does not answer.
func (p *process) kubelet(scheme, path string) int {
	r, err := http.NewRequest("GET", scheme+"://"+strings.TrimPrefix(p.base, "https://")+path, nil)
	if err != nil {
		return 0
	}
	r.Header.Set("User-Agent", "kube-probe/1.33")
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	response, err := client.Do(r)
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	return response.StatusCode
}

// waitsFor waits for the line number n of the wait and checks what it names.
func (p *process) waitsFor(t *testing.T, n int, stage, fault, object string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); len(events(p.log.String(), health.WaitEvent)) < n; time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-p.exited:
			t.Fatalf("the process stopped while %s is away: %v", object, err)
		default:
		}
		require(t, time.Now().Before(deadline), "the process does not wait for "+object)
	}
	line := events(p.log.String(), health.WaitEvent)[n-1]
	if line["stego.stage"] != stage || line["stego.fault"] != fault || line["stego.object"] != object || line["stego.remedy"] == nil || line["stego.cause"] == nil {
		t.Fatalf("the line of the wait is %v, want the stage %s, the fault %s, the object %s, a remedy and a cause", line, stage, fault, object)
	}
}

// away checks the probes and the routes for some tries of the start.
func (p *process) away(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if code, _, body := p.ask("/livez"); code != 200 {
			t.Fatalf("/livez answered %d %s while the start waits, want 200", code, body)
		}
		if code, _, body := p.ask("/readyz"); code != 503 || body != "not ready: the service starts\n" {
			t.Fatalf("/readyz answered %d %q while the start waits, want 503 and the fixed reason", code, body)
		}
		for _, path := range []string{"/", "/auth/session", "/auth/login", "/auth/callback?code=a&state=b", "/auth/logout", apiPrefix + "/records"} {
			if code, header, body := p.ask(path); code != 503 || header.Get("Retry-After") == "" || len(header.Values("Set-Cookie")) != 0 || !strings.Contains(body, "the service starts") {
				t.Fatalf("%s answered %d %v %s while the start waits, want 503 of the gate with Retry-After and no cookie", path, code, header, body)
			}
		}
	}
}

// ready waits until the service is ready and checks that its handler answers.
func (p *process) ready(t *testing.T) {
	t.Helper()
	began := time.Now()
	for {
		code, _, body := p.ask("/readyz")
		if code == 200 {
			break
		}
		if time.Since(began) > 15*time.Second {
			t.Fatalf("the service is not ready 15 s after the part is back: %d %s", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("ready %v after the part is back", time.Since(began).Round(10*time.Millisecond))
	if code, _, body := p.ask("/auth/session"); code != 200 || !strings.Contains(body, `"authenticated":false`) {
		t.Fatalf("/auth/session answered %d %s after the start", code, body)
	}
	if code, header, _ := p.ask("/auth/login"); code != 302 || len(header.Values("Set-Cookie")) == 0 {
		t.Fatalf("/auth/login answered %d %v after the start, want a login", code, header)
	}
	if len(events(p.log.String(), health.WaitEndEvent)) == 0 {
		t.Error("the log does not tell that the wait ended")
	}
	if log := p.log.String(); strings.Contains(log, "private-") || strings.Contains(log, secret) || strings.Contains(log, "service.failed") {
		t.Error("the log shows a private text or a failure")
	}
	// The probes of the Kubernetes base use HTTPS (ST-DLV-UC07-R03-T14), since the server refuses plain HTTP.
	for _, path := range []string{"/livez", "/readyz"} {
		if secure, plain := p.kubelet("https", path), p.kubelet("http", path); secure != 200 || plain != 400 {
			t.Errorf("the probe %s of the kubelet got %d over HTTPS and %d over HTTP, want 200 and 400", path, secure, plain)
		}
	}
}

// through gives the connection string of the runtime login through the link.
func through(t *testing.T, db *sql.DB, l *link) string {
	t.Helper()
	u, err := url.Parse(runtimeURL(db))
	if err != nil {
		t.Fatal(err)
	}
	l.target, u.Host = u.Host, l.addr
	return u.String()
}

func runtimeURL(db *sql.DB) string {
	raw, _ := schemaFixtures.Load(db)
	return raw.(schemaFixture).runtimeURL
}

// silent takes the connections of the address of the link and answers nothing until the returned function runs.
func silent(t *testing.T, l *link) func() {
	t.Helper()
	listener, err := net.Listen("tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	return sync.OnceFunc(func() {
		listener.Close()
		<-done
		for _, c := range held {
			c.Close()
		}
	})
}

func TestBrowserServiceWaits(t *testing.T) {
	t.Run("ST-SUP-RP14-LC26-T14 The browser service binary waits, alive and not ready, for its database, its session table and its identity provider, and serves when they are back", func(t *testing.T) {
		const table = "public.stego_browser_sessions"
		t.Run("the session table", func(t *testing.T) {
			db := database(t)
			p := runService(t, runtimeURL(db), provider(t))
			p.waitsFor(t, 1, "database.schema", "table", table)
			p.away(t)
			require(t, len(events(p.log.String(), health.WaitEvent)) == 1, "the process wrote more than one line of the wait in some seconds")
			migrate(t, db)
			p.ready(t)
		})
		t.Run("the identity provider", func(t *testing.T) {
			db := database(t)
			migrate(t, db)
			oidc := provider(t)
			l := oidc.behind(t)
			p := runService(t, runtimeURL(db), oidc)
			p.waitsFor(t, 1, "browser.discovery", "authn.discovery", "discovery_document")
			p.away(t)
			l.join()
			p.ready(t)
		})
		t.Run("an identity provider that answers nothing", func(t *testing.T) {
			db := database(t)
			migrate(t, db)
			oidc := provider(t)
			l := oidc.behind(t)
			free := silent(t, l)
			defer free()
			p := runService(t, runtimeURL(db), oidc)
			p.waitsFor(t, 1, "browser.discovery", "authn.discovery", "discovery_document")
			p.away(t)
			free()
			l.join()
			p.ready(t)
		})
		t.Run("an identity provider that answers 503 and then 429", func(t *testing.T) {
			db := database(t)
			migrate(t, db)
			oidc := provider(t)
			oidc.answers(status(503))
			p := runService(t, runtimeURL(db), oidc)
			p.waitsFor(t, 1, "browser.discovery", "authn.discovery", "discovery_document")
			oidc.answers(status(429))
			p.away(t)
			oidc.answers(nil)
			p.ready(t)
		})
		// Each part is away at the start, and the database goes away again while the start waits for the table.
		t.Run("one part after the other", func(t *testing.T) {
			db, oidc := database(t), provider(t)
			identity, data := oidc.behind(t), newLink(t, "")
			p := runService(t, through(t, db, data), oidc)
			p.waitsFor(t, 1, "database.ping", "database.connection", "database")
			data.join()
			p.waitsFor(t, 2, "database.schema", "table", table)
			data.cut()
			p.waitsFor(t, 3, "database.access", "database.connection", "database")
			p.away(t)
			migrate(t, db)
			data.join()
			p.waitsFor(t, 4, "browser.discovery", "authn.discovery", "discovery_document")
			p.away(t)
			identity.join()
			p.ready(t)
			require(t, len(events(p.log.String(), "service.start.completed")) == 1, "the log does not tell one time that the start completed")
		})
	})

	t.Run("ST-SUP-RP14-LC26-T15 A browser service binary that is told to stop while it waits for its session table or its identity provider ends at once with the exit code 0", func(t *testing.T) {
		for name, start := range map[string]func(t *testing.T) *process{
			"the session table": func(t *testing.T) *process {
				p := runService(t, runtimeURL(database(t)), provider(t))
				p.waitsFor(t, 1, "database.schema", "table", "public.stego_browser_sessions")
				return p
			},
			// The stop comes in a try that waits for an answer.
			"an identity provider that answers nothing": func(t *testing.T) *process {
				db, oidc := database(t), provider(t)
				migrate(t, db)
				t.Cleanup(silent(t, oidc.behind(t)))
				p := runService(t, runtimeURL(db), oidc)
				p.waitsFor(t, 1, "browser.discovery", "authn.discovery", "discovery_document")
				return p
			},
		} {
			t.Run(name, func(t *testing.T) {
				p := start(t)
				began := time.Now()
				if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-p.exited:
					if err != nil || time.Since(began) > 2*time.Second || len(events(p.log.String(), "service.failed")) != 0 {
						t.Fatalf("the process ended after %v with %v, want the exit code 0 at once and no failure record", time.Since(began), err)
					}
				case <-time.After(20 * time.Second):
					t.Fatal("the process does not stop while it waits")
				}
			})
		}
	})
}

// waitLines is a log handler that gives each line of a wait to its channel.
type waitLines chan map[string]string

func (waitLines) Enabled(context.Context, slog.Level) bool { return true }
func (w waitLines) WithAttrs([]slog.Attr) slog.Handler     { return w }
func (w waitLines) WithGroup(string) slog.Handler          { return w }
func (w waitLines) Handle(_ context.Context, r slog.Record) error {
	line := map[string]string{}
	r.Attrs(func(a slog.Attr) bool { line[a.Key] = a.Value.String(); return true })
	if line["event.name"] == health.WaitEvent {
		w <- line
	}
	return nil
}

// watchWaits gives the lines of the waits of this process.
func watchWaits(t *testing.T) waitLines {
	t.Helper()
	before, lines := slog.Default(), make(waitLines, 64)
	slog.SetDefault(slog.New(lines))
	t.Cleanup(func() { slog.SetDefault(before) })
	return lines
}

func (w waitLines) next(t *testing.T, object string) {
	t.Helper()
	select {
	case line := <-w:
		require(t, line["object"] == object, "the start waits for "+line["object"]+", want "+object)
	case <-time.After(20 * time.Second):
		t.Fatal("the start does not wait for " + object)
	}
}

func TestBrowserStartStopsWhileItWaits(t *testing.T) {
	t.Run("ST-SUP-RC02-OC72-T02 A start that is told to stop while it waits leaves no connection, no goroutine and no session key", func(t *testing.T) {
		lines := watchWaits(t)
		stopped := func(err error) bool { return errors.Is(err, health.ErrStopped) && errors.Is(err, context.Canceled) }
		// wait runs start until it waits for the object, checks the wait, and stops it.
		wait := func(t *testing.T, object string, start func(context.Context) error, check func()) {
			t.Helper()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ended := make(chan error, 1)
			go func() { ended <- start(ctx) }()
			lines.next(t, object)
			check()
			cancel()
			select {
			case err := <-ended:
				require(t, stopped(err), "the start that was told to stop gave another error")
			case <-time.After(5 * time.Second):
				t.Fatal("the start does not stop while it waits")
			}
		}
		zero := make([]byte, 32)
		for name, part := range map[string]struct {
			object string
			db     func(t *testing.T) *sql.DB
		}{
			"no session table": {"public.stego_browser_sessions", database},
			"no database": {"database", func(t *testing.T) *sql.DB {
				db, err := sql.Open("pgx", through(t, database(t), newLink(t, "")))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				return db
			}},
		} {
			t.Run(name, func(t *testing.T) {
				db := part.db(t)
				keys := [][]byte{bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)}
				cleared := func() {
					require(t, bytes.Equal(keys[0], zero) && bytes.Equal(keys[1], zero), "a session key stays in memory")
				}
				wait(t, part.object, func(ctx context.Context) error {
					s, err := openStore(ctx, db, keys)
					require(t, s == nil || err == nil, "a start that stopped gave a store")
					return err
				}, cleared)
				cleared()
				require(t, db.Stats().InUse == 0, "the start that stopped holds a connection of the database")
			})
		}
		t.Run("no identity provider", func(t *testing.T) {
			db := database(t)
			migrate(t, db)
			oidc := provider(t)
			var mu sync.Mutex
			tries := 0
			oidc.answers(func(w http.ResponseWriter, d map[string]any) { mu.Lock(); tries++; mu.Unlock(); status(503)(w, d) })
			asked := func() int { mu.Lock(); defer mu.Unlock(); return tries }
			l := oidc.behind(t)
			l.join()
			o := startSettings(t, oidc, bytes.Repeat([]byte{7}, 32))
			before := runtime.NumGoroutine()
			wait(t, "discovery_document", func(ctx context.Context) error {
				b, err := newBackend(ctx, db, o)
				require(t, b == nil, "a start that stopped gave a backend")
				return err
			}, func() {
				for deadline := time.Now().Add(20 * time.Second); asked() < 6; time.Sleep(time.Millisecond) {
					require(t, time.Now().Before(deadline), "the start does not ask the provider again")
				}
			})
			eventually(t, func() bool { _, open := l.count(); return open == 0 }, "the start that stopped keeps a connection of the provider")
			taken, _ := l.count()
			require(t, taken == asked(), "a try took more or less than one connection of the provider")
			eventually(t, func() bool { return runtime.NumGoroutine() <= before+2 }, "the start that stopped keeps goroutines")
			require(t, db.Stats().InUse == 0, "the start that stopped holds a connection of the database")
		})
	})
}

func TestBrowserStartWaitTelemetry(t *testing.T) {
	t.Run("ST-SUP-RC02-OC52-T04 A start that waits writes one completion record for each stage, and only the first try of a part has telemetry", func(t *testing.T) {
		if os.Getenv("STEGO_TEST_WAIT_CHILD") != "" {
			for _, entry := range os.Environ() {
				if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "OTEL_") || name == "STEGO_OTEL_TOKEN_FILE" {
					t.Setenv(name, "")
				}
			}
			r, err := telemetry.NewRuntime("browser")
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			lines := watchWaits(t)
			db, oidc := database(t), provider(t)
			oidc.answers(status(503))
			o := startSettings(t, oidc, bytes.Repeat([]byte{7}, 32))
			built := make(chan error, 1)
			go func() {
				b, err := newBackend(r.Context(context.Background()), db, o)
				if b != nil {
					b.Close()
				}
				built <- err
			}()
			lines.next(t, "public.stego_browser_sessions")
			time.Sleep(time.Second)
			migrate(t, db)
			lines.next(t, "discovery_document")
			time.Sleep(2 * time.Second)
			oidc.answers(nil)
			if err := <-built; err != nil {
				t.Fatal(err)
			}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBrowserStartWaitTelemetry$", "-test.count=1")
		cmd.Env = append(os.Environ(), "STEGO_TEST_WAIT_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("the start that waits failed: %v\n%s", err, output)
		}
		var stages []string
		for _, line := range events(string(output), "startup.step.completed") {
			require(t, line["stego.outcome"] == "success", "a stage of a start that waited did not end with success")
			stages = append(stages, line["stego.startup.stage"].(string))
		}
		if want := "browser.configuration browser.session_keys browser.session_schema browser.upstream browser.discovery browser.authorization browser.routes"; strings.Join(stages, " ") != want {
			t.Fatalf("the start that waited completed the stages %v, want each one time: %s", stages, want)
		}
		if bytes.Contains(output, []byte("private-provider-text")) {
			t.Fatal("the log shows a text of the provider")
		}
		type key struct{}
		var seen []bool
		if _, err := awaitPart(context.WithValue(context.Background(), key{}, true), "browser.discovery", func(int) {}, func(ctx context.Context) (int, error) {
			seen = append(seen, ctx.Value(key{}) != nil)
			if len(seen) < 4 {
				return 0, syscall.ECONNREFUSED
			}
			return 0, nil
		}); err != nil || len(seen) != 4 || !seen[0] || seen[1] || seen[2] || seen[3] {
			t.Fatalf("the tries of a wait had the values of the start %v (%v), want the first one alone", seen, err)
		}
	})
}

// oldServer is a PostgreSQL server of a version that the session table does not take. It refuses each query but that
// of the version and that of the login, as the catalog of such a server has other columns.
type oldServer struct{}

func (oldServer) Connect(context.Context) (driver.Conn, error) { return oldServer{}, nil }
func (oldServer) Driver() driver.Driver                        { return nil }
func (oldServer) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("private-unused") }
func (oldServer) Close() error                                 { return nil }
func (oldServer) Begin() (driver.Tx, error)                    { return oldServer{}, nil }
func (oldServer) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return oldServer{}, nil
}
func (oldServer) Commit() error   { return nil }
func (oldServer) Rollback() error { return nil }
func (oldServer) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (oldServer) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case query == "SELECT current_user":
		return &oneRow{value: "runtime"}, nil
	case strings.HasPrefix(query, "SELECT current_setting('server_version_num')"):
		return &oneRow{value: false}, nil
	}
	return nil, errors.New("private-undefined-column")
}

type oneRow struct {
	value driver.Value
	read  bool
}

func (*oneRow) Columns() []string { return []string{"value"} }
func (*oneRow) Close() error      { return nil }
func (r *oneRow) Next(out []driver.Value) error {
	if r.read {
		return io.EOF
	}
	r.read, out[0] = true, r.value
	return nil
}

func TestBrowserStartRefusals(t *testing.T) {
	lines := watchWaits(t)
	const sessions = "public.stego_browser_sessions"
	type fault interface {
		FaultClass() string
		FaultObject() string
		FaultRemedy() string
	}
	refused := func(t *testing.T, db *sql.DB, o options, class, object, remedy, cause string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		b, err := newBackend(ctx, db, o)
		if err == nil {
			b.Close()
			t.Fatal("the start took the fault")
		}
		require(t, !errors.Is(err, health.ErrStopped) && len(lines) == 0, "the start waited for a fault that a person must repair")
		var named fault
		if !errors.As(err, &named) || named.FaultClass() != class || named.FaultObject() != object || !strings.Contains(named.FaultRemedy(), remedy) {
			t.Fatalf("the refusal %v names %v, want the class %s, the object %s and a remedy that holds %q", err, named, class, object, remedy)
		}
		for _, c := range named.FaultRemedy() {
			require(t, c >= ' ' && c <= '~' && len(named.FaultRemedy()) <= 512, "the failure record drops the remedy")
		}
		var caused interface{ CauseClass() string }
		if got := errors.As(err, &caused); cause != "" && (!got || caused.CauseClass() != cause) {
			t.Fatalf("the refusal %v names no cause %s", err, cause)
		}
		for _, text := range []string{"private-", "127.0.0.1", secret, o.Issuer, o.SecretFile} {
			require(t, !strings.Contains(err.Error(), text), "the text of the refusal shows a private text: "+err.Error())
		}
	}
	oidc := provider(t)
	settings := startSettings(t, oidc, bytes.Repeat([]byte{7}, 32))

	t.Run("ST-SUP-RC02-OC57-T06 A start stops at once for each fault of the database that a person must repair and names the class, the object and a remedy, with no text of the database", func(t *testing.T) {
		for _, c := range []struct {
			name string
			// made tells whether the migration Job ran before the change, and admin whether the administrator makes the
			// change, and not the owner. LOGIN and OWNER in the change name the two roles.
			made, admin                  bool
			change, class, object, cause string
		}{
			{"another column", true, false, "ALTER TABLE " + sessions + " ADD COLUMN private_column text", "column", sessions, ""},
			{"no constraint", true, false, "ALTER TABLE " + sessions + " DROP CONSTRAINT stego_browser_sessions_payload_check", "constraint", "stego_browser_sessions_payload_check", ""},
			{"no index", true, false, "DROP INDEX public.stego_browser_sessions_expiry", "index", "stego_browser_sessions_expiry", ""},
			{"another owner of the table", true, true, "ALTER TABLE " + sessions + " OWNER TO CURRENT_USER", "table", sessions, ""},
			{"a right of the table that is not granted", true, false, "REVOKE ALL ON " + sessions + " FROM LOGIN", "grant", sessions, ""},
			{"a right of the table that is granted to all", true, false, "GRANT SELECT ON " + sessions + " TO PUBLIC", "grant", sessions, ""},
			// A relation of another kind with the name of the table is not a table that is missing.
			{"a view in place of the table", false, false, "CREATE VIEW " + sessions + " AS SELECT 1 AS private_column; GRANT SELECT ON " + sessions + " TO LOGIN", "table", sessions, ""},
			{"a sequence in place of the table", false, false, "CREATE SEQUENCE " + sessions, "grant", sessions, ""},
			// The session table is not there, and a login that fails the role check must not wait for it.
			{"a login with another right, and no table", false, true, "ALTER ROLE LOGIN CREATEDB", "login", sessions, ""},
			{"an owner that can log in, and no table", false, true, "ALTER ROLE OWNER LOGIN", "owner", sessions, ""},
			{"a login that can make tables, and no table", false, false, "GRANT CREATE ON SCHEMA public TO LOGIN", "grant", sessions, ""},
		} {
			t.Run(c.name, func(t *testing.T) {
				db := database(t)
				raw, _ := schemaFixtures.Load(db)
				fixture := raw.(schemaFixture)
				if c.made {
					migrate(t, db)
				}
				by := fixture.owner
				if c.admin {
					admin, err := sql.Open("pgx", fixture.adminURL)
					if err != nil {
						t.Fatal(err)
					}
					defer admin.Close()
					by = admin
				}
				change := strings.Replace(strings.Replace(c.change, "TO LOGIN", "TO "+fixture.user, 1), "FROM LOGIN", "FROM "+fixture.user, 1)
				change = strings.Replace(strings.Replace(change, "ROLE LOGIN", "ROLE "+fixture.user, 1), "ROLE OWNER", "ROLE "+strings.TrimSuffix(fixture.user, "_login")+"_owner", 1)
				if _, err := by.ExecContext(context.Background(), change); err != nil {
					t.Fatal(err)
				}
				refused(t, db, settings, c.class, c.object, "", c.cause)
			})
		}
		t.Run("a PostgreSQL version out of range", func(t *testing.T) {
			db := sql.OpenDB(oldServer{})
			defer db.Close()
			refused(t, db, settings, "table", sessions, "PostgreSQL 16, 17 or 18", "version_not_supported")
		})
		t.Run("a login that the database refuses", func(t *testing.T) {
			u, err := url.Parse(runtimeURL(database(t)))
			if err != nil {
				t.Fatal(err)
			}
			u.User = url.UserPassword("private_nobody", "private-password")
			db, err := sql.Open("pgx", u.String())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			refused(t, db, settings, "database.authentication", "database", "DATABASE_URL", "")
		})
		t.Run("an error of the database that is not known", func(t *testing.T) {
			db := database(t)
			db.Close()
			refused(t, db, settings, "database.connection", "database", "DATABASE_URL", "")
		})
	})
	t.Run("ST-SUP-RC02-OC72-T01 A start stops at once for an identity provider and a setting of it that a person must repair and names the class, the object and a remedy, with no text of the provider", func(t *testing.T) {
		db := database(t)
		migrate(t, db)
		plain := httptest.NewServer(http.NotFoundHandler())
		defer plain.Close()
		for name, c := range map[string]struct {
			set                          func(o *options)
			class, object, remedy, cause string
		}{
			"an issuer with a query":          {func(o *options) { o.Issuer += "?private-query" }, "browser.settings", "stego_browser_issuer", "no query", ""},
			"no client ID":                    {func(o *options) { o.ClientID = "" }, "browser.settings", "stego_browser_client_id", "STEGO_BROWSER_CLIENT_ID", ""},
			"a client ID with a space":        {func(o *options) { o.ClientID = "private- id" }, "browser.settings", "stego_browser_client_id", "STEGO_BROWSER_CLIENT_ID", ""},
			"no client secret":                {func(o *options) { o.SecretFile = filepath.Join(t.TempDir(), "private-none") }, "browser.settings", "stego_browser_client_secret_file", "STEGO_BROWSER_CLIENT_SECRET_FILE", ""},
			"a client secret that is short":   {func(o *options) { o.SecretFile = privateFile(t, "short", []byte("private-")) }, "browser.settings", "stego_browser_client_secret_file", "16 characters", ""},
			"no CA file of the provider":      {func(o *options) { o.IssuerCA = filepath.Join(t.TempDir(), "private-none") }, "browser.settings", "stego_browser_issuer_ca_file", "STEGO_BROWSER_ISSUER_CA_FILE", ""},
			"a certificate of another CA":     {func(o *options) { o.IssuerCA = otherCA(t) }, "authn.discovery", "discovery_document", "STEGO_BROWSER_ISSUER_CA_FILE", "certificate_refused"},
			"a provider that serves no HTTPS": {func(o *options) { o.Issuer = strings.Replace(plain.URL, "http:", "https:", 1) }, "authn.discovery", "discovery_document", "over HTTPS", "refused"},
		} {
			t.Run(name, func(t *testing.T) {
				o := settings
				c.set(&o)
				refused(t, db, o, c.class, c.object, c.remedy, c.cause)
			})
		}
		change := func(key string, value any) func(http.ResponseWriter, map[string]any) {
			return func(w http.ResponseWriter, document map[string]any) {
				document[key] = value
				json.NewEncoder(w).Encode(document)
			}
		}
		text := func(body string) func(http.ResponseWriter, map[string]any) {
			return func(w http.ResponseWriter, _ map[string]any) { io.WriteString(w, body) }
		}
		for name, c := range map[string]struct {
			answer func(http.ResponseWriter, map[string]any)
			remedy string
		}{
			"another issuer":                {change("issuer", "https://private-issuer.example.test"), "byte for byte"},
			"an issuer with one more slash": {change("issuer", oidc.server.URL+"/"), "byte for byte"},
			"the status 400":                {status(400), "answers 200"},
			"the status 403":                {status(403), "answers 200"},
			"the status 404":                {status(404), "answers 200"},
			"the status 501":                {status(501), "answers 200"},
			"a redirect": {func(w http.ResponseWriter, _ map[string]any) {
				w.Header().Set("Location", "/private-")
				w.WriteHeader(302)
			}, "no redirect"},
			"a document that is no JSON":              {text("<html>private-</html>"), "must be JSON"},
			"a document that is another JSON":         {text(`["private-"]`), "must be JSON"},
			"a document that is too long":             {text(`{"private-":"` + strings.Repeat("a", 65536) + `"}`), "must be JSON"},
			"no token endpoint":                       {change("token_endpoint", ""), "token, key and revocation endpoints"},
			"a key address with no HTTPS":             {change("jwks_uri", "http://private-.example.test/keys"), "token, key and revocation endpoints"},
			"an authorization address of the console": {change("authorization_endpoint", origin+":8443/private-"), "another host than the console"},
			"no S256 PKCE":                            {change("code_challenge_methods_supported", []string{"plain"}), "S256 PKCE"},
		} {
			t.Run(name, func(t *testing.T) {
				oidc.answers(c.answer)
				defer oidc.answers(nil)
				refused(t, db, settings, "authn.discovery", "discovery_document", c.remedy, "refused")
			})
		}
		t.Run("a logout endpoint that is not usable", func(t *testing.T) {
			console, _ := url.Parse(origin)
			for _, address := range []string{"", "http://id.example.test/private-", "https://id.example.test/?private-", origin + ":8443/private-", "https://private-{}.example.test/"} {
				p := &oauthProvider{metadata: oauthMetadata{EndSession: address}, options: settings}
				_, _, err := p.logoutTarget(console)
				var named fault
				require(t, errors.As(err, &named) && named.FaultClass() == "authn.discovery" && named.FaultObject() == "discovery_document" && strings.Contains(named.FaultRemedy(), "end_session_endpoint"), "a refused logout endpoint names no fault")
				require(t, !strings.Contains(err.Error(), "private-") && !health.Transient(err), "a refused logout endpoint shows its address or makes the start wait")
			}
		})
	})
}

// otherCA gives the file of a certificate authority that did not sign the certificate of the provider.
func otherCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return privateFile(t, "other-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}))
}
