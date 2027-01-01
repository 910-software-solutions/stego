package check

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"

	"github.com/example/service/out/internal/stegoruntime"
)

// link is a loopback port in front of a part of the service, such as the database. While it is cut, nothing listens
// on the port, so each connection is refused, as when the part is down.
type link struct {
	t      *testing.T
	addr   string
	target string

	mu       sync.Mutex
	listener net.Listener
	open     map[net.Conn]bool
}

// newLink gives a link to target that is cut.
func newLink(t *testing.T, target string) *link {
	return &link{t: t, addr: "127.0.0.1:" + freePort(t), target: target, open: map[net.Conn]bool{}}
}

// join makes the link pass connections.
func (l *link) join() {
	l.t.Helper()
	listener, err := net.Listen("tcp", l.addr)
	must(l.t, err)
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
				_ = client.Close()
				continue
			}
			l.mu.Lock()
			l.open[client], l.open[server] = true, true
			l.mu.Unlock()
			go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
			go func() { _, _ = io.Copy(client, server); _ = client.Close() }()
		}
	}()
}

// cut closes the port and each connection.
func (l *link) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener != nil {
		_ = l.listener.Close()
		l.listener = nil
	}
	for c := range l.open {
		_ = c.Close()
		delete(l.open, c)
	}
}

// replaced gives env with the variable name set to value, or without it when value is empty.
func replaced(env []string, name, value string) []string {
	var out []string
	for _, entry := range env {
		if !strings.HasPrefix(entry, name+"=") {
			out = append(out, entry)
		}
	}
	if value != "" {
		out = append(out, name+"="+value)
	}
	return out
}

// through gives the connection string dsn with the address addr.
func through(t *testing.T, dsn, addr string) string {
	u, err := url.Parse(dsn)
	must(t, err)
	u.Host = addr
	return u.String()
}

// hostOf gives the address of the connection string dsn.
func hostOf(t *testing.T, dsn string) string {
	u, err := url.Parse(dsn)
	must(t, err)
	return u.Host
}

// run starts the service binary with env, and gives its log, its exit and its process.
func (s *service) run(t *testing.T, env []string) (*lockedBuffer, chan error, *exec.Cmd) {
	t.Helper()
	log := &lockedBuffer{}
	process := exec.Command(os.Getenv("STEGO_EXAMPLE_BINARY"))
	process.Env, process.Stdout, process.Stderr = env, log, log
	must(t, process.Start())
	exited := make(chan error, 1)
	done := make(chan struct{})
	go func() { exited <- process.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = process.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = process.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("service log:\n%s", log)
		}
	})
	return log, exited, process
}

// ask gets a path of the service and gives its status, its Retry-After and its body; status 0 when it does not answer.
func ask(base, path string) (int, string, string) {
	response, err := http.Get(base + path)
	if err != nil {
		return 0, "", err.Error()
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, response.Header.Get("Retry-After"), string(body)
}

// waitLines gives the attributes of each line service.start.waiting of the log.
func waitLines(log string) []map[string]any {
	var lines []map[string]any
	for _, line := range strings.Split(log, "\n") {
		var record struct {
			Event      string         `json:"event.name"`
			Attributes map[string]any `json:"attributes"`
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.Event == "service.start.waiting" {
			lines = append(lines, record.Attributes)
		}
	}
	return lines
}

// outage is how long each part stays away: several tries of the start.
const outage = 4 * time.Second

func TestStartWait(t *testing.T) {
	t.Run("ST-SUP-RP14-LC26-T01 The service binary waits, alive and not ready, for each part that is away, and serves when it is back", func(t *testing.T) {
		s := migrated(t)
		fresh := func(t *testing.T) []string { return s.processEnv(freePort(t)) }
		pool := func(name string) func(*testing.T) ([]string, func()) {
			return func(t *testing.T) ([]string, func()) {
				env := fresh(t)
				l := newLink(t, hostOf(t, envValue(env, name)))
				return replaced(env, name, through(t, envValue(env, name), l.addr)), l.join
			}
		}
		for _, part := range []struct {
			name, fault, object string
			// away gives the environment of a start whose part is away, and what brings the part back; nil: the part
			// stays away.
			away func(t *testing.T) ([]string, func())
		}{
			{"the database", "database.connection", "database", pool("DATABASE_URL")},
			{"the worker database", "database.connection", "worker_database", pool("STEGO_WORKER_DATABASE_URL")},
			{"the relay database", "database.connection", "relay_database", pool("STEGO_RELAY_DATABASE_URL")},
			{"a database that closes each connection", "database.connection", "database", func(t *testing.T) ([]string, func()) {
				env := fresh(t)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				must(t, err)
				l := newLink(t, hostOf(t, envValue(env, "DATABASE_URL")))
				l.addr = listener.Addr().String()
				go func() {
					for {
						c, err := listener.Accept()
						if err != nil {
							return
						}
						_ = c.Close()
					}
				}()
				return replaced(env, "DATABASE_URL", through(t, envValue(env, "DATABASE_URL"), l.addr)), func() { _ = listener.Close(); l.join() }
			}},
			{"a database that takes the connection and answers nothing", "database.connection", "database", func(t *testing.T) ([]string, func()) {
				env := fresh(t)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				must(t, err)
				l := newLink(t, hostOf(t, envValue(env, "DATABASE_URL")))
				l.addr = listener.Addr().String()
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
				return replaced(env, "DATABASE_URL", through(t, envValue(env, "DATABASE_URL"), l.addr)), func() {
					_ = listener.Close()
					<-done
					for _, c := range held {
						_ = c.Close()
					}
					l.join()
				}
			}},
			{"a database with no free connection", "database.connection", "database", func(t *testing.T) ([]string, func()) {
				execAll(t, s.admin, "ALTER ROLE "+quote(stegoruntime.RuntimeRole)+" CONNECTION LIMIT 0")
				return fresh(t), func() { execAll(t, s.admin, "ALTER ROLE "+quote(stegoruntime.RuntimeRole)+" CONNECTION LIMIT -1") }
			}},
			{"the host name of the database", "database.host", "database", func(t *testing.T) ([]string, func()) {
				env := fresh(t)
				dsn := strings.Replace(through(t, envValue(env, "DATABASE_URL"), "no-such-host.invalid:5432"), "sslmode=disable", "sslmode=verify-full", 1)
				return replaced(replaced(env, "DATABASE_URL", dsn), "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK", ""), nil
			}},
			{"SpiceDB", "spicedb.connection", "spicedb", func(t *testing.T) ([]string, func()) {
				env := fresh(t)
				l := newLink(t, envValue(env, "STEGO_SPICEDB_ENDPOINT"))
				return replaced(env, "STEGO_SPICEDB_ENDPOINT", l.addr), l.join
			}},
			{"the key document", "authn.keys.load", "key_document_url", func(t *testing.T) ([]string, func()) {
				provider := authntest.NewServer(t)
				provider.Publish(s.key)
				u, err := url.Parse(provider.URL())
				must(t, err)
				l := newLink(t, u.Host)
				u.Host = l.addr
				return keysURL(t, fresh(t), provider, u.String()), l.join
			}},
			{"a provider that answers 503", "authn.keys.load", "key_document_url", func(t *testing.T) ([]string, func()) {
				provider := authntest.NewServer(t)
				provider.Fail(http.StatusServiceUnavailable)
				return keysURL(t, fresh(t), provider, provider.URL()), func() { provider.Publish(s.key) }
			}},
		} {
			t.Run(part.name, func(t *testing.T) {
				env, back := part.away(t)
				s.waits(t, env, part.fault, part.object, back)
			})
		}
		t.Run("the migration of the release", func(t *testing.T) {
			s := prepared(t)
			s.waits(t, s.processEnv(freePort(t)), "migration.pending", "migration_ledger", func() {
				if output, err := s.migrateJob(); err != nil {
					t.Fatalf("the migration job failed: %v\n%s", err, output)
				}
			})
		})
	})

	t.Run("ST-SUP-RP14-LC26-T02 A service binary that is told to stop while it waits ends at once with the exit code 0", func(t *testing.T) {
		s := migrated(t)
		env := s.processEnv(freePort(t))
		l := newLink(t, hostOf(t, envValue(env, "DATABASE_URL")))
		log, exited, process := s.run(t, replaced(env, "DATABASE_URL", through(t, envValue(env, "DATABASE_URL"), l.addr)))
		for deadline := time.Now().Add(20 * time.Second); len(waitLines(log.String())) == 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the service does not wait for the database")
			}
		}
		began := time.Now()
		must(t, process.Process.Signal(syscall.SIGTERM))
		select {
		case err := <-exited:
			if err != nil || time.Since(began) > 2*time.Second || strings.Contains(log.String(), "service.failed") {
				t.Fatalf("the process ended after %v with %v, want the exit code 0 at once and no failure record", time.Since(began), err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the process does not stop while it waits")
		}
	})

	t.Run("ST-SUP-RP14-LC05-T09 The service binary stops at once for each setting that only a person can repair and names the class, the object and the remedy", func(t *testing.T) {
		s := migrated(t)
		secret := func(content string) func(*testing.T) string {
			return func(t *testing.T) string { return writeFile(t, "value", []byte(content)) }
		}
		value := func(v string) func(*testing.T) string { return func(*testing.T) string { return v } }
		login := func(name string, change func(string) string) func(*testing.T) string {
			return func(t *testing.T) string { return change(envValue(s.processEnv(freePort(t)), name)) }
		}
		badPassword := func(dsn string) string { return strings.Replace(dsn, ":"+password+"@", ":CANARY-password@", 1) }
		held, err := net.Listen("tcp", ":0")
		must(t, err)
		defer held.Close()
		_, heldPort, err := net.SplitHostPort(held.Addr().String())
		must(t, err)
		for _, fault := range []struct {
			name, variable string
			value          func(*testing.T) string
			stage          string
			fault, object  string
			// remedy is a text that the remedy holds.
			remedy string
			code   int
		}{
			{"no DATABASE_URL", "DATABASE_URL", value(""), "service.start.setting.postgres-adapter.DATABASE_URL", "setting", "database_url", "DATABASE_URL", 1},
			{"a wrong password", "DATABASE_URL", login("DATABASE_URL", badPassword), "service.start.database", "database.authentication", "database", "password", 1},
			{"a wrong password of the worker database", "STEGO_WORKER_DATABASE_URL", login("STEGO_WORKER_DATABASE_URL", badPassword), "service.start.database", "database.authentication", "worker_database", "STEGO_WORKER_DATABASE_URL", 1},
			{"a database that does not exist", "DATABASE_URL", login("DATABASE_URL", func(dsn string) string { return strings.Replace(dsn, "/example_", "/CANARY_", 1) }), "service.start.database", "database.not_found", "database", "name", 1},
			{"the owner role", "DATABASE_URL", login("DATABASE_URL", func(dsn string) string {
				return strings.Replace(dsn, stegoruntime.RuntimeRole, stegoruntime.OwnerRole, 1)
			}), "service.start.database", "database.runtime_role", "database", "role", 1},
			{"a wrong key of SpiceDB", "STEGO_SPICEDB_KEY_FILE", secret("CANARY-spicedb-key"), "service.start.spicedb", "spicedb.key", "spicedb", "STEGO_SPICEDB_KEY_FILE", 1},
			{"a key document that is no key set", "STEGO_AUTHN_KEYS_FILE", secret("CANARY"), "service.start.authn.keys", "authn.keys.document", "key_document", "key set", 1},
			{"no Kafka topic", "STEGO_KAFKA_TOPIC", value(""), "service.start.setting.kafka-producer.STEGO_KAFKA_TOPIC", "setting", "stego_kafka_topic", "STEGO_KAFKA_TOPIC", 1},
			{"an unknown mode", "STEGO_MODE", value("CANARY"), "modes", "setting", "stego_mode", "api, worker, controller", 1},
			{"a level that is none", "STEGO_LOG_LEVEL", value("CANARY"), "component.otel-tracing.constructor[0]", "setting", "stego_log_level", "debug, info, warn or error", 1},
			{"an endpoint of the telemetry that is no URL", "OTEL_EXPORTER_OTLP_ENDPOINT", value("::CANARY"), "component.otel-tracing.constructor[0]", "setting", "otel_exporter_otlp_endpoint", "https", 1},
			{"a port that is a name", "PORT", value("http"), "http.configure", "setting", "port", "1 to 65535", 1},
			{"the port 0", "PORT", value("0"), "http.configure", "setting", "port", "1 to 65535", 1},
			{"a port over 65535", "PORT", value("65536"), "http.configure", "setting", "port", "1 to 65535", 1},
			{"a port that another process holds", "PORT", value(heldPort), "http.listen", "http.listen", "port", "another process holds the port", 1},
			{"a certificate with no file", "STEGO_HTTP_TLS_CERT", value("/CANARY.crt"), "http.configure", "setting", "stego_http_tls_cert", "STEGO_HTTP_TLS_KEY", 1},
			{"a variable of a library", "PGHOST", value("CANARY"), "environment", "setting", "pghost", "PGHOST", 2},
		} {
			t.Run(fault.name, func(t *testing.T) {
				env := replaced(s.processEnv(freePort(t)), fault.variable, fault.value(t))
				log, exited, _ := s.run(t, env)
				var err error
				select {
				case err = <-exited:
				case <-time.After(20 * time.Second):
					t.Fatal("the process does not stop")
				}
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != fault.code {
					t.Fatalf("the process ended with %v, want the exit code %d", err, fault.code)
				}
				var records []map[string]string
				for _, line := range strings.Split(log.String(), "\n") {
					var record struct {
						Event      string            `json:"event.name"`
						Attributes map[string]string `json:"attributes"`
					}
					if json.Unmarshal([]byte(line), &record) == nil && record.Event == "service.failed" {
						records = append(records, record.Attributes)
					}
				}
				if len(records) != 1 {
					t.Fatalf("the process wrote %d failure records, want 1:\n%s", len(records), log)
				}
				got := records[0]
				if got["stego.stage"] != fault.stage || got["stego.fault"] != fault.fault || got["stego.object"] != fault.object || !strings.Contains(got["stego.remedy"], fault.remedy) {
					t.Errorf("the failure record is %v, want the stage %s, the fault %s, the object %s and a remedy that holds %q", got, fault.stage, fault.fault, fault.object, fault.remedy)
				}
				if strings.Contains(log.String(), "CANARY") || len(waitLines(log.String())) != 0 {
					t.Errorf("the log shows a value of a setting, or the process waited:\n%s", log)
				}
			})
		}
	})
}

// keysURL gives env with the key document at url, which the certificate authority of provider signs.
func keysURL(t *testing.T, env []string, provider *authntest.Server, url string) []string {
	return replaced(replaced(replaced(env, "STEGO_AUTHN_KEYS_FILE", ""), "STEGO_AUTHN_KEYS_URL", url), "STEGO_AUTHN_CA_FILE", provider.CAFile(t))
}

// waits starts the service with env, whose part object is away, and checks the probes and the routes during the
// outage; then back brings the part back, and the service must be ready soon and serve.
func (s *service) waits(t *testing.T, env []string, fault, object string, back func()) {
	t.Helper()
	log, exited, _ := s.run(t, env)
	base := "http://127.0.0.1:" + envValue(env, "PORT")
	for deadline := time.Now().Add(20 * time.Second); len(waitLines(log.String())) == 0; time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-exited:
			t.Fatalf("the process stopped while the part is away: %v\n%s", err, log)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the process does not wait for the part:\n%s", log)
		}
	}
	for end := time.Now().Add(outage); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if status, _, body := ask(base, "/livez"); status != http.StatusOK {
			t.Fatalf("/livez answered %d %s during the outage, want 200", status, body)
		}
		for _, path := range []string{"/readyz", "/readyz/modes"} {
			if status, _, body := ask(base, path); status != http.StatusServiceUnavailable || body != "not ready: the service starts\n" {
				t.Fatalf("%s answered %d %q during the outage, want 503 and the fixed reason", path, status, body)
			}
		}
		if status, after, body := ask(base, serviceRoute); status != http.StatusServiceUnavailable || after == "" || !strings.Contains(body, "the service starts") {
			t.Fatalf("a route of the service answered %d with Retry-After %q and %s during the outage, want 503 with Retry-After from no handler", status, after, body)
		}
	}
	select {
	case err := <-exited:
		t.Fatalf("the process stopped during the outage: %v", err)
	default:
	}
	lines := waitLines(log.String())
	if len(lines) != 1 {
		t.Errorf("the process wrote %d lines service.start.waiting in an outage of %v, want 1: %v", len(lines), outage, lines)
	}
	line := lines[0]
	if line["stego.fault"] != fault || line["stego.object"] != object || line["stego.remedy"] == nil || line["stego.cause"] == nil || line["stego.next_try_ms"] == nil {
		t.Errorf("the line of the wait is %v, want the fault %s, the object %s, a remedy, a cause and the time to the next try", line, fault, object)
	}
	if strings.Contains(log.String(), password) || strings.Contains(log.String(), "no-such-host") {
		t.Error("the log shows a value of a setting")
	}
	if back == nil {
		return
	}
	back()
	began := time.Now()
	for {
		ready, _, _ := ask(base, "/readyz")
		modes, _, body := ask(base, "/readyz/modes")
		if ready == http.StatusOK && modes == http.StatusOK {
			break
		}
		if time.Since(began) > 15*time.Second {
			t.Fatalf("the service is not ready 15 s after the part is back: %d %s\n%s", modes, body, log)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("ready %v after the part is back", time.Since(began).Round(10*time.Millisecond))
	// The handler of the service answers now: a request with no token is refused by its verifier.
	if status, _, body := ask(base, serviceRoute); status != http.StatusUnauthorized {
		t.Errorf("a route of the service answered %d %s after the start, want 401 of the verifier", status, body)
	}
	if !strings.Contains(log.String(), `"service.start.wait_ended"`) {
		t.Error("the log does not tell that the wait ended")
	}
	// The lines of the wait name the instance of the process too, as each later line does.
	var instance string
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		var head struct {
			Instance string `json:"service.instance.id"`
		}
		if json.Unmarshal([]byte(line), &head) != nil {
			continue
		}
		if instance == "" {
			instance = head.Instance
		}
		if head.Instance == "" || head.Instance != instance {
			t.Fatalf("a line names the instance %q, want %q on each line of the process: %s", head.Instance, instance, line)
		}
	}
}

// serviceRoute is a route of the example that needs a token.
const serviceRoute = "/api/user-mgmt/v1/organizations"
