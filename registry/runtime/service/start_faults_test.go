package service

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
)

// startFault is the part of a refused start that the failure record of the process reads.
type startFault interface {
	FaultClass() string
	FaultObject() string
	FaultRemedy() string
	CauseClass() string
}

// TestStartFaults proves that a start that SpiceDB or the migration ledger refuses gives the failure record its fault
// class, its object, a remedy and a cause class, with no value (walkthrough 24, D-m and D-l).
func TestStartFaults(t *testing.T) {
	check := func(t *testing.T, name string, err error, stage, fault, object, cause string, hidden ...string) {
		t.Helper()
		var c startFault
		if StartStage(err) != stage || !errors.As(err, &c) {
			t.Fatalf("%s gave %v at the stage %q, want %s with a fault", name, err, StartStage(err), stage)
		}
		if c.FaultClass() != fault || c.FaultObject() != object || c.FaultRemedy() == "" || c.CauseClass() != cause {
			t.Errorf("%s gives the fault %q, the object %q, the remedy %q and the cause %q, want %q, %q and %q", name,
				c.FaultClass(), c.FaultObject(), c.FaultRemedy(), c.CauseClass(), fault, object, cause)
		}
		for _, text := range []string{c.FaultClass(), c.FaultObject(), c.FaultRemedy(), c.CauseClass()} {
			for _, value := range hidden {
				if strings.Contains(text, value) {
					t.Errorf("%s: the failure record shows the value %q: %q", name, value, text)
				}
			}
		}
	}

	t.Run("ST-SUP-RP14-LC05-T07 A SpiceDB that a start cannot reach gives the failure record the fault spicedb.connection, the object spicedb, a remedy and a cause class, with no value", func(t *testing.T) {
		// A port that no process listens on: SpiceDB is down.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		endpoint := listener.Addr().String()
		_ = listener.Close()
		conn, err := DialSpiceDB(SpiceDB{Endpoint: endpoint, Key: secretValue, InsecureLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		err = reach(context.Background(), conn)
		check(t, "a SpiceDB that is down", err, "service.start.spicedb", SpiceDBConnectionFault, "spicedb", "unavailable", secretValue, endpoint)
		if strings.Contains(err.Error(), endpoint) || strings.Contains(err.Error(), secretValue) {
			t.Errorf("the error of the start shows the endpoint or the key: %v", err)
		}
		check(t, "a SpiceDB that does not serve", &spiceDBError{notServing: true}, "service.start.spicedb", SpiceDBConnectionFault, "spicedb", "not_serving")
		if _, err := DialSpiceDB(SpiceDB{}); err == nil {
			t.Fatal("DialSpiceDB takes no settings")
		}
		check(t, "refused settings of SpiceDB", &spiceDBError{err: errors.New("no settings"), settings: true}, "service.start.spicedb", SpiceDBSettingsFault, "spicedb", "invalid_setting")
	})

	t.Run("ST-SUP-RP14-LC05-T08 A start that the check of the migration ledger refuses gives the failure record the fault, the ledger, a remedy and a cause class, with no migration name", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		db, err := sql.Open("pgx", f.database)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		const release = "002_release"
		err = checkRelease(ctx, db, "todo-svc", release, nil, nil)
		if !errors.Is(err, ErrMigrationPending) {
			t.Fatalf("the check of a database with no ledger gave %v, want ErrMigrationPending", err)
		}
		check(t, "a database with no ledger", err, "service.start.migration", MigrationPendingFault, "migration_ledger", MigrationCauseNoLedger, release)
		if _, err := f.admin.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS stego_schema;
CREATE TABLE IF NOT EXISTS stego_schema.migrations (version text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
INSERT INTO stego_schema.migrations (version, digest) VALUES ('001_initial', 'd1')`); err != nil {
			t.Fatal(err)
		}
		err = checkRelease(ctx, db, "todo-svc", release, nil, nil)
		check(t, "a ledger without the last migration of the release", err, "service.start.migration", MigrationPendingFault, "migration_ledger", MigrationCauseMissing, release)
		if _, err := f.admin.ExecContext(ctx, `INSERT INTO stego_schema.migrations (version, digest) VALUES ('002_release', 'd2')`); err != nil {
			t.Fatal(err)
		}
		err = checkRelease(ctx, db, "todo-svc", release, map[string]string{"001_initial": "d1", "002_release": "d2", "003_step": "d3"}, nil)
		check(t, "a ledger without a migration of the release", err, "service.start.migration", MigrationPendingFault, "migration_ledger", MigrationCauseMissing, "003_step")
		err = checkRelease(ctx, db, "todo-svc", release, map[string]string{"001_initial": "d9f00d", "002_release": "d2"}, nil)
		if !errors.Is(err, ErrMigrationChanged) {
			t.Fatalf("the check of another digest gave %v, want ErrMigrationChanged", err)
		}
		check(t, "a ledger with another digest", err, "service.start.migration", MigrationChangedFault, "migration_ledger", MigrationCauseDigest, "001_initial", "d9f00d")
		if err := checkRelease(ctx, db, "todo-svc", release, map[string]string{"001_initial": "d1", "002_release": "d2"}, nil); err != nil {
			t.Fatalf("the check of a ledger that holds the release gave %v", err)
		}
	})
}

// TestStartRefusals walks each refusal of the start of the service runtime.
func TestStartRefusals(t *testing.T) {
	t.Run("ST-SUP-RP14-LC05-T10 Each refusal of the start names its fault class, its object and a remedy that tells whether the service waits, with no value", func(t *testing.T) {
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
			t.Fatal(err)
		}
		provider := authntest.NewServer(t)
		failing := authntest.NewServer(t)
		failing.Fail(http.StatusBadGateway)
		missing := authntest.NewServer(t)
		missing.Fail(http.StatusNotFound)
		closed, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		away := closed.Addr().String()
		_ = closed.Close()
		// start gives the error of New with a change of the settings or of the parts.
		start := func(change func(*Settings, *Parts)) error {
			s, p := settings, parts(nil, nil)
			change(&s, &p)
			svc, err := New(ctx, s, p)
			if err == nil {
				_ = svc.Close()
			}
			return err
		}
		database := func(change func(*url.URL)) error {
			return start(func(s *Settings, _ *Parts) {
				u := mustURL(t, s.DatabaseURL)
				change(u)
				s.DatabaseURL = u.String()
			})
		}
		keys := func(source authn.KeySource) error {
			_, err := authn.NewKeySet(ctx, source)
			return err
		}
		role := func(attribute string) error {
			if _, err := f.admin.ExecContext(ctx, "ALTER ROLE "+f.runtime+" "+attribute); err != nil {
				t.Fatal(err)
			}
			return start(func(*Settings, *Parts) {})
		}
		private := serveTLS(t, newPrivateCA(t), make(chan string, 1))
		_, tlsRefused := dialAndReach(ctx, SpiceDB{Endpoint: private, Key: key})
		server := &heldHealth{arrived: make(chan struct{}, 1), wait: time.Millisecond}
		_, notServing := dialAndReach(ctx, SpiceDB{Endpoint: startHeldHealth(t, server), Key: key, InsecureLoopback: true})
		_, refusedKey := dialAndReach(ctx, SpiceDB{Endpoint: endpoint, Key: "CANARY-key", InsecureLoopback: true})

		refusals := []struct {
			name                 string
			err                  error
			stage, class, object string
			waits                bool
		}{
			{"the database is down", database(func(u *url.URL) { u.Host = away }), "service.start.database", DatabaseConnectionFault, "database", true},
			{"the server starts", &databaseError{err: serverState("57P03")}, "service.start.database", DatabaseConnectionFault, "database", true},
			{"the server has no free connection", role("CONNECTION LIMIT 0"), "service.start.database", DatabaseConnectionFault, "database", true},
			{"the host name does not resolve", &databaseError{err: &net.DNSError{IsNotFound: true}}, "service.start.database", DatabaseHostFault, "database", true},
			{"a protocol violation", &databaseError{err: serverState("08P01")}, "service.start.database", DatabaseConnectionFault, "database", false},
			{"a role that may not log in", role("CONNECTION LIMIT -1 NOLOGIN"), "service.start.database", DatabaseAuthenticationFault, "database", false},
			{"a role that is a superuser", role("LOGIN SUPERUSER"), "service.start.database", DatabaseRuntimeRoleFault, "database", false},
			{"a wrong password", func() error {
				_ = role("NOSUPERUSER")
				return database(func(u *url.URL) { u.User = url.UserPassword(f.runtime, "CANARY") })
			}(), "service.start.database", DatabaseAuthenticationFault, "database", false},
			{"a database that is not there", database(func(u *url.URL) { u.Path = "/CANARY" }), "service.start.database", DatabaseNotFoundFault, "database", false},
			{"the certificate of the database", &databaseError{err: x509.UnknownAuthorityError{}}, "service.start.database", DatabaseCertificateFault, "database", false},
			{"refused settings of the database", start(func(_ *Settings, p *Parts) {
				p.TenantConfig = func(string) (pgconn.Config, error) { return pgconn.Config{}, errors.New("CANARY") }
			}), "service.start.database", DatabaseSettingsFault, "database", false},
			{"the worker database is down", &databaseError{err: syscall.ECONNREFUSED, login: workerLogin}, "service.start.database", DatabaseConnectionFault, "worker_database", true},
			{"the login of the relay database", &databaseError{err: serverState("28P01"), login: relayLogin}, "service.start.database", DatabaseAuthenticationFault, "relay_database", false},
			{"no migration ran", start(func(_ *Settings, p *Parts) { p.Release = "CANARY" }), "service.start.migration", MigrationPendingFault, "migration_ledger", true},
			{"another body of a migration", &migrationError{err: ErrMigrationChanged, cause: MigrationCauseDigest}, "service.start.migration", MigrationChangedFault, "migration_ledger", false},
			{"a migration of a later release", &migrationError{err: ErrMigrationLedger, cause: MigrationCauseLater}, "service.start.migration", MigrationLaterFault, "migration_ledger", false},
			{"SpiceDB is down", start(func(s *Settings, _ *Parts) { s.SpiceDB.Endpoint = away }), "service.start.spicedb", SpiceDBConnectionFault, "spicedb", true},
			{"SpiceDB does not serve", notServing, "service.start.spicedb", SpiceDBConnectionFault, "spicedb", true},
			{"a wrong key of SpiceDB", refusedKey, "service.start.spicedb", SpiceDBKeyFault, "spicedb", false},
			{"the certificate of SpiceDB", tlsRefused, "service.start.spicedb", SpiceDBCertificateFault, "spicedb", false},
			{"no settings of SpiceDB", start(func(s *Settings, _ *Parts) { s.SpiceDB = SpiceDB{} }), "service.start.spicedb", SpiceDBSettingsFault, "spicedb", false},
			{"the provider is down", keys(authn.KeySource{URL: "https://" + away + "/keys"}), "service.start.authn.keys", authn.KeysLoadFault, "key_document_url", true},
			{"the provider answers 502", keys(authn.KeySource{URL: failing.URL(), CAFile: failing.CAFile(t)}), "service.start.authn.keys", authn.KeysLoadFault, "key_document_url", true},
			{"the provider has no key document", keys(authn.KeySource{URL: missing.URL(), CAFile: missing.CAFile(t)}), "service.start.authn.keys", authn.KeysLoadFault, "key_document_url", false},
			{"the certificate of the provider", keys(authn.KeySource{URL: provider.URL()}), "service.start.authn.keys", authn.KeysLoadFault, "key_document_url", false},
			{"the discovery document is away", keys(authn.KeySource{Issuer: "https://" + away}), "service.start.authn.discovery", authn.KeysDiscoveryFault, "discovery_document", true},
			{"no discovery document", keys(authn.KeySource{Issuer: missing.Issuer(""), CAFile: missing.CAFile(t)}), "service.start.authn.discovery", authn.KeysDiscoveryFault, "discovery_document", false},
			{"no key file", start(func(s *Settings, _ *Parts) { s.KeysFile = "/CANARY" }), "service.start.authn.keys", authn.KeysFileFault, "key_document_file", false},
			{"no key ring", start(func(_ *Settings, p *Parts) { p.KeyRing = true }), "service.start.setting.command.STEGO_SECRET_KEY_RING_FILE", SettingFault, "stego_secret_key_ring_file", false},
			{"no Kafka topic", RefusedSetting("kafka-producer", "STEGO_KAFKA_TOPIC", "must be set"), "service.start.setting.kafka-producer.STEGO_KAFKA_TOPIC", SettingFault, "stego_kafka_topic", false},
		}
		for _, r := range refusals {
			var fault interface {
				FaultClass() string
				FaultObject() string
			}
			if !errors.As(r.err, &fault) {
				t.Errorf("%s gives %v, with no fault", r.name, r.err)
				continue
			}
			var remedied interface{ FaultRemedy() string }
			_ = errors.As(r.err, &remedied)
			remedy := remedied.FaultRemedy()
			if StartStage(r.err) != r.stage || fault.FaultClass() != r.class || fault.FaultObject() != r.object {
				t.Errorf("%s gives the stage %q, the fault %q and the object %q, want %q, %q and %q", r.name, StartStage(r.err), fault.FaultClass(), fault.FaultObject(), r.stage, r.class, r.object)
			}
			if health.Transient(r.err) != r.waits || strings.Contains(remedy, "waits") != r.waits {
				t.Errorf("%s: a start waits %v, and the remedy is %q; want a wait %v and a remedy that says so", r.name, health.Transient(r.err), remedy, r.waits)
			}
			// The line of a wait holds a text of at most otel.SlogValueLimit characters, and the failure record 512.
			if limit := map[bool]int{true: otel.SlogValueLimit, false: 512}[r.waits]; remedy == "" || len(remedy) > limit {
				t.Errorf("%s: the remedy has %d characters, want 1 to %d: %q", r.name, len(remedy), limit, remedy)
			}
			for _, text := range []string{fault.FaultClass(), fault.FaultObject(), remedy} {
				for _, value := range []string{"CANARY", rolePassword, key, away, f.runtime} {
					if strings.Contains(text, value) {
						t.Errorf("%s: the record shows the value %q: %q", r.name, value, text)
					}
				}
			}
		}
	})
}

// serverState is an error of the database server with a SQLSTATE.
type serverState string

func (s serverState) Error() string    { return "CANARY" }
func (s serverState) SQLState() string { return string(s) }
