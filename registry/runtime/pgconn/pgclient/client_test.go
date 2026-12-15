package pgclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/jackc/pgx/v5"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain removes the PostgreSQL container that pgtest started for the tests of the package, if any.
func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

func certificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SQL acceptance"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair, err := tls.X509KeyPair(ca, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded}))
	if err != nil {
		t.Fatal(err)
	}
	return pair, ca
}

func TestConfigurationIgnoresEnvironment(t *testing.T) {
	proof := func(t *testing.T) {
		_, ca := certificate(t)
		for key, value := range map[string]string{"PGSERVICE": "", "PGSERVICEFILE": "/absent-service", "PGPASSFILE": "/absent-password", "PGHOST": "untrusted.example", "PGPORT": "1", "PGUSER": "other", "PGDATABASE": "other", "PGPASSWORD": "other-password", "PGSSLMODE": "prefer", "PGSSLROOTCERT": "/absent-root", "PGSSLCERT": "/absent-cert", "PGSSLKEY": "/absent-key", "PGTARGETSESSIONATTRS": "standby", "PGCONNECT_TIMEOUT": "1000", "PGOPTIONS": "-c default_transaction_read_only=off", "PGTZ": "UTC", "PGREQUIREAUTH": "none", "PGCHANNELBINDING": "require"} {
			t.Setenv(key, value)
		}
		o := Options{Host: "localhost", Port: 5432, User: "reader", Database: "catalog", Password: "actual", CA: ca, DialAddress: "127.0.0.1:23456"}
		config, err := configuration(o)
		if err != nil {
			t.Fatal(err)
		}
		if config.Host != o.Host || config.Port != o.Port || config.User != o.User || config.Database != o.Database || config.Password != o.Password || config.TLSConfig == nil || config.TLSConfig.ServerName != o.Host || config.TLSConfig.InsecureSkipVerify || len(config.Fallbacks) != 0 || config.MaxProtocolMessageBodyLen != MaxValueBytes {
			t.Fatal("environment changed identity, TLS, or limits")
		}
		if len(config.RuntimeParams) != 4 || config.RuntimeParams["default_transaction_read_only"] != "on" || config.RuntimeParams["statement_timeout"] != "5000" {
			t.Fatal("unsafe session")
		}
		t.Setenv("PGSERVICE", "unrelated")
		if _, err := configuration(o); err == nil {
			t.Fatal("accepted a service override")
		}
	}
	t.Run("ST-SUP-RC19-OC01-T01 Unrelated PostgreSQL environment values change no identity", proof)
	t.Run("ST-SUP-RC19-OC02-T01 Unrelated PostgreSQL environment values change no read-only session", proof)
	t.Run("ST-SUP-RC19-OC03-T01 Unrelated PostgreSQL environment values change no verified transport", proof)
}

func TestInvalidIdentityAndCertificateAreRejected(t *testing.T) {
	t.Run("ST-SUP-RC19-OC04-T01 An invalid identity or certificate input is refused", func(t *testing.T) {
		_, ca := certificate(t)
		base := Options{Host: "localhost", Port: 5432, User: "reader", Database: "catalog", Password: "actual", CA: ca}
		for _, host := range []string{"localhost", "db.example", "127.0.0.1", "::1"} {
			o := base
			o.Host = host
			if _, err := configuration(o); err != nil {
				t.Fatal("valid host rejected", host, err)
			}
		}
		for _, change := range []func(*Options){
			func(o *Options) { o.Host = "/tmp/socket" }, func(o *Options) { o.Host = "bad@host" }, func(o *Options) { o.Host = "a..example" },
			func(o *Options) { o.Port = 0 }, func(o *Options) { o.User = "" }, func(o *Options) { o.Database = "" }, func(o *Options) { o.Password = "" },
			func(o *Options) { o.CA = append(append([]byte(nil), o.CA...), []byte("private trailing data")...) },
			func(o *Options) { o.CA = []byte("-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----") },
		} {
			o := base
			change(&o)
			if _, err := configuration(o); err == nil {
				t.Fatal("invalid identity accepted")
			}
		}
	})
}

func TestInvalidReadDoesNotConnect(t *testing.T) {
	t.Run("ST-SUP-RC19-OC05-T01 An invalid read opens no connection", func(t *testing.T) {
		_, ca := certificate(t)
		o := Options{Host: "localhost", Port: 5432, User: "reader", Database: "catalog", Password: "actual", CA: ca}
		for _, address := range []string{"localhost:5432", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "https://127.0.0.1:5432"} {
			if ValidateDialAddress(address) == nil {
				t.Fatal("invalid route accepted", address)
			}
		}
		for _, address := range []string{"", "127.0.0.1:5432", "[::1]:5432"} {
			if err := ValidateDialAddress(address); err != nil {
				t.Fatal(err)
			}
		}
		var value bool
		var (
			i        int
			i16      int16
			i32      int32
			i64      int64
			u        uint
			u16      uint16
			u32      uint32
			u64      uint64
			f32      float32
			f64      float64
			str      string
			raw      []byte
			at       time.Time
			anything any
			null     sql.NullString
		)
		for _, destination := range []any{&value, &i, &i16, &i32, &i64, &u, &u16, &u32, &u64, &f32, &f64, &str, &raw, &at, &anything, &null} {
			if !pointerDestination(destination) {
				t.Fatalf("the supported destination %T was refused", destination)
			}
		}
		for _, check := range []func() error{
			func() error { return ReadRow(nil, o, "SELECT true", nil, &value) },
			func() error {
				return ReadRow(context.Background(), o, strings.Repeat("x", MaxQueryBytes+1), nil, &value)
			},
			func() error {
				return ReadRow(context.Background(), o, "SELECT $1", []any{strings.Repeat("x", MaxValueBytes+1)}, &value)
			},
			func() error { return ReadRow(context.Background(), o, "SELECT $1", []any{map[string]string{}}, &value) },
			func() error { return ReadRow(context.Background(), o, "SELECT true", nil, (*bool)(nil)) },
			func() error { return ReadRow(context.Background(), o, "SELECT true", nil, value) },
			func() error { return ReadRow(context.Background(), o, "SELECT true", nil, nil) },
			func() error { return ReadRow(context.Background(), o, "SELECT true", nil, map[string]bool{}) },
			func() error {
				type named *bool
				return ReadRow(context.Background(), o, "SELECT true", nil, named(&value))
			},
			func() error { return ReadRow(context.Background(), o, "SELECT true", nil, (*sql.NullString)(nil)) },
			func() error { return ReadRow(context.Background(), o, "SELECT true", nil, &[]string{}) },
		} {
			if err := check(); err == nil {
				t.Fatal("invalid read accepted")
			} else {
				var remote *Error
				if errors.As(err, &remote) {
					t.Fatal("invalid read reached connection", err)
				}
			}
		}
	})
}

// Terminate verified TLS in the fixture and relay the PostgreSQL protocol to
// the isolated test service. That service still performs SCRAM authentication.
func sqlFixture(t *testing.T) Options {
	t.Helper()
	return sqlProxy(t, pgtest.DSN(t), nil)
}

// statementLog keeps each statement that a client sends through sqlProxy: the text of each simple Query and each
// Parse message, and the parameters of each startup message.
type statementLog struct {
	mu         sync.Mutex
	statements []string
	startups   []map[string]string
}

func (l *statementLog) snapshot() ([]string, []map[string]string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.statements...), append([]map[string]string(nil), l.startups...)
}

// frontendParser reads the frontend messages of one connection after its TLS handshake.
type frontendParser struct {
	log     *statementLog
	buf     []byte
	started bool
}

func (p *frontendParser) Write(b []byte) (int, error) {
	p.buf = append(p.buf, b...)
	for {
		if !p.started {
			if len(p.buf) < 8 {
				break
			}
			n := int(binary.BigEndian.Uint32(p.buf))
			if n < 8 || len(p.buf) < n {
				break
			}
			params := map[string]string{}
			fields := strings.Split(string(p.buf[8:n]), "\x00")
			for i := 0; i+1 < len(fields); i += 2 {
				if fields[i] != "" {
					params[fields[i]] = fields[i+1]
				}
			}
			p.log.mu.Lock()
			p.log.startups = append(p.log.startups, params)
			p.log.mu.Unlock()
			p.buf, p.started = p.buf[n:], true
			continue
		}
		if len(p.buf) < 5 {
			break
		}
		n := int(binary.BigEndian.Uint32(p.buf[1:5]))
		if n < 4 || len(p.buf) < 1+n {
			break
		}
		kind, body := p.buf[0], string(p.buf[5:1+n])
		query, found := "", false
		switch kind {
		case 'Q':
			query, found = strings.TrimSuffix(body, "\x00"), true
		case 'P':
			if _, rest, ok := strings.Cut(body, "\x00"); ok {
				query, _, found = strings.Cut(rest, "\x00")
			}
		}
		if found {
			p.log.mu.Lock()
			p.log.statements = append(p.log.statements, query)
			p.log.mu.Unlock()
		}
		p.buf = p.buf[1+n:]
	}
	return len(b), nil
}

// sqlProxy relays verified TLS to the server of dsn. With a log, it also keeps each frontend statement.
func sqlProxy(t *testing.T, dsn string, log *statementLog) Options {
	t.Helper()
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pair, ca := certificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	stopped := make(chan struct{})
	t.Cleanup(func() { listener.Close(); <-stopped; workers.Wait() })
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
				var request [8]byte
				if _, err := io.ReadFull(conn, request[:]); err != nil {
					return
				}
				if binary.BigEndian.Uint32(request[:4]) != 8 || binary.BigEndian.Uint32(request[4:]) != 80877103 {
					return
				}
				if _, err := conn.Write([]byte{'S'}); err != nil {
					return
				}
				secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
				if secure.Handshake() != nil {
					return
				}
				upstream, err := net.DialTimeout("tcp", net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))), time.Second)
				if err != nil {
					t.Error(err)
					return
				}
				defer upstream.Close()
				_ = upstream.SetDeadline(time.Now().Add(45 * time.Second))
				done := make(chan struct{})
				var frontend io.Writer = upstream
				if log != nil {
					frontend = io.MultiWriter(upstream, &frontendParser{log: log})
				}
				go func() { _, _ = io.Copy(frontend, secure); upstream.Close(); close(done) }()
				_, _ = io.Copy(secure, upstream)
				conn.Close()
				<-done
			}()
		}
	}()
	return Options{Host: "localhost", Port: 5432, User: config.User, Database: config.Database, Password: config.Password, CA: ca, DialAddress: listener.Addr().String()}
}

func TestVerifiedReadAgainstPostgres(t *testing.T) {
	proof := func(t *testing.T) {
		o := sqlFixture(t)
		var text string
		literal := "' OR true; -- private-value"
		if err := ReadRow(context.Background(), o, "SELECT $1::text", []any{literal}, &text); err != nil || text != literal {
			t.Fatal("bound value changed", err)
		}
		if err := ReadRow(context.Background(), o, "SHOW default_transaction_read_only", nil, &text); err != nil || text != "on" {
			t.Fatal("not read-only", err, text)
		}
		err := ReadRow(context.Background(), o, "CREATE TABLE public.stego_read_must_not_write(id int)", nil, &text)
		var failure *Error
		if !errors.As(err, &failure) || failure.SQLState != "25006" {
			t.Fatal("write was not rejected as read-only", err)
		}
		var absent bool
		if err := ReadRow(context.Background(), o, "SELECT to_regclass('public.stego_read_must_not_write') IS NULL", nil, &absent); err != nil || !absent {
			t.Fatal("read changed database state", err)
		}
		if err := ReadRow(context.Background(), o, "SELECT repeat('x',70000)", nil, &text); err == nil {
			t.Fatal("oversized read succeeded")
		}
		var number int64
		if err := ReadRow(context.Background(), o, "SELECT 1::bigint WHERE false", nil, &number); !errors.Is(err, ErrNoRows) {
			t.Fatal("lost no-row result", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		if err := ReadRow(ctx, o, "SELECT pg_sleep(3)", nil, &text); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatal("read did not honor caller deadline", err, time.Since(start))
		}
		wrong := o
		wrong.Password = "wrong-private-password"
		err = ReadRow(context.Background(), wrong, "SELECT true", nil, &text)
		if !errors.As(err, &failure) || failure.Stage != "connect" || failure.SQLState != "28P01" || strings.Contains(err.Error(), wrong.Password) {
			t.Fatal("unsafe authentication result", err)
		}
		for _, change := range []func(*Options){func(o *Options) { o.Host = "wrong.example" }, func(o *Options) { _, o.CA = certificate(t) }} {
			bad := o
			change(&bad)
			if err := ReadRow(context.Background(), bad, "SELECT true", nil, &text); err == nil {
				t.Fatal("accepted unverified TLS")
			}
		}
		if err := ReadRow(context.Background(), o, "SELECT 7::bigint", nil, &number); err != nil || number != 7 {
			t.Fatal("failed recovery after rejected reads", err)
		}
	}
	t.Run("ST-SUP-RC19-OC03-T02 A verified read refuses a wrong host name and a wrong trust root", proof)
	t.Run("ST-SUP-RC19-OC06-T01 A failed verified read keeps the password and the server text out of its error", proof)
	t.Run("ST-SUP-RC19-OC07-T01 A verified read honors the caller's deadline", proof)
	t.Run("ST-SUP-RC19-OC08-T01 A verified read refuses a write and changes nothing", proof)
}
