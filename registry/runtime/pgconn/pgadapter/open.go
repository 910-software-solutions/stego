package pgadapter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	pgdriver "github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
)

// Options is what varies with the service: Trace, the database signal of the telemetry runtime of a service with
// otel-tracing (tracing.TraceDatabase of registry/runtime/tracing), which the connection reports each connect,
// query, prepare, batch and copy to. The zero value reports nothing, as the opener of a service without otel-tracing.
type Options struct {
	Trace func(ctx context.Context, call string) (context.Context, func(outcome string))
}

// Open creates a pool for dsn with the configuration of Configuration and the bounds of ReadPoolSettings. Its caller
// owns Close. Runtime identity comes from each operation's context; the pool does not own a telemetry provider. Each
// connect, with its host fallbacks, has one deadline of five seconds within the context of the caller.
func Open(dsn string, opts Options) (*sql.DB, error) {
	settings, err := ReadPoolSettings()
	if err != nil {
		return nil, err
	}
	config, err := Configuration(dsn, opts)
	if err != nil {
		return nil, err
	}
	pool := sql.OpenDB(connector{Connector: stdlib.GetConnector(*config)})
	pool.SetMaxOpenConns(settings.MaxOpen)
	pool.SetMaxIdleConns(settings.MaxIdle)
	pool.SetConnMaxLifetime(settings.MaxLifetime)
	pool.SetConnMaxIdleTime(settings.MaxIdleTime)
	return pool, nil
}

// Apply one deadline to all connection attempts, including host fallbacks.
// Canceling this context after success does not limit the session lifetime.
type connector struct{ driver.Connector }

func (c connector) Connect(parent context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	conn, err := c.Connector.Connect(ctx)
	if ctx.Err() != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, connectFailure(err)
	}
	return conn, nil
}

// connectError is a failed connect. It keeps no part of the pgx error: the pgx configuration holds the
// password, the texts of pgx and of the server name the user, the database and the host, which a password that the
// URL does not encode can fill, and a DNS error names the host (security reviews sec-46 F1 F3, sec-46b N2). Its chain
// holds only values with no text of the connection: a *pgdriver.PgError with the SQLSTATE of a refusal by the server
// and nothing else, so errors.As still finds the code, and the errors of the standard library that class the cause,
// such as syscall.ECONNREFUSED, io.ErrUnexpectedEOF, os.ErrDeadlineExceeded and a DNS or certificate error without
// the host name.
type connectError struct {
	code   string
	causes []error
}

func connectFailure(err error) error {
	failure := connectError{}
	var refused *pgdriver.PgError
	if errors.As(err, &refused) && sqlState(refused.Code) {
		failure.code = refused.Code
		failure.causes = append(failure.causes, &pgdriver.PgError{Code: refused.Code})
	}
	failure.causes = append(failure.causes, connectCauses(err)...)
	return failure
}

// connectCauses gives the errors of the standard library in the chain of err that class its cause, each
// without a value of the connection.
func connectCauses(err error) []error {
	var causes []error
	for _, cause := range []error{syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EADDRNOTAVAIL, syscall.ETIMEDOUT, syscall.EACCES, io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, os.ErrDeadlineExceeded, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, cause) {
			causes = append(causes, cause)
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		causes = append(causes, &net.DNSError{Err: "the host name did not resolve", IsNotFound: dns.IsNotFound, IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary})
	}
	var authority x509.UnknownAuthorityError
	if errors.As(err, &authority) {
		causes = append(causes, authority)
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		causes = append(causes, x509.CertificateInvalidError{Cert: invalid.Cert, Reason: invalid.Reason})
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		causes = append(causes, x509.HostnameError{Certificate: hostname.Certificate})
	}
	return causes
}

// sqlState tells whether code has the form of a SQLSTATE, five digits or upper case letters.
func sqlState(code string) bool {
	if len(code) != 5 {
		return false
	}
	for _, r := range code {
		if (r < '0' || r > '9') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

func (e connectError) Error() string {
	if e.code != "" {
		return "database connection failed: SQLSTATE " + e.code
	}
	return "database connection failed"
}

func (e connectError) Unwrap() []error { return e.causes }

// PoolSettings are the bounds of a pool that ReadPoolSettings reads from the process environment.
type PoolSettings struct {
	MaxOpen, MaxIdle         int
	MaxLifetime, MaxIdleTime time.Duration
}

// ReadPoolSettings reads the bounds of a pool from the process environment: STEGO_DATABASE_MAX_OPEN_CONNECTIONS (1 to
// 1024, default 16), STEGO_DATABASE_MAX_IDLE_CONNECTIONS (0 to the open bound, default 4 or the open bound when it is
// less), STEGO_DATABASE_CONNECTION_MAX_LIFETIME (1s to 24h, default 30m) and STEGO_DATABASE_CONNECTION_MAX_IDLE_TIME
// (1s to 24h, default 5m). It refuses a value out of its range, an empty one and one that does not parse, naming the
// variable and not the value.
func ReadPoolSettings() (PoolSettings, error) {
	var settings PoolSettings
	var err error
	settings.MaxOpen, err = poolInteger("STEGO_DATABASE_MAX_OPEN_CONNECTIONS", 16, 1, 1024)
	if err != nil {
		return settings, err
	}
	settings.MaxIdle, err = poolInteger("STEGO_DATABASE_MAX_IDLE_CONNECTIONS", min(4, settings.MaxOpen), 0, settings.MaxOpen)
	if err != nil {
		return settings, err
	}
	settings.MaxLifetime, err = poolDuration("STEGO_DATABASE_CONNECTION_MAX_LIFETIME", 30*time.Minute)
	if err != nil {
		return settings, err
	}
	settings.MaxIdleTime, err = poolDuration("STEGO_DATABASE_CONNECTION_MAX_IDLE_TIME", 5*time.Minute)
	return settings, err
}

func poolInteger(name string, fallback, minimum, maximum int) (int, error) {
	value, present := os.LookupEnv(name)
	if !present {
		return fallback, nil
	}
	if value == "" || len(value) > 4 {
		return 0, errors.New("invalid database pool setting: " + name)
	}
	valid := true
	for _, r := range value {
		if r < '0' || r > '9' {
			valid = false
		}
	}
	number, err := strconv.Atoi(value)
	if !valid || err != nil || number < minimum || number > maximum {
		return 0, errors.New("invalid database pool setting: " + name)
	}
	return number, nil
}

func poolDuration(name string, fallback time.Duration) (time.Duration, error) {
	value, present := os.LookupEnv(name)
	if !present {
		return fallback, nil
	}
	if len(value) > 32 {
		return 0, errors.New("invalid database pool setting: " + name)
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Second || duration > 24*time.Hour {
		return 0, errors.New("invalid database pool setting: " + name)
	}
	return duration, nil
}

// Configuration gives the connection configuration of dsn: verified TLS of at least version 1.2 for the host and each
// fallback, plaintext only for a loopback IP address in the test mode of LoopbackTestMode, no pass file, service
// file, root certificate or client certificate and key from the files under HOME, and a refusal of a connection URL
// that holds a character it does not encode. Its errors name no part of dsn. With opts.Trace the connection reports
// each call to it.
func Configuration(dsn string, opts Options) (*pgx.ConnConfig, error) {
	insecure, err := LoopbackTestMode()
	if err != nil {
		return nil, err
	}
	if urlMovesPassword(dsn) {
		return nil, errors.New("invalid database configuration: the connection URL holds a character that it does not encode")
	}
	config, err := pgx.ParseConfig(withoutHomeFiles(dsn))
	if err != nil {
		return nil, errors.New("invalid database configuration")
	}
	if err := transport(config.Host, config.TLSConfig, insecure); err != nil {
		return nil, err
	}
	for _, fallback := range config.Fallbacks {
		if fallback == nil {
			return nil, errors.New("invalid database transport")
		}
		if err := transport(fallback.Host, fallback.TLSConfig, insecure); err != nil {
			return nil, err
		}
	}
	if opts.Trace != nil {
		config.Tracer = tracer{trace: opts.Trace}
	}
	return config, nil
}

// withoutHomeFiles gives the pass file, the service file, the root certificate and the client certificate
// and key empty before the settings of dsn, so that pgx takes none of them from the files under HOME (~/.pgpass,
// ~/.pg_service.conf and ~/.postgresql). A setting that dsn gives comes later and wins.
func withoutHomeFiles(dsn string) string {
	rest, isURL := strings.CutPrefix(dsn, "postgresql://")
	if !isURL {
		rest, isURL = strings.CutPrefix(dsn, "postgres://")
	}
	if !isURL {
		return "passfile='' servicefile='' sslrootcert='' sslcert='' sslkey='' " + dsn
	}
	// As pgx reads a URL, a '@' before the first '/' ends the user info, and the query starts at the first '?' after it.
	start := len(dsn) - len(rest)
	if i := strings.IndexAny(rest, "@/"); i >= 0 && rest[i] == '@' {
		start += i + 1
		rest = rest[i+1:]
	}
	const settings = "passfile=&servicefile=&sslrootcert=&sslcert=&sslkey="
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		return dsn[:start+i+1] + settings + "&" + dsn[start+i+1:]
	}
	return dsn + "?" + settings
}

// urlMovesPassword tells whether the connection URL dsn holds a '@' after its user info, in any part: its
// hosts, its path or its query. pgx ends the user info at the first '@' before the first '/', so a '@' or a '/' of a
// password that the URL does not encode moves the rest of the password into the host name, which a DNS query sends to
// the resolver, or into the database name, which the server names in its refusal (security review sec-46b, N2). It
// refuses before any lookup; the URL encodes such a character as %40 or %2F. A URL with no user info (a '/' before
// the first '@') has a '/' of a password in it when it holds a '@' at all: the '/' ended the hosts, and a '?' after it
// in the password starts the query (security review sec-46c, L1). A URL with user info and a password with a '@' and
// then a '?' has the rest of the password in its host name and the '@' after it in its query, which a cut at the
// first '?' does not find (security review sec-62, L1). So each URL is refused for a '@' after the one that ends its
// user info, in its query too; a '@' of a query value is %40. pgx ends the user info at the first '@' before the first
// '/', also when a '?' or a '#' comes before that '@'. So in a URL such as postgres://h?password=se@cret.example/db or
// postgres://h#se@cret.example/db, pgx reads a password of the query or the fragment as user info and the rest of that
// password as the host name, which a DNS query sends to the resolver (check of PR #62; security review sec-65, L1). So
// each URL is refused for an unencoded '?' or '#' in its user info, also in its password: the URL encodes such a
// character as %3F or %23, as RFC 3986 asks (ST-SUP-RC01-OC01-T02).
func urlMovesPassword(dsn string) bool {
	rest, isURL := strings.CutPrefix(dsn, "postgresql://")
	if !isURL {
		rest, isURL = strings.CutPrefix(dsn, "postgres://")
	}
	if !isURL {
		return false
	}
	i := strings.IndexAny(rest, "@/")
	if i < 0 || rest[i] == '/' {
		return strings.ContainsRune(rest, '@')
	}
	if strings.ContainsAny(rest[:i], "?#") {
		return true
	}
	return strings.ContainsRune(rest[i+1:], '@')
}

// LoopbackTestMode reads STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK: 1 lets a loopback IP address connect without TLS,
// for a local test only; unset or 0 does not; any other value is refused.
func LoopbackTestMode() (bool, error) {
	value, present := os.LookupEnv("STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK")
	if !present || value == "0" {
		return false, nil
	}
	if value == "1" {
		return true, nil
	}
	return false, errors.New("invalid database setting: STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK")
}

// Validate every connection target. A TLS failure must not select plaintext.
func transport(host string, config *tls.Config, insecure bool) error {
	if config == nil {
		address := net.ParseIP(host)
		if insecure && address != nil && address.IsLoopback() {
			return nil
		}
		return errors.New("database connections require verified TLS")
	}
	if config.InsecureSkipVerify || config.ServerName == "" {
		return errors.New("database connections require verified TLS")
	}
	if config.MinVersion < tls.VersionTLS12 {
		config.MinVersion = tls.VersionTLS12
	}
	return nil
}

// TenantConfig gives the connection configuration of the runtime library's connectors, pgconn.Open and
// pgconn.OpenOwner, for dsn: the configuration of Configuration, with its verified TLS policy and the loopback test
// mode of STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK, and the pool bounds of ReadPoolSettings (ST-SUP-RC01-OC41,
// ST-SUP-RP04-LC09).
func TenantConfig(dsn string, opts Options) (pgconn.Config, error) {
	config, err := Configuration(dsn, opts)
	if err != nil {
		return pgconn.Config{}, err
	}
	insecure, err := LoopbackTestMode()
	if err != nil {
		return pgconn.Config{}, err
	}
	settings, err := ReadPoolSettings()
	if err != nil {
		return pgconn.Config{}, err
	}
	return pgconn.Config{Conn: config, InsecureLoopback: insecure, Pool: pgconn.PoolBounds{MaxOpen: settings.MaxOpen,
		MaxIdle: settings.MaxIdle, MaxLifetime: settings.MaxLifetime, MaxIdleTime: settings.MaxIdleTime}}, nil
}
