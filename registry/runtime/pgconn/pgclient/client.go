package pgclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxQueryBytes = 16384
const MaxValueBytes = 65536
const OperationTimeout = 6 * time.Second

// Options supplies an explicit identity. DialAddress changes only the socket
// route; certificate verification continues to use Host. There is no pool.
type Options struct {
	Host                     string
	Port                     uint16
	User, Database, Password string
	CA                       []byte
	DialAddress              string
	// ServerIdentity pins the durable server record. Empty permits initial setup.
	ServerIdentity string
	// Trace observes each operation through the telemetry runtime in the caller's
	// context. With no tracer the client emits no signal.
	Trace OperationTracer
}

// Error carries safe operation metadata. It never wraps a database message,
// query, argument, connection string, certificate, or credential.
type Error struct {
	Stage    string
	SQLState string
	cause    error
}

func (e *Error) Error() string        { return "PostgreSQL " + e.Stage + " failed" }
func (e *Error) Is(target error) bool { return e.cause != nil && errors.Is(e.cause, target) }

var ErrNoRows = errors.New("PostgreSQL read returned no rows")

func safeError(ctx context.Context, stage string, err error) error {
	result := &Error{Stage: stage}
	if ctx.Err() != nil {
		result.cause = ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		result.cause = ErrNoRows
	}
	var server *pgconn.PgError
	if errors.As(err, &server) && len(server.Code) == 5 && strings.IndexFunc(server.Code, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z') }) < 0 {
		result.SQLState = server.Code
	}
	return result
}

func ValidateDialAddress(address string) error {
	if address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	number, parseErr := strconv.Atoi(port)
	if err != nil || parseErr != nil || net.ParseIP(host) == nil || number < 1 || number > 65535 {
		return errors.New("PostgreSQL dial address must be an IP address and port")
	}
	return nil
}
func plain(value string, limit int) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}
func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if !plain(host, 253) {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.IndexFunc(label, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) >= 0 {
			return false
		}
	}
	return true
}
func configuration(o Options) (*pgx.ConnConfig, error) {
	if !validHost(o.Host) || !plain(o.User, 63) || !plain(o.Database, 63) || !plain(o.Password, MaxValueBytes) || o.Port == 0 || len(o.CA) == 0 || len(o.CA) > MaxValueBytes {
		return nil, errors.New("invalid PostgreSQL read identity")
	}
	if err := ValidateDialAddress(o.DialAddress); err != nil {
		return nil, err
	}
	if os.Getenv("PGSERVICE") != "" {
		return nil, errors.New("PostgreSQL reads do not accept PGSERVICE")
	}
	config, err := pgx.ParseConfig("host=localhost port=5432 user=explicit password=unused dbname=explicit passfile='' sslrootcert='' sslcert='' sslkey='' sslpassword='' sslsni=1 sslmode=disable sslnegotiation=postgres target_session_attrs=any connect_timeout=5 channel_binding=prefer require_auth=scram-sha-256 min_protocol_version=3.0 max_protocol_version=3.0 default_query_exec_mode=exec")
	if err != nil {
		return nil, errors.New("invalid PostgreSQL read configuration")
	}
	roots := x509.NewCertPool()
	remaining := bytes.TrimSpace(o.CA)
	count := 0
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid PostgreSQL read CA")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid PostgreSQL read CA")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid PostgreSQL read CA")
		}
		roots.AddCert(certificate)
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return nil, errors.New("invalid PostgreSQL read CA")
	}
	config.Host, config.Port, config.User, config.Database, config.Password = o.Host, o.Port, o.User, o.Database, o.Password
	config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: o.Host}
	config.Fallbacks = nil
	config.MaxProtocolMessageBodyLen = MaxValueBytes
	config.RuntimeParams = map[string]string{"search_path": "pg_catalog", "default_transaction_read_only": "on", "statement_timeout": "5000", "lock_timeout": "1000"}
	if o.DialAddress != "" {
		address := o.DialAddress
		config.DialFunc = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
		}
		config.LookupFunc = func(context.Context, string) ([]string, error) {
			host, _, _ := net.SplitHostPort(address)
			return []string{host}, nil
		}
	}
	return config, nil
}

// ReadRow reads the first row of a trusted application query. Arguments are
// bound separately. The caller must discard destinations after an error.
// Read-only session defaults are defense in depth, not a SQL sandbox. Do not
// accept query text from an untrusted caller or use this API to change state.
func ReadRow(ctx context.Context, o Options, query string, args []any, destinations ...any) (err error) {
	if ctx == nil || !plain(query, MaxQueryBytes) || len(args) > 128 || len(destinations) == 0 || len(destinations) > 32 {
		return errors.New("invalid PostgreSQL read")
	}
	ctx, done := databaseSignal(ctx, o.Trace, "read")
	defer func() { done(err) }()
	for _, destination := range destinations {
		if !pointerDestination(destination) {
			return errors.New("invalid PostgreSQL read destination")
		}
	}
	size := 0
	for _, arg := range args {
		switch value := arg.(type) {
		case nil, bool, int, int16, int32, int64, uint, uint16, uint32, uint64, time.Time:
			size += 32
		case float32:
			if math.IsNaN(float64(value)) || math.IsInf(float64(value), 0) {
				return errors.New("invalid PostgreSQL read argument")
			}
			size += 32
		case float64:
			if math.IsNaN(value) || math.IsInf(value, 0) {
				return errors.New("invalid PostgreSQL read argument")
			}
			size += 32
		case string:
			if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
				return errors.New("invalid PostgreSQL read argument")
			}
			size += len(value)
		case []byte:
			size += len(value)
		default:
			return errors.New("unsupported PostgreSQL read argument")
		}
		if size > MaxValueBytes {
			return errors.New("PostgreSQL read arguments exceed their limit")
		}
	}
	config, err := configuration(o)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	conn, err := pgx.ConnectConfig(bounded, config)
	if err != nil {
		return safeError(bounded, "connect", err)
	}
	defer func() { _ = conn.Close(bounded) }()
	if err = conn.QueryRow(bounded, query, args...).Scan(destinations...); err != nil {
		return safeError(bounded, "query", err)
	}
	return nil
}

// pointerDestination tells if a scan destination is a supported pointer that is not nil: a pointer to one of the
// argument types of ReadRow (bool, the integer and floating-point types, string, []byte and time.Time), a pointer to
// any, or a sql.Scanner. The runtime library imports no reflect (ST-STD-RUNTIME-R02), so the check is a type switch:
// a pointer to another type, also a named pointer type such as type P *int, is refused before the connection.
func pointerDestination(destination any) bool {
	switch d := destination.(type) {
	case *bool:
		return d != nil
	case *int:
		return d != nil
	case *int16:
		return d != nil
	case *int32:
		return d != nil
	case *int64:
		return d != nil
	case *uint:
		return d != nil
	case *uint16:
		return d != nil
	case *uint32:
		return d != nil
	case *uint64:
		return d != nil
	case *float32:
		return d != nil
	case *float64:
		return d != nil
	case *string:
		return d != nil
	case *[]byte:
		return d != nil
	case *time.Time:
		return d != nil
	case *any:
		return d != nil
	case sql.Scanner:
		return !nilScanner(d)
	}
	return false
}

// nilScanner tells if a sql.Scanner is a nil pointer of a type that the client knows; the Scan of another nil
// scanner fails in the driver after the connection, as before.
func nilScanner(scanner sql.Scanner) bool {
	switch s := scanner.(type) {
	case *sql.NullString:
		return s == nil
	case *sql.NullInt64:
		return s == nil
	case *sql.NullInt32:
		return s == nil
	case *sql.NullInt16:
		return s == nil
	case *sql.NullFloat64:
		return s == nil
	case *sql.NullBool:
		return s == nil
	case *sql.NullTime:
		return s == nil
	case *sql.NullByte:
		return s == nil
	}
	return false
}
