package pgclient

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const ProvisionTimeout = 30 * time.Second

var ErrDatabaseServer = errors.New("PostgreSQL server identity differs or is missing")

var ErrDatabaseBusy = errors.New("PostgreSQL database operation is already active")
var ErrDatabaseOwnership = errors.New("PostgreSQL database ownership differs")
var ErrDatabaseIsolation = errors.New("PostgreSQL database isolation is not established")
var ErrDatabaseCredential = errors.New("PostgreSQL database credential differs from its durable record")
var ErrDatabaseDeleted = errors.New("PostgreSQL database has a deletion record")

// DatabaseKey identifies one durable resource. Scope identifies the server's
// application installation. Keep both values unchanged across retries.
type DatabaseKey struct{ Scope, Resource string }
type DatabaseSpec struct {
	Key             DatabaseKey
	Password        string
	ConnectionLimit int32
	// ManagedSchema removes runtime CREATE and TEMPORARY privileges. Use an
	// owner connection to install the schema and grant data access.
	ManagedSchema bool
}
type DatabaseIdentity struct{ Database, Owner, User string }

func NewDatabasePassword() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", errors.New("PostgreSQL credential generation failed")
	}
	return hex.EncodeToString(value), nil
}
func DatabaseNames(key DatabaseKey) (DatabaseIdentity, error) {
	if !plain(key.Scope, 256) || !plain(key.Resource, 256) {
		return DatabaseIdentity{}, errors.New("invalid PostgreSQL database key")
	}
	digest := sha256.Sum256([]byte(key.Scope + "\x00" + key.Resource))
	name := "stego_" + hex.EncodeToString(digest[:20])
	return DatabaseIdentity{Database: name, Owner: name + "_owner", User: name + "_login"}, nil
}

// OperationTracer observes one PostgreSQL operation through the telemetry runtime in the caller's context. It gets
// the operation name (read, server-identity, prepare, ensure, delete, quarantine or schema) and returns the context
// for the operation and a function that the client calls once with the outcome: success, canceled, deadline, busy or
// failure. The tracer of the otel-tracing component of a service is its tracing package's TracePostgresOperation.
type OperationTracer func(ctx context.Context, operation string) (context.Context, func(outcome string))

// databaseSignal starts the signals of one operation through the tracer of the Options, and gives the function that
// ends them with the outcome of the error. With no tracer the client emits no signal, and it never uses a global
// provider or the default logger (ST-SUP-RC19-OC13).
func databaseSignal(ctx context.Context, trace OperationTracer, operation string) (context.Context, func(error)) {
	if trace == nil {
		return ctx, func(error) {}
	}
	ctx, done := trace(ctx, operation)
	return ctx, func(err error) { done(databaseOutcome(err)) }
}

// databaseOutcome gives the fixed outcome value of an operation's error.
func databaseOutcome(err error) string {
	switch {
	case err == nil:
		return "success"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, ErrDatabaseBusy):
		return "busy"
	default:
		return "failure"
	}
}

func quoted(name string) string { return pgx.Identifier{name}.Sanitize() }
func adminConfig(o Options) (*pgx.ConnConfig, error) {
	config, err := configuration(o)
	if err != nil {
		return nil, err
	}
	config.RuntimeParams["default_transaction_read_only"] = "off"
	config.RuntimeParams["idle_in_transaction_session_timeout"] = "5000"
	return config, nil
}

type provisionSession struct {
	conn           *pgx.Conn
	ctx            context.Context
	names          DatabaseIdentity
	key            DatabaseKey
	serverIdentity string
	trace          OperationTracer
}

func (s *provisionSession) exec(stage, sql string, args ...any) error {
	if _, err := s.conn.Exec(s.ctx, sql, args...); err != nil {
		return safeError(s.ctx, stage, err)
	}
	return nil
}
func openProvision(ctx context.Context, o Options, key DatabaseKey) (*provisionSession, error) {
	if o.ServerIdentity != "" {
		decoded, err := hex.DecodeString(o.ServerIdentity)
		if err != nil || len(decoded) != 32 || len(o.ServerIdentity) != 64 {
			return nil, ErrDatabaseServer
		}
	}
	names, err := DatabaseNames(key)
	if err != nil {
		return nil, err
	}
	config, err := adminConfig(o)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return nil, safeError(ctx, "connect", err)
	}
	s := &provisionSession{conn: conn, ctx: ctx, names: names, key: key, trace: o.Trace}
	var permitted bool
	err = conn.QueryRow(ctx, "SELECT rolcreatedb AND rolcreaterole AND NOT (rolsuper OR rolreplication OR rolbypassrls) AND current_setting('server_version_num')::int>=160000 FROM pg_catalog.pg_roles WHERE rolname=current_user").Scan(&permitted)
	if err != nil {
		_ = conn.Close(ctx)
		return nil, safeError(ctx, "identity", err)
	}
	if !permitted {
		_ = conn.Close(ctx)
		return nil, errors.New("PostgreSQL provisioning requires a non-superuser administrator on PostgreSQL 16 or later")
	}

	failed := true
	defer func() {
		if failed {
			_ = conn.Close(ctx)
		}
	}()
	// One session owns each resource lock, including nontransactional DDL.
	digest := sha256.Sum256([]byte(key.Scope + "\x00" + key.Resource))
	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_catalog.pg_try_advisory_lock($1)", int64(binary.BigEndian.Uint64(digest[:8]))).Scan(&locked); err != nil {
		return nil, safeError(ctx, "lock", err)
	}
	if !locked {
		return nil, ErrDatabaseBusy
	}
	if err := s.bootstrap(o.ServerIdentity); err != nil {
		return nil, err
	}
	failed = false
	return s, nil
}
func (s *provisionSession) bootstrap(expected string) error {
	tx, err := s.conn.Begin(s.ctx)
	if err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	defer func() { _ = tx.Rollback(s.ctx) }()
	if _, err = tx.Exec(s.ctx, "SELECT pg_catalog.pg_advisory_xact_lock(1937007983,1886547826)"); err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	var owner uint32
	err = tx.QueryRow(s.ctx, "SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname='stego_provisioning'").Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		if expected != "" {
			return ErrDatabaseServer
		}
		if _, err = tx.Exec(s.ctx, "CREATE SCHEMA stego_provisioning AUTHORIZATION CURRENT_USER; REVOKE ALL ON SCHEMA stego_provisioning FROM PUBLIC"); err != nil {
			return safeError(s.ctx, "ledger", err)
		}
	} else if err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	var safe bool
	err = tx.QueryRow(s.ctx, `SELECT n.nspowner=r.oid AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(n.nspacl) a WHERE a.grantee<>r.oid) FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.rolname=current_user WHERE n.nspname='stego_provisioning'`).Scan(&safe)
	if err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	if !safe {
		return ErrDatabaseOwnership
	}

	// Check the pinned server before any resource DDL or ledger repair.
	var marker bool
	if err = tx.QueryRow(s.ctx, "SELECT pg_catalog.to_regclass('stego_provisioning.server_identity') IS NOT NULL").Scan(&marker); err != nil {
		return safeError(s.ctx, "server-identity", err)
	}
	if !marker {
		if expected != "" {
			return ErrDatabaseServer
		}
		identity, err := NewDatabasePassword()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(s.ctx, "CREATE TABLE stego_provisioning.server_identity(singleton boolean PRIMARY KEY CHECK(singleton),identity text NOT NULL); REVOKE ALL ON TABLE stego_provisioning.server_identity FROM PUBLIC"); err != nil {
			return safeError(s.ctx, "server-identity", err)
		}
		if _, err = tx.Exec(s.ctx, "INSERT INTO stego_provisioning.server_identity VALUES(true,$1)", identity); err != nil {
			return safeError(s.ctx, "server-identity", err)
		}
	}
	if _, err = tx.Exec(s.ctx, "LOCK TABLE stego_provisioning.server_identity IN ACCESS SHARE MODE"); err != nil {
		return safeError(s.ctx, "server-identity", err)
	}
	err = tx.QueryRow(s.ctx, `SELECT c.relowner=r.oid AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relispartition AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid) AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a WHERE a.grantee<>r.oid) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid JOIN pg_catalog.pg_roles r ON r.rolname=current_user WHERE n.nspname='stego_provisioning' AND c.relname='server_identity'`).Scan(&safe)
	if err != nil {
		return safeError(s.ctx, "server-identity", err)
	}
	if !safe {
		return ErrDatabaseServer
	}
	var count int
	if err = tx.QueryRow(s.ctx, "SELECT count(*),COALESCE(min(identity),'') FROM stego_provisioning.server_identity").Scan(&count, &s.serverIdentity); err != nil {
		return safeError(s.ctx, "server-identity", err)
	}
	raw, decodeErr := hex.DecodeString(s.serverIdentity)
	if count != 1 || decodeErr != nil || len(raw) != 32 || len(s.serverIdentity) != 64 || expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(s.serverIdentity)) != 1 {
		return ErrDatabaseServer
	}
	var exists bool
	if err = tx.QueryRow(s.ctx, "SELECT pg_catalog.to_regclass('stego_provisioning.resources') IS NOT NULL").Scan(&exists); err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	if !exists {
		if _, err = tx.Exec(s.ctx, `CREATE TABLE stego_provisioning.resources(scope text NOT NULL,resource text NOT NULL,name text NOT NULL UNIQUE,owner_oid oid NOT NULL,login_oid oid NOT NULL,database_oid oid,credential bytea NOT NULL,state text NOT NULL CHECK(state IN ('reserved','ready','deleting','deleted')),PRIMARY KEY(scope,resource)); REVOKE ALL ON TABLE stego_provisioning.resources FROM PUBLIC`); err != nil {
			return safeError(s.ctx, "ledger", err)
		}
	}
	err = tx.QueryRow(s.ctx, `SELECT c.relowner=r.oid AND c.relkind='r' AND NOT c.relrowsecurity AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a WHERE a.grantee<>r.oid) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace=n.oid JOIN pg_catalog.pg_roles r ON r.rolname=current_user WHERE n.nspname='stego_provisioning' AND c.relname='resources'`).Scan(&safe)
	if err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	if !safe {
		return ErrDatabaseOwnership
	}
	if err = tx.Commit(s.ctx); err != nil {
		return safeError(s.ctx, "ledger", err)
	}
	return nil
}

// DatabaseServerIdentity creates or reads a private server marker. Save it
// durably before provisioning. Pass it in Options for every later operation.
// Restore the marker with the ledger and application databases after a backup.
func DatabaseServerIdentity(ctx context.Context, o Options) (identity string, err error) {
	if ctx == nil {
		return "", errors.New("PostgreSQL server identity needs a context")
	}
	ctx, done := databaseSignal(ctx, o.Trace, "server-identity")
	defer func() { done(err) }()
	ctx, cancel := context.WithTimeout(ctx, ProvisionTimeout)
	defer cancel()
	s, err := openProvision(ctx, o, DatabaseKey{Scope: "stego-server-identity", Resource: "server"})
	if err != nil {
		return "", err
	}
	defer func() { _ = s.conn.Close(ctx) }()
	return s.serverIdentity, nil
}

type databaseRecord struct {
	owner, login uint32
	database     *uint32
	credential   []byte
	state        string
}

func (s *provisionSession) record() (databaseRecord, bool, error) {
	var row databaseRecord
	var name string
	err := s.conn.QueryRow(s.ctx, `SELECT name,owner_oid,login_oid,database_oid,credential,state FROM stego_provisioning.resources WHERE scope=$1 AND resource=$2`, s.key.Scope, s.key.Resource).Scan(&name, &row.owner, &row.login, &row.database, &row.credential, &row.state)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, false, nil
	}
	if err != nil {
		return row, false, safeError(s.ctx, "ledger", err)
	}
	if name != s.names.Database || row.state == "ready" && row.database == nil {
		return row, false, ErrDatabaseOwnership
	}
	return row, true, nil
}
func (s *provisionSession) absentNames() (bool, error) {
	var absent bool
	err := s.conn.QueryRow(s.ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=$1) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=$2 OR rolname=$3)`, s.names.Database, s.names.Owner, s.names.User).Scan(&absent)
	if err != nil {
		return false, safeError(s.ctx, "ownership", err)
	}
	return absent, nil
}
func passwordVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", errors.New("PostgreSQL credential generation failed")
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, 4096, 32)
	if err != nil {
		return "", errors.New("PostgreSQL credential generation failed")
	}
	mac := hmac.New(sha256.New, salted)
	_, _ = mac.Write([]byte("Client Key"))
	stored := sha256.Sum256(mac.Sum(nil))
	mac = hmac.New(sha256.New, salted)
	_, _ = mac.Write([]byte("Server Key"))
	enc := base64.StdEncoding.EncodeToString
	return "SCRAM-SHA-256$4096:" + enc(salt) + "$" + enc(stored[:]) + ":" + enc(mac.Sum(nil)), nil
}
func (s *provisionSession) reserve(spec DatabaseSpec) (databaseRecord, error) {
	absent, err := s.absentNames()
	if err != nil {
		return databaseRecord{}, err
	}
	if !absent {
		return databaseRecord{}, ErrDatabaseOwnership
	}
	tx, err := s.conn.Begin(s.ctx)
	if err != nil {
		return databaseRecord{}, safeError(s.ctx, "reserve", err)
	}
	defer func() { _ = tx.Rollback(s.ctx) }()
	verifier, err := passwordVerifier(spec.Password)
	if err != nil {
		return databaseRecord{}, err
	}
	for _, name := range []string{s.names.Owner, s.names.User} {
		if _, err = tx.Exec(s.ctx, "CREATE ROLE "+quoted(name)+" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"); err != nil {
			return databaseRecord{}, safeError(s.ctx, "reserve-role", err)
		}
		// Membership is toward the administrator, never toward the application login.
		if _, err = tx.Exec(s.ctx, "GRANT "+quoted(name)+" TO CURRENT_USER WITH INHERIT TRUE; GRANT "+quoted(name)+" TO CURRENT_USER WITH SET TRUE"); err != nil {
			return databaseRecord{}, safeError(s.ctx, "reserve-membership", err)
		}
	}
	if _, err = tx.Exec(s.ctx, "ALTER ROLE "+quoted(s.names.User)+" PASSWORD '"+verifier+"' CONNECTION LIMIT "+strconv.Itoa(int(spec.ConnectionLimit))); err != nil {
		return databaseRecord{}, safeError(s.ctx, "reserve-password", err)
	}
	fingerprint := sha256.Sum256([]byte(spec.Password))
	if _, err = tx.Exec(s.ctx, `INSERT INTO stego_provisioning.resources(scope,resource,name,owner_oid,login_oid,credential,state) SELECT $1,$2,$3,o.oid,u.oid,$4,'reserved' FROM pg_catalog.pg_roles o,pg_catalog.pg_roles u WHERE o.rolname=$5 AND u.rolname=$6`, s.key.Scope, s.key.Resource, s.names.Database, fingerprint[:], s.names.Owner, s.names.User); err != nil {
		return databaseRecord{}, safeError(s.ctx, "reserve-ledger", err)
	}
	if err = tx.Commit(s.ctx); err != nil {
		return databaseRecord{}, safeError(s.ctx, "reserve", err)
	}
	row, found, err := s.record()
	if err != nil {
		return row, err
	}
	if !found {
		return row, ErrDatabaseOwnership
	}
	return row, nil
}
func (s *provisionSession) ownership(row databaseRecord, allowAbsent bool) error {
	for _, pair := range []struct {
		name string
		oid  uint32
	}{{s.names.Owner, row.owner}, {s.names.User, row.login}} {
		var oid uint32
		err := s.conn.QueryRow(s.ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", pair.name).Scan(&oid)
		if errors.Is(err, pgx.ErrNoRows) && allowAbsent {
			continue
		}
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrDatabaseOwnership
			}
			return safeError(s.ctx, "ownership", err)
		}
		if oid != pair.oid {
			return ErrDatabaseOwnership
		}
	}
	var oid, owner uint32
	err := s.conn.QueryRow(s.ctx, "SELECT oid,datdba FROM pg_catalog.pg_database WHERE datname=$1", s.names.Database).Scan(&oid, &owner)
	if errors.Is(err, pgx.ErrNoRows) {
		if !allowAbsent && row.database != nil {
			return ErrDatabaseOwnership
		}
		return nil
	}
	if err != nil {
		return safeError(s.ctx, "ownership", err)
	}
	if owner != row.owner || row.database != nil && oid != *row.database {
		return ErrDatabaseOwnership
	}
	return nil
}

// quarantine disables new login and stops only sessions of the recorded roles.
// Each signal waits for confirmed exit. The operation has a fixed session bound
// and the caller's deadline. A failed or incomplete check is never success.
func (s *provisionSession) quarantine(row databaseRecord, limit int) (failure error) {
	_, done := databaseSignal(s.ctx, s.trace, "quarantine")
	defer func() { done(failure) }()
	if limit < 1 || limit > 128 {
		return ErrDatabaseIsolation
	}
	if err := s.ownership(row, false); err != nil {
		return err
	}
	for _, role := range []struct {
		name string
		oid  uint32
	}{{s.names.User, row.login}, {s.names.Owner, row.owner}} {
		var matches bool
		if err := s.conn.QueryRow(s.ctx, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE oid=$1 AND rolname=$2)", role.oid, role.name).Scan(&matches); err != nil {
			failure = errors.Join(failure, safeError(s.ctx, "isolation", err))
			continue
		}
		if !matches {
			failure = errors.Join(failure, ErrDatabaseOwnership)
			continue
		}
		// Separate commands retain denial for one role if the other cannot change.
		if err := s.exec("isolation", "ALTER ROLE "+quoted(role.name)+" NOLOGIN"); err != nil {
			failure = errors.Join(failure, err)
		}
	}
	type session struct {
		pid     int32
		role    uint32
		started *time.Time
	}
	rows, err := s.conn.Query(s.ctx, `SELECT pid,usesysid,backend_start FROM pg_catalog.pg_stat_activity
 WHERE usesysid IN ($1,$2) AND pid<>pg_catalog.pg_backend_pid() ORDER BY pid LIMIT $3`, row.login, row.owner, limit+1)
	if err != nil {
		return errors.Join(failure, safeError(s.ctx, "isolation-sessions", err))
	}
	var sessions []session
	for rows.Next() {
		var value session
		if err = rows.Scan(&value.pid, &value.role, &value.started); err != nil {
			rows.Close()
			return errors.Join(failure, safeError(s.ctx, "isolation-sessions", err))
		}
		if value.pid < 1 || value.started == nil || value.role != row.login && value.role != row.owner {
			rows.Close()
			return errors.Join(failure, ErrDatabaseIsolation, &Error{Stage: "isolation-session-identity"})
		}
		sessions = append(sessions, value)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return errors.Join(failure, safeError(s.ctx, "isolation-sessions", err))
	}
	if len(sessions) > limit {
		sessions = sessions[:limit]
		failure = errors.Join(failure, ErrDatabaseIsolation)
	}
	for _, value := range sessions {
		var stopped bool
		// Recheck session identity before the signal. A session that has already
		// ended is harmless. Do not signal another role or a reused process ID.
		err = s.conn.QueryRow(s.ctx, `SELECT pg_catalog.pg_terminate_backend(pid,1000)
   FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND usesysid=$2 AND backend_start=$3`, value.pid, value.role, *value.started).Scan(&stopped)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			failure = errors.Join(failure, safeError(s.ctx, "isolation-sessions", err))
			continue
		}
		if !stopped {
			failure = errors.Join(failure, ErrDatabaseIsolation, &Error{Stage: "isolation-session-timeout"})
		}
	}
	// Each query uses a new transaction, so the activity view has a fresh snapshot.
	var closed bool
	err = s.conn.QueryRow(s.ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usesysid IN ($1,$2))
  AND (SELECT count(*)=2 FROM pg_catalog.pg_roles WHERE NOT rolcanlogin AND ((oid=$1 AND rolname=$3) OR (oid=$2 AND rolname=$4)))`, row.login, row.owner, s.names.User, s.names.Owner).Scan(&closed)
	if err != nil {
		return errors.Join(failure, safeError(s.ctx, "isolation-sessions", err))
	}
	if !closed {
		failure = errors.Join(failure, ErrDatabaseIsolation, &Error{Stage: "isolation-verification"})
	}
	return failure
}

func (s *provisionSession) isolated(row databaseRecord) error {
	var safe bool
	err := s.conn.QueryRow(s.ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE oid IN ($1,$2) AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit OR (oid=$1 AND rolcanlogin))) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member IN ($1,$2)) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname<>$3 AND datallowconn AND pg_catalog.has_database_privilege($2,oid,'CONNECT'))`, row.owner, row.login, s.names.Database).Scan(&safe)
	if err != nil {
		return safeError(s.ctx, "isolation", err)
	}
	if !safe {
		return ErrDatabaseIsolation
	}
	return nil
}

// normalizeACL changes only this resource's database or public schema grants.
// A bound limits both catalog results and the number of repair statements.
func normalizeACL(ctx context.Context, conn *pgx.Conn, kind, name string, owner uint32, user string, managed bool) error {
	query := `SELECT DISTINCT a.grantee,COALESCE(r.rolname,'') FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl,pg_catalog.acldefault('d',d.datdba))) a LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE d.datname=$1 AND a.grantee<>$2 LIMIT 129`
	if kind == "SCHEMA" {
		query = `SELECT DISTINCT a.grantee,COALESCE(r.rolname,'') FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE n.nspname=$1 AND a.grantee<>n.nspowner AND a.grantee<>$2 LIMIT 129`
	}
	rows, err := conn.Query(ctx, query, name, owner)
	if err != nil {
		return safeError(ctx, "permissions", err)
	}
	var names []string
	for rows.Next() {
		var oid uint32
		var role string
		if err = rows.Scan(&oid, &role); err != nil {
			rows.Close()
			return safeError(ctx, "permissions", err)
		}
		if oid == 0 {
			names = append(names, "PUBLIC")
		} else {
			if !plain(role, 63) {
				rows.Close()
				return ErrDatabaseOwnership
			}
			names = append(names, quoted(role))
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return safeError(ctx, "permissions", err)
	}
	if len(names) > 128 {
		return ErrDatabaseIsolation
	}
	for _, role := range names {
		if _, err = conn.Exec(ctx, "REVOKE ALL ON "+kind+" "+quoted(name)+" FROM "+role+" CASCADE"); err != nil {
			return safeError(ctx, "permissions", err)
		}
	}
	privileges := "CONNECT"
	if !managed {
		privileges += ",TEMPORARY"
	}
	if kind == "SCHEMA" {
		privileges = "USAGE"
		if !managed {
			privileges += ",CREATE"
		}
	}
	if _, err = conn.Exec(ctx, "GRANT "+privileges+" ON "+kind+" "+quoted(name)+" TO "+quoted(user)); err != nil {
		return safeError(ctx, "permissions", err)
	}
	return nil
}
func (s *provisionSession) ready(o Options, spec DatabaseSpec, row databaseRecord) (bool, error) {
	var safe bool
	err := s.conn.QueryRow(s.ctx, `SELECT u.rolcanlogin AND NOT o.rolcanlogin AND u.rolconnlimit=$4 AND (u.rolvaliduntil IS NULL OR u.rolvaliduntil='infinity'::timestamptz) AND d.datallowconn AND NOT d.datistemplate AND d.datconnlimit=$4 AND d.encoding=6 AND pg_catalog.has_database_privilege(u.oid,d.oid,'CONNECT') AND pg_catalog.has_database_privilege(u.oid,d.oid,'TEMPORARY')= (NOT $5) AND NOT pg_catalog.has_database_privilege(u.oid,d.oid,'CREATE') AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(d.datacl,pg_catalog.acldefault('d',d.datdba))) a WHERE a.grantee NOT IN (o.oid,u.oid) OR a.grantee=u.oid AND (a.is_grantable OR a.privilege_type NOT IN ('CONNECT','TEMPORARY') OR ($5 AND a.privilege_type='TEMPORARY'))) FROM pg_catalog.pg_database d,pg_catalog.pg_roles u,pg_catalog.pg_roles o WHERE d.datname=$1 AND u.oid=$2 AND o.oid=$3`, s.names.Database, row.login, row.owner, spec.ConnectionLimit, spec.ManagedSchema).Scan(&safe)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, safeError(s.ctx, "readiness", err)
	}
	if !safe {
		return false, nil
	}
	check := o
	check.Database, check.User, check.Password = s.names.Database, s.names.User, spec.Password
	err = ReadRow(s.ctx, check, `SELECT pg_catalog.has_schema_privilege(current_user,n.oid,'USAGE') AND pg_catalog.has_schema_privilege(current_user,n.oid,'CREATE')= (NOT $3) AND n.nspowner IN ($1,(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='pg_database_owner')) AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a WHERE a.grantee NOT IN (n.nspowner,$1,$2) OR a.grantee=$2 AND a.is_grantable) FROM pg_catalog.pg_namespace n WHERE n.nspname='public'`, []any{row.owner, row.login, spec.ManagedSchema}, &safe)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Stage == "connect" && (e.SQLState == "28P01" || e.SQLState == "28000" || e.SQLState == "42501") {
			return false, nil
		}
		return false, err
	}
	return safe, nil
}

// EnsureDatabase creates or resumes one resource. Store Password durably before
// this call. A different password, missing recorded object, or deletion tombstone
// prevents recreation. The provisioning database must be dedicated to this ledger.
func EnsureDatabase(ctx context.Context, o Options, spec DatabaseSpec) (identity DatabaseIdentity, err error) {
	if ctx == nil {
		return identity, errors.New("PostgreSQL provisioning needs a context")
	}
	ctx, done := databaseSignal(ctx, o.Trace, "ensure")
	defer func() { done(err) }()
	password, e := hex.DecodeString(spec.Password)
	if e != nil || len(password) != 32 || len(spec.Password) != 64 || spec.ConnectionLimit < 1 || spec.ConnectionLimit > 1000 {
		return identity, errors.New("invalid PostgreSQL database specification")
	}
	ctx, cancel := context.WithTimeout(ctx, ProvisionTimeout)
	defer cancel()
	s, err := openProvision(ctx, o, spec.Key)
	if err != nil {
		return identity, err
	}
	defer func() { _ = s.conn.Close(ctx) }()
	row, found, err := s.record()
	if err != nil {
		return identity, err
	}
	if !found {
		row, err = s.reserve(spec)
		if err != nil {
			return identity, err
		}
	}
	if row.state == "deleting" || row.state == "deleted" {
		return identity, ErrDatabaseDeleted
	}
	fingerprint := sha256.Sum256([]byte(spec.Password))
	if subtle.ConstantTimeCompare(row.credential, fingerprint[:]) != 1 {
		return identity, ErrDatabaseCredential
	}
	if err = s.ownership(row, false); err != nil {
		return identity, err
	}
	// Cover isolation failures in both the initial check and final activation.
	// The locked session remains open until quarantine completes or fails.
	defer func() {
		if errors.Is(err, ErrDatabaseIsolation) {
			err = errors.Join(err, s.quarantine(row, 128))
		}
	}()
	if err = s.isolated(row); err != nil {
		return identity, err
	}
	if row.state == "ready" {
		ready, e := s.ready(o, spec, row)
		if e != nil {
			return identity, e
		}
		if ready {
			return s.names, nil
		}
	}
	// Repair starts with login disabled. Restore denial if final checks fail.
	if err = s.exec("login", "ALTER ROLE "+quoted(s.names.User)+" NOLOGIN; ALTER ROLE "+quoted(s.names.Owner)+" NOLOGIN"); err != nil {
		return identity, err
	}
	if row.database == nil {
		var present bool
		if e = s.conn.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=$1)", s.names.Database).Scan(&present); e != nil {
			return identity, safeError(ctx, "create", e)
		}
		if !present {
			if err = s.exec("create", "CREATE DATABASE "+quoted(s.names.Database)+" OWNER "+quoted(s.names.Owner)+" TEMPLATE template0 ENCODING 'UTF8' ALLOW_CONNECTIONS false CONNECTION LIMIT "+strconv.Itoa(int(spec.ConnectionLimit))); err != nil {
				return identity, err
			}
		}
		if err = s.exec("ledger", `UPDATE stego_provisioning.resources SET database_oid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=$3) WHERE scope=$1 AND resource=$2`, s.key.Scope, s.key.Resource, s.names.Database); err != nil {
			return identity, err
		}
	}
	if err = normalizeACL(ctx, s.conn, "DATABASE", s.names.Database, row.owner, s.names.User, spec.ManagedSchema); err != nil {
		return identity, err
	}
	if err = s.exec("permissions", "ALTER DATABASE "+quoted(s.names.Database)+" ALLOW_CONNECTIONS true CONNECTION LIMIT "+strconv.Itoa(int(spec.ConnectionLimit))); err != nil {
		return identity, err
	}
	target := o
	target.Database = s.names.Database
	config, e := adminConfig(target)
	if e != nil {
		return identity, e
	}
	conn, e := pgx.ConnectConfig(ctx, config)
	if e != nil {
		return identity, safeError(ctx, "schema", e)
	}
	_, e = conn.Exec(ctx, "SET ROLE "+quoted(s.names.Owner))
	if e != nil {
		_ = conn.Close(ctx)
		return identity, safeError(ctx, "schema", e)
	}
	e = normalizeACL(ctx, conn, "SCHEMA", "public", row.owner, s.names.User, spec.ManagedSchema)
	_ = conn.Close(ctx)
	if e != nil {
		return identity, e
	}
	// Keep the same locked session for cleanup after a failed activation check.
	// A broken connection can leave an uncertain result; callers must retry.
	activated, complete := false, false
	defer func() {
		if activated && !complete {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if _, e := s.conn.Exec(cleanup, "ALTER ROLE "+quoted(s.names.User)+" NOLOGIN"); e != nil {
				err = errors.Join(err, safeError(cleanup, "disable-login", e))
			}
		}
	}()
	// Activate the login only after the database and schema permissions are set.
	verifier, e := passwordVerifier(spec.Password)
	if e != nil {
		return identity, e
	}
	activated = true
	if err = s.exec("login", "ALTER ROLE "+quoted(s.names.User)+" LOGIN VALID UNTIL 'infinity' PASSWORD '"+verifier+"' CONNECTION LIMIT "+strconv.Itoa(int(spec.ConnectionLimit))); err != nil {
		return identity, err
	}
	check := o
	check.Database, check.User, check.Password = s.names.Database, s.names.User, spec.Password
	var one int
	if e = ReadRow(ctx, check, "SELECT 1", nil, &one); e != nil {
		return identity, e
	}
	row, _, err = s.record()
	if err != nil {
		return identity, err
	}
	ready, e := s.ready(o, spec, row)
	if e != nil {
		return identity, e
	}
	if !ready {
		return identity, ErrDatabaseIsolation
	}
	if err = s.exec("ledger", `UPDATE stego_provisioning.resources SET state='ready' WHERE scope=$1 AND resource=$2 AND state='reserved'`, s.key.Scope, s.key.Resource); err != nil {
		return identity, err
	}
	complete = true
	return s.names, nil
}

// DeleteDatabase records deletion before DDL. It never drops the server,
// unrelated databases, or unrecorded roles. A tombstone prevents a late Ensure.
func DeleteDatabase(ctx context.Context, o Options, key DatabaseKey) (err error) {
	if ctx == nil {
		return errors.New("PostgreSQL provisioning needs a context")
	}
	ctx, done := databaseSignal(ctx, o.Trace, "delete")
	defer func() { done(err) }()
	ctx, cancel := context.WithTimeout(ctx, ProvisionTimeout)
	defer cancel()
	s, err := openProvision(ctx, o, key)
	if err != nil {
		return err
	}
	defer func() { _ = s.conn.Close(ctx) }()
	row, found, err := s.record()
	if err != nil {
		return err
	}
	if !found {
		absent, e := s.absentNames()
		if e != nil {
			return e
		}
		if !absent {
			return ErrDatabaseOwnership
		}
		return s.exec("ledger", `INSERT INTO stego_provisioning.resources(scope,resource,name,owner_oid,login_oid,credential,state) VALUES($1,$2,$3,0,0,''::bytea,'deleted')`, key.Scope, key.Resource, s.names.Database)
	}
	if err = s.ownership(row, true); err != nil {
		return err
	}
	if row.state == "deleted" {
		absent, e := s.absentNames()
		if e != nil {
			return e
		}
		if !absent {
			return ErrDatabaseOwnership
		}
		return nil
	}
	if err = s.exec("ledger", `UPDATE stego_provisioning.resources SET state='deleting' WHERE scope=$1 AND resource=$2`, key.Scope, key.Resource); err != nil {
		return err
	}
	for _, name := range []string{s.names.User, s.names.Owner} {
		var present bool
		if e := s.conn.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=$1)", name).Scan(&present); e != nil {
			return safeError(ctx, "delete", e)
		}
		if present {
			if err = s.exec("delete", "ALTER ROLE "+quoted(name)+" NOLOGIN"); err != nil {
				return err
			}
		}
	}
	var connectionLimit int
	err = s.conn.QueryRow(ctx, "SELECT datconnlimit FROM pg_catalog.pg_database WHERE datname=$1", s.names.Database).Scan(&connectionLimit)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return safeError(ctx, "delete", err)
	}
	if err == nil {
		// An interrupted DROP can leave PostgreSQL's invalid marker (-2).
		// That state already denies connections and cannot be altered. The
		// ownership checks above still apply before removal can resume.
		if connectionLimit != -2 {
			if err = s.exec("delete", "ALTER DATABASE "+quoted(s.names.Database)+" ALLOW_CONNECTIONS false"); err != nil {
				return err
			}
		}
		if err = s.exec("delete", "DROP DATABASE "+quoted(s.names.Database)+" WITH (FORCE)"); err != nil {
			return err
		}
	}
	for _, name := range []string{s.names.User, s.names.Owner} {
		if err = s.exec("delete", "DROP ROLE IF EXISTS "+quoted(name)); err != nil {
			return err
		}
	}
	return s.exec("ledger", `UPDATE stego_provisioning.resources SET state='deleted' WHERE scope=$1 AND resource=$2`, key.Scope, key.Resource)
}
