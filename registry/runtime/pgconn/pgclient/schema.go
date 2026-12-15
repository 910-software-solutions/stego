package pgclient

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"

	"github.com/jackc/pgx/v5/stdlib"
)

// WithDatabaseOwner runs trusted schema code for one ready managed database.
// The caller must pin ServerIdentity and use the callback context for all SQL.
// The connection is closed when the callback returns. Do not retain it or use
// it from another goroutine. The callback is trusted code, not a SQL sandbox.
// Schema code must use a transaction and check its existing schema on retries.
func WithDatabaseOwner(ctx context.Context, o Options, spec DatabaseSpec, apply func(context.Context, *sql.Conn, DatabaseIdentity) error) (err error) {
	if ctx == nil || apply == nil || !spec.ManagedSchema {
		return errors.New("invalid PostgreSQL schema operation")
	}
	password, e := hex.DecodeString(spec.Password)
	if e != nil || len(password) != 32 || len(spec.Password) != 64 || spec.ConnectionLimit < 1 || spec.ConnectionLimit > 1000 {
		return errors.New("invalid PostgreSQL database specification")
	}
	if o.ServerIdentity == "" {
		return ErrDatabaseServer
	}
	ctx, done := databaseSignal(ctx, o.Trace, "schema")
	defer func() { done(err) }()
	ctx, cancel := context.WithTimeout(ctx, ProvisionTimeout)
	defer cancel()
	s, err := openProvision(ctx, o, spec.Key)
	if err != nil {
		return err
	}
	defer func() { _ = s.conn.Close(ctx) }()
	row, found, err := s.record()
	if err != nil {
		return err
	}
	if !found {
		return ErrDatabaseOwnership
	}
	if row.state == "deleting" || row.state == "deleted" {
		return ErrDatabaseDeleted
	}
	if row.state != "ready" || row.database == nil {
		return ErrDatabaseOwnership
	}
	fingerprint := sha256.Sum256([]byte(spec.Password))
	if subtle.ConstantTimeCompare(row.credential, fingerprint[:]) != 1 {
		return ErrDatabaseCredential
	}
	if err = s.ownership(row, false); err != nil {
		return err
	}
	if err = s.isolated(row); err != nil {
		return err
	}
	ready, err := s.ready(o, spec, row)
	if err != nil {
		return err
	}
	if !ready {
		return ErrDatabaseIsolation
	}
	target := o
	target.Database = s.names.Database
	config, err := adminConfig(target)
	if err != nil {
		return err
	}
	config.RuntimeParams["role"] = s.names.Owner
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return safeError(ctx, "schema-connect", err)
	}
	defer conn.Close()
	var matches bool
	err = conn.QueryRowContext(ctx, `SELECT d.oid=$1 AND d.datdba=$2 AND r.oid=$2 AND NOT (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolinherit) FROM pg_catalog.pg_database d,pg_catalog.pg_roles r WHERE d.datname=current_database() AND r.rolname=current_user`, *row.database, row.owner).Scan(&matches)
	if err != nil {
		return safeError(ctx, "schema-identity", err)
	}
	if !matches {
		return ErrDatabaseOwnership
	}
	if err = apply(ctx, conn, s.names); err != nil {
		result := safeError(ctx, "schema-apply", err).(*Error)
		if result.cause == nil {
			if errors.Is(err, context.Canceled) {
				result.cause = context.Canceled
			}
			if errors.Is(err, context.DeadlineExceeded) {
				result.cause = context.DeadlineExceeded
			}
		}
		return result
	}
	if ctx.Err() != nil {
		return safeError(ctx, "schema-apply", ctx.Err())
	}
	return nil
}
