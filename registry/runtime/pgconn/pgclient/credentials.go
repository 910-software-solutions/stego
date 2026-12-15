package pgclient

import (
	"context"
	"errors"
	"fmt"
)

// DatabaseCredentials must be saved in protected durable state before use.
// Formatting and JSON encoding do not disclose these fields.
type DatabaseCredentials struct{ ServerIdentity, Password string }

func (DatabaseCredentials) String() string               { return "[database credentials omitted]" }
func (v DatabaseCredentials) GoString() string           { return v.String() }
func (v DatabaseCredentials) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(v.String())) }
func (DatabaseCredentials) MarshalJSON() ([]byte, error) {
	return nil, errors.New("database credentials require explicit protected storage")
}

// PrepareDatabaseCredentials checks one resource on the selected server before
// it creates a candidate password. It uses one session and the same resource
// lock as provisioning. Existing ledger records or SQL names prevent creation.
// It can initialize the private server ledger, but does not reserve a resource
// or create a database or role. The caller must select and save one candidate
// durably before calling EnsureDatabase. Repeated preparation is not storage.
func PrepareDatabaseCredentials(ctx context.Context, o Options, key DatabaseKey) (result DatabaseCredentials, err error) {
	if ctx == nil {
		return result, errors.New("PostgreSQL credential preparation needs a context")
	}
	ctx, done := databaseSignal(ctx, o.Trace, "prepare")
	defer func() { done(err) }()
	ctx, cancel := context.WithTimeout(ctx, ProvisionTimeout)
	defer cancel()
	session, err := openProvision(ctx, o, key)
	if err != nil {
		return result, err
	}
	defer func() { _ = session.conn.Close(ctx) }()
	row, found, err := session.record()
	if err != nil {
		return result, err
	}
	if found {
		if row.state == "deleted" {
			return result, ErrDatabaseDeleted
		}
		return result, ErrDatabaseCredential
	}
	absent, err := session.absentNames()
	if err != nil {
		return result, err
	}
	if !absent {
		return result, ErrDatabaseOwnership
	}
	password, err := NewDatabasePassword()
	if err != nil {
		return result, err
	}
	return DatabaseCredentials{ServerIdentity: session.serverIdentity, Password: password}, nil
}
