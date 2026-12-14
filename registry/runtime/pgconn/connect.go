package pgconn

import (
	"context"
	"database/sql"

	"github.com/jackc/pgx/v5"

	"github.com/910-software-solutions/stego/registry/runtime/pgconn/connector"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file gives the tenant runtime's connector (ST-SUP-RP04-LF08) in the connector package. The code is in the
// leaf package connector, which imports neither tenant nor outbox, so that tenant can keep the API of runtime
// v0.238.0 (ST-STD-RUNTIME-R03) by forwarding to it while pgconn imports outbox for the Listener adapter. Config and
// PoolBounds are tenant's types; each other name is connector's.

// Config is what a connector needs to open a database: tenant.Config, where runtime v0.238.0 defined it, so
// Listen and the generated TenantConfig keep the API of v0.238.0 (ST-STD-RUNTIME-R03).
type Config = tenant.Config

// PoolBounds are the bounds of a pool: tenant.PoolBounds.
type PoolBounds = tenant.PoolBounds

// Violation is the part of a refusal of the server that the command runtime reads: see connector.Violation.
type Violation = connector.Violation

// ErrRuntimeRole matches the error of Open whose runtime role fails a check of ST-SUP-RP04-LC06: see
// connector.ErrRuntimeRole.
var ErrRuntimeRole = connector.ErrRuntimeRole

// OpenOwner opens the database as the owner role, for the migration job only (ST-SUP-RP04-LC06): see
// connector.OpenOwner.
func OpenOwner(ctx context.Context, run string, cfg Config) (*sql.DB, error) {
	return connector.OpenOwner(ctx, run, connectorConfig(cfg))
}

// Open opens the database as the runtime role, for the api, worker and controller modes: see connector.Open.
func Open(ctx context.Context, cfg Config) (*sql.DB, error) {
	return connector.Open(ctx, connectorConfig(cfg))
}

// Connection gives the connection configuration that Open and OpenOwner open with, after their checks: see
// connector.Connection.
func Connection(cfg Config) (*pgx.ConnConfig, error) {
	return connector.Connection(connectorConfig(cfg))
}

// CheckSession is the pooler guard's check of one session (ST-SUP-RP04-LC04): see connector.CheckSession.
func CheckSession(ctx context.Context, conn *pgx.Conn) error {
	return connector.CheckSession(ctx, conn)
}

// ConnectFailure gives the error of a failed connect with no text of the connection: see connector.ConnectFailure.
func ConnectFailure(ctx context.Context, err error) error { return connector.ConnectFailure(ctx, err) }

// StalePlan reports whether err is the server's refusal of a stale prepared statement (ST-SUP-RP04-LC11): see
// connector.StalePlan.
func StalePlan(err error) bool { return connector.StalePlan(err) }

// ResetStatements makes each connection of each pool of Open and OpenOwner drop its prepared statements at its next
// use (ST-SUP-RP04-LC11): see connector.ResetStatements.
func ResetStatements() { connector.ResetStatements() }

// Guard refuses a configuration that can set a session-scoped value (ST-SUP-RP04-LC04): see connector.Guard.
func Guard(cfg Config) error { return connector.Guard(connectorConfig(cfg)) }

// ViolationOf gives the Violation of err when its chain holds a refusal of the server: see connector.ViolationOf.
func ViolationOf(err error) (Violation, bool) { return connector.ViolationOf(err) }

// connectorConfig gives cfg as the configuration of the leaf package connector, which cannot import tenant, as
// tenant's forwards do. Each field is copied; TestConnectorConfig checks that the two types have the same fields.
func connectorConfig(cfg Config) connector.Config {
	return connector.Config{Conn: cfg.Conn, Pool: connector.PoolBounds(cfg.Pool), DSN: cfg.DSN, Params: cfg.Params,
		AfterConnect: cfg.AfterConnect, InsecureLoopback: cfg.InsecureLoopback, Claims: cfg.Claims}
}
