package pgconn

import (
	"context"
	"database/sql"

	"github.com/910-software-solutions/stego/registry/runtime/pgconn/cancel"
)

// Canceler gives the cancel request and the close of the socket of the pgx session of conn, as cancel.Canceler does;
// it keeps the API of runtime v0.228.0, which had it here (ST-STD-RUNTIME-R03). New code calls cancel.Canceler,
// which lease uses, so that lease does not import this package and its import of outbox.
func Canceler(conn *sql.Conn) (cancelRequest func(ctx context.Context) error, closeSocket func() error) {
	return cancel.Canceler(conn)
}
