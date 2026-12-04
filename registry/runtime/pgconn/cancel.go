package pgconn

import (
	"context"
	"database/sql"

	"github.com/jackc/pgx/v5"
)

// Canceler gives the function that sends the server a cancel request for the session of conn, a connection of a pool
// of the runtime library, or nil when conn is not a pgx session. A cancel request opens no session, so it counts
// against no connection limit; it cancels the statement that the session runs when the request arrives, and nothing
// when the session runs none. Take it before a statement runs on conn: it reads conn, which waits while a statement
// runs. The release reports send it at the time limit of a call that the server has not answered and keep the
// connection until the server answers, so no backend is left behind a closed connection (ST-SUP-RP09-LC14).
func Canceler(conn *sql.Conn) func(ctx context.Context) error {
	var cancel func(ctx context.Context) error
	_ = conn.Raw(func(driverConn any) error {
		if session, ok := driverConn.(interface{ Conn() *pgx.Conn }); ok {
			server := session.Conn().PgConn()
			cancel = server.CancelRequest
		}
		return nil
	})
	return cancel
}
