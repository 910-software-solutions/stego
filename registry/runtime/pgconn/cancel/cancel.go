// Package cancel is a leaf package of the connector package of the runtime library (ST-STD-RUNTIME-R06): it gives
// the cancel request and the close of the socket of a pooled pgx session, and imports no other package of the
// runtime, so the lease package can use it with no import cycle through pgconn and outbox (CI of PR #108).
//
// It is a library, not a framework (ST-STD-RUNTIME-R01).
package cancel

import (
	"context"
	"database/sql"

	"github.com/jackc/pgx/v5"
)

// Canceler gives the function that sends the server a cancel request for the session of conn, a connection of a pool
// of the runtime library, and the function that closes the socket of that session at once, or two nils when conn is
// not a pgx session. A cancel request opens no session, so it counts against no connection limit; it cancels the
// statement that the session runs when the request arrives, and nothing when the session runs none. The close ends
// a statement that waits for an answer that never comes, as on a half-open connection, with an error; the pool must
// then discard conn. Take both before a statement runs on conn: Canceler reads conn, which waits while a statement
// runs. The release reports send the cancel request at the time limit of a call that the server has not answered,
// and close the socket when the server has not answered some intervals later (ST-SUP-RP09-LC14).
func Canceler(conn *sql.Conn) (cancel func(ctx context.Context) error, closeSocket func() error) {
	_ = conn.Raw(func(driverConn any) error {
		if session, ok := driverConn.(interface{ Conn() *pgx.Conn }); ok {
			server := session.Conn().PgConn()
			cancel, closeSocket = server.CancelRequest, server.Conn().Close
		}
		return nil
	})
	return cancel, closeSocket
}
