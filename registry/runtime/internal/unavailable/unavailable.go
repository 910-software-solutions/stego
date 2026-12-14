// Package unavailable reads whether an error tells that the database cannot serve now. tenant.Unavailable and the
// connector of pgconn both read it here, so the connector need not import tenant.
package unavailable

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
)

// Is is tenant.Unavailable: see there for what counts.
func Is(err error) bool {
	if err == nil {
		return false
	}
	var marked interface{ Unavailable() bool }
	if errors.As(err, &marked) {
		return marked.Unavailable()
	}
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		code := coded.SQLState()
		switch {
		case strings.HasPrefix(code, "08"), code == "57P01", code == "57P02", code == "57P03", code == "57P05",
			code == "53000", code == "53100", code == "53200", code == "53300":
			return true
		case code != "":
			return false
		}
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var opError *net.OpError
	var dnsError *net.DNSError
	switch {
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, sql.ErrConnDone), errors.Is(err, net.ErrClosed),
		errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF),
		errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE),
		errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		errors.As(err, &opError), errors.As(err, &dnsError):
		return true
	}
	return false
}
