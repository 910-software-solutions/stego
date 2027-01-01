package failure

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/logline"
)

type fault struct{ class, object, remedy string }

func (f *fault) Error() string       { return "private text" }
func (f *fault) FaultClass() string  { return f.class }
func (f *fault) FaultObject() string { return f.object }
func (f *fault) FaultRemedy() string { return f.remedy }
func (f *fault) Unwrap() error       { return &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED} }

type state string

func (s state) Error() string    { return "private text" }
func (s state) SQLState() string { return string(s) }

type blocked struct{ release chan struct{} }

func (b blocked) Write(p []byte) (int, error) { <-b.release; return len(p), nil }

func TestLine(t *testing.T) {
	record := Record{Service: "records", Event: "rpc.process.failed", Message: "RPC process failed"}
	t.Run("ST-SUP-RC08-OC04-T05 The failure record names the stage, the fault, the object, the remedy and the cause in strict forms, and never the text of an error", func(t *testing.T) {
		for _, c := range []struct {
			err          error
			want, absent string
		}{
			{At("process.open", fmt.Errorf("private text: %w", &fault{"database.connection", "database", "look at the database"})),
				`"attributes":{"stego.stage":"process.open","stego.fault":"database.connection","stego.object":"database","stego.remedy":"look at the database","stego.cause":"connection_refused"}`, "private"},
			{At("process.open", &fault{"private text", "database", "look"}), `"attributes":{"stego.stage":"process.open","stego.cause":"connection_refused"}`, "private"},
			{At("process.open", &fault{"database.connection", "database", "private\nline"}), `"stego.object":"database","stego.cause"`, "private"},
			{At("process.open", state("28P01")), `"stego.cause":"authentication_failed","stego.sqlstate":"28P01"`, "private"},
			{At("process.open", state("42501")), `"stego.cause":"not_granted","stego.sqlstate":"42501"`, "private"},
			{At("process.open", state("priv")), `"attributes":{"stego.stage":"process.open"`, "priv\""},
			{At("process.monitor", syscall.EADDRINUSE), `"stego.cause":"address_in_use"`, "address already"},
			{At("process.register", &fs.PathError{Op: "open", Path: "/private", Err: fs.ErrNotExist}), `"stego.cause":"file_not_found"`, "/private"},
			{At("private text", errors.New("private text")), `"message":"RPC process failed"}`, "private"},
			{At("process.arguments", nil), `"attributes":{"stego.stage":"process.arguments"}`, "cause"},
		} {
			line := Line(record, c.err)
			if err := logline.Check(line); err != nil {
				t.Error(err)
			}
			if text := string(line); !strings.Contains(text, c.want) || strings.Contains(text, c.absent) {
				t.Errorf("line %s\nwant %s", text, c.want)
			}
		}
		release := make(chan struct{})
		defer close(release)
		began := time.Now()
		Report(blocked{release}, record, nil)
		if time.Since(began) > 2*WriteLimit {
			t.Error("a blocked output kept the process")
		}
	})
}
