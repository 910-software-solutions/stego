// Package failure writes the failure record of a process that ends because of an error: one line in the one form of
// the lines of the runtime (internal/logline), which names the stage that failed and, when the error gives them, the
// fault class, the object, the remedy, the cause class and the SQLSTATE. Each of them is a fixed name or a fixed text
// of stego in a strict form. The text of the error never reaches the line, because it can hold a credential, a value
// of a query, a path or an answer of a provider.
package failure

import (
	"errors"
	"io"
	"io/fs"
	"syscall"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/internal/logline"
)

// WriteLimit is the longest time that Report waits for its output. An output that blocks does not keep the process.
const WriteLimit = time.Second

// Record is what the line says besides the error.
type Record struct {
	Service string
	Event   string
	Message string
}

// staged is an error with the stage that gave it.
type staged struct {
	stage string
	err   error
}

func (e *staged) Error() string { return "the process failed at " + e.stage }
func (e *staged) Unwrap() error { return e.err }

// At gives err with the stage of the process that it ended. err may be nil, for a stage that failed with no error.
func At(stage string, err error) error { return &staged{stage: stage, err: err} }

// Report writes the line of err to output.
func Report(output io.Writer, record Record, err error) {
	line := Line(record, err)
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = output.Write(line)
	}()
	timer := time.NewTimer(WriteLimit)
	defer timer.Stop()
	select {
	case <-written:
	case <-timer.C:
	}
}

// Line gives the line of err.
func Line(record Record, err error) []byte {
	line := logline.AppendHead(nil, logline.Head{Severity: "ERROR", Service: record.Service, Event: record.Event, Message: record.Message})
	n := 0
	add := func(key, value string) {
		if value != "" {
			line = logline.AppendText(logline.AppendKey(line, n, key), value)
			n++
		}
	}
	var at *staged
	if errors.As(err, &at) && name(at.stage) {
		add("stage", at.stage)
	}
	// One call of each method: a second call could give another value than the one that is checked.
	var fault interface {
		FaultClass() string
		FaultObject() string
	}
	if errors.As(err, &fault) {
		if class, object := fault.FaultClass(), fault.FaultObject(); name(class) && name(object) {
			add("fault", class)
			add("object", object)
			var remedied interface{ FaultRemedy() string }
			if errors.As(err, &remedied) {
				if remedy := remedied.FaultRemedy(); text(remedy) {
					add("remedy", remedy)
				}
			}
		}
	}
	state := sqlState(err)
	if cause := cause(err, state); name(cause) {
		add("cause", cause)
	}
	add("sqlstate", state)
	return logline.AppendEnd(line, n)
}

// cause gives the class of the cause in the words of the failure record of a service (ST-GEN-INV16).
func cause(err error, state string) string {
	switch {
	case state == "42501":
		return "not_granted"
	case len(state) == 5 && state[:2] == "23":
		return "constraint_violation"
	case len(state) == 5 && state[:2] == "42":
		return "schema"
	}
	if class := health.CauseClass(err); class != "" {
		return class
	}
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return "address_in_use"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "address_not_available"
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	case errors.Is(err, fs.ErrNotExist):
		return "file_not_found"
	}
	return ""
}

// sqlState gives the SQLSTATE of err when it has the form of one, five characters of 0-9 and A-Z.
func sqlState(err error) string {
	var coded interface{ SQLState() string }
	if !errors.As(err, &coded) {
		return ""
	}
	code := coded.SQLState()
	if len(code) != 5 {
		return ""
	}
	for i := 0; i < len(code); i++ {
		if c := code[i]; !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') {
			return ""
		}
	}
	return code
}

// name tells whether value has the form of a fixed name: ^[a-z][a-z0-9_.]{0,127}$.
func name(value string) bool {
	if len(value) == 0 || len(value) > 128 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for i := 1; i < len(value); i++ {
		if c := value[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// text tells whether value has the form of a fixed text: 1 to 512 bytes of printable ASCII.
func text(value string) bool {
	if len(value) == 0 || len(value) > 512 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}
