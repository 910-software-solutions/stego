// Package fault is the one type of a fault of the declaration that a package of the runtime refuses, and the end of a
// process whose package initialisation meets one. The class, the object and the remedy of a fault are fixed texts and
// generated names, so the failure record of the process gives them (ST-GEN-INV16). The reason is the error text of the
// refusal: a text of the runtime about what stego generated from the declaration. A record gives it only in a
// process with no variable in its environment, as the argument check has, so no text that it writes can hold a setting.
package fault

import (
	"errors"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/internal/logline"
)

// Remedy is the remedy of a fault of the declaration that has none of its own.
const Remedy = "the runtime refuses a part of the declaration, or of the code that stego generated from it: run env -i ./service check, which names the reason and needs no setting; correct service.yaml, run stego apply and build the service again"

// InitStage is the stage of a failure in the package initialisation, before main.
const InitStage = "process.init"

// maxText is the longest reason, in bytes, as the failure record of the generated code takes a remedy.
const maxText = 512

// Declaration is a fault of the declaration: a part that the runtime refuses, which no setting and no dependency can
// repair.
type Declaration struct {
	part, object, remedy string
	err                  error
}

// Declared gives err as a fault of the part part of the declaration, such as destinations, about object, a declared name
// or a dotted key of service.yaml; an empty remedy is Remedy. A nil err gives nil, and an error that names its own fault
// class, such as a refused setting, stays as it is.
func Declared(part, object, remedy string, err error) error {
	if err == nil {
		return nil
	}
	var classed interface{ FaultClass() string }
	if errors.As(err, &classed) && classed.FaultClass() != "" {
		return err
	}
	if remedy == "" {
		remedy = Remedy
	}
	return &Declaration{part: part, object: Name(object), remedy: remedy, err: err}
}

func (d *Declaration) Error() string { return d.err.Error() }
func (d *Declaration) Unwrap() error { return d.err }

// FaultClass gives the fault class, such as declaration.destinations.
func (d *Declaration) FaultClass() string { return "declaration." + d.part }

// FaultObject gives the object of the fault in the strict form of a name (Name).
func (d *Declaration) FaultObject() string { return d.object }

// FaultRemedy gives the fixed remedy.
func (d *Declaration) FaultRemedy() string { return d.remedy }

// FaultReason gives the reason: the error text in printable ASCII, at most 512 bytes. A caller shows it only in a process
// with no variable in its environment.
func (d *Declaration) FaultReason() string { return Text(d.err.Error()) }

// Name gives a declared name in the strict form of the failure record, ^[a-z][a-z0-9_.]{0,127}$: AuditEvent is
// audit_event and place-order is place_order. A name that has no such form gives declaration.
func Name(declared string) string {
	var b strings.Builder
	for i := 0; i < len(declared) && b.Len() < 128; i++ {
		c := declared[i]
		switch {
		case c >= 'A' && c <= 'Z':
			if i > 0 && (declared[i-1] >= 'a' && declared[i-1] <= 'z' || declared[i-1] >= '0' && declared[i-1] <= '9') {
				b.WriteByte('_')
			}
			b.WriteByte(c + 'a' - 'A')
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	name := b.String()
	if len(name) > 128 {
		name = name[:128]
	}
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		return "declaration"
	}
	return name
}

// Text gives text in printable ASCII with a question mark for each other byte, at most 512 bytes.
func Text(text string) string {
	if len(text) > maxText {
		text = text[:maxText]
	}
	clean := []byte(text)
	for i, c := range clean {
		if c < 0x20 || c > 0x7e {
			clean[i] = '?'
		}
	}
	return string(clean)
}

// Bare tells whether the process has no variable in its environment, as the argument check has it. Go gives SYSTEMROOT to
// each process that it starts on Windows.
func Bare() bool {
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(variable), "SYSTEMROOT=") {
			return false
		}
	}
	return true
}

// Refused is Declared for a constructor whose value the generated code keeps in a variable of a package, such as
// command.NewEntity. Its caller there is the package initialisation, before main can report a failure: it could only
// panic, which writes a Go stack and no record. So in the package initialisation Refused writes the failure record of the
// process, with the reason only in a process with no variable (Bare), and ends it with the exit code 1. After it, such as in a request or a test, Refused gives the fault.
func Refused(part, object string, err error) error {
	err = Declared(part, object, "", err)
	if err != nil && initialising() {
		end(err)
	}
	return err
}

// Must gives v: for a value that the generator checked and whose function is no constructor of Refused, such as
// authz.ParseRelation. It ends the process on an error in the package initialisation, as Refused does. After the package
// initialisation it panics, and the caller's recover decides: no request ends the process.
func Must[T any](v T, err error) T {
	if err == nil {
		return v
	}
	if initialising() {
		end(err)
	}
	panic(err)
}

// end writes the failure record of err and ends the process.
func end(err error) {
	var declared *Declaration
	if !errors.As(err, &declared) {
		// The error of another package can hold a value, so the record gives a fixed reason in its place.
		declared = &Declaration{part: "generated_code", object: "declaration", remedy: Remedy, err: errForeign}
	}
	if !Bare() {
		// The code before this point can have put a value of a variable in the error, so the record gives no reason; its
		// remedy names the check, which gives it.
		declared = &Declaration{part: declared.part, object: declared.object, remedy: declared.remedy, err: errors.New("")}
	}
	Report(os.Stderr, declared)
	os.Exit(1)
}

// errForeign is the reason of an error that is no fault of the declaration.
var errForeign = errors.New("the package initialisation gave an error that names no part of the declaration")

// initialising tells whether the calling goroutine runs the package initialisation: a function <import path>.init, which
// sets the variables of a package, or <import path>.init.<n>, a func init, is on its stack. No code can call either.
func initialising() bool {
	callers := make([]uintptr, 64)
	frames := runtime.CallersFrames(callers[:runtime.Callers(2, callers)])
	for {
		frame, more := frames.Next()
		if initFunction.MatchString(frame.Function) {
			return true
		}
		if !more {
			return false
		}
	}
}

// initFunction is the name of a function of the package initialisation. The method init of a type T is named
// <import path>.(*T).init or <import path>.T.init, so the last part of the import path holds no other period.
var initFunction = regexp.MustCompile(`(^|/)[^/.()]+\.init(\.[0-9]+)?$`)

// Report writes the failure record of a fault that the package initialisation met: one line of the form of each line of
// the runtime, with the stage InitStage, as the failure record of the generated main.go. The service name is not known
// before main, so the line names logline.UnknownService.
func Report(output io.Writer, d *Declaration) {
	line := logline.AppendHead(nil, logline.Head{Severity: "ERROR", Event: "service.failed", Message: "Service failed"})
	n := 0
	for _, attr := range [][2]string{{"stego.stage", InitStage}, {"stego.fault", d.FaultClass()}, {"stego.object", d.FaultObject()},
		{"stego.remedy", d.FaultRemedy()}, {"stego.reason", d.FaultReason()}} {
		if attr[1] == "" {
			continue
		}
		line = logline.AppendText(logline.AppendKey(line, n, attr[0]), attr[1])
		n++
	}
	_, _ = output.Write(logline.AppendEnd(line, n))
}
