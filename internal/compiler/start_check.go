package compiler

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"slices"
)

// checkArgument is the one argument of the service binary that checks the start and ends (service.CheckArgument of the
// runtime library), beside the argument migrate.
const checkArgument = "check"

// startCheckCalls holds the calls of the two functions of the check of the start (gen.StartCheckSpec), each empty when no
// component supplies them.
type startCheckCalls struct{ begin, database string }

// startCheckExpressions gives the calls of the functions that one consumed component supplies for the check of the start
// (gen.Wiring.StartCheck).
func startCheckExpressions(input AssemblerInput, imports importResult, consumed map[int]bool) (startCheckCalls, error) {
	var calls startCheckCalls
	valid := func(name string) bool { return token.IsIdentifier(name) && ast.IsExported(name) }
	for i, component := range input.Wirings {
		if component.Wiring == nil || component.Wiring.StartCheck == nil {
			continue
		}
		check := component.Wiring.StartCheck
		if calls.begin != "" {
			return startCheckCalls{}, fmt.Errorf("multiple components declare the check of the start")
		}
		if !consumed[i] || !slices.Contains(component.Wiring.Imports, check.Namespace) || !valid(check.Begin) || !valid(check.Database) {
			return startCheckCalls{}, fmt.Errorf("component %q has an invalid check of the start", component.Name)
		}
		name := path.Base(check.Namespace)
		if renamed := imports.Renames[i][name]; renamed != "" {
			name = renamed
		}
		calls = startCheckCalls{begin: name + "." + check.Begin + "()", database: name + "." + check.Database + "()"}
	}
	return calls, nil
}

// writeStartCheck writes the start of main for a process with the one argument check. It comes before the guard of the
// environment, since the check reads no variable. The package initialisation ran before main, so a service with no part
// that needs no setting, such as a browser-service, has nothing more to check and ends with 0; any other service runs run
// with the check on, which makes the parts of the start and returns before it listens (writeStartCheckEnd).
func writeStartCheck(buf *bytes.Buffer, call string) {
	fmt.Fprintf(buf, "\tif len(os.Args) == 2 && os.Args[1] == %q {\n", checkArgument)
	if call != "" {
		fmt.Fprintf(buf, "\t\t%s\n\t\tif err := run(true); err != nil {\n\t\t\tstegoReportFailure(os.Stderr, err)\n\t\t\tos.Exit(1)\n\t\t}\n", call)
	}
	buf.WriteString("\t\treturn\n\t}\n")
}

// writeStartCheckDatabase writes the start of the block that reads the settings of the database of main.go, opens it and
// checks it. The process of the check does none of that: db is then the pool of call, which opens no connection, and in
// each other process the block sets it.
func writeStartCheckDatabase(buf *bytes.Buffer, call string) {
	if call != "" {
		fmt.Fprintf(buf, "\tdb := %s\n\tif !stegoCheck {\n", call)
	}
}

// writeStartCheckEnd ends run in the process of the check, after every handler, route and wrapper is made and before the
// service reads the settings of its listener.
func writeStartCheckEnd(buf *bytes.Buffer, call string) {
	if call != "" {
		buf.WriteString("\tif stegoCheck { return nil }\n")
	}
}

// startPanicSource gives a panic of the start, of the check or of the migration job as an error, so the process writes its
// one failure record and no Go stack. A process that reads settings never keeps, formats or unwraps the panic value, which
// can hold a value of a setting (ST-GEN-INV16). The check removed its environment before, so it gives the value as the
// reason.
const startPanicSource = `

// stegoPanic is a start that stopped with a panic. reason is empty but in the check of the start.
type stegoPanic struct{ reason string }

func (stegoPanic) Error() string { return "the start stopped with a panic" }

// FaultClass, FaultObject, FaultRemedy and FaultReason give the failure record its texts.
func (stegoPanic) FaultClass() string { return "panic" }
func (stegoPanic) FaultObject() string { return "process" }
func (stegoPanic) FaultRemedy() string {
 return "the code of the stage stopped with a panic, which is a fault of a fill or of the generated code: run the service binary with the argument check, which needs no setting and names the reason; correct the fill, or report the stage, the reason and the declaration to the maintainers of stego"
}
func (p stegoPanic) FaultReason() string { return p.reason }

// stegoPanicked gives the error of the panic value: with its text when shown, which only the check is, as printable ASCII
// of at most 512 bytes.
func stegoPanicked(value any, shown bool) error {
 if !shown { return stegoPanic{} }
 text := []byte(fmt.Sprint(value))
 if len(text) > 512 { text = text[:512] }
 for i, c := range text {
  if c < 0x20 || c > 0x7e { text[i] = ' ' }
 }
 return stegoPanic{reason: string(text)}
}

// stegoGuard runs run and gives a panic of it as an error.
func stegoGuard(run func() error) (err error) {
 defer func() { if value := recover(); value != nil { err = stegoPanicked(value, false) } }()
 return run()
}
`

// HoldsStartCheck tells whether main is a generated main.go whose binary takes the argument check (writeStartCheck).
func HoldsStartCheck(main []byte) bool {
	return bytes.Contains(main, fmt.Appendf(nil, "if len(os.Args) == 2 && os.Args[1] == %q {", checkArgument))
}
