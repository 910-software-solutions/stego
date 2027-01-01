package compiler

import (
	"bytes"
	"fmt"
)

var taskLifecycleImports = []string{"context", "errors", "sort", "os/signal", "syscall"}

func hasBackgroundTasks(input AssemblerInput) bool {
	for _, cw := range input.Wirings {
		if cw.Wiring != nil && len(cw.Wiring.BackgroundTasks) != 0 {
			return true
		}
	}
	return false
}

// writeSignalContext writes the context that a signal ends. With waits, the log lines of the process take their one
// form first, as the start logs before the runtime of the service is there.
func writeSignalContext(buf *bytes.Buffer, waits bool) {
	if waits {
		buf.WriteString("\tslog.SetDefault(slog.New(stegootel.NewProcessHandler(stegoServiceName)))\n")
	}
	buf.WriteString("\tctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)\n\tdefer stop()\n")
}

// writeBackgroundStart writes the run of the background tasks; serveHTTP is the expression of the function that serves
// HTTP, or empty for a process with no HTTP server.
func writeBackgroundStart(buf *bytes.Buffer, input AssemblerInput, renames map[int][]constructorRename, serveHTTP string) {
	buf.WriteString("\tstegoStage = \"service.run\"\n")
	buf.WriteString("\treturn stegoRunTasks(ctx, []stegoTask{\n")
	if serveHTTP != "" {
		fmt.Fprintf(buf, "{name: \"http\", run: %s},\n", serveHTTP)
	}
	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for _, index := range cw.Wiring.BackgroundTasks {
			name := rawConstructorVarName(cw.Wiring.Constructors[index])
			for _, rename := range renames[i] {
				if rename.ConstructorIndex == index {
					name = rename.FinalVar
					break
				}
			}
			fmt.Fprintf(buf, "{name: %q, run: %s.Run},\n", fmt.Sprintf("%s[%d]", cw.Name, index), name)
		}
	}
	buf.WriteString("\t})\n")
}

const taskLifecycleSource = `

type stegoTaskFailure struct { name string; cause error; aborted bool }
func (e *stegoTaskFailure) Error() string { return "task " + e.name + " failed" }
func (e *stegoTaskFailure) Unwrap() error { return e.cause }

// stegoTaskNames reads only the direct task failures made by stegoRunTasks.
// It does not inspect or format component error causes.
func stegoTaskNames(err error) []string { return stegoTaskFailureNames(err, false) }
func stegoAbortedTaskNames(err error) []string { return stegoTaskFailureNames(err, true) }
func stegoTaskFailureNames(err error, abortedOnly bool) []string {
 joined, ok := err.(interface { Unwrap() []error })
 if !ok { return nil }
 var names []string
 for _, cause := range joined.Unwrap() {
  if failure, ok := cause.(*stegoTaskFailure); ok && (!abortedOnly || failure.aborted) { names = append(names, failure.name) }
 }
 sort.Strings(names)
 return names
}


// stegoTask runs until cancellation. It must return after cancellation.
type stegoTask struct {
 name string
 run func(context.Context) error
}

// stegoRunTasks cancels all tasks when one task fails. It waits for every task
// before return, so deferred resource cleanup cannot run during task use.
func stegoRunTasks(parent context.Context, tasks []stegoTask) error {
 ctx, cancel := context.WithCancel(parent)
 defer cancel()
 if parent.Err() != nil || ctx.Err() != nil { return nil }
 results := make(chan error, len(tasks))
 for _, task := range tasks {
  go func(task stegoTask) {
   returned := false
   var err error
   defer func() {
    // An explicit return flag also covers panic(nil) in legacy mode and Goexit.
    // Never retain, format, or unwrap the panic value.
    aborted := !returned
    if aborted { recover(); err = errors.New("task aborted before return") }
    // Parent cancellation can be visible before it reaches this child.
    if err == nil && parent.Err() == nil && ctx.Err() == nil {
     err = errors.New("task stopped before cancellation")
    }
    if err == context.Canceled && (parent.Err() != nil || ctx.Err() != nil) { err = nil }
    if err != nil { err = &stegoTaskFailure{name: task.name, cause: err, aborted: aborted} }
    results <- err
   }()
   err = task.run(ctx)
   returned = true
  }(task)
 }
 var failures []error
 for range tasks {
  if err := <-results; err != nil {
   cancel()
   failures = append(failures, err)
  }
 }
 return errors.Join(failures...)
}
`
