package compiler

import (
	"bytes"
	"fmt"

	"github.com/910-software-solutions/stego/internal/generator/httpapplication"
)

var httpLifecycleImports = []string{"context", "errors", "net", "net/http", "sync", "sync/atomic", "os/signal", "syscall", "time"}

var httpLifecycleSource = `

// stegoHTTPServer sets limits for the generated request-response API.
func stegoHTTPServer(handler http.Handler) *http.Server {
 return stegoHTTPServerWithErrorLog(handler, nil)
}

func stegoHTTPServerWithErrorLog(handler http.Handler, errorLog *log.Logger) *http.Server {
 if errorLog==nil {errorLog=` + httpapplication.ServerErrorLog("") + `}
	return &http.Server{
		Handler: handler,
        ErrorLog: errorLog,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 << 10,
	}
}

// stegoHTTPRequests tracks the full handler chain, including telemetry and
// handlers that hijack a connection. net/http does not drain hijacked handlers.
type stegoHTTPRequests struct {
 next http.Handler
 mu sync.Mutex
 active int
 stopped bool
 drained chan struct{}
}
func(s *stegoHTTPRequests)ServeHTTP(w http.ResponseWriter,r *http.Request){
 s.mu.Lock()
 if s.stopped{s.mu.Unlock();http.Error(w,http.StatusText(http.StatusServiceUnavailable),http.StatusServiceUnavailable);return}
 s.active++;s.mu.Unlock()
 defer func(){s.mu.Lock();s.active--;if s.stopped&&s.active==0{close(s.drained)};s.mu.Unlock()}()
 s.next.ServeHTTP(w,r)
}
func(s *stegoHTTPRequests)drain(ctx context.Context)error{
 s.mu.Lock();if !s.stopped{s.stopped=true;if s.active==0{close(s.drained)}};s.mu.Unlock()
 select{case <-s.drained:return nil;default:}
 select{case <-s.drained:return nil;case <-ctx.Done():return ctx.Err()}
}

// stegoServeHTTP owns the listener. Shutdown drains the complete handler chain.
// Components must cancel and close the connections that they hijack. A handler
// that remains after the drain deadline causes an error, not a successful stop.
func stegoServeHTTP(ctx context.Context, listener net.Listener, server *http.Server, drainTimeout time.Duration) error {
 defer stegoCloseHTTPDiagnostics(server)
 defer listener.Close()
 if err:=ctx.Err();err!=nil{return err}
 next:=server.Handler;if next==nil{next=http.DefaultServeMux}
 requests:=&stegoHTTPRequests{next:next,drained:make(chan struct{})}
 server.Handler=requests
 result:=make(chan error,1)
 go func(){result<-server.Serve(listener)}()
 select{
 case err:=<-result:
  closed:=server.Close()
  drain,cancel:=context.WithTimeout(context.Background(),drainTimeout);defer cancel()
  return errors.Join(stegoHTTPError(err),closed,requests.drain(drain))
 case <-ctx.Done():
  drain,cancel:=context.WithTimeout(context.Background(),drainTimeout);defer cancel()
  err:=server.Shutdown(drain)
  if err!=nil{err=errors.Join(err,server.Close())}
  return errors.Join(err,requests.drain(drain),stegoHTTPError(<-result))
 }
}

func stegoHTTPError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
` + httpDiagnosticsSource

func httpServerExpression(input AssemblerInput, renames map[int][]constructorRename, handler string) string {
	for i, component := range input.Wirings {
		if component.Wiring == nil || component.Wiring.HTTPErrorLogger == nil {
			continue
		}
		index := *component.Wiring.HTTPErrorLogger
		name := rawConstructorVarName(component.Wiring.Constructors[index])
		for _, rename := range renames[i] {
			if rename.ConstructorIndex == index {
				name = rename.FinalVar
				break
			}
		}
		return fmt.Sprintf("stegoHTTPServerWithErrorLog(%s, %s)", handler, httpapplication.ServerErrorLog(name))
	}
	return fmt.Sprintf("stegoHTTPServer(%s)", handler)
}

// writeServiceEvents writes the service events of the process once the HTTP server listens, when a component sends
// them (gen.Wiring.ServiceEvents): service.ready now, and service.stopping when the process is told to stop, before
// the server drains (ST-SUP-RC17-OC31).
func writeServiceEvents(buf *bytes.Buffer, input AssemblerInput, renames map[int][]constructorRename) {
	for i, component := range input.Wirings {
		if component.Wiring == nil || component.Wiring.ServiceEvents == nil {
			continue
		}
		index := *component.Wiring.ServiceEvents
		name := rawConstructorVarName(component.Wiring.Constructors[index])
		for _, rename := range renames[i] {
			if rename.ConstructorIndex == index {
				name = rename.FinalVar
				break
			}
		}
		fmt.Fprintf(buf, "\t%s.Ready(ctx)\n", name)
		fmt.Fprintf(buf, "\tcontext.AfterFunc(ctx, func() { %s.Stopping(context.WithoutCancel(ctx)) })\n", name)
		return
	}
}

// startStagesSource times the stages of the start of a process with an HTTP server: main marks each stage when it
// begins (stegoStartStage, with the stage of the failure record), and logs, when the server listens, one line
// service.start.stage for each stage with its duration in milliseconds, and one line service.start.completed with the
// time from the start of the process to the listener (stegoLogStartStages). The first stage, process.init, is the
// time from the start of the process to main, which the Go runtime and the init of the packages take; it is read from
// /proc on Linux and is not logged elsewhere. No line holds a value of a setting.
const startStagesSource = `

// stegoMainStarted is the time at which main began, which main sets as its first statement, after the init of each
// package that it imports; no package-level var calls a function (ST-GEN-INV14).
var stegoMainStarted time.Time

// stegoStartMark is a stage of the start and the time at which it began.
type stegoStartMark struct {
 name string
 at time.Time
}

// stegoStartMarks are the stages of the start that main began, in order.
var stegoStartMarks []stegoStartMark

// stegoStartStage marks the start of the stage name.
func stegoStartStage(name string) { stegoStartMarks = append(stegoStartMarks, stegoStartMark{name: name, at: time.Now()}) }

// stegoLogStartStages logs the duration of each stage of the start and the time to the listener.
func stegoLogStartStages(ctx context.Context) {
 now := time.Now()
 ms := func(d time.Duration) float64 { return float64(d.Microseconds()/100) / 10 }
 total := now.Sub(stegoMainStarted)
 // /proc counts in hundredths of a second, so the age can be up to 10ms short of the time since main began.
 if age, ok := stegoProcessAge(); ok {
  slog.InfoContext(ctx, "a stage of the start completed", "event.name", "service.start.stage", "stage", "process.init", "duration_ms", ms(max(age-total, 0)))
  total = max(age, total)
 }
 began, name := stegoMainStarted, "startup"
 for _, mark := range stegoStartMarks {
  slog.InfoContext(ctx, "a stage of the start completed", "event.name", "service.start.stage", "stage", name, "duration_ms", ms(mark.at.Sub(began)))
  began, name = mark.at, mark.name
 }
 slog.InfoContext(ctx, "a stage of the start completed", "event.name", "service.start.stage", "stage", name, "duration_ms", ms(now.Sub(began)))
 slog.InfoContext(ctx, "the start completed", "event.name", "service.start.completed", "duration_ms", ms(total))
}

// stegoProcessAge gives the time since the start of the process, from its start time in /proc/self/stat and the
// uptime of /proc/uptime, both in hundredths of a second; it gives false where /proc does not give them.
func stegoProcessAge() (time.Duration, bool) {
 stat, err := os.ReadFile("/proc/self/stat")
 if err != nil {
  return 0, false
 }
 uptime, err := os.ReadFile("/proc/uptime")
 if err != nil {
  return 0, false
 }
 // The fields after the name of the command, which is in parentheses and can hold a space, start at field 3 of
 // proc(5): the start time, field 22, is the one of index 19, in clock ticks of 1/100 s.
 end := -1
 for i := len(stat) - 1; i >= 0; i-- {
  if stat[i] == ')' {
   end = i
   break
  }
 }
 if end < 0 {
  return 0, false
 }
 field, start, digits := 0, int64(0), false
 for _, c := range stat[end+1:] {
  if c == ' ' {
   if digits {
    field++
    digits = false
   }
   continue
  }
  if field == 19 {
   if c < '0' || c > '9' {
    return 0, false
   }
   start = start*10 + int64(c-'0')
  }
  digits = true
  if field > 19 {
   break
  }
 }
 // The uptime in seconds with two decimals, such as 1023.45.
 var up int64
 seen := false
 for _, c := range uptime {
  if c == '.' {
   continue
  }
  if c < '0' || c > '9' {
   break
  }
  up = up*10 + int64(c-'0')
  seen = true
 }
 if !seen || start == 0 || up < start {
  return 0, false
 }
 return time.Duration(up-start) * 10 * time.Millisecond, true
}
`
