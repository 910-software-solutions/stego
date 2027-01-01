package compiler

import "bytes"

// startWaits tells whether the process answers its probes from its first moment and waits for a part that is away,
// such as the database, with the health runtime (health.Gate and health.Await): each process with an HTTP server of
// an archetype that pins a runtime library. A process with no runtime library opens its listener last.
func startWaits(input AssemblerInput) bool { return input.Runtime != nil && hasAnyRoutes(input) }

// writeHTTPListen writes the address, the transport and the listener of the HTTP server. Each refusal names the
// setting, and none its value.
func writeHTTPListen(buf *bytes.Buffer) {
	buf.WriteString(`	stegoStage = "http.configure"
	stegoStartStage(stegoStage)
	addr, err := stegoHTTPAddress()
	if err != nil { return err }
	httpTLS, err := stegoHTTPTransport()
	if err != nil {
		return &stegoSettingFault{variable: "STEGO_HTTP_TLS_CERT", cause: err, problem: "or STEGO_HTTP_TLS_KEY or STEGO_HTTP_REQUIRE_TLS is refused: give the absolute paths of a PEM certificate and of its key, which only the service may read, and 0 or 1"}
	}
	stegoStage = "http.listen"
	stegoStartStage(stegoStage)
	listener, err := net.Listen("tcp", addr)
	if err != nil { return &stegoListenFault{cause: err} }
	if httpTLS != nil { listener = tls.NewListener(listener, httpTLS) }
	slog.InfoContext(ctx, "the server listens", "event.name", "service.listening", "server", "http", "address", listener.Addr().String())
`)
}

// writeHTTPStart writes the start of the HTTP server before the parts of the service are built. The process of the check
// (checked) reads no setting and opens no listener.
func writeHTTPStart(buf *bytes.Buffer, checked bool) {
	if !checked {
		writeHTTPListen(buf)
		buf.WriteString("\tstegoHTTP := stegoStartHTTP(ctx, listener)\n\tdefer stegoHTTP.stop()\n")
		return
	}
	buf.WriteString("\tvar stegoHTTP *stegoHTTPStart\n\tif !stegoCheck {\n")
	writeHTTPListen(buf)
	buf.WriteString("\tstegoHTTP = stegoStartHTTP(ctx, listener)\n\tdefer stegoHTTP.stop()\n\t}\n")
}

// httpAddressSource gives the address of the HTTP server and the faults of a refused setting and of a refused
// listener for the failure record.
const httpAddressSource = `

// stegoSettingFault is a setting that main refuses. problem is a fixed text with no value of the setting.
type stegoSettingFault struct { variable, problem string; cause error }

func (f *stegoSettingFault) Error() string { return "the setting " + f.variable + " " + f.problem }
func (f *stegoSettingFault) Unwrap() error { return f.cause }
func (f *stegoSettingFault) FaultClass() string { return "setting" }
func (f *stegoSettingFault) FaultObject() string { return strings.ToLower(f.variable) }
func (f *stegoSettingFault) FaultRemedy() string { return f.Error() + ": correct it, then start the process again" }
func (f *stegoSettingFault) CauseClass() string { return "invalid_setting" }

// stegoListenFault is a port that the process cannot listen on.
type stegoListenFault struct { cause error }

func (f *stegoListenFault) Error() string { return "the process cannot listen on the port of the setting PORT" }
func (f *stegoListenFault) Unwrap() error { return f.cause }
func (f *stegoListenFault) FaultClass() string { return "http.listen" }
func (f *stegoListenFault) FaultObject() string { return "port" }
func (f *stegoListenFault) FaultRemedy() string {
 if errors.Is(f.cause, syscall.EADDRINUSE) {
  return "another process holds the port of the setting PORT: stop that process or give PORT a free port, then start the process again"
 }
 return "the process cannot listen on the port of the setting PORT: give it a port that the process may open, such as one above 1023, then start the process again"
}

// stegoHTTPAddress gives the address of the port of the setting PORT, 8080 when it has no value. It takes a number
// from 1 to 65535 alone: net.Listen also takes the name of a service, such as http for 80, and 0 for any port.
func stegoHTTPAddress() (string, error) {
 port := os.Getenv("PORT")
 if port == "" { port = "8080" }
 number := 0
 for i := 0; i < len(port) && number <= 65535; i++ {
  if port[i] < '0' || port[i] > '9' { number = 0; break }
  number = number*10 + int(port[i]-'0')
 }
 if number < 1 || number > 65535 || port[0] == '0' {
  return "", &stegoSettingFault{variable: "PORT", problem: "must be a number from 1 to 65535"}
 }
 return ":" + port, nil
}
`

// httpStartSource is the HTTP server that serves from the first moment of the process (startWaits): the gate of the
// health runtime answers until the service is built.
const httpStartSource = `

// stegoHTTPStart is the HTTP server of the process, which serves from its first moment, so the kubelet can tell a
// process that waits from one that is dead. Until open gives it the handler of the service, the gate answers.
type stegoHTTPStart struct {
 gate stegohealth.Gate
 errorLog *log.Logger
 cancel context.CancelFunc
 done chan struct{}
 err error
}

// stegoStartHTTP serves on listener, which it owns, until parent ends or stop.
func stegoStartHTTP(parent context.Context, listener net.Listener) *stegoHTTPStart {
 ctx, cancel := context.WithCancel(parent)
 s := &stegoHTTPStart{errorLog: stegoNewHTTPErrorLog(os.Stderr), cancel: cancel, done: make(chan struct{})}
 server := stegoHTTPServerWithErrorLog(&s.gate, s.errorLog)
 go func() {
  defer close(s.done)
  s.err = stegoServeHTTP(ctx, listener, server, 10*time.Second)
  if s.err == context.Canceled { s.err = nil }
 }()
 return s
}

// open gives the requests from now on to handler, and the diagnostics of the server to errorLog when the service has
// one.
func (s *stegoHTTPStart) open(handler http.Handler, errorLog *log.Logger) {
 if errorLog != nil {
  first, _ := s.errorLog.Writer().(*stegoHTTPDiagnostics)
  s.errorLog.SetOutput(errorLog.Writer())
  if first != nil { first.close() }
 }
 s.gate.Open(handler)
}

// run waits until the server ended: with an error of the server, or after its drain when ctx ends.
func (s *stegoHTTPStart) run(ctx context.Context) error {
 select {
 case <-ctx.Done():
  s.cancel()
  <-s.done
 case <-s.done:
 }
 return s.err
}

// stop ends the server and waits for its drain.
func (s *stegoHTTPStart) stop() { s.cancel(); <-s.done }
`
