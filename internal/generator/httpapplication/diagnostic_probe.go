package httpapplication

// ServerErrorLog gives the Go expression of the error log of the HTTP server that the compiler emits for this
// component (ST-SUP-RC10-OC34). telemetry is the variable of the telemetry runtime of the process, or empty when the
// service has none. With one, each server diagnostic is the built-in service event http.server.diagnostic of that
// runtime, which a service on the runtime data path sends only through its probe runtime, with none of the
// diagnostic's text. With none, it is the fixed line of the fallback logger (ST-SUP-RC10-OC30), which writes to
// standard output, never to standard error.
func ServerErrorLog(telemetry string) string {
	if telemetry == "" {
		return "stegoNewHTTPErrorLog(os.Stdout)"
	}
	return telemetry + ".HTTPErrorLog()"
}
