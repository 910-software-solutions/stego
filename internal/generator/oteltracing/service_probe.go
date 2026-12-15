package oteltracing

import "github.com/910-software-solutions/stego/internal/gen"

// serviceConstructor gives the constructor of the runtime library that the emitted NewTracingRuntime calls. On the
// runtime data path the service runtime starts the probe runtime and routes the service events of the telemetry
// runtime through it, so the emitted runtime is the routed one, which holds its events until then
// (NewRoutedTracingRuntime); every other service sends them on the telemetry runtime's own path.
func serviceConstructor(ctx gen.Context) string {
	if ctx.RuntimeData {
		return "NewRoutedTracingRuntime"
	}
	return "NewTracingRuntime"
}

// serviceEvents makes the emitted runtime, the value of constructor, the sender of the service events of the process:
// the assembler calls its Ready once the HTTP server listens and its Stopping when the process is told to stop.
func serviceEvents(wiring *gen.Wiring, constructor int) {
	wiring.ServiceEvents = &constructor
}
