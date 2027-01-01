// Package health is the health runtime of the runtime library (ST-SUP-RP30): the sampling monitor of the health-check
// component (ST-SUP-RC09), which checks the dependencies of a service on its own schedule with one bounded deadline,
// and the liveness and readiness handlers, which answer from its last sample and never start a dependency call. The
// checks are an argument: NewMonitor takes them, and NewDatabaseMonitor the ping of the shared pool.
//
// It also holds the start of a process that needs a part that is away: Await runs a step of the start until it passes
// and tries again after an outage that ends by itself (Transient), and Gate answers the probes from the first moment
// of the process, so a process that waits is alive and not ready.
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): generated code calls its functions and types, and the
// package calls back into no generated code and owns no main loop.
package health
