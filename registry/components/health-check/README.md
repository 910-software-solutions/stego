This component generates `/livez` and `/readyz` outside application
authentication. The default readiness check observes only the monitor lifecycle.
Set `database: true` in the service override to include the shared SQL pool.

The monitor is the runtime library's package `registry/runtime/health`; the
component emits only the constructor that the service calls, `NewMonitor`, or
`NewDatabaseMonitor` with `database: true`.

Checks run in a bounded background loop. HTTP requests read the latest result.
Failed, absent, stale, or canceled observations produce 503. Dependency errors
are not returned to callers. Liveness does not depend on database connectivity.

See the health contract (a retired record, in git history) for timing, lifecycle,
security, tests, and limits. Database readiness does not certify the schema,
provider state, or event delivery.
