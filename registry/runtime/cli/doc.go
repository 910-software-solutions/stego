// Package cli is the command line runtime of the cli-application component: the checks of the definitions of an
// Application, the argument and body parsing with their bounds, the requests over the HTTPS client of the runtime
// library (registry/runtime/httpclient) with the Idempotency-Key of a write and its one repeat, the reserved private
// output file, the configuration store with its lock, the token file and OIDC sessions with the browser and device
// grants, the identity command, the apply command with its JSON subset of YAML, and the version command. It is the
// same for every CLI, so it lives in the runtime library (ST-STD-RUNTIME-R05). What varies stays generated: the
// definitions of the commands (the factory of the service, or the definitions that the component makes from the
// OpenAPI document of the service) and the main program, which gives RunWith the build record of the compiler and
// the tracer of the service. It is a library, not a framework: the main program calls RunWith, and it calls back
// only into the Trace of the Options that the caller gives.
package cli
