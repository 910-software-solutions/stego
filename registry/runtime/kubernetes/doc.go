// Package kubernetes is the bounded Kubernetes resource client runtime of the kubernetes-client component: the core
// resource client over the HTTPS client of the runtime library, which reads the private token file for each request,
// forces strict field validation on writes and requires ownership, the observed UID and resource version for an
// owned change; the bounded list and watch, the uncached API discovery, the assigned namespace watch sets, the
// Deployment availability check, the passthrough Route admission, the TLS, image pull and secret set helpers and the
// secret state. It is the same for every service, so it lives in the runtime library (ST-STD-RUNTIME-R05); it moved
// from the package that the kubernetes-client generator emitted. What varied, the client signals of a service with
// otel-tracing, is the Trace option of New. It is a library, not a framework: the application calls its functions,
// and it calls back only into the Tracer and the callbacks that the caller gives.
package kubernetes
