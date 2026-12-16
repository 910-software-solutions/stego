// Package httptransport is the HTTP endpoint runtime of the http-application component: typed endpoints that verify
// identity before they decode one strict JSON object, bounded request and response bodies under one deadline, the
// order parser of the declared fields, the dynamic reply, the preparation callback, and the field projector of a list
// response. It is the same for every service, so it lives in the runtime library (ST-STD-RUNTIME-R05); it moved from
// the transport package that the http-application generator emitted. It is a library, not a framework: the
// application calls its functions, and it calls back only into the functions that the caller gives.
package httptransport
