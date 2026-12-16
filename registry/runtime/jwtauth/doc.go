// Package jwtauth is the JWT authentication runtime of the jwt-auth and rh-sso-auth components off the runtime data
// path: the RS256 verifier of one issuer and one audience with its HTTP middleware, the trusted JWKS key set and its
// cached key source, the exact grant policy, and the SSO handler with its claim mapping. It is the same for every
// service, so it lives in the runtime library (ST-STD-RUNTIME-R05); it moved from the package that the jwt-auth and
// rh-sso-auth generators emitted.
//
// What varies with the declaration is a field of the caller: Config (trust, header and problem document), Declaration
// (the declared values that the environment can not override), SSOConfig (the key source and the exact public paths)
// and the Trace hook of JWKSConfig, such as TraceAuthKeyRefresh of the telemetry runtime. A zero value of each takes
// the default of the emitted code and refuses what it refused: no issuer or audience, no key, no key source.
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): the application calls its functions, and it calls back only
// into the Trace hook and the handler that the caller gives.
package jwtauth
