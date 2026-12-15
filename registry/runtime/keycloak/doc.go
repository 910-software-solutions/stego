// Package keycloak is the realm-bound Keycloak provider runtime of the keycloak-provider component: typed client,
// role, scope, mapper and service-account operations on one realm with ownership checks, the native, browser and
// service-account client policies, the ownership migration, the access lifecycles, the saved client lifecycles on the
// controller runtime, and the signed service-account token check. It is the same for every service, so it lives in
// the runtime library (ST-STD-RUNTIME-R05). What varies stays generated: the keycloak package of a service gives New
// the Platform of the service (the HTTPS client of its http-application component and the JWT verifier of its auth
// component) and the identity helpers of its declared managed-client kinds, which call ManagedClientBinding. It is a
// library, not a framework: the application calls its functions, and it calls back only into the Platform that the
// caller gives.
package keycloak
