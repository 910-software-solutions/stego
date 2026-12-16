package kubernetes

import (
	"context"
	"net"
	"net/http"
	"strings"
)

// PassthroughRouteTarget selects one DNS host, Service, named port, and router.
// These values must come from trusted installation and resource configuration.
type PassthroughRouteTarget struct {
	Host, Service, Port, Router string
}

// PassthroughRouteAdmitted checks an owned, active OpenShift Route with one
// TLS passthrough backend. False without an error means admission is pending.
// Route status has no observed generation. This function does not prove that
// the current backend serves traffic. Callers must also verify TLS and the
// application through the selected hostname before publishing an endpoint.
func PassthroughRouteAdmitted(current Object, owner Owner, target PassthroughRouteTarget) (bool, error) {
	if !routeDNS(target.Host) || net.ParseIP(target.Host) != nil || !routeLabel(target.Service) || !routeLabel(target.Port) || !routeLabel(target.Router) ||
		!owner.Matches(current) || !identity(current) || String(current, "apiVersion") != "route.openshift.io/v1" || String(current, "kind") != "Route" ||
		!routeLabel(String(current, "metadata", "namespace")) || !routeDNS(String(current, "metadata", "name")) {
		return false, ErrResourceObservation
	}
	if value := Nested(current, "metadata", "deletionTimestamp"); value != nil {
		timestamp, ok := value.(string)
		if !ok {
			return false, ErrResourceObservation
		}
		if timestamp != "" {
			return false, nil
		}
	}
	spec, ok := observationMap(Nested(current, "spec"))
	if !ok {
		return false, ErrResourceObservation
	}
	if spec["host"] != target.Host || String(current, "spec", "to", "kind") != "Service" || String(current, "spec", "to", "name") != target.Service ||
		String(current, "spec", "port", "targetPort") != target.Port || String(current, "spec", "tls", "termination") != "passthrough" {
		return false, ErrResourceObservation
	}
	for _, key := range []string{"path", "subdomain"} {
		if value, exists := spec[key]; exists && value != "" {
			return false, ErrResourceObservation
		}
	}
	if value, exists := spec["wildcardPolicy"]; exists && value != "None" {
		return false, ErrResourceObservation
	}
	if value := spec["alternateBackends"]; value != nil {
		list, ok := value.([]any)
		if !ok || len(list) != 0 {
			return false, ErrResourceObservation
		}
	}
	if value := Nested(current, "spec", "to", "weight"); value != nil {
		weight, err := observationInteger(value)
		if err != nil || weight < 1 || weight > 256 {
			return false, ErrResourceObservation
		}
	}
	tls, ok := observationMap(spec["tls"])
	if !ok {
		return false, ErrResourceObservation
	}
	for _, field := range []string{"certificate", "key", "caCertificate", "destinationCACertificate"} {
		if value, exists := tls[field]; exists && value != "" {
			return false, ErrResourceObservation
		}
	}
	if tls["externalCertificate"] != nil {
		return false, ErrResourceObservation
	}
	if value, exists := tls["insecureEdgeTerminationPolicy"]; exists && value != "None" && value != "Redirect" {
		return false, ErrResourceObservation
	}
	status, ok := observationMap(Nested(current, "status"))
	if !ok {
		return false, ErrResourceObservation
	}
	if status["ingress"] == nil {
		return false, nil
	}
	ingress, ok := status["ingress"].([]any)
	if !ok || len(ingress) > 64 {
		return false, ErrResourceObservation
	}
	admitted, selected := false, false
	for _, raw := range ingress {
		entry, ok := observationMap(raw)
		if !ok {
			return false, ErrResourceObservation
		}
		host, h := entry["host"].(string)
		router, r := entry["routerName"].(string)
		if !h || !r || !routeDNS(host) || !routeLabel(router) {
			return false, ErrResourceObservation
		}
		if host != target.Host || router != target.Router {
			continue
		}
		// Duplicate ingress entries are permitted by the API. All selected entries
		// must agree that the exact host is admitted without a wildcard.
		if value, exists := entry["wildcardPolicy"]; exists && value != "None" {
			return false, ErrResourceObservation
		}
		if entry["conditions"] == nil {
			return false, nil
		}
		conditions, ok := entry["conditions"].([]any)
		if !ok || len(conditions) > 64 {
			return false, ErrResourceObservation
		}
		seen, ready := map[string]bool{}, false
		for _, value := range conditions {
			condition, ok := observationMap(value)
			if !ok {
				return false, ErrResourceObservation
			}
			kind, k := condition["type"].(string)
			state, s := condition["status"].(string)
			if !k || !s || kind == "" || len(kind) > 128 || seen[kind] || (state != "True" && state != "False" && state != "Unknown") {
				return false, ErrResourceObservation
			}
			seen[kind] = true
			if kind == "Admitted" {
				ready = state == "True"
			}
		}
		if selected && admitted != ready {
			return false, ErrResourceObservation
		}
		selected, admitted = true, ready
	}
	return selected && admitted, nil
}

func routeLabel(value string) bool {
	if len(value) < 1 || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, ch := range value {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') && ch != '-' {
			return false
		}
	}
	return true
}
func routeDNS(value string) bool {
	if len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !routeLabel(label) {
			return false
		}
	}
	return true
}

// EnsurePassthroughRoute applies one owned Route and checks its admission.
// It calls probe with the selected host on port 443, then reads the Route again.
// Success requires unchanged identity, version, backend, and admission. The
// probe must honor its context and verify TLS identity and application behavior.
// False without an error means that reconciliation must wait and observe again.
func (c *Client) EnsurePassthroughRoute(ctx context.Context, namespace, name string, owner Owner, target PassthroughRouteTarget, probe func(context.Context, string) error) (bool, error) {
	if c == nil || ctx == nil || probe == nil || !routeLabel(namespace) || !routeDNS(name) || !owner.valid() || !routeDNS(target.Host) || net.ParseIP(target.Host) != nil || !routeLabel(target.Service) || !routeLabel(target.Port) || !routeLabel(target.Router) {
		return false, ErrResourceObservation
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	labels := Object{}
	for key, value := range owner {
		labels[key] = value
	}
	desired := Object{"apiVersion": "route.openshift.io/v1", "kind": "Route", "metadata": Object{"namespace": namespace, "name": name, "labels": labels}, "spec": Object{
		"host": target.Host, "wildcardPolicy": "None", "to": Object{"kind": "Service", "name": target.Service, "weight": 100}, "port": Object{"targetPort": target.Port}, "tls": Object{"termination": "passthrough", "insecureEdgeTerminationPolicy": "None"},
	}}
	collection := "/apis/route.openshift.io/v1/namespaces/" + namespace + "/routes"
	observed, err := c.Ensure(ctx, collection, desired, owner)
	if err != nil {
		return false, err
	}
	if String(observed, "metadata", "namespace") != namespace || String(observed, "metadata", "name") != name {
		return false, ErrResourceObservation
	}
	ready, err := PassthroughRouteAdmitted(observed, owner, target)
	if err != nil || !ready {
		return false, err
	}
	if err := probe(ctx, net.JoinHostPort(target.Host, "443")); err != nil {
		return false, err
	}
	current, code, err := c.Request(ctx, http.MethodGet, collection+"/"+name, nil)
	if err != nil {
		return false, err
	}
	if code == http.StatusNotFound || String(current, "metadata", "uid") != String(observed, "metadata", "uid") || String(current, "metadata", "resourceVersion") != String(observed, "metadata", "resourceVersion") {
		return false, nil
	}
	if code != http.StatusOK || String(current, "metadata", "namespace") != namespace || String(current, "metadata", "name") != name {
		return false, ErrResourceObservation
	}
	ready, err = PassthroughRouteAdmitted(current, owner, target)
	if err != nil || !ready {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return true, nil
}
