package kubernetes

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// APIResource declares one required top-level Kubernetes API resource.
// Discovery proves API support. It does not prove authorization or readiness.
type APIResource struct {
	Name, Kind string
	Namespaced bool
	Verbs      []string
}

var ErrDiscovery = errors.New("Kubernetes API discovery contract is not satisfied")
var discoveryName = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
var discoveryKind = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,127}$`)
var discoveryLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func discoveryPath(groupVersion string) (string, bool) {
	parts := strings.Split(groupVersion, "/")
	if len(parts) < 1 || len(parts) > 2 || !discoveryName.MatchString(parts[len(parts)-1]) {
		return "", false
	}
	if len(parts) == 1 {
		return "/api/" + groupVersion, true
	}
	if len(parts[0]) > 253 {
		return "", false
	}
	for _, label := range strings.Split(parts[0], ".") {
		if !discoveryLabel.MatchString(label) {
			return "", false
		}
	}
	return "/apis/" + groupVersion, true
}
func discoveryVerb(verb string) bool {
	switch verb {
	case "get", "list", "watch", "create", "update", "patch", "delete", "deletecollection":
		return true
	}
	return false
}

// RequireResources reads one APIResourceList without a cache. Requirements are
// checked before I/O. Missing, changed, duplicate, or partial required resources
// fail closed. The generated transport bounds the request and response.
func (c *Client) RequireResources(ctx context.Context, groupVersion string, required ...APIResource) error {
	path, valid := discoveryPath(groupVersion)
	if !valid || len(required) == 0 || len(required) > 32 {
		return ErrDiscovery
	}
	remaining := make(map[string]APIResource, len(required))
	for _, resource := range required {
		if !discoveryName.MatchString(resource.Name) || !discoveryKind.MatchString(resource.Kind) || len(resource.Verbs) == 0 || len(resource.Verbs) > 8 {
			return ErrDiscovery
		}
		if _, duplicate := remaining[resource.Name]; duplicate {
			return ErrDiscovery
		}
		seen := make(map[string]bool, len(resource.Verbs))
		for _, verb := range resource.Verbs {
			if !discoveryVerb(verb) || seen[verb] {
				return ErrDiscovery
			}
			seen[verb] = true
		}
		resource.Verbs = append([]string(nil), resource.Verbs...)
		remaining[resource.Name] = resource
	}
	response, code, err := c.Request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound || String(response, "kind") != "APIResourceList" || String(response, "groupVersion") != groupVersion {
		return ErrDiscovery
	}
	resources, ok := Nested(response, "resources").([]any)
	if !ok || len(resources) > 1024 {
		return ErrDiscovery
	}
	matched := make(map[string]bool, len(remaining))
	for _, value := range resources {
		resource, ok := value.(map[string]any)
		if !ok {
			return ErrDiscovery
		}
		name := String(resource, "name")
		if matched[name] {
			return ErrDiscovery
		}
		want, needed := remaining[name]
		if !needed {
			continue
		}
		namespaced, ok := resource["namespaced"].(bool)
		if !ok || namespaced != want.Namespaced || String(resource, "kind") != want.Kind {
			return ErrDiscovery
		}
		verbs, ok := resource["verbs"].([]any)
		if !ok || len(verbs) > 16 {
			return ErrDiscovery
		}
		have := make(map[string]bool, len(verbs))
		for _, value := range verbs {
			verb, ok := value.(string)
			if !ok || len(verb) > 63 || have[verb] {
				return ErrDiscovery
			}
			have[verb] = true
		}
		for _, verb := range want.Verbs {
			if !have[verb] {
				return ErrDiscovery
			}
		}
		delete(remaining, name)
		matched[name] = true
	}
	if len(remaining) != 0 {
		return ErrDiscovery
	}
	return nil
}
