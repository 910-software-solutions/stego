package ports

import (
	"errors"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/registry"
)

// restCrudComponents returns the component set matching the spec's rest-crud archetype.
func restCrudComponents() map[string]*registry.Component {
	return map[string]*registry.Component{
		"rest-api": {
			Name:    "rest-api",
			Version: "2.1.0",
			Requires: []registry.Port{
				{Name: "auth-provider"},
				{Name: "storage-adapter"},
			},
			Provides: []registry.Port{
				{Name: "http-server"},
				{Name: "openapi-spec"},
			},
		},
		"postgres-adapter": {
			Name:    "postgres-adapter",
			Version: "1.4.0",
			Provides: []registry.Port{
				{Name: "storage-adapter"},
			},
		},
		"jwt-auth": {
			Name:    "jwt-auth",
			Version: "1.0.0",
			Provides: []registry.Port{
				{Name: "auth-provider"},
			},
		},
		"otel-tracing": {
			Name:    "otel-tracing",
			Version: "1.0.0",
		},
		"health-check": {
			Name:    "health-check",
			Version: "1.0.0",
		},
	}
}

func TestResolveRestCrudDefaults(t *testing.T) {
	result, err := Resolve(ResolveInput{
		Components: restCrudComponents(),
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	restBindings, ok := result.Bindings["rest-api"]
	if !ok {
		t.Fatal("expected bindings for rest-api")
	}
	if restBindings["storage-adapter"] != "postgres-adapter" {
		t.Errorf("rest-api storage-adapter = %q, want %q", restBindings["storage-adapter"], "postgres-adapter")
	}
	if restBindings["auth-provider"] != "jwt-auth" {
		t.Errorf("rest-api auth-provider = %q, want %q", restBindings["auth-provider"], "jwt-auth")
	}

	// Components without requires should have no bindings entry.
	if _, ok := result.Bindings["postgres-adapter"]; ok {
		t.Error("expected no bindings for postgres-adapter (no requires)")
	}
	if _, ok := result.Bindings["otel-tracing"]; ok {
		t.Error("expected no bindings for otel-tracing (no requires)")
	}
}

func TestResolveServiceOverrideTakesPrecedence(t *testing.T) {
	components := restCrudComponents()
	components["api-key-auth"] = &registry.Component{
		Name:    "api-key-auth",
		Version: "1.0.0",
		Provides: []registry.Port{
			{Name: "auth-provider"},
		},
	}

	result, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "api-key-auth",
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	restBindings := result.Bindings["rest-api"]
	if restBindings["auth-provider"] != "api-key-auth" {
		t.Errorf("rest-api auth-provider = %q, want %q (service override should take precedence)",
			restBindings["auth-provider"], "api-key-auth")
	}
	if restBindings["storage-adapter"] != "postgres-adapter" {
		t.Errorf("rest-api storage-adapter = %q, want %q", restBindings["storage-adapter"], "postgres-adapter")
	}
}

func TestResolveNoBindingIsUnresolved(t *testing.T) {
	// Without explicit bindings, ports are unresolved — auto-discovery is not
	// a spec-defined resolution strategy.
	_, err := Resolve(ResolveInput{
		Components:        restCrudComponents(),
		ArchetypeBindings: map[string]string{},
	})
	if err == nil {
		t.Fatal("expected error for ports without bindings, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.Unresolved) != 2 {
		t.Fatalf("expected 2 unresolved ports, got %d: %+v", len(resErr.Unresolved), resErr.Unresolved)
	}

	// Each unresolved port should list its providers since they exist.
	for _, u := range resErr.Unresolved {
		if len(u.Providers) == 0 {
			t.Errorf("unresolved port %q should list providers, got none", u.Port)
		}
	}

	ports := map[string]bool{}
	for _, u := range resErr.Unresolved {
		ports[u.Port] = true
		if u.Component != "rest-api" {
			t.Errorf("unexpected component %q for unresolved port", u.Component)
		}
	}
	if !ports["auth-provider"] || !ports["storage-adapter"] {
		t.Errorf("expected unresolved ports auth-provider and storage-adapter, got: %+v", resErr.Unresolved)
	}

	// Error message should mention the existing providers and say "no binding
	// is configured" — NOT "no component provides it".
	errMsg := err.Error()
	if !strings.Contains(errMsg, "no binding is configured") {
		t.Errorf("error should say 'no binding is configured' when providers exist, got: %v", errMsg)
	}
	if strings.Contains(errMsg, "no component provides it") {
		t.Errorf("error should NOT say 'no component provides it' when providers exist, got: %v", errMsg)
	}
	if !strings.Contains(errMsg, "postgres-adapter") {
		t.Errorf("error should mention provider 'postgres-adapter', got: %v", errMsg)
	}
	if !strings.Contains(errMsg, "jwt-auth") {
		t.Errorf("error should mention provider 'jwt-auth', got: %v", errMsg)
	}
}

func TestResolveUnresolvedPort(t *testing.T) {
	t.Run("ST-SUP-UC03-R01-T03 Port resolution refuses an unanswered port and names the port and the consumer", func(t *testing.T) {
		// Remove the component that provides storage-adapter, and don't bind it.
		components := restCrudComponents()
		delete(components, "postgres-adapter")

		_, err := Resolve(ResolveInput{
			Components: components,
			ArchetypeBindings: map[string]string{
				"auth-provider": "jwt-auth",
			},
		})
		if err == nil {
			t.Fatal("expected error for unresolved port, got nil")
		}

		var resErr *ResolutionError
		if !errors.As(err, &resErr) {
			t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
		}
		if len(resErr.Unresolved) == 0 {
			t.Fatal("expected at least one unresolved port")
		}

		found := false
		for _, u := range resErr.Unresolved {
			if u.Port == "storage-adapter" && u.Component == "rest-api" {
				found = true
				if len(u.Providers) != 0 {
					t.Errorf("expected no providers for truly unresolved port, got %v", u.Providers)
				}
			}
		}
		if !found {
			t.Errorf("expected unresolved port storage-adapter for rest-api, got: %+v", resErr.Unresolved)
		}

		errMsg := err.Error()
		if !strings.Contains(errMsg, "unresolved port") {
			t.Errorf("error message should contain 'unresolved port', got: %v", errMsg)
		}
		// No component provides storage-adapter (postgres-adapter was deleted),
		// so the message should say "no component provides it".
		if !strings.Contains(errMsg, "no component provides it") {
			t.Errorf("error should say 'no component provides it' when no provider exists, got: %v", errMsg)
		}
	})
}

func TestResolveAmbiguousResolvedByBinding(t *testing.T) {
	// Two providers for storage-adapter, but archetype binding disambiguates.
	components := restCrudComponents()
	components["sqlite-adapter"] = &registry.Component{
		Name:    "sqlite-adapter",
		Version: "1.0.0",
		Provides: []registry.Port{
			{Name: "storage-adapter"},
		},
	}

	result, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	restBindings := result.Bindings["rest-api"]
	if restBindings["storage-adapter"] != "postgres-adapter" {
		t.Errorf("storage-adapter = %q, want %q", restBindings["storage-adapter"], "postgres-adapter")
	}
}

func TestResolveBindingToNonExistentComponent(t *testing.T) {
	_, err := Resolve(ResolveInput{
		Components: restCrudComponents(),
		ArchetypeBindings: map[string]string{
			"storage-adapter": "nonexistent-adapter",
			"auth-provider":   "jwt-auth",
		},
	})
	if err == nil {
		t.Fatal("expected error for binding to non-existent component, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if ib.Port != "storage-adapter" || ib.BoundTo != "nonexistent-adapter" {
		t.Errorf("unexpected invalid binding: %+v", ib)
	}
	if !strings.Contains(ib.Reason, "non-existent component") {
		t.Errorf("expected reason to mention non-existent component, got: %q", ib.Reason)
	}
	if !strings.Contains(err.Error(), "invalid binding") {
		t.Errorf("error message should contain 'invalid binding', got: %v", err)
	}
}

func TestResolveBindingToComponentThatDoesNotProvidePort(t *testing.T) {
	_, err := Resolve(ResolveInput{
		Components: restCrudComponents(),
		ArchetypeBindings: map[string]string{
			"storage-adapter": "otel-tracing",
			"auth-provider":   "jwt-auth",
		},
	})
	if err == nil {
		t.Fatal("expected error for binding to component that doesn't provide port, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if ib.Port != "storage-adapter" || ib.BoundTo != "otel-tracing" {
		t.Errorf("unexpected invalid binding: %+v", ib)
	}
	if !strings.Contains(ib.Reason, "does not provide port") {
		t.Errorf("expected reason to mention 'does not provide port', got: %q", ib.Reason)
	}
	if !strings.Contains(err.Error(), "invalid binding") {
		t.Errorf("error message should contain 'invalid binding', got: %v", err)
	}
}

func TestResolveNoRequires(t *testing.T) {
	components := map[string]*registry.Component{
		"health-check": {
			Name:    "health-check",
			Version: "1.0.0",
		},
	}

	result, err := Resolve(ResolveInput{
		Components: components,
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	if len(result.Bindings) != 0 {
		t.Errorf("expected empty bindings, got %v", result.Bindings)
	}
}

func TestResolveMultipleUnresolvedAndInvalidBinding(t *testing.T) {
	// Tests that all errors are reported, not just the first one.
	components := map[string]*registry.Component{
		"comp-a": {
			Name: "comp-a",
			Requires: []registry.Port{
				{Name: "port-missing"},
				{Name: "port-bad-binding"},
			},
		},
		"wrong-provider": {
			Name:     "wrong-provider",
			Provides: []registry.Port{{Name: "something-else"}},
		},
	}

	_, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"port-bad-binding": "wrong-provider",
		},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T", err)
	}
	if len(resErr.Unresolved) != 1 {
		t.Errorf("expected 1 unresolved, got %d: %+v", len(resErr.Unresolved), resErr.Unresolved)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Errorf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	errMsg := err.Error()
	if !strings.Contains(errMsg, "unresolved port") || !strings.Contains(errMsg, "invalid binding") {
		t.Errorf("error should mention both unresolved and invalid binding, got: %v", errMsg)
	}
}

func TestResolveSelfResolution(t *testing.T) {
	// A component that requires and provides the same port should not
	// resolve to itself.
	components := map[string]*registry.Component{
		"self-ref": {
			Name: "self-ref",
			Requires: []registry.Port{
				{Name: "some-port"},
			},
			Provides: []registry.Port{
				{Name: "some-port"},
			},
		},
	}

	_, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"some-port": "self-ref",
		},
	})
	if err == nil {
		t.Fatal("expected error for self-resolution, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding for self-resolution, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if ib.Component != "self-ref" || ib.BoundTo != "self-ref" {
		t.Errorf("unexpected invalid binding: %+v", ib)
	}
	if !strings.Contains(ib.Reason, "cannot be bound to itself") {
		t.Errorf("expected reason to mention self-binding, got: %q", ib.Reason)
	}
}

func TestResolveAmbiguousPort(t *testing.T) {
	t.Run("ST-SUP-UC03-R01-T03 Port resolution refuses an ambiguous port and names the port, the consumer and both providers", func(t *testing.T) {
		// Two components provide the same port, no binding to disambiguate.
		components := map[string]*registry.Component{
			"consumer": {
				Name: "consumer",
				Requires: []registry.Port{
					{Name: "storage-adapter"},
				},
			},
			"postgres-adapter": {
				Name:    "postgres-adapter",
				Version: "1.0.0",
				Provides: []registry.Port{
					{Name: "storage-adapter"},
				},
			},
			"sqlite-adapter": {
				Name:    "sqlite-adapter",
				Version: "1.0.0",
				Provides: []registry.Port{
					{Name: "storage-adapter"},
				},
			},
		}

		_, err := Resolve(ResolveInput{
			Components:        components,
			ArchetypeBindings: map[string]string{},
		})
		if err == nil {
			t.Fatal("expected error for ambiguous port, got nil")
		}

		var resErr *ResolutionError
		if !errors.As(err, &resErr) {
			t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
		}
		if len(resErr.Ambiguous) != 1 {
			t.Fatalf("expected 1 ambiguous port, got %d: %+v", len(resErr.Ambiguous), resErr.Ambiguous)
		}

		a := resErr.Ambiguous[0]
		if a.Port != "storage-adapter" || a.Component != "consumer" {
			t.Errorf("unexpected ambiguous port: %+v", a)
		}
		if len(a.Providers) != 2 {
			t.Errorf("expected 2 providers, got %d: %v", len(a.Providers), a.Providers)
		}

		errMsg := err.Error()
		if !strings.Contains(errMsg, "ambiguous port") {
			t.Errorf("error message should contain 'ambiguous port', got: %v", errMsg)
		}
		if !strings.Contains(errMsg, "postgres-adapter") || !strings.Contains(errMsg, "sqlite-adapter") {
			t.Errorf("error message should list providers, got: %v", errMsg)
		}
	})
}

func TestResolveMutualCycle(t *testing.T) {
	// Two components that each require what the other provides — valid as long
	// as explicit bindings exist. This is not self-resolution.
	components := map[string]*registry.Component{
		"comp-a": {
			Name:     "comp-a",
			Requires: []registry.Port{{Name: "port-b"}},
			Provides: []registry.Port{{Name: "port-a"}},
		},
		"comp-b": {
			Name:     "comp-b",
			Requires: []registry.Port{{Name: "port-a"}},
			Provides: []registry.Port{{Name: "port-b"}},
		},
	}

	result, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"port-a": "comp-a",
			"port-b": "comp-b",
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v (mutual dependencies with explicit bindings should succeed)", err)
	}

	if result.Bindings["comp-a"]["port-b"] != "comp-b" {
		t.Errorf("comp-a port-b = %q, want %q", result.Bindings["comp-a"]["port-b"], "comp-b")
	}
	if result.Bindings["comp-b"]["port-a"] != "comp-a" {
		t.Errorf("comp-b port-a = %q, want %q", result.Bindings["comp-b"]["port-a"], "comp-a")
	}
}

func TestResolveOverrideLoadsComponentFromRegistry(t *testing.T) {
	// The override component (rh-sso-auth) is not in the initial set.
	// The resolver should load it via ComponentLoader, add it to the active
	// set, and exclude the replaced default (jwt-auth).
	components := restCrudComponents()

	rhSSOAuth := &registry.Component{
		Name:    "rh-sso-auth",
		Version: "1.0.0",
		Provides: []registry.Port{
			{Name: "auth-provider"},
		},
	}

	result, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "rh-sso-auth",
		},
		ComponentLoader: func(name string) *registry.Component {
			if name == "rh-sso-auth" {
				return rhSSOAuth
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	// Override should be the auth-provider binding.
	restBindings := result.Bindings["rest-api"]
	if restBindings["auth-provider"] != "rh-sso-auth" {
		t.Errorf("rest-api auth-provider = %q, want %q", restBindings["auth-provider"], "rh-sso-auth")
	}

	// rh-sso-auth should be in the active set.
	if _, ok := result.ActiveComponents["rh-sso-auth"]; !ok {
		t.Error("rh-sso-auth should be in ActiveComponents")
	}
	// jwt-auth (the replaced default) should NOT be in the active set.
	if _, ok := result.ActiveComponents["jwt-auth"]; ok {
		t.Error("jwt-auth should be excluded from ActiveComponents (replaced by rh-sso-auth)")
	}
	// Other components should still be present.
	if _, ok := result.ActiveComponents["rest-api"]; !ok {
		t.Error("rest-api should be in ActiveComponents")
	}
	if _, ok := result.ActiveComponents["postgres-adapter"]; !ok {
		t.Error("postgres-adapter should be in ActiveComponents")
	}
}

func TestResolveOverrideReplacesArchetypeDefault(t *testing.T) {
	// When the override component is already in the active set, the resolver
	// should still exclude the replaced default.
	components := restCrudComponents()
	components["rh-sso-auth"] = &registry.Component{
		Name:    "rh-sso-auth",
		Version: "1.0.0",
		Provides: []registry.Port{
			{Name: "auth-provider"},
		},
	}

	result, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "rh-sso-auth",
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	restBindings := result.Bindings["rest-api"]
	if restBindings["auth-provider"] != "rh-sso-auth" {
		t.Errorf("rest-api auth-provider = %q, want %q", restBindings["auth-provider"], "rh-sso-auth")
	}

	// jwt-auth should be excluded from active set.
	if _, ok := result.ActiveComponents["jwt-auth"]; ok {
		t.Error("jwt-auth should be excluded from ActiveComponents (replaced by override)")
	}
	// rh-sso-auth should be in active set.
	if _, ok := result.ActiveComponents["rh-sso-auth"]; !ok {
		t.Error("rh-sso-auth should be in ActiveComponents")
	}
}

func TestResolveOverrideExistingComponentDoesNotProvidePort(t *testing.T) {
	// Override auth-provider to otel-tracing, which is already in the active
	// set but provides "tracing", not "auth-provider". The resolver must
	// reject this even though the component is already present.
	components := restCrudComponents()

	_, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "otel-tracing",
		},
	})
	if err == nil {
		t.Fatal("expected error for override to component that doesn't provide the port, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if ib.Port != "auth-provider" || ib.BoundTo != "otel-tracing" {
		t.Errorf("unexpected invalid binding: %+v", ib)
	}
	if !strings.Contains(ib.Reason, "does not provide port") {
		t.Errorf("expected reason to mention 'does not provide port', got: %q", ib.Reason)
	}

	// The archetype default (jwt-auth) should NOT have been deleted from the
	// active set since the override was invalid.
	errMsg := ib.Error()
	if strings.Contains(errMsg, `required by`) {
		t.Errorf("override error message should omit 'required by' when no component context exists, got: %q", errMsg)
	}
}

func TestResolveOverrideNonExistentComponentInRegistry(t *testing.T) {
	// Override references a component that doesn't exist in the registry.
	components := restCrudComponents()

	_, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "nonexistent-auth",
		},
		ComponentLoader: func(name string) *registry.Component {
			return nil // not found
		},
	})
	if err == nil {
		t.Fatal("expected error for override referencing non-existent component, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if ib.Port != "auth-provider" || ib.BoundTo != "nonexistent-auth" {
		t.Errorf("unexpected invalid binding: %+v", ib)
	}
	if !strings.Contains(ib.Reason, "not found in registry") {
		t.Errorf("expected reason to mention 'not found in registry', got: %q", ib.Reason)
	}

	// Override-phase errors have no requiring component — the error message
	// must not contain 'required by ""'.
	errMsg := ib.Error()
	if strings.Contains(errMsg, `required by ""`) {
		t.Errorf("override error message should not contain 'required by \"\"', got: %q", errMsg)
	}
	if strings.Contains(errMsg, `required by`) {
		t.Errorf("override error message should omit 'required by' when no component context exists, got: %q", errMsg)
	}
}

func TestResolveOverrideComponentDoesNotProvidePort(t *testing.T) {
	// Override component exists in registry but doesn't provide the required port.
	components := restCrudComponents()

	wrongComponent := &registry.Component{
		Name:    "wrong-component",
		Version: "1.0.0",
		Provides: []registry.Port{
			{Name: "something-else"},
		},
	}

	_, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "wrong-component",
		},
		ComponentLoader: func(name string) *registry.Component {
			if name == "wrong-component" {
				return wrongComponent
			}
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected error for override component that doesn't provide port, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if ib.Port != "auth-provider" || ib.BoundTo != "wrong-component" {
		t.Errorf("unexpected invalid binding: %+v", ib)
	}
	if !strings.Contains(ib.Reason, "does not provide port") {
		t.Errorf("expected reason to mention 'does not provide port', got: %q", ib.Reason)
	}

	// Override-phase errors have no requiring component — the error message
	// must not contain 'required by ""'.
	errMsg := ib.Error()
	if strings.Contains(errMsg, `required by ""`) {
		t.Errorf("override error message should not contain 'required by \"\"', got: %q", errMsg)
	}
	if strings.Contains(errMsg, `required by`) {
		t.Errorf("override error message should omit 'required by' when no component context exists, got: %q", errMsg)
	}
}

func TestResolveOverrideWithoutLoaderAndMissingComponent(t *testing.T) {
	// Override references a component not in the active set, and no loader
	// is configured. This should produce an error.
	components := restCrudComponents()

	_, err := Resolve(ResolveInput{
		Components: components,
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
		ServiceOverrides: map[string]string{
			"auth-provider": "rh-sso-auth",
		},
		// ComponentLoader is nil — no way to load override.
	})
	if err == nil {
		t.Fatal("expected error for override without loader, got nil")
	}

	var resErr *ResolutionError
	if !errors.As(err, &resErr) {
		t.Fatalf("expected *ResolutionError, got %T: %v", err, err)
	}
	if len(resErr.InvalidBinding) != 1 {
		t.Fatalf("expected 1 invalid binding, got %d: %+v", len(resErr.InvalidBinding), resErr.InvalidBinding)
	}

	ib := resErr.InvalidBinding[0]
	if !strings.Contains(ib.Reason, "not in the active set") {
		t.Errorf("expected reason to mention 'not in the active set', got: %q", ib.Reason)
	}

	// Override-phase errors have no requiring component — the error message
	// must not contain 'required by ""'.
	errMsg := ib.Error()
	if strings.Contains(errMsg, `required by ""`) {
		t.Errorf("override error message should not contain 'required by \"\"', got: %q", errMsg)
	}
	if strings.Contains(errMsg, `required by`) {
		t.Errorf("override error message should omit 'required by' when no component context exists, got: %q", errMsg)
	}
}

func TestInvalidBindingErrorFormat(t *testing.T) {
	// With a component (binding-resolution phase): message includes "required by".
	withComp := InvalidBinding{
		Component: "rest-api",
		Port:      "storage-adapter",
		BoundTo:   "nonexistent",
		Reason:    "binding references non-existent component \"nonexistent\"",
	}
	msg := withComp.Error()
	if !strings.Contains(msg, `required by "rest-api"`) {
		t.Errorf("expected 'required by \"rest-api\"' in error with component, got: %q", msg)
	}

	// Without a component (override phase): message omits "required by".
	withoutComp := InvalidBinding{
		Component: "",
		Port:      "auth-provider",
		BoundTo:   "nonexistent-auth",
		Reason:    "override component \"nonexistent-auth\" not found in registry",
	}
	msg = withoutComp.Error()
	if strings.Contains(msg, "required by") {
		t.Errorf("expected no 'required by' in error without component, got: %q", msg)
	}
	if !strings.Contains(msg, `invalid binding for port "auth-provider"`) {
		t.Errorf("expected port identification in error, got: %q", msg)
	}
	if !strings.Contains(msg, "not found in registry") {
		t.Errorf("expected reason in error, got: %q", msg)
	}
}

func TestResolveActiveComponentsReturned(t *testing.T) {
	// Verify that ActiveComponents is populated even without overrides.
	result, err := Resolve(ResolveInput{
		Components: restCrudComponents(),
		ArchetypeBindings: map[string]string{
			"storage-adapter": "postgres-adapter",
			"auth-provider":   "jwt-auth",
		},
	})
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}

	if len(result.ActiveComponents) != len(restCrudComponents()) {
		t.Errorf("ActiveComponents count = %d, want %d", len(result.ActiveComponents), len(restCrudComponents()))
	}
	for name := range restCrudComponents() {
		if _, ok := result.ActiveComponents[name]; !ok {
			t.Errorf("expected %q in ActiveComponents", name)
		}
	}
}
