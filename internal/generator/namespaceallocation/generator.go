// Package namespaceallocation generates the namespace allocation of a service that hands out namespaces
// (ST-SUP-RC26): the allocator package in its own output namespace, and, through the kubernetes-service base, the
// allocator objects of the allocator worker and the render extension. A service that does not declare the component
// gets none of it (ST-SUP-RC15-OC38).
package namespaceallocation

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"go/format"
	"maps"
	"path"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesservice"
)

type object = map[string]any

// KeyPrefix is the one prefix of the label and annotation keys that the base writes (ST-SUP-RC15-OC46).
const KeyPrefix = kubernetesservice.KeyPrefix

var label, labelValue, resourceName = kubernetesservice.Label, kubernetesservice.LabelValue, kubernetesservice.ResourceName

func configList(ctx gen.Context, key string) ([]any, error) {
	return kubernetesservice.ConfigList(ctx, key)
}
func validLabelKey(key string) bool                   { return kubernetesservice.ValidLabelKey(key) }
func reservedKeyPrefix(key string) bool               { return kubernetesservice.ReservedKeyPrefix(key) }
func kubernetesAccess(ctx gen.Context) ([]any, error) { return kubernetesservice.KubernetesAccess(ctx) }
func endpointDeclarations(ctx gen.Context) ([]string, []string, error) {
	return kubernetesservice.EndpointDeclarations(ctx)
}

// declaration returns a copy of the kubernetes-service context ctx that carries the allocation settings in the shape
// allocationConfig reads: the roles and profiles, and the allocator flag on the worker that the setting allocator
// names.
func declaration(ctx gen.Context) (gen.Context, error) {
	settings := ctx.PeerConfigs[kubernetesservice.AllocationComponent]
	for key := range settings {
		switch key {
		case "allocation_roles", "allocation_profiles", "allocator":
		default:
			return ctx, fmt.Errorf("unknown namespace-allocation setting %q", key)
		}
	}
	allocator, ok := settings["allocator"].(string)
	if !ok || !label.MatchString(allocator) {
		return ctx, fmt.Errorf("namespace-allocation requires allocator, the name of a kubernetes-service worker")
	}
	merged := maps.Clone(ctx.ComponentConfig)
	if merged == nil {
		merged = map[string]any{}
	}
	for _, key := range []string{"allocation_roles", "allocation_profiles"} {
		if value, exists := settings[key]; exists {
			merged[key] = value
		}
	}
	workers, err := configList(ctx, "workers")
	if err != nil {
		return ctx, err
	}
	found := false
	copies := make([]any, len(workers))
	for i, entry := range workers {
		copies[i] = entry
		if w, ok := entry.(map[string]any); ok && w["name"] == allocator {
			flagged := maps.Clone(w)
			flagged["namespace_allocator"] = true
			copies[i], found = flagged, true
		}
	}
	if !found {
		return ctx, fmt.Errorf("namespace-allocation allocator %s is not a kubernetes-service worker", allocator)
	}
	merged["workers"] = copies
	result := ctx
	result.ComponentConfig = merged
	return result, nil
}

func configuration(ctx gen.Context) (allocationConfiguration, error) {
	merged, err := declaration(ctx)
	if err != nil {
		return allocationConfiguration{}, err
	}
	return allocationConfig(merged)
}

// Extension is the Allocation of the kubernetes-service base. Each method takes the kubernetes-service context.
type Extension struct{}

var _ kubernetesservice.Allocation = Extension{}

func (Extension) Validate(ctx gen.Context) error {
	_, err := configuration(ctx)
	return err
}

func (Extension) Worker(ctx gen.Context, worker string) (items, env []any, annotations map[string]any, err error) {
	config, err := configuration(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if allocationWorkerNeedsEndpoints(config, worker) {
		encoded, err := json.Marshal(allocationEndpointReferences(config))
		if err != nil {
			return nil, nil, nil, err
		}
		env = []any{object{"name": allocationEndpointEnvironment, "value": allocationEndpointPlaceholder}}
		annotations = map[string]any{allocationEndpointAnnotation: string(encoded)}
	}
	if config.Allocator == worker {
		if items, err = allocationObjects(config); err != nil {
			return nil, nil, nil, err
		}
	}
	return items, env, annotations, nil
}

func (Extension) PeerNamespace(ctx gen.Context, profile string) (map[string]any, error) {
	config, err := configuration(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range config.Profiles {
		if p.Name == profile {
			return object{KeyPrefix + "allocator": allocationMarker(config), KeyPrefix + "allocation-profile": profile}, nil
		}
	}
	return nil, fmt.Errorf("network peer requires a declared allocation profile")
}

//go:embed allocation_render.go.tmpl
var renderExtension []byte

func (Extension) RenderFiles(ctx gen.Context) ([]gen.File, error) {
	if _, err := configuration(ctx); err != nil {
		return nil, err
	}
	code, err := format.Source(bytes.ReplaceAll(renderExtension, []byte(kubernetesservice.KeyPrefixMarker), []byte(KeyPrefix)))
	if err != nil {
		return nil, err
	}
	return []gen.File{{Path: path.Join(ctx.OutputNamespace, "allocation_render.go"), Content: code}}, nil
}

// Generator emits the allocator package of the namespace-allocation component into its own output namespace.
type Generator struct{}

func (*Generator) MinimumGoVersion() string { return "1.26.12" }

// base returns the kubernetes-service context of the service whose namespace-allocation context is ctx.
func base(ctx gen.Context) (gen.Context, error) {
	if ctx.PeerNamespaces["kubernetes-service"] == "" {
		return ctx, fmt.Errorf("namespace-allocation requires kubernetes-service")
	}
	result := ctx
	result.ComponentConfig = ctx.PeerConfigs["kubernetes-service"]
	result.OutputNamespace = ctx.PeerNamespaces["kubernetes-service"]
	result.PeerConfigs = maps.Clone(ctx.PeerConfigs)
	if result.PeerConfigs == nil {
		result.PeerConfigs = map[string]map[string]any{}
	}
	result.PeerConfigs[kubernetesservice.AllocationComponent] = ctx.ComponentConfig
	return result, nil
}

func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateNamespace(ctx.OutputNamespace, nil); err != nil {
		return err
	}
	b, err := base(ctx)
	if err != nil {
		return err
	}
	_, err = configuration(b)
	return err
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	b, _ := base(ctx)
	config, err := configuration(b)
	if err != nil {
		return nil, nil, err
	}
	files, err := allocationFiles(ctx, config)
	if err != nil {
		return nil, nil, err
	}
	return files, nil, gen.ValidateNamespace(ctx.OutputNamespace, files)
}
