package namespaceallocation

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"go/format"
	"path"
	"regexp"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
)

type allocationRole struct {
	Name, Scope string
	Rules       []any
}
type allocationBinding struct{ Role, ExternalRole, ServiceAccount, Namespace, ExternalNamespace, SubjectProfile, SubjectPrefix string }
type allocationIdentityField struct{ Field, Key string }
type allocationNetworkPeer struct {
	PodExistsLabel                                                        string `json:",omitempty"`
	PeerProfile, PeerPrefix                                               string `json:",omitempty"`
	Direction, Namespace, ExternalNamespace, PodLabel, PodValue, Protocol string
	Port                                                                  int
}
type allocationCapabilityGrant struct {
	Name, Image  string
	Capabilities []string
}
type allocationProfile struct {
	PodValidations      []allocationPodRule         `json:"-"`
	PodNetworkProvider  string                      `json:"-"`
	PodAnnotations      []string                    `json:"-"`
	PodSecurity         string                      `json:",omitempty"`
	PodCapabilityGrants []allocationCapabilityGrant `json:"-"`
	// Pod restrictions are installed as policies, not interpreted by the worker.
	PodRuntimeClass, PodServiceAccount  string                  `json:"-"`
	ServiceAccounts                     []string                `json:",omitempty"`
	NetworkEndpoints                    []string                `json:",omitempty"`
	NetworkPeers                        []allocationNetworkPeer `json:",omitempty"`
	NetworkIsolation                    bool                    `json:",omitempty"`
	IdentityConfigMap                   string
	IdentityLabels, IdentityAnnotations []allocationIdentityField
	Name, Prefix, OwnerLabel, Manager   string
	SuffixLength                        int
	Bindings                            []allocationBinding
	Quota                               map[string]string
}
type allocationConfiguration struct {
	Service, Allocator string
	Roles              []allocationRole
	Profiles           []allocationProfile
}

var allocationPrefix = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*-$`)
var allocationQuantity = regexp.MustCompile(`^(0|[1-9][0-9]{0,8}(m|Ki|Mi|Gi|Ti)?)$`)

func allocationConfig(ctx gen.Context) (allocationConfiguration, error) {
	result := allocationConfiguration{Service: ctx.ServiceName}
	roleEntries, err := configList(ctx, "allocation_roles")
	if err != nil {
		return result, err
	}
	profiles, err := configList(ctx, "allocation_profiles")
	if err != nil {
		return result, err
	}
	if len(roleEntries) == 0 && len(profiles) == 0 {
		workers, err := configList(ctx, "workers")
		if err != nil {
			return result, err
		}
		for _, entry := range workers {
			if w, ok := entry.(map[string]any); ok {
				if value, exists := w["namespace_allocator"]; exists && value != false {
					return result, fmt.Errorf("namespace_allocator requires allocation profiles")
				}
			}
		}
		return result, nil
	}
	if len(profiles) == 0 {
		return result, fmt.Errorf("allocation_roles require allocation_profiles, and the declaration has none")
	}
	if len(roleEntries) > 16 || len(roleEntries) == 0 {
		return result, fmt.Errorf("allocation_roles has %d roles, and the role limit is 1..16", len(roleEntries))
	}
	// Each profile adds about 15000 bytes to the emitted policy. Twelve minimal
	// profiles stay below allocationPolicyLimit; thirteen do not.
	if len(profiles) > allocationProfileLimit {
		return result, fmt.Errorf("allocation_profiles has %d profiles, and the profile limit is %d", len(profiles), allocationProfileLimit)
	}
	if ctx.ModuleName == "" || ctx.PeerNamespaces["kubernetes-client"] == "" {
		return result, fmt.Errorf("allocation requires kubernetes-client and a module")
	}
	if err := gen.ValidateGoPackageNamespace(ctx.PeerNamespaces["kubernetes-client"]); err != nil {
		return result, err
	}
	roles := map[string]string{}
	for _, entry := range roleEntries {
		values, ok := entry.(map[string]any)
		if !ok || len(values) != 3 {
			return result, fmt.Errorf("allocation role requires name, scope, and rules")
		}
		name, _ := values["name"].(string)
		scope, _ := values["scope"].(string)
		if !label.MatchString(name) || name == "proof" || roles[name] != "" || (scope != "namespace" && scope != "cluster") {
			return result, fmt.Errorf("invalid allocation role")
		}
		raw, ok := values["rules"].([]any)
		if !ok || len(raw) == 0 {
			return result, fmt.Errorf("allocation role rules are required")
		}
		rules := []any{}
		for _, r := range raw {
			fields, ok := r.(map[string]any)
			if !ok {
				return result, fmt.Errorf("invalid allocation rule")
			}
			copy := map[string]any{"scope": "cluster"}
			for key, value := range fields {
				if key == "scope" {
					return result, fmt.Errorf("allocation rule scope belongs to its role")
				}
				copy[key] = value
			}
			rules = append(rules, copy)
		}
		objects, err := kubernetesAccess(gen.Context{ServiceName: ctx.ServiceName, ComponentConfig: map[string]any{"kubernetes_api": true, "external_endpoints": []any{"kubernetes"}, "kubernetes_permissions": rules}})
		if err != nil {
			return result, err
		}
		parsed := objects[0].(object)["rules"].([]any)
		if scope == "cluster" {
			for _, r := range parsed {
				r := r.(object)
				group := r["apiGroups"].([]string)[0]
				for _, resource := range r["resources"].([]string) {
					for _, verb := range r["verbs"].([]string) {
						read := (verb == "get" || verb == "list" || verb == "watch") && group == "" && (resource == "nodes" || resource == "namespaces")
						review := verb == "create" && ((group == "authentication.k8s.io" && resource == "tokenreviews") || (group == "authorization.k8s.io" && resource == "subjectaccessreviews"))
						if !read && !review {
							return result, fmt.Errorf("allocated cluster roles permit only cluster metadata reads and identity reviews")
						}
					}
				}
			}
		}
		roles[name] = scope
		result.Roles = append(result.Roles, allocationRole{name, scope, parsed})
	}
	names := map[string]bool{}
	networkPeerCount := 0
	for _, entry := range profiles {
		values, ok := entry.(map[string]any)
		if !ok {
			return result, fmt.Errorf("allocation profile must be an object")
		}
		for key := range values {
			switch key {
			case "name", "namespace_prefix", "suffix_length", "owner_label", "manager", "bindings", "quota", "identity_config_map", "identity_labels", "identity_annotations", "network_isolation", "network_peers", "network_endpoints", "service_accounts", "pod_runtime_class", "pod_service_account", "pod_security", "pod_capability_grants", "pod_annotations", "pod_network_provider", "pod_validations":
			default:
				return result, fmt.Errorf("unknown allocation profile field")
			}
		}
		name, _ := values["name"].(string)
		prefix, _ := values["namespace_prefix"].(string)
		length, lok := values["suffix_length"].(int)
		owner, _ := values["owner_label"].(string)
		manager, _ := values["manager"].(string)
		if !label.MatchString(name) || names[name] || !allocationPrefix.MatchString(prefix) || !lok || length < 1 || len(prefix)+length > 63 || !validLabelKey(owner) || len(owner) > 253 || reservedKeyPrefix(owner) || strings.HasPrefix(owner, "pod-security.kubernetes.io/") || owner == "app.kubernetes.io/managed-by" || owner == "pod-security.kubernetes.io/enforce" || !label.MatchString(manager) {
			return result, fmt.Errorf("invalid allocation profile identity")
		}
		for _, old := range result.Profiles {
			if len(old.Prefix)+old.SuffixLength == len(prefix)+length && (strings.HasPrefix(prefix, old.Prefix) || strings.HasPrefix(old.Prefix, prefix)) {
				return result, fmt.Errorf("allocation namespace patterns overlap")
			}
		}
		names[name] = true
		p := allocationProfile{Name: name, Prefix: prefix, SuffixLength: length, OwnerLabel: owner, Manager: manager, Quota: map[string]string{}}
		if raw, exists := values["service_accounts"]; exists {
			entries, ok := raw.([]any)
			if !ok || len(entries) == 0 || len(entries) > 8 {
				return result, fmt.Errorf("allocation service_accounts requires 1..8 aliases")
			}
			seen := map[string]bool{}
			for _, entry := range entries {
				alias, ok := entry.(string)
				if !ok || !label.MatchString(alias) || len(alias) > 10 || alias == "default" || seen[alias] {
					return result, fmt.Errorf("allocation ServiceAccount aliases require distinct DNS labels of at most ten bytes")
				}
				seen[alias] = true
				p.ServiceAccounts = append(p.ServiceAccounts, alias)
			}
		}
		if err := allocationPodConfig(values, &p); err != nil {
			return result, err
		}
		if value, exists := values["network_isolation"]; exists {
			var ok bool
			p.NetworkIsolation, ok = value.(bool)
			if !ok {
				return result, fmt.Errorf("network_isolation must be a boolean")
			}
		}
		if raw, exists := values["network_endpoints"]; exists {
			entries, ok := raw.([]any)
			if !p.NetworkIsolation || !ok || len(entries) == 0 || len(entries) > 16 {
				return result, fmt.Errorf("network_endpoints requires network_isolation and 1..16 endpoint names")
			}
			seen := map[string]bool{}
			for _, entry := range entries {
				name, ok := entry.(string)
				if !ok || !label.MatchString(name) || seen[name] {
					return result, fmt.Errorf("invalid or duplicate allocation network endpoint")
				}
				seen[name] = true
				p.NetworkEndpoints = append(p.NetworkEndpoints, name)
			}
		}
		if raw, exists := values["network_peers"]; exists {
			peers, err := allocationNetworkPeers(raw, p.NetworkIsolation)
			if err != nil {
				return result, err
			}
			networkPeerCount += len(peers)
			if networkPeerCount > 32 {
				return result, fmt.Errorf("allocation permits at most 32 network peers across all profiles")
			}
			p.NetworkPeers = peers
		}
		if value, exists := values["identity_config_map"]; exists {
			var ok bool
			p.IdentityConfigMap, ok = value.(string)
			if !ok || !label.MatchString(p.IdentityConfigMap) {
				return result, fmt.Errorf("identity_config_map must be a DNS label")
			}
		}
		fields := map[string]bool{}
		for _, setting := range []string{"identity_labels", "identity_annotations"} {
			raw, exists := values[setting]
			if !exists {
				continue
			}
			entries, ok := raw.([]any)
			if !ok || len(entries) == 0 || len(entries) > 8 || p.IdentityConfigMap == "" {
				return result, fmt.Errorf("identity fields require a ConfigMap and 1..8 entries")
			}
			seen := map[string]bool{}
			for _, entry := range entries {
				m, ok := entry.(map[string]any)
				if !ok || len(m) != 2 {
					return result, fmt.Errorf("invalid namespace identity field")
				}
				field, _ := m["field"].(string)
				key, _ := m["key"].(string)
				if !labelValue.MatchString(field) || !validLabelKey(key) || len(key) > 253 || fields[field] || seen[key] || key == owner || key == "app.kubernetes.io/managed-by" || key == "kubernetes.io/metadata.name" || reservedKeyPrefix(key) || strings.HasPrefix(key, "pod-security.kubernetes.io/") {
					return result, fmt.Errorf("invalid or reserved namespace identity field")
				}
				fields[field] = true
				seen[key] = true
				if setting == "identity_labels" {
					p.IdentityLabels = append(p.IdentityLabels, allocationIdentityField{field, key})
				} else {
					p.IdentityAnnotations = append(p.IdentityAnnotations, allocationIdentityField{field, key})
				}
			}
		}
		if (p.IdentityConfigMap != "" && len(fields) == 0) || len(fields) > 8 {
			return result, fmt.Errorf("namespace identity requires 1..8 fields")
		}
		quota, ok := values["quota"].([]any)
		if !ok || len(quota) != 5 {
			return result, fmt.Errorf("allocation requires all five resource bounds")
		}
		for _, v := range quota {
			q, ok := v.(map[string]any)
			if !ok || len(q) != 2 {
				return result, fmt.Errorf("invalid allocation quota")
			}
			resource, _ := q["resource"].(string)
			value, _ := q["value"].(string)
			switch resource {
			case "pods", "limits.cpu", "limits.memory", "limits.ephemeral-storage", "requests.storage":
			default:
				return result, fmt.Errorf("invalid allocation quota resource")
			}
			if p.Quota[resource] != "" || !allocationQuantity.MatchString(value) || (resource == "pods" && strings.Trim(value, "0123456789") != "") {
				return result, fmt.Errorf("invalid allocation quota value")
			}
			if resource == "limits.cpu" && strings.TrimRight(value, "0123456789m") != "" {
				return result, fmt.Errorf("CPU quota requires cores or millicores")
			}
			if resource != "limits.cpu" && resource != "pods" && strings.HasSuffix(value, "m") {
				return result, fmt.Errorf("storage and memory quotas require whole bytes")
			}
			p.Quota[resource] = value
		}
		bindings, ok := values["bindings"].([]any)
		if !ok || len(bindings) == 0 || len(bindings) > 16 {
			return result, fmt.Errorf("allocation requires 1..16 bindings")
		}
		seen := map[string]bool{}
		for index, v := range bindings {
			binding := fmt.Sprintf("allocation profile %s binding %d", name, index)
			b, ok := v.(map[string]any)
			if !ok {
				return result, fmt.Errorf("invalid allocation binding")
			}
			for key := range b {
				switch key {
				case "role", "external_role", "service_account", "namespace", "external_namespace", "subject_profile":
				default:
					return result, fmt.Errorf("unknown allocation binding field")
				}
			}
			role, _ := b["role"].(string)
			external, _ := b["external_role"].(string)
			sa, _ := b["service_account"].(string)
			ns, _ := b["namespace"].(string)
			externalNS, _ := b["external_namespace"].(string)
			subjectProfile, _ := b["subject_profile"].(string)
			_, hasSubjectProfile := b["subject_profile"]
			if (ns == "profile") != hasSubjectProfile || (hasSubjectProfile && !label.MatchString(subjectProfile)) {
				return result, fmt.Errorf("profile allocation subject requires one declared profile")
			}
			_, hasExternalNS := b["external_namespace"]
			if (ns == "external") != hasExternalNS || (hasExternalNS && !label.MatchString(externalNS)) {
				return result, fmt.Errorf("external allocation subject requires one literal namespace")
			}
			if !label.MatchString(sa) {
				return result, fmt.Errorf("%s requires a service_account (a ServiceAccount name or a declared alias)", binding)
			}
			if (ns != "control" && ns != "allocated" && ns != "external" && ns != "profile") || (role == "") == (external == "") || (role != "" && roles[role] == "") || (external != "" && !resourceName.MatchString(external)) {
				return result, fmt.Errorf("invalid allocation binding target")
			}
			if role != "" && roles[role] == "cluster" && ns != "allocated" {
				return result, fmt.Errorf("%s grants the cluster-scoped role %s, and a cluster-scoped role requires the namespace allocated", binding, role)
			}
			if ns == "allocated" && len(p.ServiceAccounts) != 0 && !allocationHasServiceAccount(p, sa) {
				return result, fmt.Errorf("allocated binding requires a declared ServiceAccount alias")
			}
			key := role + "/" + external + "/" + sa + "/" + ns + "/" + externalNS + "/" + subjectProfile
			if seen[key] {
				return result, fmt.Errorf("duplicate allocation binding")
			}
			seen[key] = true
			p.Bindings = append(p.Bindings, allocationBinding{Role: role, ExternalRole: external, ServiceAccount: sa, Namespace: ns, ExternalNamespace: externalNS, SubjectProfile: subjectProfile})
		}
		result.Profiles = append(result.Profiles, p)
	}
	// Related subjects share the owner domain and namespace suffix. The caller
	// cannot supply another namespace or an independent owner for the grant.
	for i := range result.Profiles {
		p := &result.Profiles[i]
		for j := range p.Bindings {
			b := &p.Bindings[j]
			if b.Namespace != "profile" {
				continue
			}
			var peer *allocationProfile
			for k := range result.Profiles {
				if result.Profiles[k].Name == b.SubjectProfile {
					peer = &result.Profiles[k]
					break
				}
			}
			binding := fmt.Sprintf("allocation profile %s binding %d", p.Name, j)
			switch {
			case peer == nil:
				return result, fmt.Errorf("%s: subject_profile %s is not a declared profile", binding, b.SubjectProfile)
			case peer.Name == p.Name:
				return result, fmt.Errorf("%s: subject_profile %s is the profile of the binding itself", binding, b.SubjectProfile)
			case peer.OwnerLabel != p.OwnerLabel:
				return result, fmt.Errorf("%s: subject profile %s has the owner_label %s, and the binding's profile has %s", binding, peer.Name, peer.OwnerLabel, p.OwnerLabel)
			case peer.SuffixLength != p.SuffixLength:
				return result, fmt.Errorf("%s: subject profile %s has the suffix_length %d, and the binding's profile has %d", binding, peer.Name, peer.SuffixLength, p.SuffixLength)
			case len(p.ServiceAccounts) == 0:
				return result, fmt.Errorf("%s: profile %s declares no service_accounts", binding, p.Name)
			case !allocationHasServiceAccount(*peer, b.ServiceAccount):
				return result, fmt.Errorf("%s: service_account %s is not an alias that subject profile %s declares", binding, b.ServiceAccount, peer.Name)
			}
			b.SubjectPrefix = peer.Prefix
		}
	}
	for i := range result.Profiles {
		p := &result.Profiles[i]
		for j := range p.NetworkPeers {
			n := &p.NetworkPeers[j]
			if n.Namespace != "profile" {
				continue
			}
			var peer *allocationProfile
			for k := range result.Profiles {
				if result.Profiles[k].Name == n.PeerProfile {
					peer = &result.Profiles[k]
					break
				}
			}
			if peer == nil || peer.Name == p.Name || !peer.NetworkIsolation || peer.OwnerLabel != p.OwnerLabel || peer.SuffixLength != p.SuffixLength || p.OwnerLabel == "kubernetes.io/metadata.name" {
				return result, fmt.Errorf("related network peer requires a distinct isolated profile with the same owner domain and suffix length")
			}
			n.PeerPrefix = peer.Prefix
		}
	}
	workers, err := configList(ctx, "workers")
	if err != nil {
		return result, err
	}
	for _, w := range workers {
		v, ok := w.(map[string]any)
		if !ok {
			continue
		}
		value, exists := v["namespace_allocator"]
		if !exists {
			continue
		}
		enabled, ok := value.(bool)
		if !ok {
			return result, fmt.Errorf("namespace_allocator must be a boolean")
		}
		if enabled {
			if result.Allocator != "" {
				return result, fmt.Errorf("declare one namespace allocator")
			}
			name, _ := v["name"].(string)
			if !label.MatchString(name) || len(ctx.ServiceName)+len(name)+1 > 50 {
				return result, fmt.Errorf("invalid allocator worker name")
			}
			if v["kubernetes_api"] != true {
				return result, fmt.Errorf("allocator requires kubernetes_api")
			}
			if _, present := v["kubernetes_permissions"]; present {
				return result, fmt.Errorf("allocator worker %s: kubernetes_permissions are not allowed, its permissions are generated from its profiles", name)
			}
			result.Allocator = ctx.ServiceName + "-" + name
		}
	}
	if result.Allocator == "" {
		return result, fmt.Errorf("allocation profiles require an allocator worker")
	}
	totalBindings := 0
	for _, p := range result.Profiles {
		for _, b := range p.Bindings {
			totalBindings++
			if b.Namespace != "allocated" && b.Namespace != "profile" && b.ServiceAccount == result.Allocator {
				return result, fmt.Errorf("allocator cannot receive an allocated role")
			}
		}
	}
	if totalBindings > 32 {
		return result, fmt.Errorf("allocation permits at most 32 bindings")
	}
	for _, entry := range workers {
		v, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := v["name"].(string)
		if !allocationWorkerNeedsEndpoints(result, ctx.ServiceName+"-"+name) {
			continue
		}
		names := map[string]bool{}
		for _, refs := range allocationEndpointReferences(result) {
			for _, name := range refs {
				names[name] = true
			}
		}
		required, optional, err := endpointDeclarations(gen.Context{ComponentConfig: v})
		if err != nil {
			return result, err
		}
		for _, name := range append(required, optional...) {
			names[name] = true
		}
		if len(names) > 32 {
			return result, fmt.Errorf("worker and allocation endpoints permit at most 32 distinct names")
		}
	}
	return result, nil
}

//go:embed allocation.go.tmpl
var allocationSource string

// allocationFiles renders the allocator package into the output namespace of the namespace-allocation context ctx.
func allocationFiles(ctx gen.Context, config allocationConfiguration) ([]gen.File, error) {
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	// The Kubernetes client is the runtime library's package (kubernetes-client 2.0.0, ST-STD-RUNTIME-R05).
	data := struct{ Kubernetes, Configuration, KeyPrefix string }{gen.KubernetesRuntimePackage, string(encoded), KeyPrefix}
	tmpl, err := template.New("allocation").Parse(allocationSource)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err = tmpl.Execute(&b, data); err != nil {
		return nil, err
	}
	code, err := format.Source(b.Bytes())
	if err != nil {
		return nil, err
	}
	return []gen.File{{Path: path.Join(ctx.OutputNamespace, "allocation.go"), Content: code}}, nil
}
