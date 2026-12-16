// Package kubernetesservice generates a restricted service deployment.
package kubernetesservice

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"go/format"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/browserapplication"
	"github.com/910-software-solutions/stego/internal/gen"
)

// renderer is the template of resources.go, the part of the renderer that varies with the declaration.
//
//go:embed render.go.tmpl
var renderer string

// Generator emits the kubernetes-service deployment. Allocation is the namespace-allocation extension, which only a
// service that declares that component uses.
type Generator struct{ Allocation Allocation }
type object = map[string]any

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var directory = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,62}$`)
var labelValue = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)

// KeyPrefix is the one prefix of every label and annotation key that this component writes or reserves: a DNS name
// that STEGO controls (ST-SUP-RC15-OC46, decision of the Product owner of 2026-11-11).
const KeyPrefix = "stego.jsell-rh.github.io/"

// KeyPrefixMarker marks the prefix in the emitted templates; the generator puts KeyPrefix in its place.
const KeyPrefixMarker = "STEGO_KEY_PREFIX/"

// reservedKeyPrefix tells whether a key is under the STEGO prefix or a subdomain of it, which a declaration may not
// use for a key of its own.
func reservedKeyPrefix(key string) bool {
	prefix, _, qualified := strings.Cut(key, "/")
	domain := strings.TrimSuffix(KeyPrefix, "/")
	return qualified && (prefix == domain || strings.HasSuffix(prefix, "."+domain))
}

func validLabelKey(key string) bool {
	parts := strings.Split(key, "/")
	if len(parts) > 2 || !labelValue.MatchString(parts[len(parts)-1]) {
		return false
	}
	if len(parts) == 1 {
		return true
	}
	if len(parts[0]) > 253 {
		return false
	}
	for _, part := range strings.Split(parts[0], ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func (*Generator) MinimumGoVersion() string { return "1.26.12" }

func configList(ctx gen.Context, key string) ([]any, error) {
	v, exists := ctx.ComponentConfig[key]
	if !exists {
		return nil, nil
	}
	if v == nil || reflect.TypeOf(v).Kind() != reflect.Slice {
		return nil, fmt.Errorf("%s must be a list", key)
	}
	list := reflect.ValueOf(v)
	if list.Len() > 32 {
		return nil, fmt.Errorf("%s permits at most 32 entries", key)
	}
	result := make([]any, list.Len())
	for i := range result {
		result[i] = list.Index(i).Interface()
	}
	return result, nil
}

func sources(ctx gen.Context) ([]string, error) {
	entries, err := configList(ctx, "source_directories")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{ctx.OutDirName: true}
	result := []string{ctx.OutDirName}
	for _, entry := range entries {
		s, ok := entry.(string)
		if !ok || !directory.MatchString(s) || seen[s] {
			return nil, fmt.Errorf("source_directories must contain distinct top-level directory names")
		}
		seen[s] = true
		result = append(result, s)
	}
	sort.Strings(result)
	return result, nil
}

func setting(ctx gen.Context, key, fallback string) string {
	s, ok := ctx.ComponentConfig[key].(string)
	if !ok {
		return fallback
	}
	return s
}

func (g *Generator) ValidateContext(ctx gen.Context) error {
	if err := gen.ValidateNamespace(ctx.OutputNamespace, nil); err != nil {
		return err
	}
	if !label.MatchString(ctx.ServiceName) || len(ctx.ServiceName) > 50 {
		return fmt.Errorf("kubernetes-service requires a DNS label service name of at most 50 bytes")
	}
	if !directory.MatchString(ctx.OutDirName) {
		return fmt.Errorf("kubernetes-service requires a top-level output directory")
	}
	if ctx.GoVersion != "1.26.12" {
		return fmt.Errorf("kubernetes-service supports Go 1.26.12 with its pinned builder")
	}
	if ctx.PeerNamespaces["health-check"] == "" || (ctx.PeerNamespaces["http-application"] == "" && ctx.PeerNamespaces["rest-api"] == "" && ctx.PeerNamespaces["browser-backend"] == "") {
		return fmt.Errorf("kubernetes-service requires health-check and an HTTP component")
	}
	for key, value := range ctx.ComponentConfig {
		switch key {
		case "local_applications", "source_directories", "network_peers", "workers", "rpc_processes", "external_endpoints", "optional_external_endpoints", "kubernetes_api", "kubernetes_permissions":
		case "env_secret", "files_secret", "dns_namespace":
			s, ok := value.(string)
			if !ok || !label.MatchString(s) {
				return fmt.Errorf("%s must be a DNS label", key)
			}
		case "dns_port":
			n, ok := value.(int)
			if !ok || n < 1 || n > 65535 {
				return fmt.Errorf("dns_port must be in 1..65535")
			}
		default:
			return fmt.Errorf("unknown kubernetes-service setting %q", key)
		}
	}
	if _, err := browserapplication.Resolve(ctx, ctx.ComponentConfig); err != nil {
		return err
	}
	if declared, err := g.allocated(ctx); err != nil {
		return err
	} else if declared {
		if err := g.Allocation.Validate(ctx); err != nil {
			return err
		}
	}
	if _, err := kubernetesAccess(ctx); err != nil {
		return err
	}
	if _, err := sources(ctx); err != nil {
		return err
	}
	if _, err := g.networkRules(ctx); err != nil {
		return err
	}
	if _, err := g.workers(ctx); err != nil {
		return err
	}
	_, err := g.rpcProcesses(ctx)
	return err
}

func (g *Generator) networkRules(ctx gen.Context) (object, error) {
	ports := map[int]bool{8443: true}
	if ctx.PeerNamespaces["grpc-application"] != "" {
		ports[9090] = true
	}
	return g.networkRulesForPorts(ctx, ports, ctx)
}

func (g *Generator) networkRulesForPorts(ctx gen.Context, ports map[int]bool, installation gen.Context) (object, error) {
	peers, err := configList(ctx, "network_peers")
	if err != nil {
		return nil, err
	}
	external, optional, err := endpointDeclarations(ctx)
	if err != nil {
		return nil, err
	}
	ingress, egress := []any{}, []any{}
	for _, entry := range peers {
		peer, ok := entry.(map[string]any)
		if !ok || len(peer) != 6 {
			return nil, fmt.Errorf("network peer requires direction, namespace or allocation_profile, pod_label, pod_value, port, and protocol")
		}
		direction, _ := peer["direction"].(string)
		namespace, _ := peer["namespace"].(string)
		profile, _ := peer["allocation_profile"].(string)
		_, fixed := peer["namespace"]
		_, allocated := peer["allocation_profile"]
		if fixed == allocated {
			return nil, fmt.Errorf("network peer requires exactly one namespace selector")
		}
		key, _ := peer["pod_label"].(string)
		value, _ := peer["pod_value"].(string)
		protocol, _ := peer["protocol"].(string)
		port, ok := peer["port"].(int)
		if (direction != "ingress" && direction != "egress") || (fixed && !label.MatchString(namespace)) || (allocated && !label.MatchString(profile)) || !validLabelKey(key) || !labelValue.MatchString(value) || !ok || port < 1 || port > 65535 || (protocol != "TCP" && protocol != "UDP") {
			return nil, fmt.Errorf("invalid network peer")
		}
		if direction == "ingress" && (protocol != "TCP" || !ports[port]) {
			return nil, fmt.Errorf("ingress peer must select an enabled service port")
		}
		if namespace == "self" {
			namespace = "{{.Namespace}}"
		}
		namespaceLabels := object{"kubernetes.io/metadata.name": namespace}
		if allocated {
			declared, err := g.allocated(installation)
			if err != nil {
				return nil, err
			}
			if !declared {
				return nil, fmt.Errorf("network peer allocation_profile requires the namespace-allocation component")
			}
			if namespaceLabels, err = g.Allocation.PeerNamespace(installation, profile); err != nil {
				return nil, err
			}
		}
		selector := object{"namespaceSelector": object{"matchLabels": namespaceLabels}, "podSelector": object{"matchLabels": object{key: value}}}
		rule := object{"ports": []any{object{"protocol": protocol, "port": port}}}
		if direction == "ingress" {
			rule["from"] = []any{selector}
			ingress = append(ingress, rule)
		} else {
			rule["to"] = []any{selector}
			egress = append(egress, rule)
		}
	}
	for _, name := range external {
		// The placeholder is invalid as a Kubernetes CIDR. Direct application
		// of an unrendered template must not permit unrestricted egress.
		egress = append(egress, object{"to": []any{object{"ipBlock": object{"cidr": "stego-external:" + name}}}, "ports": []any{object{"protocol": "TCP", "port": 0}}})
	}
	for _, name := range optional {
		egress = append(egress, object{"to": []any{object{"ipBlock": object{"cidr": "stego-external-optional:" + name}}}, "ports": []any{object{"protocol": "TCP", "port": 0}}})
	}
	dnsPort := 53
	if v, ok := ctx.ComponentConfig["dns_port"].(int); ok {
		dnsPort = v
	}
	egress = append(egress, object{"to": []any{object{"namespaceSelector": object{"matchLabels": object{"kubernetes.io/metadata.name": setting(ctx, "dns_namespace", "kube-system")}}}}, "ports": []any{object{"protocol": "UDP", "port": dnsPort}, object{"protocol": "TCP", "port": dnsPort}}})
	return object{"podSelector": object{"matchLabels": object{"app.kubernetes.io/name": ctx.ServiceName}}, "policyTypes": []string{"Ingress", "Egress"}, "ingress": ingress, "egress": egress}, nil
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	files := imageFiles(ctx, ctx.OutputNamespace, ctx.OutDirName, "service")
	rules, _ := g.networkRules(ctx)
	metadata := func(name string) object { return object{"name": name, "namespace": "{{.Namespace}}"} }
	labels := object{"app.kubernetes.io/name": ctx.ServiceName}
	env := []any{object{"name": "GOMEMLIMIT", "value": "384MiB"}, object{"name": "PORT", "value": "8443"}, object{"name": "STEGO_HTTP_REQUIRE_TLS", "value": "1"}, object{"name": "STEGO_HTTP_TLS_CERT", "value": "/var/run/stego/tls.crt"}, object{"name": "STEGO_HTTP_TLS_KEY", "value": "/var/run/stego/tls.key"}, object{"name": "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK", "value": "0"}}
	ports := []any{object{"name": "https", "containerPort": 8443}}
	servicePorts := []any{object{"name": "https", "port": 8443, "targetPort": "https"}}
	if ctx.PeerNamespaces["grpc-application"] != "" {
		env = append(env, object{"name": "STEGO_GRPC_ADDR", "value": "0.0.0.0:9090"}, object{"name": "STEGO_GRPC_TLS_CERT", "value": "/var/run/stego/tls.crt"}, object{"name": "STEGO_GRPC_TLS_KEY", "value": "/var/run/stego/tls.key"})
		ports = append(ports, object{"name": "grpc", "containerPort": 9090})
		servicePorts = append(servicePorts, object{"name": "grpc", "port": 9090, "targetPort": "grpc"})
	}
	probe := func(url string, period, threshold int) object {
		return object{"httpGet": object{"path": url, "port": "https", "scheme": "HTTPS"}, "timeoutSeconds": 2, "periodSeconds": period, "failureThreshold": threshold}
	}
	pod, container := workloadPod(ctx, env)
	if application, _ := browserapplication.Resolve(ctx, ctx.ComponentConfig); application != nil {
		addLocalApplication(pod, application)
	}
	container["ports"] = ports
	container["startupProbe"], container["readinessProbe"], container["livenessProbe"] = probe("/livez", 2, 30), probe("/readyz", 3, 2), probe("/livez", 10, 3)
	items := []any{
		object{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metadata(ctx.ServiceName), "automountServiceAccountToken": false},
		object{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": metadata(ctx.ServiceName), "spec": rules},
		object{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": metadata(ctx.ServiceName), "spec": object{"replicas": 1, "revisionHistoryLimit": 2, "progressDeadlineSeconds": 180, "strategy": object{"type": "RollingUpdate", "rollingUpdate": object{"maxUnavailable": 0, "maxSurge": 1}}, "selector": object{"matchLabels": labels}, "template": object{"metadata": object{"labels": labels}, "spec": pod}}},
		object{"apiVersion": "v1", "kind": "Service", "metadata": metadata(ctx.ServiceName), "spec": object{"type": "ClusterIP", "selector": labels, "ports": servicePorts}},
	}
	access, _ := kubernetesAccess(ctx)
	items = append(access, items...)
	manifest, err := json.MarshalIndent(object{"apiVersion": "v1", "kind": "List", "items": items}, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	manifest = bytes.ReplaceAll(manifest, []byte(`"{{.FSGroup}}"`), []byte(`{{.FSGroup}}`))
	command, err := format.Source([]byte(fmt.Sprintf(`package main
import("fmt";"io";"os";deployment %q)
func render(args []string, output io.Writer)error{return deployment.RenderCommand(args,output)}
func main(){if err:=render(os.Args[1:],os.Stdout);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
`, path.Join(ctx.ModuleName, ctx.OutDirName, ctx.OutputNamespace))))
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "render/main.go"), Content: command}, gen.File{Path: path.Join(ctx.OutputNamespace, "render/manifest.json.tmpl"), Content: manifest})
	extra, err := g.workerFiles(ctx)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, extra...)
	if declared, err := g.allocated(ctx); err != nil {
		return nil, nil, err
	} else if declared {
		extension, err := g.Allocation.RenderFiles(ctx)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, extension...)
	}
	rpcFiles, err := g.rpcProcessFiles(ctx)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, rpcFiles...)
	code, err := g.resources(ctx, files)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "resources.go"), Content: code})
	return files, nil, gen.ValidateNamespace(ctx.OutputNamespace, files)
}

// resources renders resources.go, the part of the renderer that varies with the declaration: it embeds the manifest
// templates of the files, which are the service, each declared worker and each declared RPC process, names the
// workers and the RPC processes, and gives them to the renderer of the runtime library's package
// registry/runtime/deploy (ST-SUP-RP24, ST-STD-RUNTIME-R05).
func (g *Generator) resources(ctx gen.Context, files []gen.File) ([]byte, error) {
	data := struct{ Files, Workers, RPCProcesses []string }{}
	for _, file := range files {
		if name, ok := strings.CutPrefix(file.Path, ctx.OutputNamespace+"/"); ok && strings.HasPrefix(name, "render/") && strings.HasSuffix(name, ".json.tmpl") {
			data.Files = append(data.Files, name)
		}
	}
	sort.Strings(data.Files)
	workers, err := g.workers(ctx)
	if err != nil {
		return nil, err
	}
	for _, w := range workers {
		data.Workers = append(data.Workers, w.Name)
	}
	processes, err := g.rpcProcesses(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range processes {
		data.RPCProcesses = append(data.RPCProcesses, p.Name)
	}
	tmpl, err := template.New("resources.go").Parse(renderer)
	if err != nil {
		return nil, err
	}
	var code bytes.Buffer
	if err := tmpl.Execute(&code, data); err != nil {
		return nil, err
	}
	return format.Source(code.Bytes())
}

func workloadPod(ctx gen.Context, env []any) (object, object) {
	pod := object{"serviceAccountName": ctx.ServiceName, "automountServiceAccountToken": false, "terminationGracePeriodSeconds": 60, "securityContext": object{"runAsNonRoot": true, "fsGroup": "{{.FSGroup}}", "seccompProfile": object{"type": "RuntimeDefault"}}, "containers": []any{object{
		"name": "service", "image": "{{.Image}}", "imagePullPolicy": "IfNotPresent", "env": env, "envFrom": []any{object{"secretRef": object{"name": setting(ctx, "env_secret", ctx.ServiceName+"-runtime")}}},
		"securityContext": object{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": object{"drop": []string{"ALL"}}},
		"resources":       object{"requests": object{"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "32Mi"}, "limits": object{"cpu": "1", "memory": "512Mi", "ephemeral-storage": "128Mi"}},
		"volumeMounts":    []any{object{"name": "files", "mountPath": "/var/run/stego", "readOnly": true}, object{"name": "tmp", "mountPath": "/tmp"}},
	}}, "volumes": []any{object{"name": "files", "secret": object{"secretName": setting(ctx, "files_secret", ctx.ServiceName+"-files"), "defaultMode": 288}}, object{"name": "tmp", "emptyDir": object{"sizeLimit": "64Mi"}}}}

	container := pod["containers"].([]any)[0].(object)
	kubernetesIdentity(ctx, pod, container)
	return pod, container
}

// Allocation is what the namespace-allocation component adds to the base for a service that declares it: the
// allocator objects and settings of one worker, the namespace labels of an allocation profile, and the render
// extension. The base carries none of it itself (ST-SUP-RC15-OC38); cmd/stego gives it the extension.
type Allocation interface {
	// Validate checks the allocation of the service whose kubernetes-service context is ctx.
	Validate(ctx gen.Context) error
	// Worker returns the objects that go first in the manifest of the worker, the environment it adds and the
	// annotations of its Deployment. A worker that is not the allocator and needs no endpoints gets none.
	Worker(ctx gen.Context, worker string) (items, env []any, annotations map[string]any, err error)
	// PeerNamespace returns the namespace labels that select the namespaces of an allocation profile.
	PeerNamespace(ctx gen.Context, profile string) (map[string]any, error)
	// RenderFiles returns the files that the allocation adds to the renderer package.
	RenderFiles(ctx gen.Context) ([]gen.File, error)
}

// AllocationComponent is the name of the component whose declaration selects the allocation extension.
const AllocationComponent = "namespace-allocation"

// allocated tells whether the service declares namespace allocation, and refuses it when the base has no extension.
func (g *Generator) allocated(ctx gen.Context) (bool, error) {
	if ctx.PeerNamespaces[AllocationComponent] == "" {
		return false, nil
	}
	if g.Allocation == nil {
		return false, fmt.Errorf("kubernetes-service has no namespace allocation extension")
	}
	return true, nil
}

// Label, LabelValue and the functions below give the namespace-allocation component the checks of the base, so that
// both read a declaration the same way.
var Label, LabelValue, ResourceName = label, labelValue, resourceName

// ConfigList reads a list setting of at most 32 entries.
func ConfigList(ctx gen.Context, key string) ([]any, error) { return configList(ctx, key) }

// ValidLabelKey tells whether key is a valid Kubernetes label key.
func ValidLabelKey(key string) bool { return validLabelKey(key) }

// ReservedKeyPrefix tells whether key is under the STEGO key prefix.
func ReservedKeyPrefix(key string) bool { return reservedKeyPrefix(key) }

// KubernetesAccess returns the RBAC objects of the declared Kubernetes permissions.
func KubernetesAccess(ctx gen.Context) ([]any, error) { return kubernetesAccess(ctx) }

// EndpointDeclarations returns the required and optional external endpoint names.
func EndpointDeclarations(ctx gen.Context) (required, optional []string, err error) {
	return endpointDeclarations(ctx)
}
