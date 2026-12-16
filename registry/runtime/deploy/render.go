package deploy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"
)

// Manifests is the part of the renderer that varies with the declaration: the generated deploy package of a service
// gives it. Files holds render/manifest.json.tmpl and one render/worker-<name>.json.tmpl or render/rpc-<name>.json.tmpl
// for each declared worker and RPC process, and Workers and RPCProcesses name them. Funcs and Complete are the render
// extensions of a component that adds to the deploy package, such as namespace-allocation: its template functions,
// and its completions, each of which reads one generated resource and the checked endpoint bindings and returns the
// binding names it used. A service that declares no such component has none.
type Manifests struct {
	Files                 fs.FS
	Workers, RPCProcesses []string
	Funcs                 template.FuncMap
	Complete              []func(map[string]json.RawMessage, map[string][]netip.AddrPort) ([]string, error)
}

// RenderCommand is the command line of the renderer: it reads the options from args and writes the rendered list.
func RenderCommand(m Manifests, args []string, output io.Writer) error {
	flags := flag.NewFlagSet("render", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	image := flags.String("image", "", "Image with an explicit registry and SHA-256 digest")
	namespace := flags.String("namespace", "", "Existing target namespace")
	worker := flags.String("worker", "", "Declared controller worker")
	rpc := flags.String("rpc-process", "", "Declared RPC process deployment")
	scope := flags.String("scope", "all", "Resource scope: all, cluster, or namespace")
	account := flags.String("existing-service-account", "", "Externally managed account in the target namespace; requires namespace scope and no generated RBAC")
	digest := flags.String("configuration-digest", "", "SHA-256 digest of verified workload configuration")
	group := flags.Uint64("fs-group", 65532, "Group for mounted files")
	var external endpointFlags
	var pullSecrets pullSecretFlags
	flags.Var(&external, "egress", "Declared external endpoint: NAME=IP:PORT; use brackets for IPv6")
	flags.Var(&pullSecrets, "image-pull-secret", "Existing image pull Secret in the target namespace; repeat at most eight times")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("invalid deployment arguments")
	}
	if flags.NArg() != 0 || output == nil || *scope == "" {
		return fmt.Errorf("invalid deployment arguments")
	}
	bindings := make([]EndpointBinding, 0, len(external))
	for _, value := range external {
		name, address, ok := strings.Cut(value, "=")
		endpoint, err := netip.ParseAddrPort(address)
		if !ok || err != nil {
			return fmt.Errorf("invalid external endpoint")
		}
		bindings = append(bindings, EndpointBinding{Name: name, Address: endpoint})
	}
	data, err := Render(m, Options{Image: *image, Namespace: *namespace, FSGroup: *group, Scope: *scope, Worker: *worker, RPCProcess: *rpc, Egress: bindings, ImagePullSecrets: pullSecrets, ExistingServiceAccount: *account, ConfigurationDigest: *digest})
	if err != nil {
		return err
	}
	n, err := output.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// EndpointBinding binds one declared external destination to a literal address.
// Render accepts at most 32 bindings. Addresses cannot be loopback or link-local.
type EndpointBinding struct {
	Name    string
	Address netip.AddrPort
}

// ConfigurationAnnotation holds the digest that triggers configuration rollouts.
// KeyPrefix is the prefix of every label and annotation key that STEGO writes (ST-SUP-RC15-OC46).
const KeyPrefix = "stego.jsell-rh.github.io/"
const ConfigurationAnnotation = KeyPrefix + "config-sha256"

// Options selects one generated workload and its deployment context. FSGroup
// must be explicit and nonzero. An empty Scope selects all generated resources.
type Options struct {
	Image, Namespace          string
	FSGroup                   uint64
	Scope, Worker, RPCProcess string
	Egress                    []EndpointBinding
	OwnerLabels               map[string]string
	// ImagePullSecrets contains at most eight distinct Secret names in Namespace.
	// Credentials stay outside generation inputs and container mounts.
	ImagePullSecrets []string
	// ExistingServiceAccount selects an account managed outside this renderer.
	// It requires namespace scope and a workload with no generated RBAC. The
	// account is omitted from output. The caller must verify its ownership and
	// readiness before workload creation; rendering performs no API request.
	ExistingServiceAccount string
	// ConfigurationDigest is an optional lowercase SHA-256 digest of verified
	// configuration contents. It changes only the Pod template annotation. The
	// caller must verify dependencies before rendering. No Secret is read here.
	// It requires a scope that includes the selected Deployment.
	ConfigurationDigest string
}

// Render returns the complete checked resource list. It has no network or
// process side effects. An invalid option returns no output. Each call owns its
// result and does not change the options or the manifests of m.
func Render(m Manifests, options Options) ([]byte, error) {
	var output bytes.Buffer
	if options.Scope == "" {
		options.Scope = "all"
	}
	if err := renderOptions(m, options, &output); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
func renderOptions(m Manifests, o Options, output io.Writer) error {
	if err := validateOwnerLabels(o.OwnerLabels); err != nil {
		return err
	}
	if len(o.Egress) > 32 {
		return fmt.Errorf("external endpoint limit exceeded")
	}
	external := make(endpointFlags, 0, len(o.Egress))
	for _, binding := range o.Egress {
		if !binding.Address.IsValid() || len(binding.Name) > 63 {
			return fmt.Errorf("invalid external endpoint")
		}
		value := binding.Name + "=" + binding.Address.String()
		if len(value) > 160 {
			return fmt.Errorf("external endpoint limit exceeded")
		}
		external = append(external, value)
	}
	if o.Scope != "all" && o.Scope != "cluster" && o.Scope != "namespace" {
		return fmt.Errorf("invalid deployment scope")
	}
	if o.ConfigurationDigest != "" && o.Scope == "cluster" {
		return fmt.Errorf("configuration digest requires a workload scope")
	}
	if o.ExistingServiceAccount != "" && (o.Scope != "namespace" || !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(o.ExistingServiceAccount)) {
		return fmt.Errorf("an existing ServiceAccount requires a DNS label and namespace scope")
	}
	imagePattern := regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[1-9][0-9]{0,4})?(/[a-z0-9]+([._-][a-z0-9]+)*)+@sha256:[a-f0-9]{64}$`)
	if len(o.Image) > 2048 || !imagePattern.MatchString(o.Image) || !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(o.Namespace) || o.FSGroup == 0 || o.FSGroup > 2147483647 {
		return fmt.Errorf("require an image digest, a DNS label namespace, and a nonzero group in 1..2147483647")
	}
	registry, _, _ := strings.Cut(o.Image, "/")
	host, port, hasPort := strings.Cut(registry, ":")
	if len(host) > 253 || (host != "localhost" && !strings.Contains(host, ".") && !hasPort) {
		return fmt.Errorf("image requires an explicit registry")
	}
	for _, part := range strings.Split(host, ".") {
		if !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(part) {
			return fmt.Errorf("invalid image registry")
		}
	}
	if hasPort {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return fmt.Errorf("invalid registry port")
		}
	}
	if o.Worker != "" && o.RPCProcess != "" {
		return fmt.Errorf("select one workload")
	}
	name := "manifest.json.tmpl"
	if o.Worker != "" {
		if !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(o.Worker) {
			return fmt.Errorf("invalid worker")
		}
		if !slices.Contains(m.Workers, o.Worker) {
			return fmt.Errorf("unknown workload")
		}
		name = "worker-" + o.Worker + ".json.tmpl"
	}
	if o.RPCProcess != "" {
		if !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(o.RPCProcess) {
			return fmt.Errorf("invalid RPC process")
		}
		if !slices.Contains(m.RPCProcesses, o.RPCProcess) {
			return fmt.Errorf("unknown workload")
		}
		name = "rpc-" + o.RPCProcess + ".json.tmpl"
	}
	if m.Files == nil {
		return fmt.Errorf("unknown workload")
	}
	manifest, err := fs.ReadFile(m.Files, "render/"+name)
	if err != nil {
		return fmt.Errorf("unknown workload")
	}
	tmpl, err := template.New("deployment").Funcs(m.Funcs).Option("missingkey=error").Parse(string(manifest))
	if err != nil {
		return fmt.Errorf("invalid generated deployment")
	}
	var result bytes.Buffer
	if err := tmpl.Execute(&result, struct {
		Image, Namespace string
		FSGroup          uint64
	}{o.Image, o.Namespace, o.FSGroup}); err != nil {
		return fmt.Errorf("cannot render deployment")
	}
	completed, err := completeExternalPeers(result.Bytes(), external, m.Complete)
	if err != nil {
		return err
	}
	completed, err = withImagePullSecrets(completed, o.ImagePullSecrets)
	if err != nil {
		return err
	}
	// Check the full list before scope filtering can remove cluster permissions.
	completed, err = withExistingServiceAccount(completed, o.ExistingServiceAccount, o.Namespace)
	if err != nil {
		return err
	}
	completed, err = withConfigurationDigest(completed, o.ConfigurationDigest)
	if err != nil {
		return err
	}
	completed, err = selectDeploymentScope(completed, o.Scope, o.Namespace)
	if err != nil {
		return err
	}
	completed, err = labelResources(completed, o.OwnerLabels)
	if err != nil {
		return err
	}
	_, err = output.Write(append(completed, '\n'))
	return err
}

// Split only known generated resource kinds. A new kind requires an explicit
// scope before this renderer can emit either partial manifest.
func selectDeploymentScope(input []byte, scope, namespace string) ([]byte, error) {
	if scope == "all" {
		return input, nil
	}
	if scope != "cluster" && scope != "namespace" {
		return nil, fmt.Errorf("invalid deployment scope")
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(input, &document) != nil {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	var version, kind string
	if json.Unmarshal(document["apiVersion"], &version) != nil || version != "v1" || json.Unmarshal(document["kind"], &kind) != nil || kind != "List" {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	var items []json.RawMessage
	if json.Unmarshal(document["items"], &items) != nil || items == nil {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	selected := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		var header struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if json.Unmarshal(item, &header) != nil || header.Metadata.Name == "" {
			return nil, fmt.Errorf("invalid generated resource")
		}
		_, namespaced, known := resourceType(header.APIVersion, header.Kind)
		if !known {
			return nil, fmt.Errorf("unknown generated resource scope")
		}
		resourceScope := "cluster"
		if namespaced {
			resourceScope = "namespace"
		}
		if resourceScope == "cluster" && header.Metadata.Namespace != "" || resourceScope == "namespace" && (namespace == "" || header.Metadata.Namespace != namespace) {
			return nil, fmt.Errorf("generated resource namespace differs")
		}
		if resourceScope == scope {
			selected = append(selected, item)
		}
	}
	document["items"], _ = json.Marshal(selected)
	result, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("cannot render deployment scope")
	}
	return result, nil
}

type endpointFlags []string

func (f *endpointFlags) String() string { return "" }
func (f *endpointFlags) Set(value string) error {
	if len(*f) >= 32 || len(value) > 160 {
		return fmt.Errorf("external endpoint limit exceeded")
	}
	*f = append(*f, value)
	return nil
}

type pullSecretFlags []string

func (f *pullSecretFlags) String() string { return "" }
func (f *pullSecretFlags) Set(value string) error {
	if len(*f) >= 8 || len(value) > 253 {
		return fmt.Errorf("image pull Secret limit exceeded")
	}
	*f = append(*f, value)
	return nil
}

func withConfigurationDigest(input []byte, digest string) ([]byte, error) {
	if digest == "" {
		return input, nil
	}
	if len(digest) != 64 {
		return nil, fmt.Errorf("invalid configuration digest")
	}
	decoded, err := hex.DecodeString(digest)
	if err != nil || hex.EncodeToString(decoded) != digest {
		return nil, fmt.Errorf("invalid configuration digest")
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	var document map[string]any
	if decoder.Decode(&document) != nil || document["apiVersion"] != "v1" || document["kind"] != "List" {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	items, ok := document["items"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid generated resource list")
	}
	found := false
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid generated resource")
		}
		if item["kind"] != "Deployment" {
			continue
		}
		if item["apiVersion"] != "apps/v1" || found {
			return nil, fmt.Errorf("configuration digest requires one generated Deployment")
		}
		spec, _ := item["spec"].(map[string]any)
		template, _ := spec["template"].(map[string]any)
		meta, _ := template["metadata"].(map[string]any)
		if meta == nil {
			return nil, fmt.Errorf("invalid generated Pod metadata")
		}
		annotations := map[string]any{}
		if value, present := meta["annotations"]; present {
			var valid bool
			annotations, valid = value.(map[string]any)
			if !valid {
				return nil, fmt.Errorf("invalid generated Pod annotations")
			}
			for _, value := range annotations {
				if _, ok := value.(string); !ok {
					return nil, fmt.Errorf("invalid generated Pod annotation")
				}
			}
		}
		if _, present := annotations[ConfigurationAnnotation]; present {
			return nil, fmt.Errorf("generated Pod already declares a configuration digest")
		}
		annotations[ConfigurationAnnotation] = digest
		meta["annotations"] = annotations
		found = true
	}
	if !found {
		return nil, fmt.Errorf("configuration digest requires one generated Deployment")
	}
	return json.MarshalIndent(document, "", "  ")
}

func withExistingServiceAccount(input []byte, name, namespace string) ([]byte, error) {
	if name == "" {
		return input, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	var document map[string]any
	if decoder.Decode(&document) != nil || document["apiVersion"] != "v1" || document["kind"] != "List" {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	items, ok := document["items"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid generated resource list")
	}
	var account, pod map[string]any
	selected := make([]any, 0, len(items))
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid generated resource")
		}
		meta, _ := item["metadata"].(map[string]any)
		if meta == nil || meta["namespace"] != namespace {
			return nil, fmt.Errorf("external account workload has a different namespace or cluster resources")
		}
		version, _ := item["apiVersion"].(string)
		kind, _ := item["kind"].(string)
		switch version + "/" + kind {
		case "v1/ServiceAccount":
			if account != nil {
				return nil, fmt.Errorf("external account workload has multiple generated accounts")
			}
			account = meta
			continue
		case "apps/v1/Deployment":
			if pod != nil {
				return nil, fmt.Errorf("external account workload has multiple Deployments")
			}
			spec, _ := item["spec"].(map[string]any)
			template, _ := spec["template"].(map[string]any)
			pod, _ = template["spec"].(map[string]any)
			if pod == nil {
				return nil, fmt.Errorf("invalid generated Pod")
			}
		case "v1/Service", "networking.k8s.io/v1/NetworkPolicy":
		default:
			return nil, fmt.Errorf("external account workload cannot contain generated RBAC or other identity resources")
		}
		selected = append(selected, item)
	}
	original, ok := account["name"].(string)
	if !ok || original == "" || pod == nil || pod["serviceAccountName"] != original {
		return nil, fmt.Errorf("generated workload and account identities differ")
	}
	pod["serviceAccountName"] = name
	document["items"] = selected
	return json.MarshalIndent(document, "", "  ")
}

func withImagePullSecrets(input []byte, names []string) ([]byte, error) {
	if len(names) == 0 {
		return input, nil
	}
	if len(names) > 8 {
		return nil, fmt.Errorf("image pull Secret limit exceeded")
	}
	names = append([]string(nil), names...)
	sort.Strings(names)
	label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	references := make([]map[string]string, 0, len(names))
	for i, name := range names {
		if len(name) == 0 || len(name) > 253 || i > 0 && names[i-1] == name {
			return nil, fmt.Errorf("invalid image pull Secret names")
		}
		for _, part := range strings.Split(name, ".") {
			if !label.MatchString(part) {
				return nil, fmt.Errorf("invalid image pull Secret name")
			}
		}
		references = append(references, map[string]string{"name": name})
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	var document map[string]any
	if decoder.Decode(&document) != nil {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	items, ok := document["items"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid generated resource list")
	}
	found := false
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid generated resource")
		}
		if item["kind"] != "Deployment" {
			continue
		}
		spec, _ := item["spec"].(map[string]any)
		template, _ := spec["template"].(map[string]any)
		pod, _ := template["spec"].(map[string]any)
		if pod == nil {
			return nil, fmt.Errorf("invalid generated Pod")
		}
		if _, exists := pod["imagePullSecrets"]; exists {
			return nil, fmt.Errorf("generated Pod already selects image pull Secrets")
		}
		pod["imagePullSecrets"] = references
		found = true
	}
	if !found {
		return nil, fmt.Errorf("generated workload is missing")
	}
	return json.MarshalIndent(document, "", "  ")
}

func completeExternalPeers(input []byte, values endpointFlags, completions []func(map[string]json.RawMessage, map[string][]netip.AddrPort) ([]string, error)) ([]byte, error) {
	bindings := map[string][]netip.AddrPort{}
	seen := map[string]bool{}
	for _, value := range values {
		name, address, ok := strings.Cut(value, "=")
		endpoint, err := netip.ParseAddrPort(address)
		if !ok || !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(name) || err != nil || endpoint.Port() == 0 {
			return nil, fmt.Errorf("invalid external endpoint")
		}
		ip := endpoint.Addr()
		if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Is4In6() || ip.Zone() != "" {
			return nil, fmt.Errorf("external endpoint requires a unicast IP address")
		}
		key := name + "=" + endpoint.String()
		if seen[key] {
			return nil, fmt.Errorf("duplicate external endpoint")
		}
		seen[key] = true
		bindings[name] = append(bindings[name], endpoint)
	}
	for name := range bindings {
		sort.Slice(bindings[name], func(i, j int) bool { return bindings[name][i].String() < bindings[name][j].String() })
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(input, &document) != nil {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(document["items"], &items) != nil {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	used := map[string]bool{}
	for _, item := range items {
		for _, complete := range completions {
			names, err := complete(item, bindings)
			if err != nil {
				return nil, err
			}
			for _, name := range names {
				used[name] = true
			}
		}
		var kind string
		if json.Unmarshal(item["kind"], &kind) != nil {
			return nil, fmt.Errorf("invalid generated deployment")
		}
		if kind != "NetworkPolicy" {
			continue
		}
		var spec map[string]json.RawMessage
		if json.Unmarshal(item["spec"], &spec) != nil {
			return nil, fmt.Errorf("invalid generated network policy")
		}
		var rules []map[string]json.RawMessage
		if json.Unmarshal(spec["egress"], &rules) != nil {
			return nil, fmt.Errorf("invalid generated network policy")
		}
		expanded := make([]map[string]json.RawMessage, 0, len(rules))
		for _, rule := range rules {
			var peers []struct {
				IPBlock struct {
					CIDR string `json:"cidr"`
				} `json:"ipBlock"`
			}
			if json.Unmarshal(rule["to"], &peers) != nil {
				return nil, fmt.Errorf("invalid generated network peer")
			}
			if len(peers) != 1 {
				expanded = append(expanded, rule)
				continue
			}
			cidr := peers[0].IPBlock.CIDR
			name, required := strings.CutPrefix(cidr, "stego-external:")
			if !required {
				var optional bool
				name, optional = strings.CutPrefix(cidr, "stego-external-optional:")
				if !optional {
					expanded = append(expanded, rule)
					continue
				}
			}
			used[name] = true
			if len(bindings[name]) == 0 && required {
				return nil, fmt.Errorf("missing declared external endpoint")
			}
			for _, endpoint := range bindings[name] {
				cidr := netip.PrefixFrom(endpoint.Addr(), endpoint.Addr().BitLen()).String()
				target, _ := json.Marshal([]any{map[string]any{"ipBlock": map[string]any{"cidr": cidr}}})
				ports, _ := json.Marshal([]any{map[string]any{"protocol": "TCP", "port": endpoint.Port()}})
				expanded = append(expanded, map[string]json.RawMessage{"to": target, "ports": ports})
			}
		}
		spec["egress"], _ = json.Marshal(expanded)
		item["spec"], _ = json.Marshal(spec)
	}
	for name := range bindings {
		if !used[name] {
			return nil, fmt.Errorf("external endpoint was not declared for this workload")
		}
	}
	if len(used) == 0 {
		return input, nil
	}
	document["items"], _ = json.Marshal(items)
	result, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("cannot render network policy")
	}
	return result, nil
}

// Resource is one generated object and its checked API collection path. Object
// numbers use json.Number. Callers own each object and can pass it to Ensure.
type Resource struct {
	APIVersion, Kind, Name, Namespace, Collection string
	Object                                        map[string]any
}

// Resources prepares owned objects for a controller. It requires explicit
// owner labels. It does not discover, adopt, apply, or delete cluster objects.
func Resources(m Manifests, options Options) ([]Resource, error) {
	if len(options.OwnerLabels) == 0 {
		return nil, fmt.Errorf("controller resources require owner labels")
	}
	data, err := Render(m, options)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document struct {
		Items []map[string]any `json:"items"`
	}
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("invalid rendered resource list")
	}
	result := make([]Resource, 0, len(document.Items))
	for _, object := range document.Items {
		version, _ := object["apiVersion"].(string)
		kind, _ := object["kind"].(string)
		meta, _ := object["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		namespace, _ := meta["namespace"].(string)
		plural, namespaced, known := resourceType(version, kind)
		if !known || !regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`).MatchString(name) {
			return nil, fmt.Errorf("invalid generated resource identity")
		}
		if namespaced && namespace != options.Namespace || !namespaced && namespace != "" {
			return nil, fmt.Errorf("generated resource namespace differs")
		}
		collection := "/apis/" + version
		if version == "v1" {
			collection = "/api/v1"
		}
		if namespaced {
			collection += "/namespaces/" + namespace
		}
		collection += "/" + plural
		result = append(result, Resource{APIVersion: version, Kind: kind, Name: name, Namespace: namespace, Collection: collection, Object: object})
	}
	return result, nil
}
func resourceType(version, kind string) (string, bool, bool) {
	switch version + "/" + kind {
	case "v1/ServiceAccount":
		return "serviceaccounts", true, true
	case "v1/Service":
		return "services", true, true
	case "apps/v1/Deployment":
		return "deployments", true, true
	case "networking.k8s.io/v1/NetworkPolicy":
		return "networkpolicies", true, true
	case "rbac.authorization.k8s.io/v1/Role":
		return "roles", true, true
	case "rbac.authorization.k8s.io/v1/RoleBinding":
		return "rolebindings", true, true
	case "rbac.authorization.k8s.io/v1/ClusterRole":
		return "clusterroles", false, true
	case "rbac.authorization.k8s.io/v1/ClusterRoleBinding":
		return "clusterrolebindings", false, true
	case "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy":
		return "validatingadmissionpolicies", false, true
	case "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicyBinding":
		return "validatingadmissionpolicybindings", false, true
	}
	return "", false, false
}
func validateOwnerLabels(labels map[string]string) error {
	if len(labels) > 8 {
		return fmt.Errorf("owner label limit exceeded")
	}
	name := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)
	part := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	for key, value := range labels {
		prefix, suffix, qualified := strings.Cut(key, "/")
		if len(key) > 253 || !qualified || !name.MatchString(suffix) || !name.MatchString(value) {
			return fmt.Errorf("owner labels require qualified keys and bounded values")
		}
		for _, reserved := range []string{"kubernetes.io", "k8s.io", strings.TrimSuffix(KeyPrefix, "/")} {
			if prefix == reserved || strings.HasSuffix(prefix, "."+reserved) {
				return fmt.Errorf("owner label prefix is reserved")
			}
		}
		for _, segment := range strings.Split(prefix, ".") {
			if !part.MatchString(segment) {
				return fmt.Errorf("invalid owner label prefix")
			}
		}
	}
	return nil
}
func labelResources(input []byte, labels map[string]string) ([]byte, error) {
	if len(labels) == 0 {
		return input, nil
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(input, &document) != nil {
		return nil, fmt.Errorf("invalid generated deployment")
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(document["items"], &items) != nil || items == nil {
		return nil, fmt.Errorf("invalid generated resources")
	}
	for _, item := range items {
		var meta map[string]json.RawMessage
		if json.Unmarshal(item["metadata"], &meta) != nil || meta == nil {
			return nil, fmt.Errorf("invalid generated metadata")
		}
		existing := map[string]string{}
		if raw, ok := meta["labels"]; ok {
			if json.Unmarshal(raw, &existing) != nil || existing == nil {
				return nil, fmt.Errorf("invalid generated labels")
			}
		}
		for key, value := range labels {
			if old, ok := existing[key]; ok && old != value {
				return nil, fmt.Errorf("owner label conflicts with generated metadata")
			}
			existing[key] = value
		}
		meta["labels"], _ = json.Marshal(existing)
		item["metadata"], _ = json.Marshal(meta)
	}
	document["items"], _ = json.Marshal(items)
	result, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("cannot encode owned resources")
	}
	return result, nil
}
