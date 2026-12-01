package delivery

import (
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The mode contracts of kubernetes-service (ST-SUP-RC15-OC40 to OC42), restated on ST-SUP-Q249 onto the Kubernetes
// base that WriteBase writes under ST-DLV-UC07-R07: one Deployment for the api mode and one for the worker and
// controller modes, each with its probes, and a Service for the api mode only.

// modeResources writes the base of the service orders of ST-DLV-TD02, which states the ingress http, with the modes,
// reads it back with LoadBase, and gives its Deployments by name and its Services.
func modeResources(t *testing.T, modes ...string) (map[string]map[string]any, []map[string]any) {
	t.Helper()
	return modeResourcesWith(t, testShutdown, modes...)
}

// modeResourcesWith is modeResources with the bounds of the shutdown of the worker and controller modes.
func modeResourcesWith(t *testing.T, shutdown WorkerShutdown, modes ...string) (map[string]map[string]any, []map[string]any) {
	t.Helper()
	base, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, modes, shutdown)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBase(base.Files); err != nil {
		t.Fatalf("LoadBase refuses the base of the modes %v: %v", modes, err)
	}
	deployments := map[string]map[string]any{}
	var services []map[string]any
	for file, data := range base.Files {
		// The patches of the Components name the Deployments too; only the resources of the base folder count.
		if path.Dir(file) != BaseFolder {
			continue
		}
		var resource map[string]any
		if err := yaml.Unmarshal(data, &resource); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		metadata, _ := resource["metadata"].(map[string]any)
		name, _ := metadata["name"].(string)
		switch resource["kind"] {
		case "Deployment":
			if deployments[name] != nil {
				t.Fatalf("the base holds two Deployments %s", name)
			}
			deployments[name] = resource
		case "Service":
			services = append(services, resource)
		}
	}
	return deployments, services
}

// testShutdown are the bounds of the shutdown of the worker and controller modes that the start configuration of the
// emitted runtime gives today (compiler.WorkerShutdownBounds): the drain bound 20 s and the lease release 10 s.
var testShutdown = WorkerShutdown{DrainBound: 20 * time.Second, LeaseRelease: 10 * time.Second}

// graceOf gives the terminationGracePeriodSeconds of the pod of a Deployment, and whether it is set.
func graceOf(t *testing.T, deployment map[string]any) (int, bool) {
	t.Helper()
	value, set := podOf(t, deployment)["terminationGracePeriodSeconds"]
	if !set {
		return 0, false
	}
	seconds, ok := value.(int)
	if !ok {
		t.Fatalf("terminationGracePeriodSeconds is %v (%T), not a whole number of seconds", value, value)
	}
	return seconds, true
}

// networkPolicies writes the base of the service orders with the modes and gives its NetworkPolicies and the pod labels
// of its Deployments by name.
func networkPolicies(t *testing.T, modes ...string) ([]map[string]any, map[string]map[string]any) {
	t.Helper()
	return servicePolicies(t, "orders", modes...)
}

// servicePolicies is networkPolicies for the service of the name, whose platform requirements are those of orders
// renamed.
func servicePolicies(t *testing.T, service string, modes ...string) ([]map[string]any, map[string]map[string]any) {
	t.Helper()
	requirements := []byte(strings.Replace(string(workerRequirements(t)), "service: orders\n", "service: "+service+"\n", 1))
	base, _, err := WriteBase(service, testRelease, requirements, healthCheckProbes, modes, testShutdown)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBase(base.Files); err != nil {
		t.Fatalf("LoadBase refuses the base of the modes %v: %v", modes, err)
	}
	var policies []map[string]any
	pods := map[string]map[string]any{}
	for file, data := range base.Files {
		if path.Dir(file) != BaseFolder {
			continue
		}
		var resource map[string]any
		if err := yaml.Unmarshal(data, &resource); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		switch resource["kind"] {
		case "NetworkPolicy":
			policies = append(policies, resource)
		case "Deployment":
			_, labels := container(t, resource)
			pods[resource["metadata"].(map[string]any)["name"].(string)] = labels
		}
	}
	return policies, pods
}

// podSelects tells whether the podSelector of a NetworkPolicy takes a pod of the labels: every pair of matchLabels is a
// label of the pod and every requirement of matchExpressions holds. An empty selector takes every pod.
func podSelects(t *testing.T, selector map[string]any, labels map[string]any) bool {
	t.Helper()
	matchLabels, _ := selector["matchLabels"].(map[string]any)
	for key, value := range matchLabels {
		if labels[key] != value {
			return false
		}
	}
	expressions, _ := selector["matchExpressions"].([]any)
	for _, e := range expressions {
		expression := e.(map[string]any)
		key, _ := expression["key"].(string)
		value, held := labels[key]
		values, _ := expression["values"].([]any)
		switch expression["operator"] {
		case "Exists":
			if !held {
				return false
			}
		case "DoesNotExist":
			if held {
				return false
			}
		case "In":
			if !held || !slices.Contains(values, value) {
				return false
			}
		case "NotIn":
			if held && slices.Contains(values, value) {
				return false
			}
		default:
			t.Fatalf("the selector has the operator %v", expression["operator"])
		}
	}
	return true
}

// backgroundOnlyModes are the declared modes of a base with no api mode.
var backgroundOnlyModes = [][]string{{"worker"}, {"controller"}, {"worker", "controller"}}

// deploymentNames gives the sorted names of the Deployments.
func deploymentNames(deployments map[string]map[string]any) []string {
	var names []string
	for name := range deployments {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// argsOf gives the args of a container as strings.
func argsOf(c map[string]any) []string {
	var args []string
	list, _ := c["args"].([]any)
	for _, arg := range list {
		args = append(args, arg.(string))
	}
	return args
}

// probeOf gives the path and the port of an httpGet probe of a container.
func probeOf(t *testing.T, c map[string]any, probe string) (string, any) {
	t.Helper()
	held, ok := c[probe].(map[string]any)
	if !ok {
		t.Fatalf("the container has no %s", probe)
	}
	get, ok := held["httpGet"].(map[string]any)
	if !ok {
		t.Fatalf("the %s of the container is not an httpGet probe: %v", probe, held)
	}
	return get["path"].(string), get["port"]
}

// selects tells whether a selector, a map of labels, takes a pod of the labels: every pair of the selector is a label
// of the pod, and the selector is not empty.
func selects(selector, labels map[string]any) bool {
	if len(selector) == 0 {
		return false
	}
	for key, value := range selector {
		if labels[key] != value {
			return false
		}
	}
	return true
}

func TestKubernetesServiceModes(t *testing.T) {
	t.Run("ST-SUP-RC15-OC40-T01 The base holds one Deployment for the api mode and one for the background modes", func(t *testing.T) {
		deployments, _ := modeResources(t, "api", "worker", "controller")
		if names := deploymentNames(deployments); !slices.Equal(names, []string{"orders", "orders-worker"}) {
			t.Fatalf("the base of the modes api, worker and controller holds the Deployments %v, want orders and orders-worker", names)
		}
		for name, deployment := range deployments {
			c, _ := container(t, deployment)
			if args := argsOf(c); len(args) == 1 && args[0] == "--mode=controller" {
				t.Errorf("the Deployment %s runs the controller mode alone", name)
			}
		}
		// A service whose modes hold one side only gets one Deployment.
		for _, modes := range [][]string{{"api"}, {"worker", "controller"}, {"controller"}} {
			if names := deploymentNames(func() map[string]map[string]any { d, _ := modeResources(t, modes...); return d }()); !slices.Equal(names, []string{"orders"}) {
				t.Errorf("the base of the modes %v holds the Deployments %v, want orders alone", modes, names)
			}
		}
	})

	t.Run("ST-SUP-RC15-OC40-T02 Each Deployment runs the one service image with the arguments of its modes", func(t *testing.T) {
		for _, tc := range []struct {
			modes      []string
			api, other []string
		}{
			{[]string{"api", "worker", "controller"}, []string{"--mode=api"}, []string{"--mode=worker", "--mode=controller"}},
			{[]string{"api", "worker"}, []string{"--mode=api"}, []string{"--mode=worker"}},
			{[]string{"controller", "api"}, []string{"--mode=api"}, []string{"--mode=controller"}},
		} {
			deployments, _ := modeResources(t, tc.modes...)
			if deployments["orders"] == nil || deployments["orders-worker"] == nil {
				t.Fatalf("the base of the modes %v holds the Deployments %v", tc.modes, deploymentNames(deployments))
			}
			api, _ := container(t, deployments["orders"])
			worker, _ := container(t, deployments["orders-worker"])
			if api["image"] != worker["image"] || api["image"] != ImagePlaceholder("orders") {
				t.Errorf("the modes %v: the images are %v and %v, want %s in both", tc.modes, api["image"], worker["image"], ImagePlaceholder("orders"))
			}
			if args := argsOf(api); !slices.Equal(args, tc.api) {
				t.Errorf("the modes %v: the api Deployment runs %v, want %v", tc.modes, args, tc.api)
			}
			if args := argsOf(worker); !slices.Equal(args, tc.other) {
				t.Errorf("the modes %v: the worker Deployment runs %v, want %v", tc.modes, args, tc.other)
			}
		}
	})

	t.Run("ST-SUP-RC15-OC41-T01 The api Deployment carries the readiness of the modes and the liveness on the probe port", func(t *testing.T) {
		deployments, _ := modeResources(t, "api", "worker", "controller")
		api, _ := container(t, deployments["orders"])
		if path, port := probeOf(t, api, "readinessProbe"); path != WorkerReadiness || port != 8080 {
			t.Errorf("the api readiness probe is %s on %v, want %s on 8080", path, port, WorkerReadiness)
		}
		if path, port := probeOf(t, api, "livenessProbe"); path != "/livez" || port != 8080 {
			t.Errorf("the api liveness probe is %s on %v, want /livez on 8080", path, port)
		}
		ports, _ := api["ports"].([]any)
		if len(ports) != 1 || ports[0].(map[string]any)["containerPort"] != 8080 {
			t.Errorf("the api container ports are %v, want the port 8080 of the ingress http", api["ports"])
		}
		// Decision on review item R1 of the Supplying contract plan: no grace period is set for the api mode.
		if _, set := podOf(t, deployments["orders"])["terminationGracePeriodSeconds"]; set {
			t.Error("the api Deployment sets a terminationGracePeriodSeconds")
		}
	})

	t.Run("ST-SUP-RC15-OC41-T02 The worker Deployment carries the readiness of the modes and the liveness, with no port", func(t *testing.T) {
		deployments, _ := modeResources(t, "api", "worker", "controller")
		worker, _ := container(t, deployments["orders-worker"])
		if path, port := probeOf(t, worker, "readinessProbe"); path != WorkerReadiness || port != 8080 {
			t.Errorf("the worker readiness probe is %s on %v, want %s on 8080", path, port, WorkerReadiness)
		}
		if path, port := probeOf(t, worker, "livenessProbe"); path != "/livez" || port != 8080 {
			t.Errorf("the worker liveness probe is %s on %v, want /livez on 8080", path, port)
		}
		if _, held := worker["ports"]; held {
			t.Errorf("the worker Deployment has the container ports %v", worker["ports"])
		}
		// The one Deployment of a base of the background modes alone has the same probes and no port either.
		for _, modes := range backgroundOnlyModes {
			deployments, _ := modeResources(t, modes...)
			c, _ := container(t, deployments["orders"])
			if path, port := probeOf(t, c, "readinessProbe"); path != WorkerReadiness || port != 8080 {
				t.Errorf("the modes %v: the readiness probe is %s on %v, want %s on 8080", modes, path, port, WorkerReadiness)
			}
			if path, port := probeOf(t, c, "livenessProbe"); path != "/livez" || port != 8080 {
				t.Errorf("the modes %v: the liveness probe is %s on %v, want /livez on 8080", modes, path, port)
			}
			if _, held := c["ports"]; held {
				t.Errorf("the modes %v: the Deployment has the container ports %v", modes, c["ports"])
			}
		}
	})

	t.Run("ST-SUP-RC15-OC41-T03 The worker Deployment carries a grace period longer than the drain bound and the lease release", func(t *testing.T) {
		// The bounds of the start configuration, then other bounds, one of them not whole seconds: the grace period
		// follows them, longer than their sum, and is no constant of the base.
		for _, tc := range []struct {
			shutdown WorkerShutdown
			want     int
		}{
			{testShutdown, 35},
			{WorkerShutdown{DrainBound: 45 * time.Second, LeaseRelease: 15 * time.Second}, 65},
			{WorkerShutdown{DrainBound: 1500 * time.Millisecond, LeaseRelease: 200 * time.Millisecond}, 7},
		} {
			least := tc.shutdown.DrainBound + tc.shutdown.LeaseRelease
			deployments, _ := modeResourcesWith(t, tc.shutdown, "api", "worker", "controller")
			grace, set := graceOf(t, deployments["orders-worker"])
			if !set {
				t.Fatalf("the bounds %+v: the worker Deployment sets no terminationGracePeriodSeconds", tc.shutdown)
			}
			if time.Duration(grace)*time.Second <= least || grace != tc.want {
				t.Errorf("the bounds %+v: the worker Deployment has the grace period %d s, want %d s, longer than the drain bound and the lease release (%s)", tc.shutdown, grace, tc.want, least)
			}
			if _, set := graceOf(t, deployments["orders"]); set {
				t.Errorf("the bounds %+v: the api Deployment sets a grace period of its own", tc.shutdown)
			}
			// The one Deployment of a base of the background modes alone runs the same shutdown.
			for _, modes := range backgroundOnlyModes {
				deployments, _ := modeResourcesWith(t, tc.shutdown, modes...)
				if grace, set := graceOf(t, deployments["orders"]); !set || grace != tc.want {
					t.Errorf("the bounds %+v, the modes %v: the Deployment has the grace period %d s (set %v), want %d s", tc.shutdown, modes, grace, set, tc.want)
				}
			}
		}
		// The api mode alone, and a binary with no modes, keep the default of Kubernetes, with no bounds needed.
		for _, modes := range [][]string{{"api"}, nil} {
			deployments, _ := modeResourcesWith(t, WorkerShutdown{}, modes...)
			if _, set := graceOf(t, deployments["orders"]); set {
				t.Errorf("the modes %v: the Deployment sets a grace period", modes)
			}
		}
		// The grace period is at most MaxGracePeriod: 3590 s + 5 s + the margin is one hour and taken; one second more,
		// a day, or bounds whose sum overflows are refused (sec-90 V2).
		longest, _ := modeResourcesWith(t, WorkerShutdown{DrainBound: 3590 * time.Second, LeaseRelease: 5 * time.Second}, "api", "worker")
		if grace, set := graceOf(t, longest["orders-worker"]); !set || grace != 3600 {
			t.Errorf("the bounds 3590 s and 5 s give the grace period %d s (set %v), want 3600 s", grace, set)
		}
		for _, shutdown := range []WorkerShutdown{{DrainBound: 3591 * time.Second, LeaseRelease: 5 * time.Second},
			{DrainBound: 24 * time.Hour, LeaseRelease: 10 * time.Second}, {DrainBound: 1 << 62, LeaseRelease: 1 << 62},
			{DrainBound: 20 * time.Second, LeaseRelease: 1<<63 - 1}} {
			_, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, []string{"api", "worker"}, shutdown)
			if err == nil || !strings.Contains(err.Error(), "grace period above 1h0m0s") {
				t.Errorf("the bounds %+v: WriteBase gives %v, want the refusal of a grace period above one hour", shutdown, err)
			}
		}
		// A base with a Deployment of the background modes refuses a shutdown with no drain bound or no lease release.
		for _, shutdown := range []WorkerShutdown{{}, {DrainBound: 20 * time.Second}, {LeaseRelease: 10 * time.Second}} {
			for _, modes := range [][]string{{"api", "worker"}, {"controller"}} {
				_, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, modes, shutdown)
				if err == nil || !strings.Contains(err.Error(), "drain bound") || !strings.Contains(err.Error(), "ST-SUP-RC15-OC41") {
					t.Errorf("the modes %v with the bounds %+v: WriteBase gives %v, want the refusal that names the drain bound", modes, shutdown, err)
				}
			}
		}
	})

	t.Run("ST-SUP-RC15-OC43-T01 The base holds no PodDisruptionBudget and lets an overlay budget select each Deployment alone", func(t *testing.T) {
		// The base sets no replicas, so the budgets are the overlay's (ST-DLV-INV08, decision 2026-12-01 16:0x).
		for _, modes := range [][]string{{"api", "worker", "controller"}, {"api", "controller"}, {"api"}, {"worker", "controller"}, nil} {
			base, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, modes, testShutdown)
			if err != nil {
				t.Fatal(err)
			}
			for file, data := range base.Files {
				if strings.Contains(string(data), "PodDisruptionBudget") || strings.Contains(string(data), "policy/v1") {
					t.Errorf("the modes %v: the base file %s holds a PodDisruptionBudget:\n%s", modes, file, data)
				}
			}
		}
		// Each Deployment of a split base selects only its own pods, so a budget of the overlay with the selector of
		// one Deployment counts the pods of that Deployment alone.
		deployments, _ := modeResources(t, "api", "worker", "controller")
		_, apiLabels := container(t, deployments["orders"])
		_, workerLabels := container(t, deployments["orders-worker"])
		apiSelector, _ := deployments["orders"]["spec"].(map[string]any)["selector"].(map[string]any)["matchLabels"].(map[string]any)
		workerSelector, _ := deployments["orders-worker"]["spec"].(map[string]any)["selector"].(map[string]any)["matchLabels"].(map[string]any)
		if !selects(apiSelector, apiLabels) || selects(apiSelector, workerLabels) {
			t.Errorf("the selector %v of orders does not take its own pods alone", apiSelector)
		}
		if !selects(workerSelector, workerLabels) || selects(workerSelector, apiLabels) {
			t.Errorf("the selector %v of orders-worker does not take its own pods alone", workerSelector)
		}
	})

	t.Run("ST-SUP-RC15-OC45-T01 Ingress reaches only the api Pods", func(t *testing.T) {
		// ingressOf gives, for the pods of the labels, whether a policy of the type Ingress selects them and the ports of
		// every ingress rule that selects them.
		ingressOf := func(policies []map[string]any, labels map[string]any) (bool, []any) {
			restricted := false
			var ports []any
			for _, policy := range policies {
				spec := policy["spec"].(map[string]any)
				selector, _ := spec["podSelector"].(map[string]any)
				if !podSelects(t, selector, labels) {
					continue
				}
				types, _ := spec["policyTypes"].([]any)
				restricted = restricted || slices.Contains(types, any("Ingress"))
				rules, _ := spec["ingress"].([]any)
				for _, rule := range rules {
					// Each rule admits TCP on one listed port from anywhere, and nothing else: no from clause, no
					// other protocol, no range (sec-90 N2).
					rulePorts, _ := rule.(map[string]any)["ports"].([]any)
					if len(rulePorts) == 0 {
						ports = append(ports, "every port")
					}
					for _, port := range rulePorts {
						p := port.(map[string]any)
						if len(rule.(map[string]any)) != 1 || len(p) != 2 || p["protocol"] != "TCP" {
							t.Errorf("the policy %v has the rule %v, want exactly ports [{port, protocol: TCP}]", policy["metadata"], rule)
						}
						ports = append(ports, p["port"])
					}
				}
			}
			return restricted, ports
		}
		policies, pods := networkPolicies(t, "api", "worker", "controller")
		if restricted, ports := ingressOf(policies, pods["orders"]); !restricted || !slices.Equal(ports, []any{8080}) {
			t.Errorf("the api pods: restricted %v, ingress on %v, want restricted with ingress on 8080 alone", restricted, ports)
		}
		if restricted, ports := ingressOf(policies, pods["orders-worker"]); !restricted || len(ports) != 0 {
			t.Errorf("the worker pods: restricted %v, ingress on %v, want restricted with no ingress", restricted, ports)
		}
		for _, modes := range backgroundOnlyModes {
			policies, pods := networkPolicies(t, modes...)
			if restricted, ports := ingressOf(policies, pods["orders"]); !restricted || len(ports) != 0 {
				t.Errorf("the modes %v: restricted %v, ingress on %v, want restricted with no ingress", modes, restricted, ports)
			}
			for _, policy := range policies {
				if rules, held := policy["spec"].(map[string]any)["ingress"]; held {
					t.Errorf("the modes %v: the policy %v has the ingress rules %v", modes, policy["metadata"], rules)
				}
			}
		}
		// A binary with no modes keeps no policy.
		if policies, _ := networkPolicies(t); len(policies) != 0 {
			t.Errorf("the base with no modes holds %d NetworkPolicies", len(policies))
		}
		// A service orders-worker beside a split service orders in one namespace: each policy selects the pods of its
		// own base alone, though the worker pods of orders carry the name orders-worker (sec-90 V1).
		type pod struct{ base, name string }
		all := map[pod]map[string]any{}
		var shared []map[string]any
		for _, b := range []struct {
			service string
			modes   []string
		}{{"orders", []string{"api", "worker", "controller"}}, {"orders-worker", []string{"api"}}} {
			policies, pods := servicePolicies(t, b.service, b.modes...)
			for name, labels := range pods {
				all[pod{b.service, name}] = labels
			}
			for _, policy := range policies {
				policy["base"] = b.service
				shared = append(shared, policy)
			}
		}
		for p, labels := range all {
			for _, policy := range shared {
				if podSelects(t, policy["spec"].(map[string]any)["podSelector"].(map[string]any), labels) && policy["base"] != p.base {
					t.Errorf("the policy %v of the base %v selects the pod of %s of the base %s", policy["metadata"], policy["base"], p.name, p.base)
				}
			}
		}
		if restricted, ports := ingressOf(shared, all[pod{"orders", "orders-worker"}]); !restricted || len(ports) != 0 {
			t.Errorf("beside orders-worker, the worker pods of orders: restricted %v, ingress on %v, want restricted with no ingress", restricted, ports)
		}

		// LoadBase takes a NetworkPolicy only in the two policy files of the base.
		base, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, []string{"api", "worker"}, testShutdown)
		if err != nil {
			t.Fatal(err)
		}
		moved := maps.Clone(base.Files)
		moved[ServiceFile] = moved[WorkerNetworkPolicyFile]
		if _, err := LoadBase(moved); err == nil || !strings.Contains(err.Error(), "NetworkPolicy out of") {
			t.Errorf("LoadBase of a base whose Service file holds a NetworkPolicy gives %v, want the refusal", err)
		}
	})

	t.Run("ST-SUP-RC15-OC42-T01 The base holds a Service that selects the api Pods", func(t *testing.T) {
		deployments, services := modeResources(t, "api", "worker", "controller")
		if len(services) != 1 {
			t.Fatalf("the base holds %d Services, want one", len(services))
		}
		_, apiLabels := container(t, deployments["orders"])
		selector, _ := services[0]["spec"].(map[string]any)["selector"].(map[string]any)
		if !selects(selector, apiLabels) {
			t.Errorf("the selector %v of the Service does not take the api Pods of the labels %v", selector, apiLabels)
		}
	})

	t.Run("ST-SUP-RC15-OC42-T02 No Service and no api selector takes the Pods of the worker and controller modes", func(t *testing.T) {
		deployments, services := modeResources(t, "api", "worker", "controller")
		_, workerLabels := container(t, deployments["orders-worker"])
		for _, service := range services {
			if selector, _ := service["spec"].(map[string]any)["selector"].(map[string]any); selects(selector, workerLabels) {
				t.Errorf("the Service %v selects the worker Pods of the labels %v", service["metadata"], workerLabels)
			}
		}
		apiSelector, _ := deployments["orders"]["spec"].(map[string]any)["selector"].(map[string]any)["matchLabels"].(map[string]any)
		if selects(apiSelector, workerLabels) {
			t.Errorf("the selector %v of the api Deployment takes the worker Pods", apiSelector)
		}
		// A service with the background modes alone gets no Service at all, whatever ingress it states.
		for _, modes := range backgroundOnlyModes {
			if _, services := modeResources(t, modes...); len(services) != 0 {
				t.Errorf("the base of the modes %v holds %d Services", modes, len(services))
			}
		}
	})
}
