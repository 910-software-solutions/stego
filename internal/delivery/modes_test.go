package delivery

import (
	"path"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// The mode contracts of kubernetes-service (ST-SUP-RC15-OC40 to OC42), restated on ST-SUP-Q249 onto the Kubernetes
// base that WriteBase writes under ST-DLV-UC07-R07: one Deployment for the api mode and one for the worker and
// controller modes, each with its probes, and a Service for the api mode only.

// modeResources writes the base of the service orders of ST-DLV-TD02, which states the ingress http, with the modes,
// reads it back with LoadBase, and gives its Deployments by name and its Services.
func modeResources(t *testing.T, modes ...string) (map[string]map[string]any, []map[string]any) {
	t.Helper()
	base, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, modes)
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
