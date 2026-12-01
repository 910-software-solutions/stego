package delivery

import (
	"bytes"
	"io"
	"maps"
	"path"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// The scaling contract of kubernetes-service (ST-SUP-RC15-OC44), restated on ST-SUP-Q251 (a): the base sets no
// replicas (ST-DLV-INV08), so a HorizontalPodAutoscaler or a KEDA ScaledObject, which state the replica bounds of an
// environment, are the environment overlay's. The base side: it holds no scaling object, and each Deployment is one
// apps/v1 Deployment of its own name, which the scaleTargetRef of an overlay's object names alone.

// scalingKinds are the kinds of the objects that scale a Deployment: autoscaling/v1 and v2, and KEDA's.
var scalingKinds = []string{"HorizontalPodAutoscaler", "ScaledObject", "ScaledJob", "TriggerAuthentication", "ClusterTriggerAuthentication"}

// scalingGroups are the API groups of those objects.
var scalingGroups = []string{"autoscaling/", "keda.sh/"}

// writeScalingBase writes the base of the service orders of ST-DLV-TD02 with the modes and the bounds of the shutdown
// that the start configuration gives (testShutdown), and reads it back with LoadBase.
func writeScalingBase(t *testing.T, modes []string) Base {
	t.Helper()
	base, _, err := WriteBase("orders", testRelease, workerRequirements(t), healthCheckProbes, modes, testShutdown)
	if err != nil {
		t.Fatalf("the modes %v: %v", modes, err)
	}
	if _, err := LoadBase(base.Files); err != nil {
		t.Fatalf("LoadBase refuses the base of the modes %v: %v", modes, err)
	}
	return base
}

func TestKubernetesBaseScaling(t *testing.T) {
	t.Run("ST-SUP-RC15-OC44-T01 The base holds no scaling object and lets an overlay target each Deployment alone", func(t *testing.T) {
		for _, modes := range [][]string{{"api", "worker", "controller"}, {"api", "worker"}, {"api", "controller"}, {"api"},
			{"worker", "controller"}, {"worker"}, {"controller"}, nil} {
			base := writeScalingBase(t, modes)
			targets := map[string]bool{}
			for file, data := range base.Files {
				// Every file, the patches of the Components included, holds no scaling object and names no API group
				// of one; a multi-document file is read document by document.
				for _, group := range scalingGroups {
					if bytes.Contains(data, []byte(group)) {
						t.Errorf("the modes %v: %s names the API group %s of a scaling object", modes, file, group)
					}
				}
				decoder := yaml.NewDecoder(bytes.NewReader(data))
				for {
					var resource map[string]any
					if err := decoder.Decode(&resource); err == io.EOF {
						break
					} else if err != nil {
						// A document that is not a mapping would end the scan and hide the documents after it.
						t.Fatalf("the modes %v: %s: %v", modes, file, err)
					}
					kind, _ := resource["kind"].(string)
					if slices.Contains(scalingKinds, kind) {
						t.Errorf("the modes %v: %s holds a %s; scaling is the environment overlay's (ST-SUP-Q251 (a))", modes, file, kind)
					}
					if kind != "Deployment" || path.Dir(file) != BaseFolder {
						continue
					}
					// An overlay's scaleTargetRef names apiVersion apps/v1, kind Deployment and a name; the base sets
					// no replicas for it to fight with (ST-DLV-INV08).
					metadata, _ := resource["metadata"].(map[string]any)
					name, _ := metadata["name"].(string)
					if resource["apiVersion"] != "apps/v1" || name == "" {
						t.Errorf("the modes %v: %s is not an apps/v1 Deployment with a name: %v %q", modes, file, resource["apiVersion"], name)
					}
					if targets[name] {
						t.Errorf("the modes %v: two Deployments are named %s, so a scaleTargetRef cannot name one alone", modes, name)
					}
					targets[name] = true
					spec, _ := resource["spec"].(map[string]any)
					if _, set := spec["replicas"]; set {
						t.Errorf("the modes %v: the Deployment %s sets replicas, which an overlay's scaling object owns", modes, name)
					}
				}
			}
			want := []string{"orders"}
			if slices.Contains(modes, "api") && (slices.Contains(modes, "worker") || slices.Contains(modes, "controller")) {
				want = []string{"orders", "orders-worker"}
			}
			if got := slices.Sorted(maps.Keys(targets)); !slices.Equal(got, want) {
				t.Errorf("the modes %v: the scale targets of the base are %v, want %v", modes, got, want)
			}
		}
	})
}
