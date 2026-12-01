package delivery

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// walkValues calls visit for each map key of a decoded resource, with its path and value, at every depth.
func walkValues(value any, at string, visit func(at, key string, value any)) {
	switch held := value.(type) {
	case map[string]any:
		for key, inner := range held {
			visit(at, key, inner)
			walkValues(inner, at+"."+key, visit)
		}
	case []any:
		for i, inner := range held {
			walkValues(inner, fmt.Sprintf("%s[%d]", at, i), visit)
		}
	}
}

// differingFiles tells which files of two bases differ, by path.
func differingFiles(a, b map[string][]byte) []string {
	var differ []string
	for name, data := range a {
		if !bytes.Equal(data, b[name]) {
			differ = append(differ, name)
		}
	}
	for name := range b {
		if _, held := a[name]; !held {
			differ = append(differ, name)
		}
	}
	slices.Sort(differ)
	return differ
}

func TestBaseDerivesFromTheDeclaration(t *testing.T) {
	t.Run("ST-DLV-INV08-T The Kubernetes base holds only what the declaration derives, with probes and default resources, and no environment value", func(t *testing.T) {
		requirements := workerRequirements(t)
		for _, modes := range [][]string{nil, {"api", "worker", "controller"}} {
			first, _, err := WriteBase("orders", testRelease, requirements, healthCheckProbes, modes, testShutdown)
			if err != nil {
				t.Fatal(err)
			}

			// Another working folder, other environment variables and an environment file of another environment
			// beside the project: the same bytes.
			elsewhere := t.TempDir()
			if err := os.MkdirAll(filepath.Join(elsewhere, "deploy", "environments"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(elsewhere, "deploy", "environments", "prod.yaml"),
				[]byte("environment: prod\nnamespace: orders-prod\nreplicas: 5\nimage: registry.example/orders@sha256:"+strings.Repeat("cd", 32)+"\nvariables:\n  LOG_LEVEL: debug\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Chdir(elsewhere)
			for name, value := range map[string]string{"PORT": "9443", "LOG_LEVEL": "debug", "STEGO_MODE": "worker", "KUBERNETES_NAMESPACE": "orders-prod", "HOSTNAME": "node-7.example"} {
				t.Setenv(name, value)
			}
			second, _, err := WriteBase("orders", testRelease, requirements, healthCheckProbes, modes, testShutdown)
			if err != nil {
				t.Fatal(err)
			}
			if differ := differingFiles(first.Files, second.Files); len(differ) > 0 {
				t.Errorf("modes %v: the base differs in %v with another working folder and environment", modes, differ)
			}

			// The egress destination payments taken out: the base differs only in what refers to payments.
			at := bytes.Index(requirements, []byte("  - kind: egress\n    name: payments\n"))
			end := bytes.Index(requirements[at+1:], []byte("  - kind: "))
			if at < 0 || end < 0 {
				t.Fatal("the fixture does not state the egress payments")
			}
			without := slices.Concat(requirements[:at], requirements[at+1+end:])
			third, _, err := WriteBase("orders", testRelease, without, healthCheckProbes, modes, testShutdown)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range differingFiles(first.Files, third.Files) {
				a, b := strings.Split(string(first.Files[name]), "\n"), strings.Split(string(third.Files[name]), "\n")
				for _, line := range a {
					if !slices.Contains(b, line) && !strings.Contains(strings.ToLower(line), "payments") {
						t.Errorf("modes %v: %s lost the line %q, which does not refer to payments", modes, name, line)
					}
				}
				for _, line := range b {
					if !slices.Contains(a, line) {
						t.Errorf("modes %v: %s gained the line %q without payments", modes, name, line)
					}
				}
			}

			// Each resource of the built output, whatever its kind.
			built := resourcesOf(t, plainBuild(t, filepath.Join(writeProject(t, first.Files), BaseFolder)))
			if len(built["Deployment"]) == 0 {
				t.Fatalf("modes %v: the build holds no Deployment", modes)
			}
			for kind, resources := range built {
				if kind == "PodDisruptionBudget" || kind == "Secret" {
					t.Errorf("modes %v: the base holds a %s", modes, kind)
				}
				for _, resource := range resources {
					walkValues(resource, kind, func(at, key string, value any) {
						switch {
						case key == "replicas":
							t.Errorf("modes %v: %s sets replicas", modes, at)
						case key == "namespace" && at == kind+".metadata":
							t.Errorf("modes %v: %s sets the namespace %v", modes, at, value)
						case key == "image" && strings.Contains(fmt.Sprint(value), "@"):
							t.Errorf("modes %v: %s names the image %v by digest", modes, at, value)
						case slices.Contains([]string{"hostname", "hostAliases", "hostNetwork", "host", "hosts", "externalName", "ipBlock", "cidr", "loadBalancerIP", "externalIPs"}, key):
							t.Errorf("modes %v: %s sets %s", modes, at, key)
						case (key == "data" || key == "stringData") && strings.Count(at, ".") == 0:
							t.Errorf("modes %v: %s holds %s", modes, at, key)
						case key == "env":
							for _, entry := range value.([]any) {
								entry := entry.(map[string]any)
								source, _ := entry["valueFrom"].(map[string]any)
								_, secret := source["secretKeyRef"]
								_, config := source["configMapKeyRef"]
								if _, set := entry["value"]; set || len(entry) != 2 || len(source) != 1 || !(secret || config) {
									t.Errorf("modes %v: %s has the entry %v, which names no key of a Secret or of a ConfigMap alone", modes, at, entry)
								}
							}
						case key == "envFrom":
							t.Errorf("modes %v: %s takes a whole source %v", modes, at, value)
						}
					})
				}
			}
			for _, deployment := range built["Deployment"] {
				c, _ := container(t, deployment)
				readiness := healthCheckProbes.Readiness
				if len(modes) > 0 {
					readiness = WorkerReadiness
				}
				for probe, path := range map[string]string{"livenessProbe": healthCheckProbes.Liveness, "readinessProbe": readiness} {
					if got, port := probeOf(t, c, probe); got != path || port != 8080 {
						t.Errorf("modes %v: %s has the %s %s on %v, want %s on the port 8080 of PORT", modes, deployment["metadata"].(map[string]any)["name"], probe, got, port, path)
					}
				}
				want := map[string]any{}
				for side, values := range ResourceDefaults {
					held := map[string]any{}
					for name, value := range values {
						held[name] = value
					}
					want[side] = held
				}
				if !reflect.DeepEqual(c["resources"], want) {
					t.Errorf("modes %v: %s has the resources %v, want %v", modes, deployment["metadata"].(map[string]any)["name"], c["resources"], want)
				}
			}
		}
	})
}
