package deploy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The checks of the renderer's steps on a generated list, in the package: each step refuses a list that is not one
// that the generator writes, with no output (ST-SUP-RC15). They moved from the generated renderer of the
// kubernetes-service component (ST-STD-RUNTIME-R05).

func TestConfigurationDigestChecksGeneratedPod(t *testing.T) {
	t.Run("ST-SUP-RC15-OC17-T04 The configuration digest step refuses a list that is not one generated Deployment list", func(t *testing.T) {
		const original = `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":{"metadata":{"labels":{"app":"widget"},"annotations":{"example.test/keep":"yes"}},"spec":{"serviceAccountName":"widget"}}}}]}`
		digest := strings.Repeat("a", 64)
		for _, mode := range []string{"valid", "version", "kind", "missing-items", "item-type", "missing-deployment", "multiple-deployments", "deployment-version", "missing-metadata", "annotation-type", "annotation-value", "annotation-conflict", "trailing"} {
			t.Run(mode, func(t *testing.T) {
				var document map[string]any
				if err := json.Unmarshal([]byte(original), &document); err != nil {
					t.Fatal(err)
				}
				items := document["items"].([]any)
				item := items[0].(map[string]any)
				template := item["spec"].(map[string]any)["template"].(map[string]any)
				meta := template["metadata"].(map[string]any)
				switch mode {
				case "version":
					document["apiVersion"] = "other/v1"
				case "kind":
					document["kind"] = "Other"
				case "missing-items":
					delete(document, "items")
				case "item-type":
					document["items"] = []any{"private-configuration-canary"}
				case "missing-deployment":
					item["kind"] = "Service"
				case "multiple-deployments":
					document["items"] = append(items, items[0])
				case "deployment-version":
					item["apiVersion"] = "custom/v1"
				case "missing-metadata":
					delete(template, "metadata")
				case "annotation-type":
					meta["annotations"] = []any{}
				case "annotation-value":
					meta["annotations"].(map[string]any)["example.test/keep"] = 3
				case "annotation-conflict":
					meta["annotations"].(map[string]any)[ConfigurationAnnotation] = digest
				}
				input, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "trailing" {
					input = append(input, []byte(` {}`)...)
				}
				saved := append([]byte(nil), input...)
				output, err := withConfigurationDigest(input, digest)
				if !bytes.Equal(input, saved) {
					t.Fatal("construction changed its input")
				}
				if mode != "valid" {
					if err == nil || output != nil || strings.Contains(err.Error(), "private-configuration-canary") {
						t.Fatal("invalid generated Pod produced output or private data", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				var result map[string]any
				if err := json.Unmarshal(output, &result); err != nil {
					t.Fatal(err)
				}
				annotations := result["items"].([]any)[0].(map[string]any)["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
				if annotations[ConfigurationAnnotation] != digest {
					t.Fatal("configuration digest is missing")
				}
				delete(annotations, ConfigurationAnnotation)
				if !reflect.DeepEqual(document, result) {
					t.Fatal("configuration changed another generated field")
				}
			})
		}
	})
}

func TestExistingServiceAccountRejectsInvalidGeneratedIdentity(t *testing.T) {
	t.Run("ST-SUP-RC15-OC36-T02 The renderer checks the whole list before it filters", testExistingServiceAccountRejectsInvalidGeneratedIdentity)
}

func testExistingServiceAccountRejectsInvalidGeneratedIdentity(t *testing.T) {
	fixture := func() []map[string]any {
		return []map[string]any{
			{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "original", "namespace": "test"}},
			{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "workload", "namespace": "test"}, "spec": map[string]any{"template": map[string]any{"spec": map[string]any{"serviceAccountName": "original", "automountServiceAccountToken": false}}}},
		}
	}
	for name, change := range map[string]func([]map[string]any) []map[string]any{
		"missing account":      func(items []map[string]any) []map[string]any { return items[1:] },
		"missing deployment":   func(items []map[string]any) []map[string]any { return items[:1] },
		"multiple accounts":    func(items []map[string]any) []map[string]any { return append(items, items[0]) },
		"multiple deployments": func(items []map[string]any) []map[string]any { return append(items, items[1]) },
		"different namespace": func(items []map[string]any) []map[string]any {
			items[0]["metadata"].(map[string]any)["namespace"] = "other"
			return items
		},
		"different account": func(items []map[string]any) []map[string]any {
			items[0]["metadata"].(map[string]any)["name"] = "other"
			return items
		},
		"missing Pod":      func(items []map[string]any) []map[string]any { delete(items[1], "spec"); return items },
		"unknown resource": func(items []map[string]any) []map[string]any { items[0]["kind"] = "Unknown"; return items },
		"cluster binding": func(items []map[string]any) []map[string]any {
			return append(items, map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": "binding"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			input, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": change(fixture())})
			if err != nil {
				t.Fatal(err)
			}
			if output, err := withExistingServiceAccount(input, "external-account", "test"); err == nil || output != nil {
				t.Fatal("invalid generated identity accepted")
			}
		})
	}
}

func TestDeploymentScopeRejectsUnknownOrWrongNamespace(t *testing.T) {
	t.Run("ST-SUP-RC15-OC16-T02 The scope step refuses an unknown kind and a resource of another namespace", func(t *testing.T) {
		for _, item := range []map[string]any{
			{"apiVersion": "custom.test/v1", "kind": "Deployment", "metadata": map[string]string{"name": "item", "namespace": "test"}},
			{"apiVersion": "v1", "kind": "Unknown", "metadata": map[string]string{"name": "item", "namespace": "test"}},
			{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]string{"name": "item"}},
			{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]string{"name": "item", "namespace": "other"}},
			{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]string{"name": "item", "namespace": "test"}},
			{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]string{"namespace": "test"}},
		} {
			input, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{item}})
			if err != nil {
				t.Fatal(err)
			}
			for _, scope := range []string{"cluster", "namespace"} {
				if output, err := selectDeploymentScope(input, scope, "test"); err == nil || len(output) != 0 {
					t.Fatal("invalid generated resource passed scope selection")
				}
			}
		}
	})
}

func TestResourceOwnerConflict(t *testing.T) {
	t.Run("ST-SUP-RC15-OC18-T02 The owner label step refuses a label that conflicts with a generated label", func(t *testing.T) {
		input := []byte(`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Service","metadata":{"name":"one","namespace":"test","labels":{"example.test/owner":"old"}}}]}`)
		if result, err := labelResources(input, map[string]string{"example.test/owner": "new"}); err == nil || result != nil {
			t.Fatal("conflicting owner was accepted")
		}
		if _, err := labelResources(input, map[string]string{"example.test/owner": "old"}); err != nil {
			t.Fatal(err)
		}
	})
}
