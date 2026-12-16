package deployment

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestDeploymentScopePartition is the scope split that ST-SUP-RC15-OC16-T01 checks in the generated module.
func TestDeploymentScopePartition(t *testing.T) {
	t.Run("ST-SUP-RC15-OC16-T01 The generated renderer splits scopes and keeps every object", testDeploymentScopePartition)
}

func testDeploymentScopePartition(t *testing.T) {
	base := []string{"--image", "registry.example.test/team/widget@sha256:" + strings.Repeat("a", 64), "--namespace", "test"}
	seen := map[string]bool{}
	for _, target := range [][]string{{"--egress", "kubernetes=10.0.0.1:443"}, {"--worker", "queue", "--egress", "kubernetes=10.0.0.1:443"}, {"--rpc-process", "records"}} {
		args := append(append([]string{}, base...), target...)
		var original bytes.Buffer
		if err := RenderCommand(args, &original); err != nil {
			t.Fatal(err)
		}
		var complete struct{ Items []map[string]any }
		if err := json.Unmarshal(original.Bytes(), &complete); err != nil {
			t.Fatal(err)
		}
		for _, scope := range []string{"all", "cluster", "namespace"} {
			selected := append(append([]string{}, args...), "--scope", scope)
			var output, repeated bytes.Buffer
			if err := RenderCommand(selected, &output); err != nil {
				t.Fatal(err)
			}
			if err := RenderCommand(selected, &repeated); err != nil || !bytes.Equal(output.Bytes(), repeated.Bytes()) {
				t.Fatal("scoped output differs", err)
			}
			if scope == "all" && !bytes.Equal(original.Bytes(), output.Bytes()) {
				t.Fatal("default output changed")
			}
			var document struct {
				APIVersion string
				Kind       string
				Items      []map[string]any
			}
			if err := json.Unmarshal(output.Bytes(), &document); err != nil || document.APIVersion != "v1" || document.Kind != "List" || document.Items == nil {
				t.Fatal("invalid scoped list", err)
			}
			want := make([]map[string]any, 0, len(complete.Items))
			for _, item := range complete.Items {
				seen[item["kind"].(string)] = true
				namespace, _ := item["metadata"].(map[string]any)["namespace"].(string)
				if scope == "all" || scope == "cluster" && namespace == "" || scope == "namespace" && namespace == "test" {
					want = append(want, item)
				}
			}
			if !reflect.DeepEqual(want, document.Items) {
				t.Fatal("scope changed resources, order, or permissions", scope)
			}
		}
		for _, scope := range []string{"", "unknown", "Cluster"} {
			var output bytes.Buffer
			if err := RenderCommand(append(append([]string{}, args...), "--scope", scope), &output); err == nil || output.Len() != 0 {
				t.Fatal("invalid scope emitted output")
			}
		}
	}
	for _, kind := range []string{"Deployment", "Service", "ServiceAccount", "NetworkPolicy", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
		if !seen[kind] {
			t.Fatal("scope check omitted a generated kind", kind)
		}
	}
	for _, scope := range []string{"cluster", "namespace"} {
		var output bytes.Buffer
		if err := RenderCommand(append(append([]string{}, base...), "--worker", "queue", "--scope", scope), &output); err == nil || output.Len() != 0 {
			t.Fatal("scope bypassed endpoint validation")
		}
	}
}
