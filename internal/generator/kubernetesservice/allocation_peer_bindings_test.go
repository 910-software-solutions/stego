package kubernetesservice

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
)

func peerAllocationContext() gen.Context {
	c := allocationContext()
	p := c.ComponentConfig["allocation_profiles"].([]any)[0].(object)
	p["service_accounts"] = []any{"gateway"}
	peer := object{}
	for key, value := range p {
		peer[key] = value
	}
	peer["name"] = "jobs"
	peer["namespace_prefix"] = "jobs-"
	peer["service_accounts"] = []any{"runner"}
	peer["bindings"] = []any{object{"role": "data", "namespace": "profile", "subject_profile": "tenant", "service_account": "gateway"}}
	c.ComponentConfig["allocation_profiles"] = []any{p, peer}
	return c
}

func TestAllocationPeerBindingsValidation(t *testing.T) {
	c := peerAllocationContext()
	config, err := allocationConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	b := config.Profiles[1].Bindings[0]
	if b.SubjectPrefix != "tenant-" || b.SubjectProfile != "tenant" {
		t.Fatal("related namespace mapping was lost")
	}
	cases := map[string]func(object, object, object){
		"missing profile":        func(p, peer, b object) { delete(b, "subject_profile") },
		"unknown profile":        func(p, peer, b object) { b["subject_profile"] = "missing" },
		"self profile":           func(p, peer, b object) { b["subject_profile"] = "jobs" },
		"null profile":           func(p, peer, b object) { b["subject_profile"] = nil },
		"profile on control":     func(p, peer, b object) { b["namespace"] = "control" },
		"profile on allocated":   func(p, peer, b object) { b["namespace"] = "allocated" },
		"external namespace":     func(p, peer, b object) { b["external_namespace"] = "foreign" },
		"different owner domain": func(p, peer, b object) { peer["owner_label"] = "other.test/owner" },
		"different suffix":       func(p, peer, b object) { peer["suffix_length"] = 9 },
		"literal source account": func(p, peer, b object) { delete(p, "service_accounts") },
		"legacy target accounts": func(p, peer, b object) { delete(peer, "service_accounts") },
		"unknown alias":          func(p, peer, b object) { b["service_account"] = "missing" },
		"cluster role":           func(p, peer, b object) { b["role"] = "review" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := peerAllocationContext()
			profiles := c.ComponentConfig["allocation_profiles"].([]any)
			p, peer := profiles[0].(object), profiles[1].(object)
			b := peer["bindings"].([]any)[0].(object)
			change(p, peer, b)
			if _, err := allocationConfig(c); err == nil {
				t.Fatal("unsafe profile relation accepted")
			}
		})
	}
}

func TestAllocationPeerBindingsManifests(t *testing.T) {
	config, err := allocationConfig(peerAllocationContext())
	if err != nil {
		t.Fatal(err)
	}
	items, err := allocationObjects(config)
	if err != nil {
		t.Fatal(err)
	}
	var expressions []string
	for _, raw := range items {
		item := raw.(object)
		if item["kind"] != "ValidatingAdmissionPolicy" {
			continue
		}
		for _, v := range item["spec"].(object)["validations"].([]any) {
			expressions = append(expressions, v.(object)["expression"].(string))
		}
	}
	text := strings.Join(expressions, "\n")
	for _, part := range []string{"namespaceObject.metadata.name.substring(5)", "stego.jsell-rh.github.io/service-account-gateway", `subjects[0].namespace == "tenant-" +`, "oldObject.metadata.annotations"} {
		if !strings.Contains(text, part) {
			t.Fatal("related account guard missing", part)
		}
	}
	aliases := allocationAccountIdentities(config.Profiles[1])
	if len(aliases) != 2 || aliases[0] != "runner" || aliases[1] != "gateway" {
		t.Fatal("local and imported account identities were not retained")
	}
	if len(config.Profiles[1].ServiceAccounts) != 1 {
		t.Fatal("imported account became a local account")
	}
	t.Setenv("STEGO_ALLOCATION_SERVICE_ACCOUNTS", "1")
	if dir := os.Getenv("STEGO_ALLOCATION_ARTIFACTS"); dir != "" {
		t.Setenv("STEGO_ALLOCATION_ARTIFACTS", filepath.Join(dir, "related"))
	}
	c := peerAllocationContext()
	if prefix := os.Getenv("STEGO_ALLOCATION_PEER_PREFIX"); prefix != "" {
		c.ComponentConfig["allocation_profiles"].([]any)[1].(object)["namespace_prefix"] = prefix
	}
	testAllocationManifests(t, c)
}

func TestAllocationPeerBindingRefusals(t *testing.T) {
	const binding = "allocation profile jobs binding 0"
	cases := []struct {
		id, title string
		change    func(p, peer, b object)
		names     []string
	}{
		{"ST-SUP-RC26-OC11-T01", "A peer binding whose subject profile is its own destination is refused", func(p, peer, b object) { b["subject_profile"] = "jobs" }, []string{binding, "subject_profile jobs"}},
		{"ST-SUP-RC26-OC11-T02", "A peer binding whose owner label differs from the destination's is refused", func(p, peer, b object) { p["owner_label"] = "other.test/owner" }, []string{binding, "owner_label other.test/owner"}},
		{"ST-SUP-RC26-OC11-T03", "A peer binding whose suffix length differs from the destination's is refused", func(p, peer, b object) { p["suffix_length"] = 9 }, []string{binding, "suffix_length 9"}},
		{"ST-SUP-RC26-OC11-T04", "A peer binding that names no managed account is refused", func(p, peer, b object) { delete(b, "service_account") }, []string{binding, "service_account"}},
		{"ST-SUP-RC26-OC11-T05", "A peer binding that names an alias the subject profile does not declare is refused", func(p, peer, b object) { b["service_account"] = "missing" }, []string{binding, "service_account missing"}},
		{"ST-SUP-RC26-OC11-T06", "A peer binding that grants a cluster-scoped role is refused", func(p, peer, b object) { b["role"] = "review" }, []string{binding, "role review"}},
	}
	for _, c := range cases {
		t.Run(c.id+" "+c.title, func(t *testing.T) {
			if _, _, err := new(Generator).Generate(peerAllocationContext()); err != nil {
				t.Fatal("the unchanged declaration is refused:", err)
			}
			ctx := peerAllocationContext()
			profiles := ctx.ComponentConfig["allocation_profiles"].([]any)
			p, peer := profiles[0].(object), profiles[1].(object)
			c.change(p, peer, peer["bindings"].([]any)[0].(object))
			files, _, err := new(Generator).Generate(ctx)
			if err == nil || files != nil {
				t.Fatalf("err %v and %d files, want a refusal and no files", err, len(files))
			}
			for _, name := range c.names {
				if !strings.Contains(err.Error(), name) {
					t.Fatalf("the refusal %q does not name %q", err, name)
				}
			}
		})
	}
}

// TestAllocationPeerGrantPolicy evaluates the compiled admission policy of a peer grant: a RoleBinding in the
// destination namespace jobs-12345678 that grants the declared role to the gateway account of the source namespace
// tenant-12345678, by the name that the sealed annotations of the destination record. It evaluates the RoleBinding
// validation of the policy with cel-go.
func TestAllocationPeerGrantPolicy(t *testing.T) {
	config, err := allocationConfig(peerAllocationContext())
	if err != nil {
		t.Fatal(err)
	}
	items, err := allocationObjects(config)
	if err != nil {
		t.Fatal(err)
	}
	marker := strings.Repeat("a", 32)
	installed := renderInstallation(t, config, items, "install-a", marker)
	var validation string
	for policy, checks := range installed.checks {
		if check, ok := checks["Binding must match its allocated namespace"]; ok {
			if validation != "" {
				t.Fatal("two policies hold the RoleBinding validation; the test needs one:", policy)
			}
			// The other validations of the policy check quotas with the Kubernetes quantity library, which cel-go
			// does not hold, and check no RoleBinding field.
			validation = check
		}
	}
	if validation == "" {
		t.Fatal("no policy validates the RoleBindings of the allocator")
	}
	peer := config.Profiles[1]
	account := "sa-" + marker + "-" + strings.Repeat("b", 26)
	other := "sa-" + marker + "-" + strings.Repeat("c", 26)
	labels := object{KeyPrefix + "allocator": marker, KeyPrefix + "allocation-profile": peer.Name, peer.OwnerLabel: "owner-1", "app.kubernetes.io/managed-by": peer.Manager}
	namespaceLabels := object{"kubernetes.io/metadata.name": "jobs-12345678", "pod-security.kubernetes.io/enforce": allocationPodSecurityLevel(peer)}
	for key, value := range labels {
		namespaceLabels[key] = value
	}
	namespace := object{"metadata": object{"name": "jobs-12345678", "labels": namespaceLabels, "annotations": object{
		allocationServiceAccountPrefix + "runner": "sa-" + marker + "-" + strings.Repeat("d", 26), allocationServiceAccountPrefix + "gateway": account}}}
	role := strings.ReplaceAll(allocationRoleName(config, "data"), "{{.Namespace}}", "install-a")
	grant := func(roleName, subjectNamespace, subjectName string) object {
		return object{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
			"metadata": object{"name": "stego-" + marker + "-0", "namespace": "jobs-12345678", "labels": labels},
			"roleRef":  object{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": roleName},
			"subjects": []any{object{"kind": "ServiceAccount", "name": subjectName, "namespace": subjectNamespace}}}
	}
	request := object{"operation": "CREATE", "namespace": "jobs-12345678", "name": "stego-" + marker + "-0", "resource": object{"resource": "rolebindings"},
		"userInfo": object{"username": "system:serviceaccount:install-a:" + config.Allocator}}
	// An evaluation error is a deny: the policy has failurePolicy Fail.
	admits := func(binding object) bool {
		admitted, err := evalCELOutcome(t, strings.ReplaceAll(validation, "variables.o", "object"), map[string]any{"object": binding, "oldObject": nil, "namespaceObject": namespace, "request": request})
		return err == nil && admitted
	}
	// changed gives the declared peer grant with one change, on a copy of its labels.
	changed := func(change func(binding object)) object {
		binding := grant(role, "tenant-12345678", account)
		copied := object{}
		for key, value := range labels {
			copied[key] = value
		}
		binding["metadata"].(object)["labels"] = copied
		change(binding)
		return binding
	}
	subject := func(binding object) object { return binding["subjects"].([]any)[0].(object) }
	if !admits(grant(role, "tenant-12345678", account)) {
		t.Fatal("the policy denies the declared peer grant")
	}
	t.Run("ST-SUP-RC26-OC12-T07 The admission policy denies a peer grant with another role", func(t *testing.T) {
		for _, roleName := range []string{strings.ReplaceAll(allocationRoleName(config, "review"), "{{.Namespace}}", "install-a"), "install-a." + config.Allocator + ".proof", "cluster-admin", role + "x", strings.ToUpper(role)} {
			if admits(grant(roleName, "tenant-12345678", account)) {
				t.Fatalf("the policy admits a peer grant of the role %s", roleName)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC12-T08 The admission policy denies a peer grant with another subject namespace", func(t *testing.T) {
		for _, subjectNamespace := range []string{"tenant-87654321", "jobs-12345678", "install-a", "tenant-123456789", "", "TENANT-12345678"} {
			if admits(grant(role, subjectNamespace, account)) {
				t.Fatalf("the policy admits a peer grant to the subject namespace %s", subjectNamespace)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC12-T09 The admission policy denies a peer grant with another subject name", func(t *testing.T) {
		for _, subjectName := range []string{other, "sa-" + marker + "-" + strings.Repeat("d", 26), config.Allocator, "default", "", strings.ToUpper(account), account + "x", account[:len(account)-1]} {
			if admits(grant(role, "tenant-12345678", subjectName)) {
				t.Fatalf("the policy admits a peer grant to the subject name %s", subjectName)
			}
		}
		if !admits(grant(role, "tenant-12345678", account)) {
			t.Fatal("the policy denies the correct peer grant")
		}
	})
	t.Run("ST-SUP-RC26-OC12-T10 The admission policy denies a peer grant with another subject kind, subject count, subject API group or role reference kind", func(t *testing.T) {
		cases := map[string]func(binding object){
			"subject kind User":           func(b object) { subject(b)["kind"] = "User" },
			"subject kind Group":          func(b object) { subject(b)["kind"] = "Group" },
			"subject kind serviceaccount": func(b object) { subject(b)["kind"] = "serviceaccount" },
			"subject API group rbac":      func(b object) { subject(b)["apiGroup"] = "rbac.authorization.k8s.io" },
			"a second ServiceAccount subject": func(b object) {
				b["subjects"] = append(b["subjects"].([]any), object{"kind": "ServiceAccount", "name": other, "namespace": "tenant-87654321"})
			},
			"a second User subject": func(b object) {
				b["subjects"] = append(b["subjects"].([]any), object{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "attacker"})
			},
			"no subjects":                          func(b object) { b["subjects"] = []any{} },
			"no subjects field":                    func(b object) { delete(b, "subjects") },
			"a subject without a namespace":        func(b object) { delete(subject(b), "namespace") },
			"role reference kind Role":             func(b object) { b["roleRef"].(object)["kind"] = "Role" },
			"role reference without its API group": func(b object) { b["roleRef"].(object)["apiGroup"] = "" },
			"role reference of another API group":  func(b object) { b["roleRef"].(object)["apiGroup"] = "example.com" },
		}
		for name, change := range cases {
			if admits(changed(change)) {
				t.Errorf("the policy admits a peer grant with %s", name)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC12-T11 The admission policy denies a peer grant with another binding name, namespace, owner or profile", func(t *testing.T) {
		cases := map[string]func(binding object){
			"binding name index 1":      func(b object) { b["metadata"].(object)["name"] = "stego-" + marker + "-1" },
			"binding name proof":        func(b object) { b["metadata"].(object)["name"] = "stego-" + marker + "-proof" },
			"another binding namespace": func(b object) { b["metadata"].(object)["namespace"] = "jobs-87654321" },
			"another owner label":       func(b object) { b["metadata"].(object)["labels"].(object)[peer.OwnerLabel] = "owner-2" },
			"another profile label": func(b object) {
				b["metadata"].(object)["labels"].(object)[KeyPrefix+"allocation-profile"] = config.Profiles[0].Name
			},
		}
		for name, change := range cases {
			if admits(changed(change)) {
				t.Errorf("the policy admits a peer grant with %s", name)
			}
		}
	})
}
