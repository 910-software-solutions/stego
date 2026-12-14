package namespaceallocation

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
	"github.com/910-software-solutions/stego/internal/gen"
)

func TestAllocationControlAccountManifests(t *testing.T) {
	t.Run("ST-SUP-RC15-OC25-T01 The control account installer role carries one capability and no binding", func(t *testing.T) {
		// Fixed control identities require protection even without managed workload
		// accounts. Related profiles must not add their workload aliases here.
		for _, related := range []bool{false, true} {
			ctx := allocationContext()
			if related {
				ctx = peerAllocationContext()
			}
			config, err := allocationConfig(ctx)
			if err != nil {
				t.Fatal(err)
			}
			items, err := allocationObjects(config)
			if err != nil {
				t.Fatal(err)
			}
			base := "{{.Namespace}}." + config.Allocator
			capability := allocationControlAccountCapability + "{{.Namespace}}/" + config.Allocator
			guard, installer := false, false
			for _, raw := range items {
				item := raw.(object)
				name := item["metadata"].(object)["name"]
				encoded, err := json.Marshal(item)
				if err != nil {
					t.Fatal(err)
				}
				if item["kind"] == "ValidatingAdmissionPolicy" && name == base+".control-accounts" {
					guard = true
					spec := item["spec"].(object)
					condition := spec["matchConditions"].([]any)[0].(object)["expression"].(string)
					if condition != "request.namespace == '{{.Namespace}}' && request.operation == 'CREATE'" || spec["failurePolicy"] != "Fail" {
						t.Fatal("control account guard has a wrong scope or failure mode")
					}
					expression := spec["validations"].([]any)[0].(object)["expression"].(string)
					for _, required := range []string{`["widget-data","widget-queue"]`, "object.metadata.generateName", "authorizer.path(" + celString(capability) + ")"} {
						if !strings.Contains(expression, required) {
							t.Fatal("control account reservation is incomplete", required)
						}
					}
					if strings.Contains(expression, "namespaceObject") || strings.Contains(expression, "request.userInfo") || strings.Contains(expression, `"gateway"`) || strings.Contains(expression, `"runner"`) {
						t.Fatal("control account guard has an unrelated identity or implicit exemption")
					}
				} else if item["kind"] == "ClusterRole" && name == base+".control-account-installer" {
					installer = true
					rules := item["rules"].([]any)
					if len(rules) != 1 {
						t.Fatal("installer role has extra permissions")
					}
					rule := rules[0].(object)
					if len(rule) != 2 || strings.Join(rule["nonResourceURLs"].([]string), ",") != capability || strings.Join(rule["verbs"].([]string), ",") != "get" {
						t.Fatal("installer capability is not limited to this installation")
					}
				} else if strings.Contains(string(encoded), allocationControlAccountCapability) {
					t.Fatal("installer capability leaked to another generated object", name)
				}
				if item["kind"] == "ClusterRoleBinding" && item["roleRef"].(object)["name"] == base+".control-account-installer" {
					t.Fatal("installer role was bound automatically")
				}
			}
			if !guard || !installer {
				t.Fatal("control account protection is missing")
			}
		}
	})
}

// controlAccountGuard gives the match condition and the validation of the
// control-account guard that the declaration c emits for the installation
// namespace ns.
func controlAccountGuard(t *testing.T, c gen.Context, ns string) (match, validation string) {
	t.Helper()
	config, err := allocationConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	items, err := allocationObjects(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range items {
		item := raw.(object)
		if item["kind"] != "ValidatingAdmissionPolicy" || item["metadata"].(object)["name"] != "{{.Namespace}}."+config.Allocator+".control-accounts" {
			continue
		}
		spec := item["spec"].(object)
		match = spec["matchConditions"].([]any)[0].(object)["expression"].(string)
		validation = spec["validations"].([]any)[0].(object)["expression"].(string)
		return strings.ReplaceAll(match, "{{.Namespace}}", ns), strings.ReplaceAll(validation, "{{.Namespace}}", ns)
	}
	t.Fatal("control account guard missing")
	return "", ""
}

// evalGuard evaluates a guard expression with cel-go. The caller holds the
// capability granted (a non-resource path with the verb get), or none when
// granted is empty. The authorizer is a fake with the call shape of the
// Kubernetes authorizer library: authorizer.path(p).check(verb).allowed().
func evalGuard(t *testing.T, expression string, obj, request object, granted string) bool {
	t.Helper()
	env, err := cel.NewEnv(
		cel.Variable("object", cel.DynType), cel.Variable("request", cel.DynType), cel.Variable("authorizer", cel.StringType),
		cel.Function("path", cel.MemberOverload("fake_authorizer_path", []*cel.Type{cel.StringType, cel.StringType}, cel.StringType,
			cel.BinaryBinding(func(a, p ref.Val) ref.Val {
				return types.String(string(a.(types.String)) + "\x00" + string(p.(types.String)))
			}))),
		cel.Function("check", cel.MemberOverload("fake_authorizer_check", []*cel.Type{cel.StringType, cel.StringType}, cel.StringType,
			cel.BinaryBinding(func(p, verb ref.Val) ref.Val {
				return types.String(string(p.(types.String)) + "\x00" + string(verb.(types.String)))
			}))),
		cel.Function("allowed", cel.MemberOverload("fake_authorizer_allowed", []*cel.Type{cel.StringType}, cel.BoolType,
			cel.UnaryBinding(func(v ref.Val) ref.Val {
				parts := strings.Split(string(v.(types.String)), "\x00")
				return types.Bool(len(parts) == 3 && parts[0] != "" && parts[0] == parts[1] && parts[2] == "get")
			}))),
	)
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := env.Compile(expression)
	if issues.Err() != nil {
		t.Fatal(issues.Err())
	}
	program, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(value object) any {
		if value == nil {
			return nil
		}
		encoded, _ := json.Marshal(value)
		var decoded map[string]any
		_ = json.Unmarshal(encoded, &decoded)
		return decoded
	}
	out, _, err := program.Eval(map[string]any{"object": plain(obj), "request": plain(request), "authorizer": granted})
	if err != nil {
		t.Fatal(err)
	}
	return out == types.True
}

func TestAllocationControlAccountGuard(t *testing.T) {
	const ns = "install-a"
	capability := allocationControlAccountCapability + ns + "/widget-queue"
	create := object{"namespace": ns, "operation": "CREATE"}
	named := object{"metadata": object{"name": "widget-queue"}}
	prefixed := object{"metadata": object{"generateName": "widget-da"}}
	t.Run("ST-SUP-RC26-OC10-T01 A ServiceAccount named as the allocator is denied without the installation capability", func(t *testing.T) {
		match, validation := controlAccountGuard(t, isolatedAllocationContext(), ns)
		if !evalGuard(t, match, named, create, "") || evalGuard(t, validation, named, create, "") {
			t.Fatal("a create of the allocator's account name without the capability is not denied")
		}
	})
	t.Run("ST-SUP-RC26-OC10-T02 A generateName prefix of a control-worker name is denied without the capability", func(t *testing.T) {
		match, validation := controlAccountGuard(t, isolatedAllocationContext(), ns)
		if !evalGuard(t, match, prefixed, create, "") || evalGuard(t, validation, prefixed, create, "") {
			t.Fatal("a create with a generateName prefix of widget-data without the capability is not denied")
		}
	})
	t.Run("ST-SUP-RC26-OC10-T03 The installation capability admits the reserved name for its own installation", func(t *testing.T) {
		_, validation := controlAccountGuard(t, isolatedAllocationContext(), ns)
		for _, obj := range []object{named, prefixed} {
			if !evalGuard(t, validation, obj, create, capability) {
				t.Fatalf("the capability of the installation does not admit %v", obj)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC10-T04 The guard holds also in a profile with no managed workload account", func(t *testing.T) {
		c := allocationContext()
		if c.ComponentConfig["allocation_profiles"].([]any)[0].(object)["service_accounts"] != nil {
			t.Fatal("the plain declaration has managed accounts")
		}
		match, validation := controlAccountGuard(t, c, ns)
		if !evalGuard(t, match, named, create, "") || evalGuard(t, validation, named, create, "") {
			t.Fatal("a create of the allocator's account name without the capability is not denied")
		}
	})
	t.Run("ST-SUP-RC26-OC10-T05 The guard selects a create of an unreserved name and admits it", func(t *testing.T) {
		match, validation := controlAccountGuard(t, isolatedAllocationContext(), ns)
		for _, obj := range []object{{"metadata": object{"name": "payments"}}, {"metadata": object{"generateName": "payments-"}}} {
			if !evalGuard(t, match, obj, create, "") {
				t.Fatalf("the guard does not select the create of %v in the installation namespace", obj)
			}
			if !evalGuard(t, validation, obj, create, "") {
				t.Fatalf("the guard denies the unreserved create %v without the capability", obj)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC10-T06 The guard does not select an update to an existing account", func(t *testing.T) {
		match, _ := controlAccountGuard(t, isolatedAllocationContext(), ns)
		if evalGuard(t, match, named, object{"namespace": ns, "operation": "UPDATE"}, "") {
			t.Fatal("the guard selects an UPDATE")
		}
	})
	t.Run("ST-SUP-RC26-OC10-T07 The capability of one installation does not admit the names of another", func(t *testing.T) {
		const other = "install-b"
		match, validation := controlAccountGuard(t, isolatedAllocationContext(), other)
		request := object{"namespace": other, "operation": "CREATE"}
		if !evalGuard(t, match, named, request, "") || evalGuard(t, validation, named, request, capability) {
			t.Fatal("the capability of installation A admits the allocator name of installation B")
		}
		if !evalGuard(t, validation, named, request, allocationControlAccountCapability+other+"/widget-queue") {
			t.Fatal("the capability of installation B does not admit its own name")
		}
	})
}

// requestOnly is an error when a match condition reads anything but the
// request: the namespace object, a composed variable, the authorizer or the
// params. The environment declares only object, oldObject and request.
func requestOnly(expression string) error {
	env, err := cel.NewEnv(cel.Variable("object", cel.DynType), cel.Variable("oldObject", cel.DynType), cel.Variable("request", cel.DynType))
	if err != nil {
		return err
	}
	_, issues := env.Compile(expression)
	return issues.Err()
}

func TestAllocationMatchConditions(t *testing.T) {
	t.Run("ST-SUP-RC26-OC09-T01 No match condition reads the namespace object or a composed variable", func(t *testing.T) {
		declarations := map[string]func() gen.Context{"plain": allocationContext, "isolated": isolatedAllocationContext, "network-isolated": networkProfileContext, "related-profile": peerAllocationContext}
		for name, declaration := range declarations {
			config, err := allocationConfig(declaration())
			if err != nil {
				t.Fatal(name, err)
			}
			items, err := allocationObjects(config)
			if err != nil {
				t.Fatal(name, err)
			}
			policies := 0
			for _, raw := range items {
				item := raw.(object)
				if item["kind"] != "ValidatingAdmissionPolicy" {
					continue
				}
				policies++
				conditions := item["spec"].(object)["matchConditions"].([]any)
				if len(conditions) == 0 {
					t.Fatal(name, item["metadata"].(object)["name"], "has no match condition")
				}
				for _, condition := range conditions {
					expression := condition.(object)["expression"].(string)
					if err := requestOnly(expression); err != nil {
						t.Fatalf("%s: %s: the match condition reads more than the request: %v", name, item["metadata"].(object)["name"], err)
					}
				}
			}
			if policies < 3 {
				t.Fatal(name, "has too few policies to scan", policies)
			}
		}
		for _, wrong := range []string{"request.namespace == 'a' && namespaceObject != null", "variables.o != null", "authorizer.path('/x').check('get').allowed()"} {
			if requestOnly(wrong) == nil {
				t.Fatal("the scan accepts a match condition that reads more than the request:", wrong)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC09-T04 A policy of one allocator does not select another allocator's namespaces", func(t *testing.T) {
		declarations := map[string]func() gen.Context{"plain": allocationContext, "isolated": isolatedAllocationContext, "network-isolated": networkProfileContext, "related-profile": peerAllocationContext}
		for name, declaration := range declarations {
			config, err := allocationConfig(declaration())
			if err != nil {
				t.Fatal(name, err)
			}
			items, err := allocationObjects(config)
			if err != nil {
				t.Fatal(name, err)
			}
			a := renderInstallation(t, config, items, "install-a", strings.Repeat("a", 32))
			b := renderInstallation(t, config, items, "install-b", strings.Repeat("b", 32))
			namespaces := func(install, marker string) []map[string]string {
				all := []map[string]string{{"kubernetes.io/metadata.name": install}}
				for _, p := range config.Profiles {
					all = append(all, map[string]string{"kubernetes.io/metadata.name": p.Prefix + "12345678", KeyPrefix + "allocator": marker, KeyPrefix + "allocation-profile": p.Name, p.OwnerLabel: "owner-1"})
				}
				return all
			}
			own, other := namespaces("install-a", strings.Repeat("a", 32)), namespaces("install-b", strings.Repeat("b", 32))
			bNamespace := object{"metadata": object{"name": config.Profiles[0].Prefix + "12345678", "labels": other[1]}}
			bAllocator := object{"userInfo": object{"username": "system:serviceaccount:install-b:" + config.Allocator}, "namespace": "", "operation": "CREATE"}
			policies := 0
			for policy, selector := range installationSelectors(a) {
				policies++
				kind := strings.TrimPrefix(policy, "install-a."+config.Allocator+".")
				switch {
				case kind == "resources" || kind == "service-accounts" || kind == "control-accounts" || strings.HasPrefix(kind, "pods."):
					if len(selector) == 0 {
						t.Fatalf("%s: %s has no namespace selector", name, policy)
					}
					selected := 0
					for _, labels := range own {
						if selects(selector, labels) {
							selected++
						}
					}
					if selected == 0 {
						t.Fatalf("%s: %s selects no namespace of its own installation", name, policy)
					}
					for _, labels := range other {
						if selects(selector, labels) {
							t.Fatalf("%s: %s selects the namespace %v of the other installation", name, policy, labels)
						}
					}
				case kind == "allocation":
					if evalMatch(t, a.match[policy], nil, nil, bAllocator) {
						t.Fatalf("%s: %s selects a request of the other installation's allocator", name, policy)
					}
				case kind == "ownership":
					if evalMatch(t, a.match[policy], bNamespace, bNamespace, bAllocator) {
						t.Fatalf("%s: %s selects a namespace of the other installation", name, policy)
					}
				case kind == "namespace-reservations" || kind == "account-issuers":
					// These policies must also select a namespace without a marker,
					// so they have no selector. Their validations check facts that
					// do not depend on the installation.
					if len(selector) != 0 {
						t.Fatalf("%s: %s has a namespace selector %v; it would skip a namespace without a marker", name, policy, selector)
					}
					if kind == "account-issuers" {
						account := object{"metadata": object{"name": "sa-" + strings.Repeat("b", 32) + "-" + strings.Repeat("a", 26), "namespace": bNamespace["metadata"].(object)["name"]}}
						request := object{"operation": "CREATE", "namespace": bNamespace["metadata"].(object)["name"]}
						if !evalValidation(t, a.validation[policy], account, bNamespace, request) {
							t.Fatalf("%s: %s denies the other installation's allocator its own account", name, policy)
						}
					}
					if kind == "namespace-reservations" {
						// The other installation's allocator creates its own namespace
						// with the common capability: the policy selects the create,
						// admits it with the capability and denies it without.
						if !evalGuard(t, a.match[policy], bNamespace, bAllocator, "") {
							t.Fatalf("%s: %s does not select a create of the other installation's namespace", name, policy)
						}
						if !evalGuard(t, a.validation[policy], bNamespace, bAllocator, allocationNamespaceCapability) {
							t.Fatalf("%s: %s denies the other installation's allocator its own namespace", name, policy)
						}
						if evalGuard(t, a.validation[policy], bNamespace, bAllocator, "") {
							t.Fatalf("%s: %s admits a create of the other installation's namespace pattern without the capability", name, policy)
						}
					}
				default:
					t.Fatalf("%s: %s is not classified by this test", name, policy)
				}
			}
			if policies < 4 || len(installationSelectors(b)) != policies {
				t.Fatal(name, "has too few policies to check", policies)
			}
		}
	})
	t.Run("ST-SUP-RC26-OC09-T02 Match conditions select by the caller and the allocator marker only; profile, owner and account checks are validations", func(t *testing.T) {
		declarations := map[string]func() gen.Context{"plain": allocationContext, "isolated": isolatedAllocationContext, "network-isolated": networkProfileContext, "related-profile": peerAllocationContext}
		labelKey := regexp.MustCompile(`'[a-z0-9.-]+/[a-z0-9.-]+'|"[a-z0-9.-]+/[a-z0-9.-]+"`)
		for name, declaration := range declarations {
			config, err := allocationConfig(declaration())
			if err != nil {
				t.Fatal(name, err)
			}
			items, err := allocationObjects(config)
			if err != nil {
				t.Fatal(name, err)
			}
			base := "{{.Namespace}}." + config.Allocator
			validations := map[string]string{}
			for _, raw := range items {
				item := raw.(object)
				if item["kind"] != "ValidatingAdmissionPolicy" {
					continue
				}
				policy := item["metadata"].(object)["name"].(string)
				spec := item["spec"].(object)
				for _, v := range spec["validations"].([]any) {
					validations[policy] += v.(object)["expression"].(string) + "\n"
				}
				for _, condition := range spec["matchConditions"].([]any) {
					expression := condition.(object)["expression"].(string)
					if strings.Contains(expression, "request.userInfo") && policy != base+".allocation" {
						t.Fatalf("%s: %s: a match condition other than the allocator's selects by the caller: %s", name, policy, expression)
					}
					if strings.Contains(expression, "metadata.labels") && policy != base+".ownership" {
						t.Fatalf("%s: %s: a match condition other than the ownership policy reads labels: %s", name, policy, expression)
					}
					if strings.Contains(expression, "annotations") {
						t.Fatalf("%s: %s: a match condition reads an account annotation: %s", name, policy, expression)
					}
					for _, key := range labelKey.FindAllString(expression, -1) {
						if key[1:len(key)-1] != KeyPrefix+"allocator" {
							t.Fatalf("%s: %s: a match condition reads the label %s; only the allocator marker is a selection", name, policy, key)
						}
					}
				}
			}
			allocation := validations[base+".allocation"]
			if !strings.Contains(validations[base+".ownership"], "request.userInfo.username") {
				t.Fatal(name, "the ownership policy does not check the caller in a validation")
			}
			for _, p := range config.Profiles {
				for _, check := range []string{celString(p.OwnerLabel), "'" + KeyPrefix + "allocation-profile'", celString(p.Name), "namespaceObject"} {
					if !strings.Contains(allocation, check) {
						t.Fatalf("%s: the allocation validations do not check %s of profile %s", name, check, p.Name)
					}
				}
				for _, alias := range allocationAccountIdentities(p) {
					if !strings.Contains(allocation, celString(allocationServiceAccountPrefix+alias)) {
						t.Fatalf("%s: the allocation validations do not check the account %s of profile %s", name, alias, p.Name)
					}
				}
			}
		}
	})
}

type installation struct {
	match, validation map[string]string
	selector          map[string]map[string]string
	checks            map[string]map[string]string
}

// renderInstallation renders the policies as an install in namespace ns with
// the allocator marker marker.
func renderInstallation(t *testing.T, config allocationConfiguration, items []any, ns, marker string) installation {
	t.Helper()
	encoded, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(encoded), allocationMarker(config), marker)
	text = strings.ReplaceAll(text, "{{.Namespace}}", ns)
	if strings.Contains(text, "{{") {
		t.Fatal("an unrendered template is left in the policies")
	}
	var rendered []map[string]any
	if err := json.Unmarshal([]byte(text), &rendered); err != nil {
		t.Fatal(err)
	}
	out := installation{map[string]string{}, map[string]string{}, map[string]map[string]string{}, map[string]map[string]string{}}
	add := func(policy string, selector any) {
		if out.selector[policy] == nil {
			out.selector[policy] = map[string]string{}
		}
		if selector == nil {
			return
		}
		for key, value := range selector.(map[string]any)["matchLabels"].(map[string]any) {
			if old, ok := out.selector[policy][key]; ok && old != value {
				t.Fatalf("%s: two selectors disagree on %s", policy, key)
			}
			out.selector[policy][key] = value.(string)
		}
	}
	for _, item := range rendered {
		policy := item["metadata"].(map[string]any)["name"].(string)
		spec, _ := item["spec"].(map[string]any)
		switch item["kind"] {
		case "ValidatingAdmissionPolicy":
			add(policy, spec["matchConstraints"].(map[string]any)["namespaceSelector"])
			out.match[policy] = spec["matchConditions"].([]any)[0].(map[string]any)["expression"].(string)
			expressions := []string{}
			out.checks[policy] = map[string]string{}
			for _, v := range spec["validations"].([]any) {
				check := v.(map[string]any)
				expressions = append(expressions, "("+check["expression"].(string)+")")
				out.checks[policy][check["message"].(string)] = check["expression"].(string)
			}
			out.validation[policy] = strings.Join(expressions, " && ")
		case "ValidatingAdmissionPolicyBinding":
			if resources, ok := spec["matchResources"].(map[string]any); ok {
				add(policy, resources["namespaceSelector"])
			} else {
				add(policy, nil)
			}
		}
	}
	return out
}

// installationSelectors gives the combined namespace selector of each policy
// and its binding: a namespace must match both.
func installationSelectors(i installation) map[string]map[string]string { return i.selector }

func selects(selector, labels map[string]string) bool {
	for key, value := range selector {
		if labels[key] != value {
			return false
		}
	}
	return true
}

func evalCEL(t *testing.T, expression string, vars map[string]any) bool {
	t.Helper()
	admitted, err := evalCELOutcome(t, expression, vars)
	if err != nil {
		t.Fatal(err)
	}
	return admitted
}

// evalCELOutcome compiles expression as Kubernetes admission CEL and evaluates it with vars. It gives the error of
// the evaluation, which failurePolicy Fail turns into a deny, and fails the test when the expression does not compile.
func evalCELOutcome(t *testing.T, expression string, vars map[string]any) (bool, error) {
	t.Helper()
	// Kubernetes admission CEL holds the string extension library at version 2 (substring of a peer binding's
	// subject namespace). A later version could let a policy pass here that does not compile in the cluster.
	options := []cel.EnvOption{ext.Strings(ext.StringsVersion(2))}
	for name := range vars {
		options = append(options, cel.Variable(name, cel.DynType))
	}
	env, err := cel.NewEnv(options...)
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := env.Compile(expression)
	if issues.Err() != nil {
		t.Fatal(issues.Err())
	}
	program, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]any{}
	for name, value := range vars {
		encoded, _ := json.Marshal(value)
		var decoded any
		_ = json.Unmarshal(encoded, &decoded)
		plain[name] = decoded
	}
	out, _, err := program.Eval(plain)
	if err != nil {
		return false, err
	}
	return out == types.True, nil
}

func evalMatch(t *testing.T, expression string, obj, old, request object) bool {
	return evalCEL(t, expression, map[string]any{"object": obj, "oldObject": old, "request": request})
}

// evalValidation evaluates a validation with the composed variable o equal to
// the request object.
func evalValidation(t *testing.T, expression string, obj, namespace, request object) bool {
	return evalCEL(t, strings.ReplaceAll(expression, "variables.o", "object"), map[string]any{"object": obj, "namespaceObject": namespace, "request": request})
}

func TestAllocationMissingNamespaceData(t *testing.T) {
	t.Run("ST-SUP-RC26-OC09-T03 Missing namespace data denies the request", func(t *testing.T) {
		config, err := allocationConfig(isolatedAllocationContext())
		if err != nil {
			t.Fatal(err)
		}
		items, err := allocationObjects(config)
		if err != nil {
			t.Fatal(err)
		}
		marker := strings.Repeat("a", 32)
		a := renderInstallation(t, config, items, "install-a", marker)
		p := config.Profiles[0]
		base := "install-a." + config.Allocator
		allocated := p.Prefix + "12345678"
		ownLabels := object{KeyPrefix + "allocator": marker, KeyPrefix + "allocation-profile": p.Name, p.OwnerLabel: "owner-1", "app.kubernetes.io/managed-by": p.Manager}
		account := "sa-" + marker + "-" + strings.Repeat("b", 26)
		namespace := func(without string) object {
			labels := object{"kubernetes.io/metadata.name": allocated, "pod-security.kubernetes.io/enforce": allocationPodSecurityLevel(p)}
			for key, value := range ownLabels {
				labels[key] = value
			}
			delete(labels, without)
			annotations := object{}
			for _, alias := range allocationAccountIdentities(p) {
				annotations[allocationServiceAccountPrefix+alias] = account
			}
			return object{"metadata": object{"name": allocated, "labels": labels, "annotations": annotations}}
		}
		allocator := object{"username": "system:serviceaccount:install-a:" + config.Allocator}
		proof := object{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
			"metadata": object{"name": "stego-" + marker + "-proof", "namespace": allocated, "labels": ownLabels},
			"roleRef":  object{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": base + ".proof"},
			"subjects": []any{object{"kind": "ServiceAccount", "name": config.Allocator, "namespace": "install-a"}}}
		serviceAccount := object{"metadata": object{"name": account, "namespace": allocated, "labels": ownLabels}, "automountServiceAccountToken": false}
		pod := object{"metadata": object{"name": "worker", "namespace": allocated}, "spec": object{}}
		cases := []struct {
			policy, message, without string
			object, request          object
		}{
			{base + ".allocation", "Binding must match its allocated namespace", p.OwnerLabel, proof, object{"operation": "CREATE", "namespace": allocated, "name": "stego-" + marker + "-proof", "resource": object{"resource": "rolebindings"}, "userInfo": allocator}},
			{base + ".resources", "", p.OwnerLabel, proof, object{"operation": "UPDATE", "namespace": allocated, "name": "stego-" + marker + "-proof", "resource": object{"resource": "rolebindings"}, "userInfo": allocator}},
			{base + ".service-accounts", "ServiceAccount identity must match its allocation owner", p.OwnerLabel, serviceAccount, object{"operation": "CREATE", "namespace": allocated, "resource": object{"resource": "serviceaccounts"}, "userInfo": allocator}},
			{base + ".account-issuers", "ServiceAccount issuer must match its namespace allocator", KeyPrefix + "allocator", serviceAccount, object{"operation": "CREATE", "namespace": allocated, "resource": object{"resource": "serviceaccounts"}, "userInfo": allocator}},
			{base + ".pods." + p.Name, "Pod requires a current allocation with its declared Pod security", p.OwnerLabel, pod, object{"operation": "CREATE", "namespace": allocated, "resource": object{"resource": "pods"}}},
		}
		for _, c := range cases {
			expression, ok := a.checks[c.policy][c.message]
			if c.message == "" && len(a.checks[c.policy]) == 1 {
				for _, only := range a.checks[c.policy] {
					expression, ok = only, true
				}
			}
			if !ok {
				t.Fatalf("%s has no validation %q", c.policy, c.message)
			}
			if !evalValidation(t, expression, c.object, namespace(""), c.request) {
				t.Fatalf("%s: the request is not admitted with complete namespace data", c.policy)
			}
			if evalValidation(t, expression, c.object, nil, c.request) {
				t.Fatalf("%s: the request is admitted with namespaceObject null", c.policy)
			}
			if evalValidation(t, expression, c.object, namespace(c.without), c.request) {
				t.Fatalf("%s: the request is admitted in a namespace without %s", c.policy, c.without)
			}
		}
	})
}
