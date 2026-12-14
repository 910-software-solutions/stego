package namespaceallocation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesworkload"
)

// noMaintenance stops the automatic maintenance of git in the test repositories (as in cmd/stego): from git 2.4x a
// commit can start a maintenance in the background, which makes and removes .git/objects/maintenance.lock while a
// test reads or copies the repository, and which can outlive the test (ST-STD-LOCAL-R05-T11).
var noMaintenance = []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}

// field reads a nested field of a decoded object by the keys given.
func field(value any, keys ...string) any {
	for _, key := range keys {
		object, _ := value.(map[string]any)
		value = object[key]
	}
	return value
}

// rpcContext is the kubernetes-service context of the base tests with a worker and an RPC process.
func rpcContext() gen.Context {
	c := workerContext()
	c.PeerNamespaces["grpc-application"] = "rpcapi"
	c.PeerConfigs = map[string]map[string]any{"grpc-application": {"processes": []any{map[string]any{"name": "records", "factory_package": "internal/records"}}}}
	c.ComponentConfig["rpc_processes"] = []any{map[string]any{"name": "records", "component": "grpc-application", "process": "records", "network_peers": []any{map[string]any{"direction": "ingress", "namespace": "self", "pod_label": "app", "pod_value": "client", "port": 9090, "protocol": "TCP"}}}}
	return c
}

// allocatorRules gives every rule of every ClusterRole that the rendered allocator manifest of a declaration binds to
// the allocator.
func allocatorRules(t *testing.T, c gen.Context) []map[string]any {
	t.Helper()
	files, _, err := generate(c)
	if err != nil {
		t.Fatal(err)
	}
	var rules []map[string]any
	for _, f := range files {
		if f.Path != "deploy/render/worker-queue.json.tmpl" {
			continue
		}
		tmpl, err := template.New("manifest").Funcs(template.FuncMap{"allocationID": func(string, string) string { return strings.Repeat("0", 32) }}).Parse(string(f.Content))
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := tmpl.Execute(&b, struct {
			Namespace, Image string
			FSGroup          int
		}{"allocation-check", "registry.test/widget@sha256:" + strings.Repeat("a", 64), 10001}); err != nil {
			t.Fatal(err)
		}
		var doc struct{ Items []map[string]any }
		if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		// The roles that a ClusterRoleBinding or a RoleBinding binds to the allocator's ServiceAccount, widget-queue,
		// whatever kind of role it refers to. The declared allocation roles are ClusterRoles too, which the allocator
		// grants to other accounts with the verb bind and holds no rule of itself: bind lets it make a binding of
		// the role for another account, not use the role, so they are not its own rules (review of #503, L7).
		bound := map[string]bool{}
		for _, item := range doc.Items {
			if item["kind"] != "ClusterRoleBinding" && item["kind"] != "RoleBinding" {
				continue
			}
			subjects, _ := item["subjects"].([]any)
			for _, subject := range subjects {
				if field(subject, "kind") == "ServiceAccount" && field(subject, "name") == "widget-queue" {
					bound[fmt.Sprint(field(item, "roleRef", "kind"))+"/"+fmt.Sprint(field(item, "roleRef", "name"))] = true
				}
			}
		}
		for _, item := range doc.Items {
			kind := fmt.Sprint(item["kind"])
			if (kind != "ClusterRole" && kind != "Role") || !bound[kind+"/"+fmt.Sprint(field(item, "metadata", "name"))] {
				continue
			}
			// An aggregated role takes the rules of every role that its selector matches, so no rule list of the
			// manifest bounds it.
			if item["aggregationRule"] != nil {
				t.Fatalf("the allocator holds the aggregated role %v", field(item, "metadata", "name"))
			}
			items, _ := item["rules"].([]any)
			for _, rule := range items {
				object, ok := rule.(map[string]any)
				if !ok {
					t.Fatalf("the role %v holds a rule that is not an object: %v", field(item, "metadata", "name"), rule)
				}
				rules = append(rules, object)
			}
		}
	}
	if len(rules) == 0 {
		t.Fatal("the allocator manifest holds no ClusterRole rule")
	}
	return rules
}

func TestAllocatorHasNoSecretAccess(t *testing.T) {
	declarations := map[string]func() gen.Context{"plain": allocationContext, "isolated": isolatedAllocationContext, "network-isolated": networkProfileContext, "peer": peerAllocationContext}
	strings := func(value any) []string {
		var out []string
		for _, item := range value.([]any) {
			out = append(out, item.(string))
		}
		return out
	}
	t.Run("ST-SUP-RC15-OC22-T01 No allocator ClusterRole grants access to Secrets", func(t *testing.T) {
		for name, declare := range declarations {
			for _, rule := range allocatorRules(t, declare()) {
				if rule["resources"] != nil && slices.Contains(strings(rule["resources"]), "secrets") {
					t.Fatalf("%s: the rule %v names secrets", name, rule)
				}
			}
		}
	})
	t.Run("ST-SUP-RC15-OC22-T02 No allocator ClusterRole holds a wildcard that would cover Secrets", func(t *testing.T) {
		for name, declare := range declarations {
			for _, rule := range allocatorRules(t, declare()) {
				if rule["resources"] == nil {
					continue
				}
				groups := []string{}
				if rule["apiGroups"] != nil {
					groups = strings(rule["apiGroups"])
				}
				for _, resource := range strings(rule["resources"]) {
					if (resource == "*" || resource == "*/*") && (slices.Contains(groups, "") || slices.Contains(groups, "*")) {
						t.Fatalf("%s: the rule %v grants every core resource", name, rule)
					}
					if covers, _ := path.Match(resource, "secrets"); covers && resource != "secrets" && (len(groups) == 0 || slices.Contains(groups, "") || slices.Contains(groups, "*")) {
						t.Fatalf("%s: the rule %v holds the pattern %q that covers secrets", name, rule, resource)
					}
				}
			}
		}
	})
}

// stegoKeys gives each label or annotation key of the STEGO key space that the text holds: the keys that start with
// stego. and a domain, in any quoting.
var stegoKeyPattern = regexp.MustCompile(`stego\.[a-z0-9.-]+/[A-Za-z0-9_.{}-]*`)

// oldPrefixAllowed are the only lines of the tracked files outside data/ that may hold the old key prefix: the
// release note and the check of docs/upgrade.md, which tell an operator to look for namespaces with the old labels.
// A line is named by its file and its text.
var oldPrefixAllowed = map[string]bool{
	"docs/upgrade.md:   kubectl --context <context> get ns -l stego" + ".dev/allocator":          true,
	"docs/upgrade.md:   kubectl --context <context> get ns -l stego" + ".dev/allocation-profile": true,
}

// upgradeRowStart is the start of the release row of docs/upgrade.md for the new key prefix, which names the old
// prefix in its text.
const upgradeRowStart = "| - | - | STEGO commit 955d242c7 of pull request #506 (the archetype versions stay 3.262.0, 1.262.0 and 1.262.0) | kubernetes-service 1.31.0 and kubernetes-workload 1.1.0"

// upgradeRowText is the one text of that row after its start: an old key in a changed row is no longer the row.
const upgradeRowText = ", which only browser-service holds, or a declaration that selects them. Each label and annotation key that STEGO writes starts with `stego.jsell-rh.github.io/` and not with `stego" + ".dev/`: `config-sha256`, `allocator`, `allocation-profile`, `allocation-network-endpoints`, `network-spec-sha256` and `service-account-<alias>`, and the capability paths of the namespace allocator. The admission policies and the allocator select only the new keys. A namespace that an allocator of an earlier release made keeps the old labels, and loses the protection of the policies and the ownership of the allocator. The Pods restart once, because the key of the configuration digest annotation changes. | [Upgrade over the old label keys](#upgrade-over-the-old-label-keys) |"

// upgradeRow gives the exact release row, and fails the test unless docs/upgrade.md holds it once.
func upgradeRow(t *testing.T, root string) string {
	t.Helper()
	row := upgradeRowStart + upgradeRowText
	data, err := os.ReadFile(filepath.Join(root, "docs", "upgrade.md"))
	if err != nil || strings.Count(string(data), row+"\n") != 1 {
		t.Fatalf("docs/upgrade.md does not hold the release row of the new key prefix once, as written: %v", err)
	}
	return row
}

// oldPrefixLines gives each line of a tracked file of the checkout at root, outside data/, that holds the old key
// prefix and that oldPrefixAllowed does not name, and the release row of docs/upgrade.md when it names the old
// prefix in more than its stated places. It fails the test when git cannot read the checkout: git grep exits 1 when
// no line matches and 0 when one does; any other end, such as 128 outside a checkout, is no reading.
func oldPrefixLines(t *testing.T, root string) []string {
	t.Helper()
	list := exec.Command("git", slices.Concat(noMaintenance, []string{"grep", "-I", "--no-color", "stego" + ".dev", "--", ".", ":!data"})...)
	list.Dir = root
	output, err := list.Output()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return nil
	default:
		t.Fatalf("git grep could not read the checkout at %s: %v", root, err)
	}
	var faults []string
	for _, line := range strings.Split(strings.TrimRight(string(output), "\n"), "\n") {
		if oldPrefixAllowed[line] || line == "docs/upgrade.md:"+upgradeRow(t, root) {
			continue
		}
		faults = append(faults, line)
	}
	return faults
}

func TestKeyPrefix(t *testing.T) {
	t.Run("ST-SUP-RC15-OC46-T01 The emitted manifests and scripts write and reserve only keys of the STEGO prefix", func(t *testing.T) {
		contexts := map[string]gen.Context{"service": rpcContext(), "allocation": allocationContext(), "network": networkProfileContext(), "peer": peerAllocationContext(), "isolated": isolatedAllocationContext()}
		keys := 0
		for name, ctx := range contexts {
			files, _, err := generate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				text := string(file.Content)
				if strings.Contains(text, "stego"+".dev") {
					t.Fatalf("%s: %s holds the old key prefix", name, file.Path)
				}
				for _, key := range stegoKeyPattern.FindAllString(text, -1) {
					keys++
					if !strings.HasPrefix(key, KeyPrefix) {
						t.Fatalf("%s: %s writes the key %q, which is not under %s", name, file.Path, key, KeyPrefix)
					}
				}
			}
		}
		// The kubernetes-workload component writes the configuration annotation of its Pods.
		workload, _, err := new(kubernetesworkload.Generator).Generate(gen.Context{OutputNamespace: "workload"})
		if err != nil {
			t.Fatal(err)
		}
		workloadKeys := 0
		for _, file := range workload {
			if strings.Contains(string(file.Content), "stego"+".dev") {
				t.Fatalf("kubernetes-workload: %s holds the old key prefix", file.Path)
			}
			for _, key := range stegoKeyPattern.FindAllString(string(file.Content), -1) {
				workloadKeys++
				if !strings.HasPrefix(key, KeyPrefix) {
					t.Fatalf("kubernetes-workload: %s writes the key %q", file.Path, key)
				}
			}
		}
		// The cluster check scripts write and select by the same keys.
		scripts, err := filepath.Glob(filepath.Join("..", "..", "..", "scripts", "*allocation*.py"))
		if err != nil || len(scripts) == 0 {
			t.Fatalf("no allocation check script: %v", err)
		}
		for _, script := range scripts {
			data, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "stego"+".dev") {
				t.Fatalf("%s holds the old key prefix", script)
			}
		}
		if faults := oldPrefixLines(t, filepath.Join("..", "..", "..")); len(faults) > 0 {
			t.Fatalf("tracked files hold the old key prefix: %v", faults)
		}
		// The prefix is one value: kubernetes-workload and the two Python constants of the cluster checks state the
		// same prefix as this component.
		if kubernetesworkload.KeyPrefix != KeyPrefix {
			t.Fatalf("kubernetes-workload states the prefix %q, this component %q", kubernetesworkload.KeyPrefix, KeyPrefix)
		}
		// Each of the two defining scripts assigns KEY_PREFIX once, to the prefix, and no other script assigns it,
		// also not through the module it loads (common.KEY_PREFIX = ...).
		assignment := regexp.MustCompile(`(?m)^[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*\.)*KEY_PREFIX[ \t]*(?::[^=]*)?=[^=]`)
		defining := map[string]bool{"check-allocation-account-identity.py": true, "check-namespace-allocation.py": true}
		allScripts, err := filepath.Glob(filepath.Join("..", "..", "..", "scripts", "*.py"))
		if err != nil || len(allScripts) == 0 {
			t.Fatalf("no script: %v", err)
		}
		for _, script := range allScripts {
			data, err := os.ReadFile(script)
			if err != nil {
				t.Fatal(err)
			}
			assignments := assignment.FindAllString(string(data), -1)
			name := filepath.Base(script)
			if !defining[name] {
				if len(assignments) > 0 {
					t.Fatalf("%s assigns KEY_PREFIX: %q; only the two defining scripts state it", name, assignments)
				}
				continue
			}
			found := regexp.MustCompile(`(?m)^KEY_PREFIX = "([^"]*)"$`).FindStringSubmatch(string(data))
			if len(assignments) != 1 || found == nil || found[1] != KeyPrefix {
				t.Fatalf("%s assigns KEY_PREFIX %d times, as %v, want once as %q", name, len(assignments), found, KeyPrefix)
			}
			delete(defining, name)
		}
		if len(defining) > 0 {
			t.Fatalf("the defining scripts %v are missing", defining)
		}
		if keys == 0 || workloadKeys == 0 {
			t.Fatalf("the emitted files hold %d STEGO keys and the workload files %d, so the test reads nothing", keys, workloadKeys)
		}
		// A declaration may not take a key under the STEGO prefix as the owner label of an allocation profile.
		for _, owner := range []string{KeyPrefix + "owner", "team." + KeyPrefix + "owner"} {
			ctx := allocationContext()
			ctx.ComponentConfig["allocation_profiles"].([]any)[0].(object)["owner_label"] = owner
			if _, _, err := generate(ctx); err == nil {
				t.Fatalf("the owner label %q under the STEGO prefix was accepted", owner)
			}
		}
		// A namespace identity label may not take a key under the STEGO prefix or a subdomain of it either.
		for _, key := range []string{KeyPrefix + "linked-id", "team." + KeyPrefix + "linked-id"} {
			ctx := allocationContext()
			ctx.ComponentConfig["allocation_profiles"].([]any)[0].(object)["identity_labels"] = []any{object{"field": "linked_id", "key": key}}
			if _, _, err := generate(ctx); err == nil {
				t.Fatalf("the identity label %q under the STEGO prefix was accepted", key)
			}
		}
		if !reservedKeyPrefix(KeyPrefix+"owner") || reservedKeyPrefix("example.test/owner") || reservedKeyPrefix("notstego.jsell-rh.github.io/owner") {
			t.Fatal("the reserved prefix is not exactly the STEGO domain and its subdomains")
		}
	})
}
