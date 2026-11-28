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
