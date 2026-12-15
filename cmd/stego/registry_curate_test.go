package main

import (
	"strings"
	"testing"
)

// The tests of stego registry curate (ST-SUP-CLI13, ST-SUP-UC03, ST-SUP-UC09, ST-SUP-UC10) on the common registry of
// ST-SUP-TD01, whose archetype svc-arch names tenancy and audit-log as its default concerns.

// curatedArchetype is the archetype svc-arch of ST-SUP-TD01 with its default concerns, after each change of a line
// to its replacement.
func curatedArchetype(changes ...string) string {
	text := commonRegistryFiles()["archetypes/svc-arch/archetype.yaml"] + "default_concerns: [tenancy, audit-log]\n"
	for i := 0; i+1 < len(changes); i += 2 {
		if !strings.Contains(text, changes[i]) {
			panic("the archetype svc-arch holds no " + changes[i])
		}
		text = strings.Replace(text, changes[i], changes[i+1], 1)
	}
	return text
}

// storeLike is the declaration of store-a of ST-SUP-TD01 restated as another component: its name, its own namespace,
// the port it provides and its stage, with a sunset 60 days after today below ga.
func storeLike(name, port, stage string) string {
	text := commonRegistryFiles()["components/store-a/component.yaml"]
	text = strings.Replace(text, "name: store-a\n", "name: "+name+"\n", 1)
	text = strings.Replace(text, "output_namespace: internal/store\n", "output_namespace: internal/"+strings.ReplaceAll(name, "-", "")+"\n", 1)
	text = strings.Replace(text, "provides: [store-port]", "provides: ["+port+"]", 1)
	text = strings.Replace(text, "    store-port: inbound", "    "+port+": inbound", 1)
	if stage != "ga" {
		text = strings.Replace(text, "stage: ga\n", "stage: "+stage+"\nsunset: "+daysFromToday(60)+"\n", 1)
	}
	return text
}

// curate runs stego registry curate on the folder of svc-arch in the checkout.
func (f *authoringFixture) curate(t *testing.T) composeRun {
	t.Helper()
	return f.runAuthoring(t, f.root, nil, "registry", "curate", "archetypes/svc-arch")
}

func TestRegistryCurate(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC03-R01-T01 A required port with no provider is refused, naming the port and the component that requires it", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, map[string]string{"archetypes/svc-arch/archetype.yaml": curatedArchetype("  - auth-a\n", "")})
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.curate(t) }, "svc-arch", "auth-port", "api-a")
	})
	t.Run("ST-SUP-UC03-R01-T02 A required port with two providers and no default provider is refused, naming the port, both providers and the component that requires it", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, map[string]string{
			"components/store-b/component.yaml":  storeLike("store-b", "store-port", "ga"),
			"archetypes/svc-arch/archetype.yaml": curatedArchetype("  - store-a\n", "  - store-a\n  - store-b\n", "  store-port: store-a\n", ""),
		})
		run := f.refusedUnchanged(t, true, nil, func() composeRun { return f.curate(t) }, "svc-arch", "store-port", "store-a", "store-b", "api-a")
		if !strings.Contains(run.stderr, "more than one provider") {
			t.Fatalf("the refusal does not say that the port has more than one provider:\n%s", run.stderr)
		}
		// The same archetype with store-a as the default provider of store-port is accepted.
		f.putFiles(t, map[string]string{"archetypes/svc-arch/archetype.yaml": curatedArchetype("  - store-a\n", "  - store-a\n  - store-b\n")})
		out := f.curate(t).accepted(t)
		for _, line := range []string{"Accepted the archetype svc-arch", "port store-port: provided by store-a", "port auth-port: provided by auth-a", "default concerns: tenancy, audit-log"} {
			if !strings.Contains(out, line) {
				t.Fatalf("the output does not hold %q:\n%s", line, out)
			}
		}
	})
	t.Run("ST-SUP-UC09-R02-T01 A default provider below ga is refused, naming the port and each provider with its stage and the conformance suite it has not passed", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, map[string]string{
			"ports/store-port-b/port.yaml": "kind: port\nname: store-port-b\nundertakes: Stores and reads one entity by its identity, a second way.\n" +
				"fields:\n  - name: id\n    meaning: The identity of the entity.\nconformance: conformance/store-port-b\n",
			"conformance/store-port-b/suite.yaml": "kind: suite\nport: store-port-b\n",
			"components/store-b/component.yaml":   storeLike("store-b", "store-port-b", "beta"),
			"components/store-c/component.yaml":   storeLike("store-c", "store-port-b", "alpha"),
			"archetypes/svc-arch/archetype.yaml":  curatedArchetype("  auth-port: auth-a\n", "  auth-port: auth-a\n  store-port-b: store-b\n"),
		})
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.curate(t) }, "svc-arch", "store-port-b",
			"store-b (beta), which has not passed the conformance suite conformance/store-port-b of store-port-b",
			"store-c (alpha), which has not passed the conformance suite conformance/store-port-b of store-port-b")
	})
	t.Run("ST-SUP-UC09-R02-T02 A ga second provider chosen as the default provider of a port is accepted and printed as its provider", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, map[string]string{
			"components/store-b/component.yaml":  storeLike("store-b", "store-port", "ga"),
			"archetypes/svc-arch/archetype.yaml": curatedArchetype("  - store-a\n", "  - store-a\n  - store-b\n", "  store-port: store-a\n", "  store-port: store-b\n"),
		})
		out := f.curate(t).accepted(t)
		if !strings.Contains(out, "port store-port: provided by store-b\n") {
			t.Fatalf("the output does not print store-b as the provider of store-port:\n%s", out)
		}
	})
	t.Run("ST-SUP-UC10-R05-T01 A default concern below ga is refused, naming the component and its stage", func(t *testing.T) {
		f := newAuthoringFixture(t)
		beta := strings.Replace(commonRegistryFiles()["components/tenancy/component.yaml"], "stage: ga\n", "stage: beta\nsunset: "+daysFromToday(60)+"\n", 1)
		f.putFiles(t, map[string]string{
			"components/tenancy/component.yaml":  beta,
			"archetypes/svc-arch/archetype.yaml": curatedArchetype(),
		})
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.curate(t) }, "svc-arch", "tenancy (beta)")
		// tenancy named only as a default concern, and not as a component of the archetype, is refused by curate's
		// own check of the default concerns.
		f.putFiles(t, map[string]string{"archetypes/svc-arch/archetype.yaml": curatedArchetype("  - tenancy\n", "")})
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.curate(t) }, "svc-arch", "the default concern tenancy is beta")
	})
}
