package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
)

// stego registry promote (ST-SUP-UC06): the project of ST-SUP-TD02 pins the common and the local registry, and the
// component local-a (beta) of the local registry is copied into a checkout of the common registry.

// promoteCheckout clones the common registry of the fixture into a new folder, the checkout that promote writes into.
func promoteCheckout(t *testing.T, f *supplyingFixture) string {
	t.Helper()
	checkout := filepath.Join(t.TempDir(), "common-checkout")
	git(t, filepath.Dir(checkout), "clone", "-q", f.common, checkout)
	return checkout
}

// promoteRun runs stego registry promote in the fixture's project.
func promoteRun(t *testing.T, f *supplyingFixture, args ...string) composeRun {
	t.Helper()
	return f.runStegoIn(t, f.project, nil, append([]string{"registry", "promote"}, args...)...)
}

// promotedDigest gives the component digest of a component in a registry folder.
func promotedDigest(t *testing.T, folder, name string) string {
	t.Helper()
	files, err := registry.CaptureInputFiles(folder)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := compiler.ComponentDigest(files, name)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// withoutLifecycleLines gives a component.yaml without its top-level stage and sunset lines.
func withoutLifecycleLines(data []byte) string {
	var kept []string
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if !strings.HasPrefix(line, "stage:") && !strings.HasPrefix(line, "sunset:") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "")
}

// promotedStage gives the stage of a component of a registry folder, as the registry loads it.
func promotedStage(t *testing.T, folder, name string) string {
	t.Helper()
	reg, err := registry.LoadDirectories(folder)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Component(name) == nil {
		t.Fatalf("the registry %s holds no component %s", folder, name)
	}
	return string(reg.Component(name).Stage)
}

func TestRegistryPromote(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC06-R01-T01 Promotion copies the component at its exact digest, with the config schema, the ports, the slots, the output contracts and the generator unchanged", func(t *testing.T) {
		f := newSupplyingFixture(t)
		// local-a carries a slot contract and template data beside its declaration.
		f.localSHA = commitRegistry(t, f.local, map[string]string{
			"components/local-a/templates/local.go.tmpl": "package {{service}}\n",
			"components/local-a/contracts/local.yaml":    "kind: contract\npromises: [one]\n",
			"components/local-a/README.md":               "# local-a\n",
		})
		registryProject(t, f.project, "", pinned(f.common, f.commonSHA), pinned(f.local, f.localSHA))
		local := promotedDigest(t, f.local, "local-a")
		checkout := promoteCheckout(t, f)
		output := promoteRun(t, f, "local-a", "--to", checkout).accepted(t)
		if !strings.Contains(output, "local-a") || !strings.Contains(output, local) {
			t.Fatalf("promote does not print the component and its digest %s:\n%s", local, output)
		}
		// A file that is no registry input is not copied, and promote names it (sec-82 G5).
		if !strings.Contains(output, "not copied (no registry input): components/local-a/README.md") {
			t.Fatalf("promote does not name the README.md it did not copy:\n%s", output)
		}
		if copied := promotedDigest(t, checkout, "local-a"); copied != local {
			t.Fatalf("the copy has the digest %s, want %s", copied, local)
		}
		source := filepath.Join(f.local, "components", "local-a")
		count := 0
		if err := filepath.WalkDir(source, func(file string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			relative, _ := filepath.Rel(source, file)
			if relative == "README.md" {
				return nil
			}
			count++
			want, _ := os.ReadFile(file)
			got, err := os.ReadFile(filepath.Join(checkout, "components", "local-a", relative))
			if err != nil {
				t.Fatalf("the copy holds no %s: %v", relative, err)
			}
			if relative == "component.yaml" {
				if withoutLifecycleLines(got) != withoutLifecycleLines(want) {
					t.Fatalf("component.yaml differs in more than the stage and the sunset:\n%s\nwant:\n%s", got, want)
				}
			} else if !bytes.Equal(got, want) {
				t.Fatalf("the copy of %s differs from the local file", relative)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if count != 3 {
			t.Fatalf("the local component has %d files, want 3", count)
		}
	})
	t.Run("ST-SUP-UC06-R01-T02 Promotion of a name that the common registry holds is refused, naming it", func(t *testing.T) {
		f := newSupplyingFixture(t)
		checkout := promoteCheckout(t, f)
		// The common registry got a component local-a after the project's pin.
		commitRegistry(t, checkout, map[string]string{"components/local-a/component.yaml": strings.Replace(strings.Replace(commonRegistryFiles()["components/extra-a/component.yaml"], "extra-a", "local-a", 1), "internal/extra", "internal/common-local", 1)})
		before := git(t, checkout, "status", "--porcelain")
		head := git(t, checkout, "rev-parse", "HEAD")
		promoteRun(t, f, "local-a", "--to", checkout).refused(t, "local-a", "holds a component named local-a already")
		if after := git(t, checkout, "status", "--porcelain"); after != before || git(t, checkout, "rev-parse", "HEAD") != head {
			t.Fatalf("the refused promotion changed the checkout:\n%s", after)
		}
	})
	t.Run("ST-SUP-UC06-R02-T01 A promoted component enters at alpha, whatever its local stage", func(t *testing.T) {
		f := newSupplyingFixture(t)
		checkout := promoteCheckout(t, f)
		promoteRun(t, f, "local-a", "--to", checkout).accepted(t)
		if stage := promotedStage(t, checkout, "local-a"); stage != "alpha" {
			t.Fatalf("the copy of local-a at beta is at %s, want alpha", stage)
		}
		// local-a at ga, with no sunset: its promotion takes the sunset date it is given (ST-SUP-Q248).
		files := localRegistryFiles()
		files["components/local-a/component.yaml"] = strings.Replace(files["components/local-a/component.yaml"], "stage: beta\nsunset: "+daysFromToday(60)+"\n", "stage: ga\n", 1)
		f.localSHA = commitRegistry(t, f.local, files)
		registryProject(t, f.project, "", pinned(f.common, f.commonSHA), pinned(f.local, f.localSHA))
		second := promoteCheckout(t, f)
		promoteRun(t, f, "local-a", "--to", second).refused(t, "local-a", "ga", "--sunset")
		promoteRun(t, f, "local-a", "--to", second, "--sunset", daysFromToday(90)).accepted(t)
		if stage := promotedStage(t, second, "local-a"); stage != "alpha" {
			t.Fatalf("the copy of local-a at ga is at %s, want alpha", stage)
		}
	})
	t.Run("ST-SUP-UC06-R03-T01 Promotion changes only the given checkout, and makes no commit or push", func(t *testing.T) {
		f := newSupplyingFixture(t)
		checkout := promoteCheckout(t, f)
		commonRefs, checkoutHead := git(t, f.common, "for-each-ref"), git(t, checkout, "rev-parse", "HEAD")
		commonStatus := git(t, f.common, "status", "--porcelain")
		promoteRun(t, f, "local-a", "--to", checkout).accepted(t)
		if status := git(t, checkout, "status", "--porcelain", "--untracked-files=all"); !strings.Contains(status, "?? components/local-a/component.yaml") {
			t.Fatalf("the checkout does not hold the copy as an uncommitted change:\n%s", status)
		}
		if head := git(t, checkout, "rev-parse", "HEAD"); head != checkoutHead {
			t.Fatalf("promote moved the checkout from %s to %s", checkoutHead, head)
		}
		if refs := git(t, f.common, "for-each-ref"); refs != commonRefs || git(t, f.common, "status", "--porcelain") != commonStatus {
			t.Fatalf("promote changed the common registry's repository:\n%s", refs)
		}
	})
}

func TestRegistryPromoteSourceFolder(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC06-R03-T03 Promotion into a folder that the project's composition reads is refused, and the folder does not change", func(t *testing.T) {
		f := newSupplyingFixture(t)
		// A plain-folder registry that STEGO_REGISTRY names: a copy of the common registry with local-a beside it.
		plain := filepath.Join(t.TempDir(), "plain-registry")
		git(t, filepath.Dir(plain), "clone", "-q", f.local, plain)
		before := git(t, plain, "status", "--porcelain", "--untracked-files=all")
		// The folder itself, a folder inside it, a folder that holds it, a symbolic link to it and a path relative to
		// the project (sec-82b H1).
		link := filepath.Join(t.TempDir(), "link-to-plain")
		if err := os.Symlink(plain, link); err != nil {
			t.Fatal(err)
		}
		relative, err := filepath.Rel(f.project, plain)
		if err != nil {
			t.Fatal(err)
		}
		for _, to := range []string{plain, filepath.Join(plain, "components"), filepath.Dir(plain), link, relative} {
			run := f.runStegoIn(t, f.project, []string{"STEGO_REGISTRY=" + plain}, "registry", "promote", "local-a", "--to", to)
			run.refused(t, "is, holds or lies inside", "registry source", "separate checkout")
		}
		if after := git(t, plain, "status", "--porcelain", "--untracked-files=all"); after != before {
			t.Fatalf("the refused promotion changed the registry folder:\n%s", after)
		}
	})
}

func TestRegistryPromoteFlow(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC06-FL-T A service author promotes a local component, and after review it is in the common registry at alpha", func(t *testing.T) {
		f := newSupplyingFixture(t)
		checkout := promoteCheckout(t, f)
		output := promoteRun(t, f, "local-a", "--to", checkout).accepted(t)
		if !strings.Contains(output, "components/local-a/component.yaml") || !strings.Contains(output, "alpha") {
			t.Fatalf("promote does not print what it copied:\n%s", output)
		}
		// The platform engineer reviews and accepts the change: it is committed and reaches the common registry.
		git(t, checkout, "add", "-A")
		git(t, checkout, "commit", "-q", "-m", "promote local-a")
		git(t, f.common, "pull", "-q", "--ff-only", checkout, "HEAD")
		accepted := git(t, f.common, "rev-parse", "HEAD")
		registryProject(t, f.project, "", pinned(f.common, accepted))
		composed := f.compose(t).accepted(t)
		if !strings.Contains(composed, "component local-a") {
			t.Fatalf("the active set does not hold local-a from the common registry:\n%s", composed)
		}
		if stage := promotedStage(t, f.common, "local-a"); stage != "alpha" {
			t.Fatalf("local-a is at %s in the common registry, want alpha", stage)
		}
	})
}

// promotedComponent is the component that the pin move of ST-GEN-UC11 takes to the common registry: audit-log, which
// the audit setting of the small service selects. A promoted component enters the common registry at alpha
// (ST-SUP-UC06-R02), and an archetype or a mixin includes only ga components (ST-SUP-SP01), so the component is one
// that no archetype or mixin includes, as component A (jwt-auth, the default_auth of rest-crud) is not.
const promotedComponent = "audit-log"

// splitRegistry makes, from the registry copy of the small service at R1, a common registry that does not hold the
// promoted component and a team's local registry that holds only that component, at beta with a sunset date, each
// in its own repository. It gives the two repositories, their commits and the sunset date.
func splitRegistry(t *testing.T, s *smallService) (common, commonSHA, local, localSHA, sunset string) {
	t.Helper()
	common = filepath.Join(t.TempDir(), "common-registry")
	git(t, filepath.Dir(common), "clone", "-q", s.registry, common)
	git(t, common, "checkout", "-q", "-B", "main", s.r1)
	commonSHA = commitRegistry(t, common, map[string]string{"components/" + promotedComponent: ""})
	local = filepath.Join(t.TempDir(), "local-registry")
	if err := os.MkdirAll(filepath.Join(local, "components"), 0o755); err != nil {
		t.Fatal(err)
	}
	source := s.registryAt(t, s.r1)
	if output, err := exec.Command("cp", "-a", filepath.Join(source, "components", promotedComponent), filepath.Join(local, "components", promotedComponent)).CombinedOutput(); err != nil {
		t.Fatalf("copy %s: %v\n%s", promotedComponent, err, output)
	}
	definition := filepath.Join(local, "components", promotedComponent, "component.yaml")
	data, err := os.ReadFile(definition)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "\nstage: ga\n") {
		t.Fatalf("%s is not ga in the registry copy:\n%s", promotedComponent, data)
	}
	sunset = daysFromToday(90)
	writeFile(t, filepath.Dir(definition), "component.yaml", strings.Replace(string(data), "\nstage: ga\n", "\nstage: beta\nsunset: "+sunset+"\n", 1), 0o644)
	git(t, local, "init", "-q")
	localSHA = commitRegistry(t, local, nil)
	return common, commonSHA, local, localSHA, sunset
}

func TestRegistryPromotePinMove(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC11-R01-T01 Moving the pin to the promoted component with the same digest changes no generated file", func(t *testing.T) {
		s := newSmallService(t)
		common, commonSHA, local, localSHA, sunset := splitRegistry(t, s)
		// The service builds the component from the team's local registry, at beta, which its declaration accepts by
		// name. Its first apply on these pins records go.mod as it writes it, so a second apply settles the record
		// (as in ST-DIS-UC04-R01-T01).
		registryProject(t, s.service, "", pinned(common, commonSHA), pinned(local, localSHA))
		s.write(t, "service.yaml", smallServiceDeclaration+"experimental_acceptances:\n  - {component: "+promotedComponent+", accepted_until: "+sunset+", reason: the team's own audit component until the platform team accepts it}\n")
		s.must(t, "apply")
		s.must(t, "apply")
		if plan := s.must(t, "plan"); !strings.Contains(plan, "No changes") && !strings.Contains(plan, "0 to generate, 0 to update, 0 to delete") {
			t.Fatalf("the record on the local pin does not settle:\n%s", plan)
		}
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "--allow-empty", "-m", "the component from the local registry")
		before := tree(t, filepath.Join(s.service, "out"))
		digest := pinnedDigest(t, s, promotedComponent)

		// The service author promotes the component into a checkout of the common registry; the platform engineer
		// accepts it, and the common registry holds it at alpha and at the same digest.
		checkout := filepath.Join(t.TempDir(), "common-checkout")
		git(t, filepath.Dir(checkout), "clone", "-q", common, checkout)
		s.must(t, "registry", "promote", promotedComponent, "--to", checkout)
		git(t, checkout, "add", "-A")
		git(t, checkout, "commit", "-q", "-m", "promote "+promotedComponent)
		git(t, common, "pull", "-q", "--ff-only", checkout, "HEAD")
		accepted := git(t, common, "rev-parse", "HEAD")
		if promoted := promotedDigest(t, common, promotedComponent); promoted != digest {
			t.Fatalf("the common registry holds %s at the digest %s, and the service applied it at %s", promotedComponent, promoted, digest)
		}

		// The service moves its pin to the promoted component: the common registry alone.
		registryProject(t, s.service, "", pinned(common, accepted))
		plan := s.must(t, "plan")
		if !strings.Contains(plan, "No changes") && !strings.Contains(plan, "0 to generate, 0 to update, 0 to delete") {
			t.Errorf("stego plan lists generated files to change after the pin move:\n%s", plan)
		}
		s.must(t, "apply")
		after := tree(t, filepath.Join(s.service, "out"))
		for name, sum := range before {
			if after[name] != sum {
				t.Errorf("the pin move changed out/%s", name)
			}
		}
		for name := range after {
			if _, held := before[name]; !held {
				t.Errorf("the pin move wrote out/%s", name)
			}
		}
		if moved := pinnedDigest(t, s, promotedComponent); moved != digest {
			t.Errorf("the record holds %s at the digest %s after the pin move, want %s", promotedComponent, moved, digest)
		}
		if stdout, stderr, err := s.stego(t, "drift"); err != nil {
			t.Errorf("stego drift after the pin move: %v\n%s%s", err, stdout, stderr)
		}
	})
}
