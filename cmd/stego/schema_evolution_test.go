package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// evolutionFixture is the folder of the TD04 harness: the seed of the database and the check that runs the service
// binaries of the releases on it.
const evolutionFixture = "testdata/schema_evolution"

// evolution is ST-GEN-TD04: a git repository with the commits of examples/user-management at each release, the
// service binary of each release, and the folder of the last release, where the check runs.
type evolution struct {
	repo, bin string
	// entries are the environment entries of a command in the repository, after those of localtest.GoEnv
	// (evolutionEnv).
	entries []string
	plans   map[string]string
}

// evolutionEnv gives the environment of a command in the repository of the evolution: the environment of
// localtest.GoEnv, so each go command takes the checked module cache of localtest, then the entries of the evolution
// and the entries extra.
func evolutionEnv(e *evolution, extra ...string) []string {
	return localtest.GoEnv(append(append([]string{}, e.entries...), extra...)...)
}

// The declaration of v1 of ST-GEN-TD04, by the edit of the declaration of the example: the field OrgSetting.rank.
var evolutionV1 = [2]string{"      - { name: generation, type: int64 }\n", "      - { name: generation, type: int64 }\n      - { name: rank, type: int64 }\n"}

// evolutionV1Badge is the edit of v1 of ST-GEN-TD04 for the retype whose backfill moves the 10,000 users: the required
// field User.badge, an int64, whose value names one user.
var evolutionV1Badge = [2]string{"      - { name: email, type: string, unique: true, max_length: 255 }\n",
	"      - { name: email, type: string, unique: true, max_length: 255 }\n      - { name: badge, type: int64 }\n"}

// The edits of v1 of ST-GEN-TD04 for the relate of a field: the optional field Organization.approver, which the
// public create and the update of v1 can set and change, as a release before the relationship does (walkthrough 25,
// P2-F); and the field Organization.quota, an int32 with min 0 and no max that the collection patches, which v2
// widens to an int64 (walkthrough 26, P3-RT).
var evolutionV1Approver = [][2]string{
	{"    permissions: {create: public, read: view, list: view, delete: edit}\n", "    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: edit}\n"},
	{"      - { name: description, type: string, optional: true, max_length: 1000 }\n",
		"      - { name: description, type: string, optional: true, max_length: 1000 }\n      - { name: approver, type: string, optional: true, max_length: 255 }\n" +
			"      - { name: quota, type: int32, min: 0, default: 0 }\n"},
	{"    operations: [create, read, delete, list]\n", "    operations: [create, read, update, delete, list, patch]\n    patchable: [quota]\n"},
}

// The declaration of v2 of ST-GEN-TD04, by the edits of the declaration of v1: the add of User.nickname, the retypes
// of User.badge and of OrgSetting.rank from int64 to string, the require of User.locale and the widening of the
// patchable Organization.quota from int32 to int64, each at expand. The drop and the unique of ST-GEN-TD04 v2 wait for
// their builds (interim scope of the harness, accepted by the orchestrator, 2026-11-13).
var evolutionV2 = [][2]string{
	{"      - { name: email, type: string, unique: true, max_length: 255 }\n",
		"      - { name: email, type: string, unique: true, max_length: 255 }\n      - { name: nickname, type: string, optional: true, max_length: 50 }\n" +
			"      - { name: locale, type: string, max_length: 10 }\n"},
	evolutionBadgeRetype,
	{"      - { name: rank, type: int64 }\n", "      - { name: rank, type: string, pattern: \"^-?[0-9]{1,18}$\" }\n"},
	{"      - { name: quota, type: int32, min: 0, default: 0 }\n", "      - { name: quota, type: int64, min: 0, default: 0 }\n"},
	// The example ends with its schema changes and schema history: the relax of Organization.description at expand
	// (decision ST-DECL-Q50), so the steps of v2 come after it.
	{"  - {id: organization-description-relax, kind: relax, entity: Organization, field: description, definition: searchable}\nschema_history:\n  - {change: organization-description-relax, phase: expand}\n", "  - {id: organization-description-relax, kind: relax, entity: Organization, field: description, definition: searchable}\n  - {id: user-nickname-add, kind: add, entity: User, field: nickname}\n" +
		"  - {id: user-badge-retype, kind: retype, entity: User, field: badge, from: int64, conversion: int64_to_text, inverse_conversion: text_to_int64}\n" +
		"  - {id: orgsetting-rank-retype, kind: retype, entity: OrgSetting, field: rank, from: int64, conversion: int64_to_text, inverse_conversion: text_to_int64}\n" +
		"  - {id: user-locale-require, kind: require, entity: User, field: locale, fill_value: en}\n" +
		"  - {id: organization-quota-retype, kind: retype, entity: Organization, field: quota, from: int32, definition: \"int32, min 0, default 0\", conversion: integer_to_int64, inverse_conversion: int64_to_integer}\n" +
		"schema_history:\n  - {change: organization-description-relax, phase: expand}\n  - {change: user-nickname-add, phase: expand}\n  - {change: user-badge-retype, phase: expand}\n" +
		"  - {change: orgsetting-rank-retype, phase: expand}\n  - {change: user-locale-require, phase: expand}\n  - {change: organization-quota-retype, phase: expand}\n"},
}

// evolutionBadgeRetype is the edit of the field of the retype user-badge-retype alone, with no schema change.
var evolutionBadgeRetype = [2]string{"      - { name: badge, type: int64 }\n", "      - { name: badge, type: string, pattern: \"^-?[0-9]{1,18}$\" }\n"}

// The declaration of v3 of ST-GEN-TD04, by the edit of the declaration of v2: the contract steps of the two retypes,
// the require and the widening at the end of the schema history (ST-GEN-UC15).
var evolutionV3 = [2]string{"  - {change: organization-quota-retype, phase: expand}\n",
	"  - {change: organization-quota-retype, phase: expand}\n  - {change: user-badge-retype, phase: contract}\n" +
		"  - {change: orgsetting-rank-retype, phase: contract}\n  - {change: user-locale-require, phase: contract}\n  - {change: organization-quota-retype, phase: contract}\n"}

// The api_breaks of v2 and of v3 (ST-GEN-INV46): ST-GEN-TD04 proves the steps of the stored shape, and its releases
// change fields that the one version of the API shows, so each release states the fields that it breaks. The widening
// reaches a client at its contract step, in v3.
const (
	evolutionV2Breaks = "  - {field: OrgSetting.rank, reason: the retype of ST-GEN-TD04}\n  - {field: User.badge, reason: the retype of ST-GEN-TD04}\n  - {field: User.locale, reason: the require of ST-GEN-TD04}\n"
	evolutionV3Breaks = "  - {field: Organization.quota, reason: the widening of ST-GEN-TD04}\n"
)

// newEvolution makes the repository of ST-GEN-TD04 with the commit v1, the example as it is, and the commit v2,
// which stego plan --base v1 and stego apply make from the declaration of v2, and builds the service binary of each
// with the pinned Go against the runtime module of this repository.
func newEvolution(t *testing.T) *evolution {
	t.Helper()
	stego := stegoBinary(t)
	top, err := exec.Command("git", slices.Concat(noMaintenance, []string{"rev-parse", "--show-toplevel"})...).Output()
	if err != nil {
		t.Fatal(err)
	}
	root := strings.TrimSpace(string(top))
	parent := t.TempDir()
	e := &evolution{repo: filepath.Join(parent, "user-management"), bin: filepath.Join(parent, "bin"), plans: map[string]string{}}
	home := filepath.Join(parent, ".home")
	// The module cache is the one of localtest (GoEnv), so no build downloads into the temporary home.
	e.entries = []string{"HOME=" + home, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"STEGO_REGISTRY=" + filepath.Join(root, "registry"), "PATH=" + filepath.Dir(pinnedGo(t)) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"GIT_AUTHOR_NAME=td04", "GIT_AUTHOR_EMAIL=td04@example.test", "GIT_COMMITTER_NAME=td04", "GIT_COMMITTER_EMAIL=td04@example.test"}
	if output, err := exec.Command("cp", "-a", filepath.Join(root, "examples", "user-management"), e.repo).CombinedOutput(); err != nil {
		t.Fatalf("copy the example: %v\n%s", err, output)
	}
	e.git(t, "init", "-q")
	// v1 is the example with the required fields OrgSetting.rank and User.badge, each an int64, which v2 retypes: the
	// example has no other stored integer, and its generation is the counter that the server keeps.
	example, err := os.ReadFile(filepath.Join(e.repo, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	v1 := string(example)
	for _, edit := range append([][2]string{evolutionV1, evolutionV1Badge}, evolutionV1Approver...) {
		if !strings.Contains(v1, edit[0]) {
			t.Fatalf("the declaration of the example has no %q to edit for v1", edit[0])
		}
		v1 = strings.Replace(v1, edit[0], edit[1], 1)
	}
	if err := os.WriteFile(filepath.Join(e.repo, "service.yaml"), []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}
	// No release of the example ran on the database of ST-GEN-TD04, so v1 is its first release, with no record, and
	// with no architecture model, which apply derives anew and would otherwise refuse as a file the record does not
	// hold.
	for _, file := range []string{filepath.Join(".stego", "state.yaml"), filepath.Join("architecture", "architecture.json")} {
		if err := os.Remove(filepath.Join(e.repo, file)); err != nil {
			t.Fatal(err)
		}
	}
	// The architecture model and view are project files of the removed record, so they go with it; else the
	// first apply finds them as hand edits.
	if err := os.RemoveAll(filepath.Join(e.repo, "architecture")); err != nil {
		t.Fatal(err)
	}
	// The files of the migration Job name the schema of the example, which v1 changes, so they go with the record
	// too (ST-DLV-UC07-R06).
	for _, file := range []string{"deploy/base/migration-job.yaml", "deploy/components/secret-files/remove-job-env.yaml", "deploy/components/secret-files/mount-job-files.yaml",
		"deploy/components/fs-group/job-fs-group.yaml"} {
		if err := os.Remove(filepath.Join(e.repo, filepath.FromSlash(file))); err != nil {
			t.Fatal(err)
		}
	}
	if out, failed := e.stego(t, stego, "apply"); failed != "" {
		t.Fatalf("stego apply of v1: %s\n%s", failed, out)
	}
	e.git(t, "add", "-A")
	e.git(t, "commit", "-q", "-m", "v1")
	e.git(t, "tag", "v1")
	e.build(t, "v1", root)
	// v1r is v1 with the relation tenant of organization and its relate step, a release beside v2 (decision
	// ST-SUP-Q212 (a); walkthrough 24, P2-R2). Its build runs while v2 and v3 are made.
	mainline := strings.TrimSpace(e.git(t, "rev-parse", "--abbrev-ref", "HEAD"))
	e.git(t, "checkout", "-q", "-b", "relate", "v1")
	for file, edits := range map[string][][2]string{"service.yaml": evolutionV1R, filepath.Join("authz", "schema.zed"): evolutionV1RSchema} {
		text, err := os.ReadFile(filepath.Join(e.repo, file))
		if err != nil {
			t.Fatal(err)
		}
		edited := string(text)
		for _, edit := range edits {
			if !strings.Contains(edited, edit[0]) {
				t.Fatalf("%s of v1 has no %q to edit for v1r", file, edit[0])
			}
			edited = strings.Replace(edited, edit[0], edit[1], 1)
		}
		if err := os.WriteFile(filepath.Join(e.repo, file), []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e.plans["v1r plan"], e.plans["v1r plan error"] = e.stego(t, stego, "plan", "--base", "v1")
	if out, failed := e.stego(t, stego, "apply", "--base", "v1"); failed != "" {
		t.Fatalf("stego apply of v1r: %s\n%s", failed, out)
	}
	e.git(t, "add", "-A")
	e.git(t, "commit", "-q", "-m", "v1r")
	e.git(t, "tag", "v1r")
	e.git(t, "checkout", "-q", mainline)
	goBin := pinnedGo(t)
	relateBuilt := e.buildBeside(t, goBin, "v1r", root)
	declaration, err := os.ReadFile(filepath.Join(e.repo, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	v2 := string(declaration)
	for _, edit := range evolutionV2 {
		if !strings.Contains(v2, edit[0]) {
			t.Fatalf("the declaration of the example has no %q to edit for v2", edit[0])
		}
		v2 = strings.Replace(v2, edit[0], edit[1], 1)
	}
	v2 = strings.Replace(v2, "api_breaks:\n", "api_breaks:\n"+evolutionV2Breaks, 1)
	if err := os.WriteFile(filepath.Join(e.repo, "service.yaml"), []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}
	e.plans["v2 plan"], e.plans["v2 plan error"] = e.stego(t, stego, "plan", "--base", "v1")
	e.plans["v2 apply"], e.plans["v2 apply error"] = e.stego(t, stego, "apply", "--base", "v1")
	if e.plans["v2 apply error"] != "" {
		t.Fatalf("stego apply of v2: %s\n%s", e.plans["v2 apply error"], e.plans["v2 apply"])
	}
	e.git(t, "add", "-A")
	e.git(t, "commit", "-q", "-m", "v2")
	e.git(t, "tag", "v2")
	// The builds of v2 and v3 run beside the steps that follow, as the build of v1r does: no step needs their
	// binaries before the check.
	v2Built := e.buildBeside(t, goBin, "v2", root)
	committed, err := os.ReadFile(filepath.Join(e.repo, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(committed), evolutionV3[0]) {
		t.Fatalf("the declaration of v2 has no %q to edit for v3", evolutionV3[0])
	}
	v3 := strings.Replace(strings.Replace(string(committed), evolutionV3[0], evolutionV3[1], 1), "api_breaks:\n", "api_breaks:\n"+evolutionV3Breaks, 1)
	if err := os.WriteFile(filepath.Join(e.repo, "service.yaml"), []byte(v3), 0o644); err != nil {
		t.Fatal(err)
	}
	e.plans["v3 plan"], e.plans["v3 plan error"] = e.stego(t, stego, "plan", "--base", "v2")
	e.plans["v3 apply"], e.plans["v3 apply error"] = e.stego(t, stego, "apply", "--base", "v2")
	if e.plans["v3 apply error"] != "" {
		t.Fatalf("stego apply of v3: %s\n%s", e.plans["v3 apply error"], e.plans["v3 apply"])
	}
	e.git(t, "add", "-A")
	e.git(t, "commit", "-q", "-m", "v3")
	e.git(t, "tag", "v3")
	v3Built := e.buildBeside(t, goBin, "v3", root)
	e.sameSpiceDBSchema(t, "v1", "v2", "v3")
	// A head that removes the finished change and its steps: the check against v3 refuses it, as only a new
	// baseline may fold a finished change (ST-GEN-UC15-R03).
	removed := strings.Replace(strings.Replace(strings.Replace(v3, "  - {id: user-badge-retype, kind: retype, entity: User, field: badge, from: int64, conversion: int64_to_text, inverse_conversion: text_to_int64}\n", "", 1),
		"  - {change: user-badge-retype, phase: expand}\n", "", 1), "  - {change: user-badge-retype, phase: contract}\n", "", 1)
	if err := os.WriteFile(filepath.Join(e.repo, "service.yaml"), []byte(removed), 0o644); err != nil {
		t.Fatal(err)
	}
	e.plans["removed compat"], e.plans["removed compat error"] = e.stego(t, stego, "compat", "--base", "v3")
	e.git(t, "checkout", "-q", "--", "service.yaml")
	// A head that retypes badge with no schema change: plan refuses it and writes nothing.
	head := strings.Replace(string(declaration), evolutionBadgeRetype[0], evolutionBadgeRetype[1], 1)
	if err := os.WriteFile(filepath.Join(e.repo, "service.yaml"), []byte(head), 0o644); err != nil {
		t.Fatal(err)
	}
	e.plans["undeclared plan"], e.plans["undeclared plan error"] = e.stego(t, stego, "plan", "--base", "v1")
	e.plans["undeclared status"] = e.git(t, "status", "--porcelain", "--untracked-files=all")
	e.git(t, "checkout", "-q", "--", "service.yaml")
	// The builds of v1r, v2 and v3 run beside each other and beside the steps above (they take about the time of one
	// build of the package). Each one is waited for, so no build outlives the test.
	for _, built := range []func() error{relateBuilt, v2Built, v3Built} {
		if err := built(); err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	return e
}

// The edits of v1r of ST-GEN-TD04: the relate step of the relation tenant of Organization, and the relation in the
// schema, through which the auditor of a tenant views each organization of the tenant; and the relate step of the
// relation approver from the field approver (walkthrough 25, P2-F). A field-sourced relationship needs a create that
// decides a permission (ST-SUP-Q118), so the create of v1r is decided on create_organization of the service-level
// resource, and the approver of an organization views it.
var (
	evolutionV1R = [][2]string{
		{"  - {id: organization-description-relax, kind: relax, entity: Organization, field: description, definition: searchable}\nschema_history:\n  - {change: organization-description-relax, phase: expand}\n", "  - {id: organization-description-relax, kind: relax, entity: Organization, field: description, definition: searchable}\n  - {id: organization-tenant-relate, kind: relate, entity: Organization, relation: tenant}\n" +
			"  - {id: organization-approver-relate, kind: relate, entity: Organization, relation: approver}\n" +
			"schema_history:\n  - {change: organization-description-relax, phase: expand}\n  - {change: organization-tenant-relate, phase: expand}\n  - {change: organization-approver-relate, phase: expand}\n"},
		{"    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: edit}\n    public_reasons: {create: a new organization has no resource to decide on before it exists}\n",
			"    permissions: {create: create_organization, read: view, list: view, update: edit, patch: edit, delete: edit}\n" +
				"    relationships:\n      - {relation: approver, subject_source: field, subject_field: approver, subject_type: user}\n"},
	}
	evolutionV1RSchema = [][2]string{
		{"definition organization {\n\trelation owner: user\n\trelation viewer: user\n\tpermission view = owner + viewer\n",
			"definition tenant {\n\trelation auditor: user\n}\n\ndefinition organization {\n\trelation owner: user\n\trelation viewer: user\n\trelation tenant: tenant\n" +
				"\trelation approver: user\n\tpermission view = owner + viewer + tenant->auditor + approver\n"},
		{"\tpermission list_tenants = operator\n", "\tpermission list_tenants = operator\n\trelation organization_creator: user\n\tpermission create_organization = organization_creator\n"},
	}
)

// git runs git in the repository and gives its output.
// sharedSchemaFiles are the files of a release that hold the schema its migration job writes to SpiceDB: the
// declared one and the one the service embeds.
var sharedSchemaFiles = []string{"authz/schema.zed", "out/internal/authz/schema.zed"}

// sameSpiceDBSchema fails the test unless each file of sharedSchemaFiles is byte for byte the same at each tag. The
// checks of the releases share one SpiceDB (mainSpiceDB of the check), which is safe only while their migration jobs
// write the same schema and the checks only add relationships to it.
func (e *evolution) sameSpiceDBSchema(t *testing.T, tags ...string) {
	t.Helper()
	for _, file := range sharedSchemaFiles {
		first := e.git(t, "show", tags[0]+":"+file)
		for _, tag := range tags[1:] {
			if other := e.git(t, "show", tag+":"+file); other != first {
				t.Fatalf("%s of %s differs from that of %s: the checks of %s share one SpiceDB, which is safe only while "+
					"their schema is the same; give the release of the new schema a SpiceDB of its own (as relateSpiceDB "+
					"does for v1r) before it changes", file, tag, tags[0], strings.Join(tags, ", "))
			}
		}
	}
}

func (e *evolution) git(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", slices.Concat(noMaintenance, args)...)
	cmd.Dir, cmd.Env = e.repo, evolutionEnv(e)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

// stego runs the stego binary in the repository and gives its output and its error, or "".
func (e *evolution) stego(t *testing.T, stego string, args ...string) (string, string) {
	t.Helper()
	cmd := exec.Command(stego, args...)
	cmd.Dir, cmd.Env = e.repo, evolutionEnv(e)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return string(output), err.Error()
	}
	return string(output), ""
}

// build builds the service binary of the release at the tag into bin/<tag>, from a copy of the commit, against the
// runtime module of this repository, as each commit of ST-GEN-TD04 uses the registry at the commit under test.
func (e *evolution) build(t *testing.T, tag, root string) {
	t.Helper()
	if err := e.buildErr(t, tag, root); err != nil {
		t.Fatal(err)
	}
}

// buildErr is build, which gives its failure as an error, so it can run beside other steps.
func (e *evolution) buildErr(t *testing.T, tag, root string) error {
	return e.buildWith(pinnedGo(t), tag, root)
}

// buildWith is build with the Go binary goBin; it calls no method of a testing.T, so it can run in a goroutine.
func (e *evolution) buildWith(goBin, tag, root string) error {
	dir := filepath.Join(filepath.Dir(e.repo), "build-"+tag)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	archive := exec.Command("sh", "-c", `git archive "$1" | tar -x -C "$2"`, "sh", tag, dir)
	archive.Dir, archive.Env = e.repo, evolutionEnv(e)
	if output, err := archive.CombinedOutput(); err != nil {
		return fmt.Errorf("check out %s: %v\n%s", tag, err, output)
	}
	for _, args := range [][]string{
		{"mod", "edit", "-replace", "github.com/910-software-solutions/stego/registry/runtime=" + filepath.Join(root, "registry", "runtime")},
		{"mod", "tidy"},
		{"build", "-trimpath", "-ldflags=-w", "-o", filepath.Join(e.bin, tag), "./out"},
	} {
		cmd := exec.Command(goBin, args...)
		cmd.Dir, cmd.Env = dir, evolutionEnv(e)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("go %s for %s: %v\n%s", strings.Join(args, " "), tag, err, output)
		}
	}
	return localtest.SumsChecked(dir)
}

// buildBeside starts build of the release at the tag in a goroutine and gives a function that waits for the build and
// gives its error. The test waits for the build when it ends too, also after a failure before the wait, so no build
// writes in the folder of the test after the test removed it.
func (e *evolution) buildBeside(t *testing.T, goBin, tag, root string) func() error {
	t.Helper()
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = e.buildWith(goBin, tag, root)
	}()
	t.Cleanup(func() { <-done })
	return func() error {
		<-done
		return err
	}
}

// startEvolutionSpiceDB starts a SpiceDB container of localtest for the test, with a preshared key of its own and the
// memory datastore, and gives its address and key. localtest's cleanup removes it, and localtest's reaper removes it
// when the test binary ends without its cleanups (a kill, a panic of -timeout), so no container outlives the test.
func startEvolutionSpiceDB(t *testing.T) (string, string) {
	t.Helper()
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	key := "td04-" + hex.EncodeToString(suffix)
	return localtest.SpiceDB(t, "serve", "--grpc-preshared-key", key, "--datastore-engine", "memory"), key
}

// userSchema gives the schema of User in the OpenAPI document of the release at the tag.
func (e *evolution) userSchema(t *testing.T, tag string) map[string]any {
	t.Helper()
	var document struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(e.git(t, "show", tag+":out/internal/api/openapi.json")), &document); err != nil {
		t.Fatal(err)
	}
	schema, ok := document.Components.Schemas["User"]
	if !ok {
		t.Fatalf("the OpenAPI document of %s has no schema User", tag)
	}
	return schema
}

// TestSchemaEvolution runs ST-GEN-TD04: it makes the repository with the releases v1, v2 and v3, builds their
// service binaries, and runs the check of testdata/schema_evolution/check in the module of v2 once, against the local
// PostgreSQL server of STEGO_TEST_POSTGRES_DSN and a local SpiceDB container. A missing server fails the test: a
// missing result is not a pass.
func TestSchemaEvolution(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the releases of the example user-management")
	}
	// The test has its own folder, SpiceDB container and databases, and no other test of the package uses the
	// PostgreSQL server, so it runs beside the other parallel tests.
	t.Parallel()
	postgres := localtest.PostgresEnv(t)
	e := newEvolution(t)
	check, err := os.ReadFile(filepath.Join(evolutionFixture, "check", "evolution_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := filepath.Abs(filepath.Join(evolutionFixture, "seed.sql"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(e.repo), "build-v2")
	if err := os.MkdirAll(filepath.Join(dir, "out", "evolutioncheck"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out", "evolutioncheck", "evolution_test.go"), check, 0o644); err != nil {
		t.Fatal(err)
	}
	// The checks of the relate steps of v1r write the schema of v1r and delete relationships, so they have a SpiceDB
	// of their own, and the other checks, which run beside them, keep the schema of v1, v2 and v3.
	relateEndpoint, relateKey := startEvolutionSpiceDB(t)
	endpoint, key := startEvolutionSpiceDB(t)
	// STEGO_TD04_CHECK_RUN narrows the check to the tests it names, for a run by hand; CI runs every check. The
	// check reports in the JSON of test2json, so the result of each check is its pass event, with its time. Its
	// scenarios run in parallel, each on a database of its own, and mostly wait (on a lease TTL, a lock timeout or a
	// process), so -parallel=8 runs as many at once on a runner with few cores too. Not more: the connections of the
	// release processes of 8 scenarios peak near 65, and a PostgreSQL server has 100 by default.
	//
	// The inner run ends before this test does: its -timeout is the time left before the deadline of this test less
	// a minute, so the inner go test reports its own panic with the stacks of the check, and the context of the
	// command kills the process group of the inner run when that is not enough. With no deadline (go test -timeout=0) the inner run has the 1500 s it had.
	timeout := 1500 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	if deadline, ok := t.Deadline(); ok {
		timeout = time.Until(deadline) - time.Minute
		if timeout < 5*time.Minute {
			t.Fatalf("the outer go test has %s left before its deadline, too little for the check of ST-GEN-TD04: its package runs more tests than its -timeout holds", time.Until(deadline).Round(time.Second))
		}
		cancel()
		ctx, cancel = context.WithDeadline(context.Background(), deadline.Add(-30*time.Second))
	}
	defer cancel()
	args := []string{"test", "-trimpath", "-count=1", "-timeout=" + timeout.Round(time.Second).String(), "-json", "-parallel=8"}
	if only := os.Getenv("STEGO_TD04_CHECK_RUN"); only != "" {
		args = append(args, "-run", only)
	}
	run := exec.CommandContext(ctx, pinnedGo(t), append(args, "./out/evolutioncheck")...)
	run.Dir = dir
	// The inner go test is the leader of a process group of its own, with the check binary that it starts. The kernel
	// kills it when this test binary ends in any way (Pdeathsig), and the check binary when go test ends (its
	// init), and each release process when the check binary ends (ownGroup of the check), so no process of the check
	// outlives this test. The context kills the group at its deadline, while go test runs: the group is never killed
	// after go test was reaped, when its id may be another process's.
	run.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	run.Cancel = func() error { return syscall.Kill(-run.Process.Pid, syscall.SIGKILL) }
	run.WaitDelay = 10 * time.Second
	run.Env = evolutionEnv(e, append(postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key,
		"STEGO_TEST_SPICEDB_RELATE="+relateEndpoint, "STEGO_TEST_SPICEDB_RELATE_KEY="+relateKey, "STEGO_TD04_SEED="+seed,
		"STEGO_TD04_V1="+filepath.Join(e.bin, "v1"), "STEGO_TD04_V2="+filepath.Join(e.bin, "v2"), "STEGO_TD04_V3="+filepath.Join(e.bin, "v3"),
		"STEGO_TD04_V1R="+filepath.Join(e.bin, "v1r"))...)
	var output bytes.Buffer
	run.Stdout, run.Stderr = &output, &output
	runErr := run.Run()
	report := readCheckEvents(output.Bytes())
	t.Logf("the tests of the check, longest first:\n%s", report.table())
	result := func(t *testing.T, id string) {
		t.Helper()
		if runErr != nil || !report.passed(id) {
			t.Fatalf("the check %s did not run and pass (go test: %v):\n%s", id, runErr, report.text.String())
		}
	}

	t.Run("ST-GEN-UC12-R02-T01 After the expand migration the old column is as it was and the new one is nullable", func(t *testing.T) {
		result(t, "ST-GEN-UC12-R02-T01")
	})
	t.Run("ST-GEN-UC12-R03-T04 Each release reads what the other writes for a retype and a require at expand, and no value is lost", func(t *testing.T) {
		result(t, "ST-GEN-UC12-R03-T04")
	})
	t.Run("ST-GEN-UC12-R03-T05 A patchable int32 widened to an int64 keeps each value through both releases, and the new release holds the int32 range until the contract", func(t *testing.T) {
		if plan := e.plans["v2 plan"]; !strings.Contains(plan, "organization-quota-retype: retype Organization.quota at expand; migration internal/storage/migrations/step_0006_organization-quota-retype_expand.sql; trigger organizations_quota_sync; backfill in the migration job under the lease stego.backfill.organization-quota-retype") {
			t.Fatalf("stego plan --base v1 of v2 does not list the widening of Organization.quota:\n%s", plan)
		}
		result(t, "ST-GEN-UC12-R03-T05")
	})
	t.Run("ST-GEN-UC12-R04-T01 After the retype the API still names the field badge", func(t *testing.T) {
		result(t, "ST-GEN-UC12-R04-T01")
		// The User schema of v2 is the one of v1 with the added field nickname, and holds badge, now a string, and no
		// badge_string, the column of the new type.
		before, after := e.userSchema(t, "v1"), e.userSchema(t, "v2")
		properties := func(schema map[string]any) map[string]any {
			p, _ := schema["properties"].(map[string]any)
			return p
		}
		got := properties(after)
		if _, ok := got["badge_string"]; ok || got["badge"] == nil || got["nickname"] == nil {
			t.Fatalf("the User schema of v2 has the properties %v, want badge and nickname and no badge_string", got)
		}
		badgeType := func(schema map[string]any) any {
			badge, _ := properties(schema)["badge"].(map[string]any)
			return badge["type"]
		}
		if was, is := badgeType(before), badgeType(after); was != "integer" || is != "string" {
			t.Fatalf("the property badge has the type %v in v1 and %v in v2, want integer and string", was, is)
		}
		unchanged := func(schema map[string]any) map[string]any {
			trimmed := map[string]any{}
			for k, v := range properties(schema) {
				if k != "nickname" && k != "locale" && k != "badge" {
					trimmed[k] = v
				}
			}
			return trimmed
		}
		// The require adds the required field locale (decision on ST-GEN-Q22 (a)).
		required, _ := after["required"].([]any)
		required = slices.DeleteFunc(slices.Clone(required), func(v any) bool { return v == "locale" })
		if !reflect.DeepEqual(unchanged(after), unchanged(before)) || !reflect.DeepEqual(required, before["required"]) || got["locale"] == nil {
			t.Fatalf("the User schema of v2 is not the one of v1 with nickname, the required locale and the new type of badge:\n v1 %v\n v2 %v", before, after)
		}
	})
	t.Run("ST-GEN-UC12-FL-T The badge retype starts while v1 and v2 both run on a table with rows", func(t *testing.T) {
		plan := e.plans["v2 plan"]
		if e.plans["v2 plan error"] != "" || !strings.Contains(plan, "user-badge-retype: retype User.badge at expand; migration internal/storage/migrations/step_0003_user-badge-retype_expand.sql; trigger users_badge_sync; backfill in the migration job under the lease stego.backfill.user-badge-retype") {
			t.Fatalf("stego plan --base v1 of v2 (%s) does not list the retype with its kind, phase, migration, trigger and backfill:\n%s", e.plans["v2 plan error"], plan)
		}
		for _, line := range []string{"orgsetting-rank-retype: retype OrgSetting.rank at expand; migration internal/storage/migrations/step_0004_orgsetting-rank-retype_expand.sql; trigger org_settings_rank_sync; backfill in the migration job under the lease stego.backfill.orgsetting-rank-retype",
			"user-locale-require: require User.locale at expand; migration internal/storage/migrations/step_0005_user-locale-require_expand.sql; trigger none; backfill none"} {
			if !strings.Contains(plan, line) {
				t.Fatalf("stego plan --base v1 of v2 does not list %q:\n%s", line, plan)
			}
		}
		if refused := e.plans["undeclared plan"]; e.plans["undeclared plan error"] == "" || !strings.Contains(refused, "retype") || e.plans["undeclared status"] != " M service.yaml\n" {
			t.Fatalf("the plan of a head that retypes badge with no schema change exits with %q, leaves %q, and says:\n%s\nwant a refusal that names a schema change of kind retype, and nothing written",
				e.plans["undeclared plan error"], e.plans["undeclared status"], refused)
		}
		result(t, "ST-GEN-UC12-FL-T")
	})
	t.Run("ST-GEN-UC13-R01-T01 Of two migration jobs only the lease holder moves rows", func(t *testing.T) { result(t, "ST-GEN-UC13-R01-T01") })
	t.Run("ST-GEN-UC13-R02-T01 The batch of a job whose lease expired fails as fenced", func(t *testing.T) { result(t, "ST-GEN-UC13-R02-T01") })
	t.Run("ST-GEN-UC13-R03-T01 A batch that meets a locked row times out and leaves the checkpoint where it was", func(t *testing.T) {
		result(t, "ST-GEN-UC13-R03-T01")
	})
	t.Run("ST-GEN-UC13-R04-T01 A backfill that is killed between batches resumes from its checkpoint", func(t *testing.T) {
		result(t, "ST-GEN-UC13-R04-T01")
	})
	t.Run("ST-GEN-UC13-R05-T01 The change is complete with its time when no row is left", func(t *testing.T) { result(t, "ST-GEN-UC13-R05-T01") })
	t.Run("ST-GEN-UC13-R06-T01 Progress is counts with no row value, and a stall is a probe signal", func(t *testing.T) {
		result(t, "ST-GEN-UC13-R06-T01")
	})
	t.Run("ST-GEN-UC13-FL-T The badge retype backfills 10,000 rows under the lease while v1 and v2 write", func(t *testing.T) {
		result(t, "ST-GEN-UC13-FL-T")
	})
	t.Run("ST-GEN-UC15-R01-T01 The contract migration refuses while rows are left and writes no ledger row", func(t *testing.T) {
		result(t, "ST-GEN-UC15-R01-T01")
	})
	t.Run("ST-GEN-UC15-R02-T01 After contract the old column and the trigger are gone and the contract release does not need them", func(t *testing.T) {
		result(t, "ST-GEN-UC15-R02-T01")
	})
	t.Run("ST-SUP-RP10-LC58-T03 In a rolling deploy that adds a relation, each row of the release before gets its tuple after the release before stops", func(t *testing.T) {
		if plan := e.plans["v1r plan"]; e.plans["v1r plan error"] != "" || !strings.Contains(plan, "organization-tenant-relate: relate Organization#tenant at expand; migration internal/storage/migrations/step_0002_organization-tenant-relate_expand.sql; trigger none; backfill the relate job of the controller under the lease stego.backfill.organization-tenant-relate") {
			t.Fatalf("stego plan --base v1 of v1r (%s) does not list the relate step:\n%s", e.plans["v1r plan error"], plan)
		}
		result(t, "ST-SUP-RP10-LC58-T03")
	})
	t.Run("ST-SUP-RP10-LC58-T04 In a rolling deploy that relates a field, a former subject that the release before replaced loses its access, and the subject of the field gets it", func(t *testing.T) {
		if plan := e.plans["v1r plan"]; !strings.Contains(plan, "organization-approver-relate: relate Organization#approver at expand; migration internal/storage/migrations/step_0003_organization-approver-relate_expand.sql") {
			t.Fatalf("stego plan --base v1 of v1r does not list the relate step of the field:\n%s", plan)
		}
		result(t, "ST-SUP-RP10-LC58-T04")
	})
	t.Run("ST-GEN-UC15-FL-T The badge retype finishes while v2 and v3 both run, and v1 can no longer start", func(t *testing.T) {
		plan := e.plans["v3 plan"]
		if e.plans["v3 plan error"] != "" || !strings.Contains(plan, "user-badge-retype: retype User.badge at contract; migration internal/storage/migrations/step_0007_user-badge-retype_contract.sql; trigger none; backfill none") {
			t.Fatalf("stego plan --base v2 of v3 (%s) does not list the contract migration of the retype:\n%s", e.plans["v3 plan error"], plan)
		}
		if e.plans["removed compat error"] == "" || !strings.Contains(e.plans["removed compat"], "user-badge-retype") {
			t.Fatalf("stego compat --base v3 of a head that removes the finished change exits with %q and says:\n%s\nwant exit 1 and the change named",
				e.plans["removed compat error"], e.plans["removed compat"])
		}
		result(t, "ST-GEN-UC15-FL-T")
	})
	t.Run("ST-GEN-INV35-T A new database and an upgraded one give the same catalog", func(t *testing.T) {
		result(t, "ST-GEN-INV35-T")
	})
}

// checkEvent is one event of test2json, as go test -json writes it.
type checkEvent struct {
	Action  string
	Test    string
	Elapsed float64
	Output  string
}

// checkReport is the run of the check of ST-GEN-TD04: the tests that passed with their times, and the text of the run.
type checkReport struct {
	// passes holds the time in seconds of each test, top-level or subtest, with a pass event.
	passes map[string]float64
	// text is the output of the run as go test -v writes it, with each line that is not an event, such as an error
	// of the build.
	text strings.Builder
}

// readCheckEvents reads the output of go test -json of the check.
func readCheckEvents(output []byte) *checkReport {
	r := &checkReport{passes: map[string]float64{}}
	for _, line := range bytes.Split(output, []byte("\n")) {
		var event checkEvent
		if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &event) != nil || event.Action == "" {
			if len(line) > 0 {
				r.text.Write(line)
				r.text.WriteByte('\n')
			}
			continue
		}
		r.text.WriteString(event.Output)
		if event.Action == "pass" && event.Test != "" {
			r.passes[event.Test] = event.Elapsed
		}
	}
	return r
}

// passed tells whether a subtest of the check with the ID passed: go test names it <Test>/<ID>_<words>.
func (r *checkReport) passed(id string) bool {
	for name := range r.passes {
		if strings.Contains(name, "/"+id+"_") {
			return true
		}
	}
	return false
}

// table gives the passed tests of the check with their times, longest first.
func (r *checkReport) table() string {
	names := slices.Collect(maps.Keys(r.passes))
	slices.SortFunc(names, func(a, b string) int {
		if c := cmp.Compare(r.passes[b], r.passes[a]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	var text strings.Builder
	for _, name := range names {
		short := name
		if len(short) > 100 {
			short = short[:100] + "..."
		}
		fmt.Fprintf(&text, "%8.1fs  %s\n", r.passes[name], short)
	}
	return text.String()
}
