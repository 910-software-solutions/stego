package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/fill"
)

// expectRefused runs plan, then apply, and expects each to exit non-zero with
// a fault that holds each text, and apply to leave the out folder and the
// record as they were.
func expectRefused(t *testing.T, p *fillProject, texts ...string) {
	t.Helper()
	before := p.tree(t, "out", ".stego")
	for _, command := range []string{"plan", "apply"} {
		stdout, stderr, err := p.stego(t, "no-key", command)
		if err == nil {
			t.Fatalf("stego %s accepted the binding:\n%s", command, stdout)
		}
		for _, text := range texts {
			if !strings.Contains(stdout+stderr, text) {
				t.Fatalf("stego %s does not name %q:\n%s\n%s", command, text, stdout, stderr)
			}
		}
	}
	after := p.tree(t, "out", ".stego")
	if fmt.Sprint(before) != fmt.Sprint(after) {
		t.Fatal("apply changed the out folder or the record")
	}
}

// pathOf makes a folder that holds the named programs of the host and no other program, for a PATH that lacks one.
func pathOf(t *testing.T, names ...string) string {
	t.Helper()
	programs := t.TempDir()
	for _, name := range names {
		file, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(file, filepath.Join(programs, name)); err != nil {
			t.Fatal(err)
		}
	}
	return programs
}

func TestFillGate(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC02-R02-T03 Plan and apply refuse a fill signed by a key that SIGNERS does not list, and name the fill", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"unlisted-fill", "before_create", "org-users"})
		expectRefused(t, p, "unlisted-fill", "SIGNERS does not list its key")
	})

	t.Run("ST-EXT-UC02-R02-T20 The fault of a fill whose key SIGNERS does not list says to sign it with a listed key, and to list the key only when it was not revoked", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"unlisted-fill", "before_create", "org-users"})
		expectRefused(t, p, "SIGNERS does not list its key", "run stego fill sign unlisted-fill with a key that SIGNERS lists",
			"only for a key that was not removed from SIGNERS to revoke it", "reviews on its own")
		// The fault does not tell first to list the key, which is wrong for a key that a change removed to revoke it
		// (walkthrough 22, T-K).
		if stdout, stderr, _ := p.stego(t, "no-key", "plan"); strings.Contains(stdout+stderr, "list the signer's public key in the project's SIGNERS file, or") {
			t.Fatalf("the fault tells first to list the key:\n%s%s", stdout, stderr)
		}
	})

	t.Run("ST-EXT-UC02-R02-T22 With no ssh-keygen, validate, plan, apply and fill sign refuse, name the program and not SIGNERS, and write nothing", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"qualified-fill", "before_create", "org-users"})
		p.must(t, "no-key", "validate")
		const cause = "the program ssh-keygen, which verifies an SSH signature, is not installed"
		noProgram := []string{"PATH=" + pathOf(t, "git", "go")}
		before := p.tree(t, "out", ".stego", "fills")
		for _, args := range [][]string{{"validate"}, {"validate", "--json"}, {"plan"}, {"apply"}} {
			stdout, stderr, err := p.stegoWith(t, "no-key", noProgram, args...)
			if err == nil || !strings.Contains(stdout+stderr, cause) || !strings.Contains(stdout+stderr, "install OpenSSH 8.2 or later") || !strings.Contains(stdout+stderr, "slots[0]") {
				t.Fatalf("stego %s: %v, want a refusal at the binding that names ssh-keygen and the fix:\n%s\n%s", strings.Join(args, " "), err, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, "SIGNERS does not list") || strings.Contains(stdout+stderr, "stego fill sign qualified-fill") || strings.Contains(stdout, "passed") {
				t.Fatalf("stego %s names a wrong cause or says passed:\n%s\n%s", strings.Join(args, " "), stdout, stderr)
			}
		}
		// Another program that signs, such as one that gpg.ssh.program names, makes a signature that no program
		// verifies: fill sign writes no sign-off and does not say that SIGNERS lacks the key.
		signer, err := exec.LookPath("ssh-keygen")
		if err != nil {
			t.Fatal(err)
		}
		environment := append(noProgram, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=gpg.ssh.program", "GIT_CONFIG_VALUE_0="+signer)
		stdout, stderr, err := p.stegoWith(t, "listed-ssh", environment, "fill", "sign", "--force", "qualified-fill")
		if err == nil || !strings.Contains(stderr, cause) || !strings.Contains(stderr, "fill.yaml stays as it is") || strings.Contains(stdout+stderr, "SIGNERS does not list") {
			t.Fatalf("stego fill sign: %v, want a refusal that names ssh-keygen:\n%s\n%s", err, stdout, stderr)
		}
		if fmt.Sprint(before) != fmt.Sprint(p.tree(t, "out", ".stego", "fills")) {
			t.Fatal("a refused command changed the project")
		}
		p.must(t, "no-key", "validate")
	})

	t.Run("ST-EXT-UC02-R02-T23 With no gpgv, validate, plan, apply and fill sign refuse a GPG sign-off, name the program and not SIGNERS or the evidence, and write nothing", func(t *testing.T) {
		p := newFillProject(t)
		p.must(t, "listed-gpg", "fill", "sign", "unsigned-fill")
		stop := func() {
			agent := exec.Command("gpgconf", "--kill", "gpg-agent")
			agent.Env = append(os.Environ(), "GNUPGHOME="+p.keys.gnupgHome)
			_ = agent.Run()
		}
		defer stop()
		p.bind(t, slotBinding{"unsigned-fill", "before_create", "org-users"})
		p.must(t, "no-key", "validate")
		const cause = "the program gpgv, which verifies a GPG signature, is not installed"
		noProgram := []string{"PATH=" + pathOf(t, "git", "go", "ssh-keygen")}
		before := p.tree(t, "out", ".stego", "fills")
		for _, args := range [][]string{{"validate"}, {"validate", "--json"}, {"plan"}, {"apply"}} {
			stdout, stderr, err := p.stegoWith(t, "no-key", noProgram, args...)
			if err == nil || !strings.Contains(stdout+stderr, cause) || !strings.Contains(stdout+stderr, "install a current release of GnuPG, which holds gpgv") || !strings.Contains(stdout+stderr, "slots[0]") {
				t.Fatalf("stego %s: %v, want a refusal at the binding that names gpgv and the fix:\n%s\n%s", strings.Join(args, " "), err, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, "SIGNERS does not list") || strings.Contains(stdout+stderr, "does not sign its evidence") || strings.Contains(stdout, "passed") {
				t.Fatalf("stego %s names a wrong cause or says passed:\n%s\n%s", strings.Join(args, " "), stdout, stderr)
			}
		}
		// The signer is there and the program that verifies is not: fill sign writes no sign-off and does not say that
		// SIGNERS lacks the key.
		signer, err := exec.LookPath("gpg")
		if err != nil {
			t.Fatal(err)
		}
		environment := append(noProgram, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=gpg.program", "GIT_CONFIG_VALUE_0="+signer)
		stdout, stderr, err := p.stegoWith(t, "listed-gpg", environment, "fill", "sign", "--force", "unsigned-fill")
		if err == nil || !strings.Contains(stderr, cause) || !strings.Contains(stderr, "fill.yaml stays as it is") || strings.Contains(stdout+stderr, "SIGNERS does not list") {
			t.Fatalf("stego fill sign: %v, want a refusal that names gpgv:\n%s\n%s", err, stdout, stderr)
		}
		if fmt.Sprint(before) != fmt.Sprint(p.tree(t, "out", ".stego", "fills")) {
			t.Fatal("a refused command changed the project")
		}
		p.must(t, "no-key", "validate")
	})

	t.Run("ST-EXT-UC02-R02-T09 Validate warns of a fill with no evidence or no sign-off and names the fix, and plan, apply and deps refuse it", func(t *testing.T) {
		for _, c := range []struct{ fill, standing string }{{"untested-fill", "untested"}, {"unsigned-fill", "unsigned"}} {
			p := newFillProject(t)
			p.bind(t, slotBinding{c.fill, "before_create", "org-users"})
			before := p.tree(t, "out", ".stego")
			stdout, stderr, err := p.stego(t, "no-key", "validate")
			if err != nil || !strings.Contains(stdout, "1 warning(s)") || !strings.Contains(stdout, fmt.Sprintf("fill %q is %s", c.fill, c.standing)) ||
				!strings.Contains(stdout, "stego fill sign "+c.fill) || !strings.Contains(stdout, "plan, apply and build refuse the fill until then") {
				t.Fatalf("validate of %s: %v, want exit 0 and one warning that names the fill and the fix:\n%s\n%s", c.fill, err, stdout, stderr)
			}
			stdout, stderr, err = p.stego(t, "no-key", "validate", "--json")
			var document struct {
				Accepted bool `json:"accepted"`
				Warnings []struct {
					Rule  string `json:"rule"`
					Found string `json:"found"`
				} `json:"warnings"`
			}
			if err != nil || json.Unmarshal([]byte(stdout), &document) != nil || !document.Accepted || len(document.Warnings) != 1 ||
				document.Warnings[0].Rule != "fill-qualified" || document.Warnings[0].Found != c.fill {
				t.Fatalf("validate --json of %s: %v, want accepted with one fill-qualified warning:\n%s\n%s", c.fill, err, stdout, stderr)
			}
			expectRefused(t, p, fmt.Sprintf("fill %q is %s", c.fill, c.standing))
			if stdout, stderr, err := p.stego(t, "no-key", "deps"); err == nil {
				t.Fatalf("deps accepted %s:\n%s\n%s", c.fill, stdout, stderr)
			}
			if fmt.Sprint(before) != fmt.Sprint(p.tree(t, "out", ".stego")) {
				t.Fatal("validate or deps changed the out folder or the record")
			}
		}
		// A stale fill, a key that SIGNERS does not list and a fill with no test file need more than stego test and
		// stego fill sign, so validate still refuses each.
		for _, c := range []struct{ fill, text string }{{"stale-fill", "is stale"}, {"unlisted-fill", "SIGNERS does not list its key"}, {"no-tests-fill", "it has no test file"}} {
			p := newFillProject(t)
			p.bind(t, slotBinding{c.fill, "before_create", "org-users"})
			if stdout, stderr, err := p.stego(t, "no-key", "validate"); err == nil || !strings.Contains(stdout+stderr, c.text) {
				t.Fatalf("validate accepted %s or does not name %q: %v\n%s\n%s", c.fill, c.text, err, stdout, stderr)
			}
		}
	})

	t.Run("ST-EXT-UC02-R03-T01 A sign-off copied into another fill with the same code does not qualify that fill", func(t *testing.T) {
		p := newFillProject(t)
		for _, file := range []string{"fill.yaml", "policy.go", "policy_test.go"} {
			p.write(t, "fills/twin-fill/"+file, string(p.read(t, "fills/qualified-fill/"+file)))
		}
		p.replace(t, "fills/twin-fill/fill.yaml", "name: qualified-fill", "name: twin-fill")
		p.unproved(t, "no-key")
		if err := fill.WriteSignOff(p.path("fills"), "twin-fill", *p.manifest(t, "qualified-fill").SignOff); err != nil {
			t.Fatal(err)
		}
		p.bind(t, slotBinding{"twin-fill", "before_create", "org-users"})
		line := statusOf(t, p.must(t, "no-key", "fill", "status"), "twin-fill")
		if strings.Contains(line, string(fill.Qualified)+" ") || !strings.Contains(line, "its sign-off does not sign its evidence") {
			t.Fatalf("fill status does not show twin-fill as not qualified because its sign-off does not sign its evidence:\n%s", line)
		}
		if stdout, stderr, err := p.stego(t, "no-key", "plan"); err == nil || !strings.Contains(stdout+stderr, "twin-fill") {
			t.Fatalf("plan accepts twin-fill or does not name it: %v\n%s\n%s", err, stdout, stderr)
		}
	})

	t.Run("ST-EXT-UC02-R03-T02 A sign-off moved onto new evidence of the same fill does not qualify it", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"qualified-fill", "before_create", "org-users"})
		signOff := *p.manifest(t, "qualified-fill").SignOff
		p.replace(t, "fills/qualified-fill/policy.go", "// Evaluate allows the request.", "// Evaluate allows the request, as it did.")
		p.unproved(t, "no-key")
		if err := fill.WriteSignOff(p.path("fills"), "qualified-fill", signOff); err != nil {
			t.Fatal(err)
		}
		line := statusOf(t, p.must(t, "no-key", "fill", "status"), "qualified-fill")
		if strings.Contains(line, string(fill.Qualified)+" ") || !strings.Contains(line, "its sign-off does not sign its evidence") {
			t.Fatalf("fill status does not show qualified-fill as not qualified because its sign-off does not sign its evidence:\n%s", line)
		}
		if stdout, stderr, err := p.stego(t, "no-key", "plan"); err == nil || !strings.Contains(stdout+stderr, "qualified-fill") {
			t.Fatalf("plan accepts qualified-fill or does not name it: %v\n%s\n%s", err, stdout, stderr)
		}
	})

}

func TestQualifyFillFlow(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC02-FL-T The service author records evidence and signs it with a listed key, and the fill becomes qualified", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"untested-fill", "before_create", "org-users"})
		p.unproved(t, "listed-ssh", "no-tests-fill")
		if p.manifest(t, "untested-fill").Evidence == nil {
			t.Fatal("stego test wrote no evidence for untested-fill")
		}
		p.must(t, "listed-ssh", "fill", "sign", "untested-fill")
		f := p.manifest(t, "untested-fill")
		if err := sshVerify(t, p.keys.listedSSHPublic, f.SignOff, evidenceDigest(t, f)); err != nil {
			t.Fatalf("ssh-keygen -Y verify refuses the sign-off: %v", err)
		}
		expectStanding(t, p.must(t, "listed-ssh", "fill", "status"), "untested-fill", fill.Qualified)
		p.must(t, "listed-ssh", "plan")

		// The failed path, from the project of ST-EXT-TD01.
		p = newFillProject(t)
		p.replace(t, "fills/untested-fill-2/policy_test.go", "if err != nil", "if true")
		before := p.read(t, "fills/untested-fill-2/fill.yaml")
		if _, _, err := p.stego(t, "listed-ssh", "test"); err == nil {
			t.Fatal("stego test passed with a failing test")
		}
		if !bytes.Equal(before, p.read(t, "fills/untested-fill-2/fill.yaml")) {
			t.Fatal("stego test wrote evidence for the failing untested-fill-2")
		}
		if stdout, stderr, err := p.stego(t, "listed-ssh", "fill", "sign", "untested-fill-2"); err == nil || !strings.Contains(stderr, "has no evidence") {
			t.Fatalf("fill sign does not refuse a fill with no evidence: %v\n%s\n%s", err, stdout, stderr)
		}

		// The unlisted path, from the project of ST-EXT-TD01.
		p = newFillProject(t)
		p.unproved(t, "listed-ssh", "no-tests-fill")
		p.must(t, "unlisted-ssh", "fill", "sign", "untested-fill-2")
		p.bind(t, slotBinding{"untested-fill-2", "before_create", "org-groups"})
		stdout, stderr, err := p.stego(t, "listed-ssh", "plan")
		if err == nil || !strings.Contains(stdout+stderr, "untested-fill-2") || !strings.Contains(stdout+stderr, "SIGNERS does not list its key") {
			t.Fatalf("plan does not refuse untested-fill-2 for its unlisted key: %v\n%s\n%s", err, stdout, stderr)
		}
	})
}

// The fixture modules that a fill's imports resolve to, through replace
// directives, so that a fill compiles with the network off and only the
// import rule can refuse it.
var fixtureModules = map[string]map[string]string{
	"github.com/lib/pq":       {"pq.go": "package pq\n\n// Name is the name of the driver.\nconst Name = \"postgres\"\n"},
	"github.com/google/uuidx": {"uuidx.go": "package uuidx\n\n// Name is the name of the module.\nconst Name = \"uuidx\"\n"},
	"github.com/google/uuid":  {"uuid.go": "package uuid\n\n// NewString gives a fixed identifier.\nfunc NewString() string { return \"00000000-0000-0000-0000-000000000000\" }\n", "sub/sub.go": "package sub\n\n// Name is the name of the package.\nconst Name = \"sub\"\n"},
	// example.com/helpers holds a package that reaches database/sql, one that prints to standard output and one
	// whose function has no Go body and comes from an assembly file, for ST-EXT-UC01-R03-T06, ST-EXT-UC01-R05-T02
	// and ST-EXT-UC01-R03-T10.
	"example.com/helpers": {
		"dbutil/dbutil.go":    "package dbutil\n\nimport \"database/sql\"\n\n// Drivers names the database drivers.\nfunc Drivers() []string { return sql.Drivers() }\n",
		"say/say.go":          "package say\n\nimport \"fmt\"\n\n// Hello greets.\nfunc Hello() {\n\tfmt.Println(\"hello\")\n}\n",
		"shadow/s.go":         "package shadow\n\nimport \"fmt\"\n\n// Hello greets.\nfunc Hello() {\n\tfmt.Println(\"hello\")\n\tprintln(\"hello\")\n}\n",
		"shadow/s_windows.go": "package shadow\n\nvar fmt int\n\nfunc println(...any) {}\n",
		"raw/raw.go":          "package raw\n\n// Write writes with no import.\nfunc Write(fd uintptr, p *byte, n uintptr) uintptr\n",
		"raw/raw_amd64.s":     "#include \"textflag.h\"\n\nTEXT ·Write(SB),NOSPLIT,$0-32\n\tMOVQ $1, AX\n\tSYSCALL\n\tMOVQ AX, ret+24(FP)\n\tRET\n",
		"raw/raw_arm64.s":     "#include \"textflag.h\"\n\nTEXT ·Write(SB),NOSPLIT,$0-32\n\tRET\n",
	},
	"github.com/stretchr/testify": {"assert/assert.go": "package assert\n\nimport \"testing\"\n\n// True fails the test when the value is false.\nfunc True(t testing.TB, value bool) bool {\n\tif !value {\n\t\tt.Error(\"not true\")\n\t}\n\treturn value\n}\n"},
}

// withFillModules makes the declaration list the fill module
// github.com/google/uuid, and resolves the fixture modules through replace
// directives in go.mod, which then holds github.com/stretchr/testify.
func (p *fillProject) withFillModules(t *testing.T) {
	t.Helper()
	p.declarationExtra = "fill_modules:\n  - {module: github.com/google/uuid, reason: fills create request IDs}\n"
	p.bind(t)
	goMod := string(p.read(t, "go.mod"))
	var require, replace string
	for module, files := range fixtureModules {
		folder := "fixture-modules/" + strings.ReplaceAll(module, "/", "_")
		p.write(t, folder+"/go.mod", "module "+module+"\n\ngo 1.21\n")
		for name, data := range files {
			p.write(t, folder+"/"+name, data)
		}
		if !strings.Contains(goMod, "\t"+module+" ") {
			require += "\t" + module + " v1.0.0\n"
		}
		replace += "replace " + module + " => ./" + folder + "\n"
	}
	p.write(t, "go.mod", goMod+"\nrequire (\n"+require+")\n\n"+replace)
}

// withHelpers is withFillModules with example.com/helpers listed for fills too.
func (p *fillProject) withHelpers(t *testing.T) {
	t.Helper()
	p.withFillModules(t)
	p.declarationExtra += "  - {module: example.com/helpers, reason: fills share helper code}\n"
	p.bind(t)
}

// addImport adds an import to a Go file of a fill and a use of it.
func (p *fillProject) addImport(t *testing.T, name, path, use string) {
	t.Helper()
	p.replace(t, name, "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t\""+path+"\"\n")
	data := string(p.read(t, name))
	p.write(t, name, data+"\nvar _ = "+use+"\n")
}

// copyFill copies untested-fill under a new name.
func (p *fillProject) copyFill(t *testing.T, name string) {
	t.Helper()
	for _, file := range []string{"fill.yaml", "policy.go", "policy_test.go"} {
		p.write(t, "fills/"+name+"/"+file, string(p.read(t, "fills/untested-fill/"+file)))
	}
	p.replace(t, "fills/"+name+"/fill.yaml", "name: untested-fill", "name: "+name)
}

// expectNoEvidence fails the test unless the run's output names the fill
// and each text, and the fill's manifest is as it was.
func expectNoEvidence(t *testing.T, p *fillProject, stdout, name string, before []byte, texts ...string) {
	t.Helper()
	var line string
	for _, l := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(l, "fill "+name+": ") {
			line = l
		}
	}
	for _, text := range texts {
		if !strings.Contains(line, text) {
			t.Fatalf("stego test does not name %s with %q:\n%s", name, text, stdout)
		}
	}
	if !bytes.Equal(before, p.read(t, "fills/"+name+"/fill.yaml")) {
		t.Fatalf("stego test changed the manifest of %s", name)
	}
}

func TestFillBinding(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R02-T01 Plan and apply refuse a qualified fill bound at a slot it does not implement, naming the fill, the slot and the collection", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"other-slot-fill", "before_create", "org-users"})
		expectRefused(t, p, "other-slot-fill", "rest-api.before_create", "rest-api.before_delete", "org-users")
		p.bind(t, slotBinding{"other-slot-fill", "before_delete", "org-users"})
		stdout := p.must(t, "no-key", "plan")
		if strings.Contains(stdout, "other-slot-fill") {
			t.Fatalf("plan reports a fault for other-slot-fill at before_delete:\n%s", stdout)
		}
	})

	t.Run("ST-EXT-UC01-R02-T02 Plan and apply refuse a qualified fill bound for a collection it does not serve, naming the fill, the slot and the collection", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"qualified-fill", "before_create", "org-groups"})
		expectRefused(t, p, "qualified-fill", "rest-api.before_create", "org-groups", "org-users")
	})

	t.Run("ST-EXT-UC01-R02-T03 Each fault of a bound fill names the path of its binding in the declaration, with the collection and the slot", func(t *testing.T) {
		p := newFillProject(t)
		p.write(t, "service.yaml", fillBaseService+p.declarationExtra+"slots:\n  - {slot: before_create, collection: org-users, gate: [qualified-fill, other-slot-fill, no-tests-fill]}\n")
		stdout, stderr, err := p.stego(t, "no-key", "validate", "--json")
		if err == nil {
			t.Fatalf("validate accepted the bindings:\n%s", stdout)
		}
		var document struct {
			Faults []struct{ Rule, Path, Found, Message string }
		}
		if err := json.Unmarshal([]byte(stdout), &document); err != nil {
			t.Fatalf("validate --json printed no document: %v\n%s\n%s", err, stdout, stderr)
		}
		want := map[string]string{"slots[0].gate[1]": "other-slot-fill", "slots[0].gate[2]": "no-tests-fill"}
		rules := map[string]string{"slots[0].gate[1]": "fill-fits-binding", "slots[0].gate[2]": "fill-qualified"}
		if len(document.Faults) != len(want) {
			t.Fatalf("got %d faults, want %d: %+v", len(document.Faults), len(want), document.Faults)
		}
		for _, fault := range document.Faults {
			if want[fault.Path] != fault.Found || rules[fault.Path] != fault.Rule {
				t.Errorf("fault %+v is not one of %v with rules %v", fault, want, rules)
			}
			for _, part := range []string{fault.Found, fault.Path, "org-users.before_create"} {
				if !strings.Contains(fault.Message, part) {
					t.Errorf("fault %q does not name %q", fault.Message, part)
				}
			}
		}
	})

	t.Run("ST-EXT-UC01-R02-T06 Validate names a slot binding fill name outside the fill-name form and reads no fill manifest outside the project", func(t *testing.T) {
		// Security review of PR #518, finding 1: stego validate gives the compiler fill.QualificationFaults, which read
		// fills/../../outside/fill.yaml and quoted its collection in a fault.
		p := newFillProject(t)
		outside := filepath.Join(filepath.Dir(p.dir), "outside")
		if err := os.MkdirAll(outside, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "fill.yaml"), []byte("kind: fill\nname: outside\nimplements: rest-api.before_create\ncollection: secret-collection\n"), 0644); err != nil {
			t.Fatal(err)
		}
		// fills/../../outside is the folder outside, next to the project folder.
		if _, err := os.Stat(filepath.Join(p.dir, "fills", "..", "..", "outside", "fill.yaml")); err != nil {
			t.Fatal(err)
		}
		// A read of the manifest outside shows in the output: its collection is not one of the declaration, so the
		// fault would quote secret-collection.
		p.write(t, "service.yaml", fillBaseService+p.declarationExtra+"slots:\n  - {slot: before_create, collection: org-users, gate: [\"../../outside\"]}\n")
		for _, args := range [][]string{{"validate"}, {"validate", "--json"}} {
			stdout, stderr, err := p.stego(t, "no-key", args...)
			if err == nil {
				t.Fatalf("stego %s accepted the name ../../outside:\n%s", strings.Join(args, " "), stdout)
			}
			if strings.Contains(stdout+stderr, "secret-collection") {
				t.Fatalf("stego %s quotes the fill manifest outside the project:\n%s\n%s", strings.Join(args, " "), stdout, stderr)
			}
			if !strings.Contains(stdout, "name-form") || !strings.Contains(stdout, "slots[0].gate[0]") || !strings.Contains(stdout, "../../outside") {
				t.Fatalf("stego %s does not name the name-form fault at slots[0].gate[0]:\n%s\n%s", strings.Join(args, " "), stdout, stderr)
			}
		}
	})

	t.Run("ST-EXT-UC01-R04-T01 Plan and apply refuse a bound fill with no test file, and name it", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"no-tests-fill", "before_create", "org-users"})
		expectRefused(t, p, "no-tests-fill", "it has no test file")
	})
}

func TestFillImports(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R03-T01 stego test records no evidence for a fill that imports a module the declaration does not list, and names the import", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		p.addImport(t, "fills/untested-fill/policy.go", "github.com/lib/pq", "pq.Name")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout := p.unproved(t, "no-key")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "github.com/lib/pq")
		if p.manifest(t, "untested-fill-2").Evidence == nil {
			t.Fatal("untested-fill-2 got no evidence in the same run")
		}
	})

	t.Run("ST-EXT-UC01-R03-T02 stego test records no evidence for a fill that imports a module whose path only starts with a listed module's path", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		p.addImport(t, "fills/untested-fill/policy.go", "github.com/google/uuidx", "uuidx.Name")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout := p.unproved(t, "no-key")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "github.com/google/uuidx")
	})

	t.Run("ST-EXT-UC01-R03-T03 stego test records no evidence for a fill that imports a generated package other than out/slots, and names the import", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		p.replace(t, "fills/untested-fill/policy.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t_ \"example.com/fills/out/internal/storage\"\n")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout := p.unproved(t, "no-key")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "example.com/fills/out/internal/storage")
	})

	t.Run("ST-EXT-UC01-R03-T04 stego test records evidence for a fill whose test file imports a module that go.mod holds and the declaration does not list", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		p.replace(t, "fills/untested-fill/policy_test.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t\"github.com/stretchr/testify/assert\"\n")
		p.replace(t, "fills/untested-fill/policy_test.go", "\tif err != nil", "\tassert.True(t, err == nil)\n\tif err != nil")
		stdout := p.unproved(t, "no-key")
		if p.manifest(t, "untested-fill").Evidence == nil {
			t.Fatalf("untested-fill got no evidence:\n%s", stdout)
		}
		if strings.Contains(stdout, "imports github.com/stretchr/testify") {
			t.Fatalf("stego test names testify as an import that is not allowed:\n%s", stdout)
		}
	})

	t.Run("ST-EXT-UC01-R03-T05 stego test records no evidence for a fill whose built file imports a test module, even when the file name holds the word test", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		p.write(t, "fills/untested-fill/testutil.go", "package untested_fill\n\nimport \"github.com/stretchr/testify/assert\"\n\nvar _ = assert.True\n")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout := p.unproved(t, "no-key")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "testutil.go", "github.com/stretchr/testify/assert")
	})

	t.Run("ST-EXT-INV05-T A fill whose built files import anything but out/slots, the standard library or a listed fill module gets no evidence, naming the import, and its test files may import any module of go.mod", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		changes := []func(name string){
			func(name string) { p.addImport(t, "fills/"+name+"/policy.go", "fmt", "fmt.Sprint") },
			func(name string) {
				p.addImport(t, "fills/"+name+"/policy.go", "github.com/google/uuid", "uuid.NewString")
			},
			func(name string) {
				p.addImport(t, "fills/"+name+"/policy.go", "github.com/google/uuid/sub", "sub.Name")
			},
			func(name string) {
				p.replace(t, "fills/"+name+"/policy_test.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t\"github.com/stretchr/testify/assert\"\n")
				p.replace(t, "fills/"+name+"/policy_test.go", "\tif err != nil", "\tassert.True(t, err == nil)\n\tif err != nil")
			},
			func(name string) {
				p.write(t, "fills/"+name+"/policy.go", string(p.read(t, "fills/"+name+"/policy.go"))+"\nvar _ = &slots.BeforeDeleteRequest{}\n")
			},
			func(name string) { p.addImport(t, "fills/"+name+"/policy.go", "github.com/google/uuidx", "uuidx.Name") },
			func(name string) { p.addImport(t, "fills/"+name+"/policy.go", "github.com/lib/pq", "pq.Name") },
			func(name string) {
				p.replace(t, "fills/"+name+"/policy.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t_ \"example.com/fills/out/internal/storage\"\n")
			},
			func(name string) {
				p.write(t, "fills/"+name+"/testutil.go", "package untested_fill\n\nimport \"github.com/stretchr/testify/assert\"\n\nvar _ = assert.True\n")
			},
		}
		refused := map[int][2]string{
			6: {"policy.go", "github.com/google/uuidx"},
			7: {"policy.go", "github.com/lib/pq"},
			8: {"policy.go", "example.com/fills/out/internal/storage"},
			9: {"testutil.go", "github.com/stretchr/testify/assert"},
		}
		before := map[string][]byte{}
		for i, change := range changes {
			name := fmt.Sprintf("import-copy-%d", i+1)
			p.copyFill(t, name)
			change(name)
			before[name] = p.read(t, "fills/"+name+"/fill.yaml")
		}
		stdout := p.unproved(t, "no-key")
		for i := range changes {
			name := fmt.Sprintf("import-copy-%d", i+1)
			if want, ok := refused[i+1]; ok {
				expectNoEvidence(t, p, stdout, name, before[name], name, want[0], want[1])
				continue
			}
			if p.manifest(t, name).Evidence == nil {
				t.Errorf("%s got no evidence:\n%s", name, stdout)
			}
		}
	})
}

func TestAddServiceRuleFlow(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-FL-T An agent scaffolds a fill, writes its rule and its test, binds it, and stego test records its evidence", func(t *testing.T) {
		p := newFillProject(t)
		p.must(t, "no-key", "fill", "create", "admin-policy", "--slot", "before_create", "--collection", "org-users")
		for _, file := range []string{"fill.yaml", "fill.go"} {
			if _, err := os.Stat(p.path("fills/admin-policy/" + file)); err != nil {
				t.Fatalf("fill create did not write %s: %v", file, err)
			}
		}
		vet := exec.Command(pinnedGo(t), "vet", "-trimpath", "./fills/admin-policy/...")
		vet.Dir = p.dir
		vet.Env = keyEnv(p.keys, p.keys.homes["no-key"])
		if out, err := vet.CombinedOutput(); err != nil {
			t.Fatalf("go vet of the scaffold: %v\n%s", err, out)
		}
		p.write(t, "fills/admin-policy/fill.go", `package admin_policy

import (
	"context"

	slots "example.com/fills/out/slots"
)

// Fill denies a caller who is not an admin the creation of an admin.
type Fill struct{}

// New creates the fill.
func New() *Fill { return &Fill{} }

var _ slots.BeforeCreateSlot = (*Fill)(nil)

// Evaluate denies the creation of an admin by a caller who is not an admin.
func (f *Fill) Evaluate(ctx context.Context, req *slots.BeforeCreateRequest) (*slots.SlotResult, error) {
	if req != nil && req.Input != nil && req.Input.Fields["role"] == "admin" && (req.Caller == nil || req.Caller.Role != "admin") {
		return &slots.SlotResult{Ok: false, ErrorMessage: "only an admin may create an admin", StatusCode: 403}, nil
	}
	return &slots.SlotResult{Ok: true}, nil
}
`)
		test := `package admin_policy

import (
	"context"
	"testing"

	slots "example.com/fills/out/slots"
)

func TestOnlyAnAdminCreatesAnAdmin(t *testing.T) {
	admin := &slots.CreateRequest{Fields: map[string]string{"role": "admin"}}
	denied, err := New().Evaluate(context.Background(), &slots.BeforeCreateRequest{Input: admin, Caller: &slots.Identity{Role: "user"}})
	if err != nil || denied.Ok {
		t.Fatalf("a user created an admin: %+v, %v", denied, err)
	}
	allowed, err := New().Evaluate(context.Background(), &slots.BeforeCreateRequest{Input: admin, Caller: &slots.Identity{Role: "admin"}})
	if err != nil || !allowed.Ok {
		t.Fatalf("an admin did not create an admin: %+v, %v", allowed, err)
	}
}
`
		p.write(t, "fills/admin-policy/fill_test.go", test)
		p.bind(t, slotBinding{"admin-policy", "before_create", "org-users"})
		fillDigest, err := fill.Digest(p.path("fills/admin-policy"))
		if err != nil {
			t.Fatal(err)
		}
		p.unproved(t, "no-key", "no-tests-fill")
		evidence := p.manifest(t, "admin-policy").Evidence
		if evidence == nil || evidence.FillDigest != fillDigest || evidence.ContractDigest != contractDigest(t, p, "before_create") {
			t.Fatalf("stego test did not write evidence with the digests of admin-policy and before_create.proto: %+v", evidence)
		}

		// The misfit path.
		p.bind(t, slotBinding{"admin-policy", "before_create", "org-groups"})
		stdout, stderr, err := p.stego(t, "no-key", "plan")
		fault := `fill "admin-policy" serves the collection org-users, not the bound collection org-groups, at the slot rest-api.before_create`
		if err == nil || !strings.Contains(stdout+stderr, fault) || !strings.Contains(stdout+stderr, "does not fit its binding") {
			t.Fatalf("plan does not refuse the misfit of admin-policy: %v\n%s\n%s", err, stdout, stderr)
		}

		// The refused path.
		p.bind(t, slotBinding{"admin-policy", "before_create", "org-users"})
		if err := os.Remove(p.path("fills/admin-policy/fill_test.go")); err != nil {
			t.Fatal(err)
		}
		before := p.read(t, "fills/admin-policy/fill.yaml")
		stdout = p.unproved(t, "no-key", "admin-policy")
		expectNoEvidence(t, p, stdout, "admin-policy", before, "no test file")
		p.write(t, "fills/admin-policy/fill_test.go", test)
		p.withFillModules(t)
		p.bind(t, slotBinding{"admin-policy", "before_create", "org-users"})
		p.addImport(t, "fills/admin-policy/fill.go", "github.com/lib/pq", "pq.Name")
		before = p.read(t, "fills/admin-policy/fill.yaml")
		stdout = p.unproved(t, "no-key", "admin-policy")
		expectNoEvidence(t, p, stdout, "admin-policy", before, "github.com/lib/pq")
	})
}

func TestRequalifyGate(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC04-R01-T04 Plan and apply refuse a stale fill and name it", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"stale-fill", "before_create", "org-users"})
		expectRefused(t, p, `fill "stale-fill" is stale`)
	})

	t.Run("ST-EXT-UC04-R01-T05 A change to a file that the slot contract imports makes a qualified fill stale", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"qualified-fill", "before_create", "org-users"})
		changeRegistryComment(t, p, "common/types.proto")
		expectStanding(t, p.must(t, "no-key", "fill", "status"), "qualified-fill", fill.Stale)
		stdout, stderr, err := p.stego(t, "no-key", "plan")
		if err == nil || !strings.Contains(stdout+stderr, `fill "qualified-fill" is stale`) {
			t.Fatalf("plan does not refuse qualified-fill as stale: %v\n%s\n%s", err, stdout, stderr)
		}
	})

	t.Run("ST-EXT-UC04-R03-T01 New evidence alone does not requalify a stale fill, because its old sign-off does not carry over", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"stale-fill", "before_create", "org-users"})
		newDigest, err := fill.Digest(p.path("fills/stale-fill"))
		if err != nil {
			t.Fatal(err)
		}
		p.unproved(t, "no-key", "no-tests-fill")
		if evidence := p.manifest(t, "stale-fill").Evidence; evidence == nil || evidence.FillDigest != newDigest {
			t.Fatalf("stego test did not write new evidence with the new fill digest %s: %+v", newDigest, evidence)
		}
		expectStanding(t, p.must(t, "no-key", "fill", "status"), "stale-fill", fill.Unsigned)
		if stdout, stderr, err := p.stego(t, "no-key", "plan"); err == nil || !strings.Contains(stdout+stderr, "stale-fill") {
			t.Fatalf("plan accepts stale-fill or does not name it: %v\n%s\n%s", err, stdout, stderr)
		}
	})
}

func TestRequalifyFillFlow(t *testing.T) {
	t.Run("ST-EXT-UC04-FL-T The service author finds a stale fill, records new evidence, signs it, and plan accepts the fill again", func(t *testing.T) {
		p := newFillProject(t)
		p.bind(t, slotBinding{"stale-fill", "before_create", "org-users"})
		line := expectStanding(t, p.must(t, "listed-ssh", "fill", "status"), "stale-fill", fill.Stale)
		if !strings.Contains(line, "policy.go") {
			t.Fatalf("fill status does not name policy.go as the file that changed:\n%s", line)
		}
		p.unproved(t, "listed-ssh", "no-tests-fill")
		f := p.manifest(t, "stale-fill")
		p.must(t, "listed-ssh", "fill", "sign", "stale-fill")
		signed := p.manifest(t, "stale-fill")
		if signed.SignOff == nil || signed.SignOff.EvidenceDigest != evidenceDigest(t, f) {
			t.Fatal("fill sign did not sign the new evidence")
		}
		p.must(t, "listed-ssh", "plan")

		// The stopped path, from the project of ST-EXT-TD01.
		p = newFillProject(t)
		p.bind(t, slotBinding{"stale-fill", "before_create", "org-users"})
		expectRefused(t, p, "stale-fill")
	})
}

// fillCase is one copy of untested-fill with one change, and the texts that the run of stego test must name for it;
// a case with no text must get evidence.
type fillCase struct {
	name   string
	change func(name string)
	texts  []string
}

// runFillCases makes one copy of untested-fill for each case, applies its change, runs stego test once, and checks
// that each copy that must be refused gets no evidence, with its manifest as it was and the output naming the copy
// and each text, and that each other copy gets evidence.
func runFillCases(t *testing.T, p *fillProject, cases []fillCase) string {
	t.Helper()
	before := map[string][]byte{}
	for _, c := range cases {
		p.copyFill(t, c.name)
		c.change(c.name)
		before[c.name] = p.read(t, "fills/"+c.name+"/fill.yaml")
	}
	stdout, _, _ := p.stego(t, "no-key", "test")
	for _, c := range cases {
		if len(c.texts) == 0 {
			if p.manifest(t, c.name).Evidence == nil {
				t.Errorf("%s got no evidence:\n%s", c.name, stdout)
			}
			continue
		}
		expectNoEvidence(t, p, stdout, c.name, before[c.name], append([]string{c.name}, c.texts...)...)
	}
	return stdout
}

// blankImport adds a blank import to policy.go of the fill.
func (p *fillProject) blankImport(t *testing.T, name, path string) {
	t.Helper()
	p.replace(t, "fills/"+name+"/policy.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t_ \""+path+"\"\n")
}

func TestFillAllowList(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R03-T06 stego test records no evidence for a fill that reaches database/sql through a listed module, and names the chain", func(t *testing.T) {
		p := newFillProject(t)
		p.withHelpers(t)
		p.addImport(t, "fills/untested-fill/policy.go", "example.com/helpers/dbutil", "dbutil.Drivers")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout, _, _ := p.stego(t, "no-key", "test")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "may not import database/sql",
			"example.com/fills/fills/untested-fill (policy.go) -> example.com/helpers/dbutil (dbutil.go) -> database/sql")
	})

	t.Run("ST-EXT-UC01-R03-T07 stego test records no evidence for a fill that imports a standard library package off the allow list", func(t *testing.T) {
		p := newFillProject(t)
		var cases []fillCase
		for i, path := range []string{"net/http", "os", "os/exec", "unsafe", "reflect", "runtime", "plugin", "syscall"} {
			cases = append(cases, fillCase{name: fmt.Sprintf("std-copy-%d", i+1), change: func(name string) { p.blankImport(t, name, path) },
				texts: []string{"may not import " + path + ",", "policy.go"}})
		}
		runFillCases(t, p, cases)
	})

	t.Run("ST-EXT-UC01-R03-T08 stego test records evidence for a fill that imports only allow-listed packages, whose own closure holds os", func(t *testing.T) {
		p := newFillProject(t)
		p.replace(t, "fills/untested-fill/policy.go", "import (\n\t\"context\"\n", "import (\n\t\"context\"\n\t\"encoding/json\"\n\t\"fmt\"\n\t\"log\"\n\t\"log/slog\"\n\t\"time\"\n")
		p.write(t, "fills/untested-fill/policy.go", string(p.read(t, "fills/untested-fill/policy.go"))+
			"\nvar _ = json.Marshal\nvar _ = fmt.Sprint\nvar _ = log.Printf\nvar _ = slog.Info\nvar _ = time.Now\n")
		stdout := p.unproved(t, "no-key")
		if p.manifest(t, "untested-fill").Evidence == nil {
			t.Fatalf("untested-fill got no evidence:\n%s", stdout)
		}
	})

	t.Run("ST-EXT-UC01-R03-T09 stego test records no evidence for a fill that holds code its imports do not show", func(t *testing.T) {
		p := newFillProject(t)
		policy := func(name string) string { return "fills/" + name + "/policy.go" }
		appendTo := func(name, text string) { p.write(t, policy(name), string(p.read(t, policy(name)))+text) }
		cases := []fillCase{
			{"asm-copy", func(name string) {
				appendTo(name, "\n// rawWrite is in write_amd64.s.\nfunc rawWrite(fd uintptr, p *byte, n uintptr) uintptr\n")
				p.write(t, "fills/"+name+"/write_amd64.s", "#include \"textflag.h\"\n\nTEXT ·rawWrite(SB),NOSPLIT,$0-32\n\tMOVQ $1, AX\n\tSYSCALL\n\tMOVQ AX, ret+24(FP)\n\tRET\n")
			}, []string{"the file write_amd64.s, which is not a Go source file", "declares the function rawWrite with no body"}},
			{"other-arch-copy", func(name string) {
				p.write(t, "fills/"+name+"/write_arm64.s", "TEXT ·x(SB),$0\n\tRET\n")
			}, []string{"the file write_arm64.s, which is not a Go source file"}},
			{"syso-copy", func(name string) { p.write(t, "fills/"+name+"/blob_amd64.syso", "\x7fELF") },
				[]string{"the file blob_amd64.syso, which is not a Go source file"}},
			{"c-copy", func(name string) { p.write(t, "fills/"+name+"/sub/helper.c", "int x;\n") },
				[]string{"the file sub/helper.c, which is not a Go source file"}},
			{"linkname-copy", func(name string) {
				appendTo(name, "\n//go:linkname nanotime runtime.nanotime\nfunc nanotime() int64\n")
			}, []string{"holds the directive //go:linkname", "declares the function nanotime with no body"}},
			{"cgo-directive-copy", func(name string) {
				appendTo(name, "\n//go:cgo_import_dynamic libc_write write \"libc.so.6\"\n")
			}, []string{"holds the directive //go:cgo_import_dynamic"}},
			{"embed-copy", func(name string) {
				appendTo(name, "\n//go:embed policy.go\nvar source string\n")
			}, []string{"holds the directive //go:embed"}},
			{"hidden-copy", func(name string) {
				p.addImport(t, policy(name), "example.com/fills/fills/"+name+"/_sub", "sub.W")
				p.write(t, "fills/"+name+"/_sub/sub.go", "package sub\n\n// W is in w_amd64.s.\nfunc W(fd uintptr, p *byte, n uintptr) uintptr\n")
				p.write(t, "fills/"+name+"/_sub/w_amd64.s", "#include \"textflag.h\"\n\nTEXT ·W(SB),NOSPLIT,$0-32\n\tMOVQ $1, AX\n\tSYSCALL\n\tMOVQ AX, ret+24(FP)\n\tRET\n")
			}, []string{"may not import example.com/fills/fills/hidden-copy/_sub,", "holds the files w_amd64.s", "_sub/sub.go:4 declares the function W with no body"}},
			{"cgo-copy", func(name string) {
				p.write(t, "fills/"+name+"/cgo.go", "package untested_fill\n\n// int one(void) { return 1; }\nimport \"C\"\n")
			}, []string{"the file cgo.go imports C, which a fill may not import"}},
		}
		runFillCases(t, p, cases)
	})

	t.Run("ST-EXT-UC01-R03-T10 stego test records no evidence for a fill that reaches a listed module package with a file that is not Go source", func(t *testing.T) {
		p := newFillProject(t)
		p.withHelpers(t)
		p.addImport(t, "fills/untested-fill/policy.go", "example.com/helpers/raw", "raw.Write")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout, _, _ := p.stego(t, "no-key", "test")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "reaches example.com/helpers/raw, which holds the files raw_amd64.s, raw_arm64.s",
			"example.com/helpers/raw/raw.go:4 declares the function Write with no body")
	})

	t.Run("ST-EXT-UC01-R03-T12 Plan refuses a fill bound at a protobuf slot that reaches database/sql through a listed module, and names its binding", func(t *testing.T) {
		p := newFillProject(t)
		p.withHelpers(t)
		p.addImport(t, "fills/qualified-fill/policy.go", "example.com/helpers/dbutil", "dbutil.Drivers")
		p.bind(t, slotBinding{"qualified-fill", "before_create", "org-users"})
		stdout, stderr, err := p.stego(t, "no-key", "validate", "--json")
		if err == nil {
			t.Fatalf("validate accepted the binding:\n%s", stdout)
		}
		var document struct {
			Faults []struct{ Rule, Path, Found, Message string }
		}
		if err := json.Unmarshal([]byte(stdout), &document); err != nil {
			t.Fatalf("validate --json printed no document: %v\n%s\n%s", err, stdout, stderr)
		}
		var found bool
		for _, fault := range document.Faults {
			if fault.Rule == "fill-imports" && fault.Path == "slots[0].gate[0]" && fault.Found == "qualified-fill" &&
				strings.Contains(fault.Message, "example.com/helpers/dbutil (dbutil.go) -> database/sql") {
				found = true
			}
		}
		if !found {
			t.Fatalf("validate gave no fill-imports fault for the binding of qualified-fill: %+v", document.Faults)
		}
	})

	t.Run("ST-EXT-UC01-R03-T11 stego test records no evidence for a fill that imports a listed module whose path has no dot", func(t *testing.T) {
		p := newFillProject(t)
		p.withFillModules(t)
		p.declarationExtra += "  - {module: evilmod, reason: a module path with no dot}\n"
		p.bind(t)
		p.write(t, "fixture-modules/evilmod/go.mod", "module evilmod\n\ngo 1.21\n")
		p.write(t, "fixture-modules/evilmod/x/x.go", "package x\n\n// Name is the name of the package.\nconst Name = \"x\"\n")
		p.write(t, "go.mod", string(p.read(t, "go.mod"))+"\nrequire evilmod v1.0.0\n\nreplace evilmod => ./fixture-modules/evilmod\n")
		p.addImport(t, "fills/untested-fill/policy.go", "evilmod/x", "x.Name")
		before := p.read(t, "fills/untested-fill/fill.yaml")
		stdout, _, _ := p.stego(t, "no-key", "test")
		expectNoEvidence(t, p, stdout, "untested-fill", before, "may not import evilmod/x", "policy.go")
	})
}

func TestFirstGenerationRecheck(t *testing.T) {
	t.Run("ST-EXT-UC01-R03-T13 The first stego apply checks the fills again once it has written go.mod", func(t *testing.T) {
		p := &fillProject{dir: filepath.Join(t.TempDir(), "fills"), keys: testFillKeys(t)}
		if err := os.MkdirAll(p.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		p.must(t, "no-key", "init", "--archetype", "rest-crud")
		// Init writes a go.mod; a project that an older stego init made, or whose author removed it, has none.
		if err := os.Remove(p.path("go.mod")); err != nil {
			t.Fatal(err)
		}
		p.bind(t)
		if _, err := os.Stat(p.path("go.mod")); err == nil {
			t.Fatal("the project has a go.mod before its first generation")
		}
		if stdout := p.must(t, "no-key", "apply"); !strings.Contains(stdout, "The fills were checked again with the go.mod of the first generation.") {
			t.Fatalf("the first apply did not check the fills again:\n%s", stdout)
		}
	})
}

func TestCapabilityFillFolderFailsClosed(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R03-T14 Validate and deps refuse a command fill whose folder is a symbolic link or cannot be read", func(t *testing.T) {
		p := wpWalkthrough(t)
		wpWriteWalkthroughFills(t, p)
		wpQualify(t, p)
		p.must(t, "apply")
		// The fill folder place-order is a link to a folder outside fills that holds code which imports os/exec.
		outside := filepath.Join(t.TempDir(), "evil")
		p.write(t, filepath.Join(outside, "fill.yaml"), "kind: fill\nname: place-order\nimplements: command.command\n")
		p.write(t, filepath.Join(outside, "fill.go"), strings.Replace(walkthroughFills["place-order"].source, "\t\"errors\"\n", "\t\"errors\"\n\t_ \"os/exec\"\n", 1))
		if err := os.RemoveAll(p.path("fills/place-order")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p.path("fills/place-order")); err != nil {
			t.Fatal(err)
		}
		for _, command := range []string{"validate", "deps"} {
			printed, stderr, err := p.stego(t, command)
			failure := wpError(stderr)
			if err == nil || !strings.Contains(printed+failure, "place-order") {
				t.Fatalf("a linked fill folder passed: %v\n%s\n%s", err, printed, stderr)
			}
			// The rules refuse the link itself and the code behind it, not only some other fault of the fill.
			for _, rule := range []string{`[fill-files] commands[0].fill: fill "place-order" holds the file ., which is not a Go source file`, `[fill-imports] commands[0].fill: fill "place-order" may not import os/exec`} {
				if !strings.Contains(printed+failure, rule) {
					t.Errorf("a linked fill folder is not refused by %q: %v\n%s\n%s", rule, err, printed, stderr)
				}
			}
		}
		// A fill folder with a sub folder that cannot be read is held to the fill rules too.
		if err := os.Remove(p.path("fills/place-order")); err != nil {
			t.Fatal(err)
		}
		p.write(t, "fills/place-order/fill.yaml", "kind: fill\nname: place-order\nimplements: command.command\n")
		p.write(t, "fills/place-order/a/b.go", "package b\n\nimport _ \"os/exec\"\n")
		if err := os.Chmod(p.path("fills/place-order/a"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p.path("fills/place-order/a"), 0o755) })
		if _, err := os.ReadDir(p.path("fills/place-order/a")); err == nil {
			t.Skip("the test runs with a user that reads a folder of mode 0, so no walk fails")
		}
		printed, stderr, err := p.stego(t, "validate")
		if err == nil {
			t.Fatalf("a fill folder that cannot be read passed:\n%s", printed)
		}
		if !strings.Contains(wpError(stderr), "reading the files of the fill place-order") {
			t.Errorf("a fill folder that cannot be read is refused for another reason: %v\n%s\n%s", err, printed, stderr)
		}
	})
}

// withLocalModule makes the declaration list the fill modules, and gives the project the package
// example.com/fills/workflow in the folder workflow. With separate true, workflow is a module of its own, with its own
// go.mod and a replace directive in the project's go.mod, as erp-demo holds github.com/910-software-solutions/erp-demo/api/domain;
// else it is a package of the service's own module example.com/fills. With lib true, workflow imports the package
// example.com/fills/lib of the service's own module.
func (p *fillProject) withLocalModule(t *testing.T, separate, lib bool, modules ...string) {
	t.Helper()
	p.declarationExtra = "fill_modules:\n"
	for _, module := range modules {
		p.declarationExtra += "  - {module: " + module + ", reason: the shared rules of the service}\n"
	}
	p.bind(t, slotBinding{"untested-fill", "before_create", "org-users"})
	source := "package workflow\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return role == \"admin\" }\n"
	if lib {
		p.write(t, "lib/lib.go", "package lib\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return role == \"admin\" }\n")
		source = "package workflow\n\nimport \"example.com/fills/lib\"\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return lib.MayCreate(role) }\n"
	}
	p.write(t, "workflow/workflow.go", source)
	if separate {
		module := "module example.com/fills/workflow\n\ngo 1.21\n"
		if lib {
			module += "\nrequire example.com/fills v0.0.0\n"
		}
		p.write(t, "workflow/go.mod", module)
		p.write(t, "go.mod", string(p.read(t, "go.mod"))+"\nrequire example.com/fills/workflow v0.0.0\n\nreplace example.com/fills/workflow => ./workflow\n")
	}
	p.addImport(t, "fills/untested-fill/policy.go", "example.com/fills/workflow", "workflow.MayCreate")
}

// expectImportRefused runs validate, plan and apply, and expects each to exit non-zero with a fill-imports fault that
// names the import.
func expectImportRefused(t *testing.T, p *fillProject, path string) {
	t.Helper()
	for _, command := range []string{"validate", "plan", "apply"} {
		stdout, stderr, err := p.stego(t, "no-key", command)
		if err == nil || !strings.Contains(stdout+stderr, "[fill-imports]") || !strings.Contains(stdout+stderr, "may not import "+path) {
			t.Fatalf("stego %s: %v, want a fill-imports fault that names the import %s\n%s\n%s", command, err, path, stdout, stderr)
		}
	}
}

func TestFillOwnModule(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R03-T15 Validate and apply accept a fill that imports a separate module under the service module path, listed in fill_modules", func(t *testing.T) {
		// ERP regression G-S5: the check of the files of the fill folder judged the import by its path alone, so it
		// took the module example.com/fills/workflow for a package of the service's own module and refused it,
		// although go list gives it a module of its own (sec-15d, L1).
		p := newFillProject(t)
		p.withLocalModule(t, true, false, "example.com/fills/workflow")
		// no-tests-fill of ST-EXT-TD01 has no test, so stego test would exit non-zero for it.
		if err := os.RemoveAll(p.path("fills/no-tests-fill")); err != nil {
			t.Fatal(err)
		}
		p.must(t, "no-key", "test")
		p.must(t, "listed-ssh", "fill", "sign", "untested-fill")
		for _, command := range []string{"validate", "apply"} {
			stdout, stderr, err := p.stego(t, "no-key", command)
			if err != nil || strings.Contains(stdout+stderr, "fill-imports") {
				t.Fatalf("stego %s: %v, want success with no fill-imports fault\n%s\n%s", command, err, stdout, stderr)
			}
		}
	})

	t.Run("ST-EXT-UC01-R03-T16 Validate, plan and apply refuse a fill that imports a package of the service's own module, listed in fill_modules", func(t *testing.T) {
		// Re-review of PR #15, beside N1: the fill digest does not count a package of the service's own module, so
		// a fill_modules entry does not let a fill import it.
		p := newFillProject(t)
		p.withLocalModule(t, false, false, "example.com/fills/workflow")
		expectImportRefused(t, p, "example.com/fills/workflow")
	})

	t.Run("ST-EXT-UC01-R03-T17 Validate, plan and apply refuse a fill whose listed separate module imports a package of the service's own module, listed too", func(t *testing.T) {
		// Security review sec-15d, L1: the module that go list gives decides, so the separate module is allowed and
		// the package lib of the service's own module that it imports stays refused, whatever fill_modules lists.
		p := newFillProject(t)
		p.withLocalModule(t, true, true, "example.com/fills/workflow", "example.com/fills/lib")
		expectImportRefused(t, p, "example.com/fills/lib")
	})
}
