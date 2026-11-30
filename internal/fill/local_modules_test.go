package fill

import (
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/types"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

// localFillProject writes a project whose fill gate imports the local fill module example.com/erp/workflow, which
// imports the local fill module example.com/erp/rules, as the layout of the spike gives it (go.mod replace =>
// ./workflow). The module example.com/erp/other is local and listed, and no fill reaches it.
func localFillProject(t *testing.T) string {
	t.Helper()
	project := t.TempDir()
	for name, data := range map[string]string{
		"go.mod": "module github.com/example/service\n\ngo 1.26.11\n\nrequire (\n\texample.com/erp/workflow v0.0.0\n\texample.com/erp/rules v0.0.0\n\texample.com/erp/other v0.0.0\n)\n\n" +
			"replace example.com/erp/workflow => ./workflow\n\nreplace example.com/erp/rules => ./rules\n\nreplace example.com/erp/other => ./other\n",
		"fills/gate/fill.yaml":      "kind: fill\nname: gate\nimplements: rest-api.before_create\ncollection: org-users\n",
		"fills/gate/policy.go":      "package gate\n\nimport \"example.com/erp/workflow\"\n\nfunc allowed(role string) bool { return workflow.MayCreate(role) }\n",
		"fills/gate/policy_test.go": "package gate\n\nimport \"testing\"\n\nfunc TestAllowed(t *testing.T) { _ = allowed(\"admin\") }\n",
		"workflow/go.mod":           "module example.com/erp/workflow\n\ngo 1.26.11\n",
		"workflow/workflow.go":      "package workflow\n\nimport \"example.com/erp/rules/roles\"\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return roles.Admin(role) }\n",
		"workflow/workflow_test.go": "package workflow\n\nimport \"testing\"\n\nfunc TestMayCreate(t *testing.T) {}\n",
		"rules/go.mod":              "module example.com/erp/rules\n\ngo 1.26.11\n",
		"rules/roles/roles.go":      "package roles\n\n// Admin tells whether the role is admin.\nfunc Admin(role string) bool { return role == \"admin\" }\n",
		"other/go.mod":              "module example.com/erp/other\n\ngo 1.26.11\n",
		"other/other.go":            "package other\n",
	} {
		writeProjectFile(t, project, name, data)
	}
	return project
}

// writeProjectFile writes the file name, a slash-separated path in the folder project, and its folders.
func writeProjectFile(t *testing.T, project, name, data string) {
	t.Helper()
	path := filepath.Join(project, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

// localFillModules are the fill modules that the declaration of localFillProject lists.
var localFillModules = []string{"example.com/erp/workflow", "example.com/erp/rules", "example.com/erp/other"}

// sshSigner makes an SSH key in a folder of the test and gives its key file and its SIGNERS row.
func sshSigner(t *testing.T) (string, string) {
	t.Helper()
	key := filepath.Join(t.TempDir(), "signer")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "signer", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(public))
	return key, "listed@example.com " + fields[0] + " " + fields[1]
}

// signedLocalFill is the fill gate of a project, tested and signed with an SSH key of the test as CurrentState gives
// its state with check.
type signedLocalFill struct {
	check   compiler.FillCheck
	dir     string
	f       *Fill
	signers Signers
	row     string
}

// signLocalFill tests and signs the fill gate of project, with the fill modules modules and the module cache cache
// ("" for that of the host), and fails the test unless the signed fill is qualified.
func signLocalFill(t *testing.T, project, cache string, modules []string) *signedLocalFill {
	t.Helper()
	check := builtInCheck()
	check.ProjectDir, check.ModuleCache = project, cache
	check.Contracts = dirContracts(filepath.Join("..", "..", "registry"))
	check.FillModules = modules
	dir := filepath.Join(project, "fills", "gate")
	f, err := ReadManifest(check, "gate")
	if err != nil {
		t.Fatal(err)
	}
	current, err := CurrentState(dir, f, check)
	if err != nil {
		t.Fatal(err)
	}
	key, row := sshSigner(t)
	s := &signedLocalFill{check: check, dir: dir, f: f, signers: mustSigners(t, []byte(row+"\n")), row: row}
	f.Evidence = &FillEvidence{FillDigest: current.FillDigest, ContractDigest: current.ContractDigest, PassedAt: time.Now().UTC(), Files: current.Files}
	digest := mustEvidenceDigest(t, f)
	cmd := exec.Command("ssh-keygen", "-Y", "sign", "-n", SSHNamespace, "-f", key)
	cmd.Stdin = strings.NewReader(digest)
	armored, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v", err)
	}
	f.SignOff = &FillSignOff{EvidenceDigest: digest, Signature: Signature{KeyType: KeySSH, Signer: "listed@example.com", Armored: string(armored)}, SignedAt: time.Now()}
	if got, why := s.standing(t); got != Qualified {
		t.Fatalf("the signed fill is %s (%s), want qualified", got, why)
	}
	return s
}

// standing gives the standing of the signed fill as its files are now.
func (s *signedLocalFill) standing(t *testing.T) (Standing, string) {
	t.Helper()
	now, err := CurrentState(s.dir, s.f, s.check)
	if err != nil {
		t.Fatal(err)
	}
	return assess(s.f, now, s.signers)
}

// writeModuleCache writes the module path@version, with the files, into the download folder of a module cache in the
// folder root (root/cache/download), as stego build download records one, and gives its go.sum lines.
func writeModuleCache(t *testing.T, root, path, version string, files map[string]string) string {
	t.Helper()
	source := t.TempDir()
	for name, data := range files {
		writeProjectFile(t, source, name, data)
	}
	escaped, err := module.EscapePath(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "cache", "download", filepath.FromSlash(escaped), "@v")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	archive, err := os.Create(filepath.Join(dir, version+".zip"))
	if err != nil {
		t.Fatal(err)
	}
	if err := modzip.CreateFromDir(archive, module.Version{Path: path, Version: version}, source); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{version + ".mod": files["go.mod"], version + ".info": `{"Version":"` + version + `","Time":"2026-01-01T00:00:00Z"}`, "list": version + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	zipHash, err := dirhash.HashZip(filepath.Join(dir, version+".zip"), dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	modHash, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(files["go.mod"])), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", path, version, zipHash, path, version, modHash)
}

// remoteModuleProject is localFillProject with a fill gate that imports only example.com/erp/remote v1.0.0, a module
// that is not local and that a module cache in the folder it gives holds, which imports the local fill module
// example.com/erp/rules (security review of PR #15, L1).
func remoteModuleProject(t *testing.T) (string, string) {
	t.Helper()
	project := localFillProject(t)
	cache := t.TempDir()
	sum := writeModuleCache(t, cache, "example.com/erp/remote", "v1.0.0", map[string]string{
		"go.mod":    "module example.com/erp/remote\n\ngo 1.26.11\n\nrequire example.com/erp/rules v0.0.0\n",
		"remote.go": "package remote\n\nimport \"example.com/erp/rules/roles\"\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return roles.Admin(role) }\n",
	})
	gomod, err := os.ReadFile(filepath.Join(project, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, project, "go.mod", strings.Replace(string(gomod), "require (\n", "require (\n\texample.com/erp/remote v1.0.0\n", 1))
	writeProjectFile(t, project, "go.sum", sum)
	writeProjectFile(t, project, "fills/gate/policy.go", "package gate\n\nimport \"example.com/erp/remote\"\n\nfunc allowed(role string) bool { return remote.MayCreate(role) }\n")
	// The test of the fill reaches the local fill module example.com/erp/other, which the evidence of its tests
	// depends on.
	writeProjectFile(t, project, "fills/gate/policy_test.go", "package gate\n\nimport (\n\t\"testing\"\n\n\t_ \"example.com/erp/other\"\n)\n\nfunc TestAllowed(t *testing.T) { _ = allowed(\"admin\") }\n")
	return project, cache
}

func TestLocalFillModuleDigest(t *testing.T) {
	t.Run("ST-EXT-DS01-T07 A change to a local fill module that a signed fill reaches makes the fill stale, and a change to one that it does not reach does not", func(t *testing.T) {
		// spike-localfill (2026-11-27): the fill digest covered only the fill folder, so MayCreate -> return true in
		// ./workflow left a signed fill qualified.
		project := localFillProject(t)
		s := signLocalFill(t, project, "", localFillModules)
		for _, name := range []string{"policy.go", "module:example.com/erp/workflow/workflow.go", "module:example.com/erp/workflow/go.mod", "module:example.com/erp/rules/roles/roles.go"} {
			if s.f.Evidence.Files[name] == "" {
				t.Errorf("the files of the fill digest have no %s: %v", name, s.f.Evidence.Files)
			}
		}
		for name := range s.f.Evidence.Files {
			if strings.HasPrefix(name, "module:example.com/erp/other/") {
				t.Errorf("the files of the fill digest hold %s of a module that the fill does not reach", name)
			}
		}
		// A change to a module that no fill reaches leaves it qualified.
		writeProjectFile(t, project, "other/other.go", "package other\n\nfunc Changed() {}\n")
		if got, why := s.standing(t); got != Qualified {
			t.Fatalf("after a change to a module that the fill does not reach, the fill is %s (%s), want qualified", got, why)
		}
		// The change of the spike, with no change to a file of the fill folder.
		original, err := os.ReadFile(filepath.Join(project, "workflow", "workflow.go"))
		if err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, project, "workflow/workflow.go", strings.Replace(string(original), "return roles.Admin(role)", "return true", 1))
		if got, why := s.standing(t); got != Stale || !strings.Contains(why, "module:example.com/erp/workflow/workflow.go") {
			t.Fatalf("after MayCreate -> return true in the local module, the fill is %s (%s), want stale, naming the file", got, why)
		}
		// A module that the fill reaches through another module counts too.
		writeProjectFile(t, project, "workflow/workflow.go", string(original))
		roles, err := os.ReadFile(filepath.Join(project, "rules", "roles", "roles.go"))
		if err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, project, "rules/roles/roles.go", "package roles\n\nfunc Admin(role string) bool { return true }\n")
		if got, why := s.standing(t); got != Stale || !strings.Contains(why, "module:example.com/erp/rules/roles/roles.go") {
			t.Fatalf("after a change to a module that the fill reaches through workflow, the fill is %s (%s), want stale", got, why)
		}
		// The revision check of stego build reads the manifest and counts the same files, with the fill check that
		// stego build gives it (compiler.RevisionFillCheck) from the fill_modules of the declaration.
		if err := WriteEvidence(filepath.Dir(s.dir), filepath.Base(s.dir), *s.f.Evidence); err != nil {
			t.Fatal(err)
		}
		if err := WriteSignOff(filepath.Dir(s.dir), filepath.Base(s.dir), *s.f.SignOff); err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, project, "SIGNERS", s.row+"\n")
		declaration := &types.ServiceDeclaration{}
		for _, path := range localFillModules {
			declaration.FillModules = append(declaration.FillModules, types.FillModule{Module: path, Reason: "the fills share the workflow rules"})
		}
		revision := compiler.RevisionFillCheck(project, "github.com/example/service", declaration)
		writeProjectFile(t, project, "rules/roles/roles.go", string(roles))
		faults, err := RevisionFaults(project, []string{"gate"}, revision)
		if err != nil || len(faults) != 0 {
			t.Fatalf("the revision check of the signed fill with its modules as signed gave %q, %v, want no fault", faults, err)
		}
		writeProjectFile(t, project, "rules/roles/roles.go", "package roles\n\nfunc Admin(role string) bool { return true }\n")
		faults, err = RevisionFaults(project, []string{"gate"}, revision)
		if err != nil {
			t.Fatal(err)
		}
		if len(faults) != 1 || !strings.Contains(faults[0], "module:example.com/erp/rules/roles/roles.go") {
			t.Errorf("the revision check gave %q, want the fill stale, naming the file of the module", faults)
		}
	})

	t.Run("ST-EXT-DS01-T08 The folder of a local fill module is the one that the go command builds, whatever the order of the replace directives", func(t *testing.T) {
		// Security review of PR #15, M1 (exploit-15-decoy): the digest took the first replace with no version in
		// the file order, so a copy of ./workflow in ./decoy, named by a replace that the go command does not use,
		// kept the digest while ./workflow changed.
		for _, order := range []struct{ name, replace string }{
			{"a replace of another version to the decoy before the replace with no version", "replace example.com/erp/workflow v1.9.9 => ./decoy\n\nreplace example.com/erp/workflow => ./workflow"},
			{"a replace with no version to the decoy before the replace of the required version", "replace example.com/erp/workflow => ./decoy\n\nreplace example.com/erp/workflow v0.0.0 => ./workflow"},
		} {
			t.Run(order.name, func(t *testing.T) {
				project := localFillProject(t)
				s := signLocalFill(t, project, "", localFillModules)
				// After the sign-off, by someone who is not a signer: the decoy, then the change that the go
				// command builds.
				if out, err := exec.Command("cp", "-r", filepath.Join(project, "workflow"), filepath.Join(project, "decoy")).CombinedOutput(); err != nil {
					t.Fatalf("%v %s", err, out)
				}
				gomod, err := os.ReadFile(filepath.Join(project, "go.mod"))
				if err != nil {
					t.Fatal(err)
				}
				writeProjectFile(t, project, "go.mod", strings.Replace(string(gomod), "replace example.com/erp/workflow => ./workflow", order.replace, 1))
				if got, why := s.standing(t); got != Qualified {
					t.Fatalf("with the decoy and ./workflow as signed, the fill is %s (%s), want qualified: the go command builds ./workflow", got, why)
				}
				writeProjectFile(t, project, "workflow/workflow.go", "package workflow\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return true }\n")
				if got, why := s.standing(t); got != Stale || !strings.Contains(why, "module:example.com/erp/workflow/workflow.go") {
					t.Fatalf("after MayCreate -> return true in ./workflow, which the go command builds, the fill is %s (%s), want stale, naming the file", got, why)
				}
			})
		}
	})

	t.Run("ST-EXT-DS01-T09 A local fill module that the fill reaches only through a module that is not local counts", func(t *testing.T) {
		// Security review of PR #15, L1: the digest followed the imports of the fill folder and of local modules
		// only, so ./rules, which the fill reaches only through example.com/erp/remote, did not count.
		project, cache := remoteModuleProject(t)
		modules := append([]string{"example.com/erp/remote"}, localFillModules...)
		// The module cache of the host holds no module; the digest takes example.com/erp/remote from the module
		// cache of the check, offline, as stego build gives it the one that stego build download recorded.
		t.Setenv("GOMODCACHE", t.TempDir())
		t.Setenv("GOFLAGS", "-modcacherw")
		check := builtInCheck()
		// A package that does not load in a module that is not listed is not followed: the closure check of the
		// fill refuses its import, and names it.
		check.ProjectDir, check.FillModules = project, localFillModules
		if files, err := localModuleFiles(check, filepath.Join(project, "fills", "gate")); err != nil || files["module:example.com/erp/rules/roles/roles.go"] != "" {
			t.Fatalf("with example.com/erp/remote not listed and not loadable, the digest gave %v, %v, want no refusal and no file of rules", files, err)
		}
		check.FillModules = modules
		if _, err := localModuleFiles(check, filepath.Join(project, "fills", "gate")); err == nil || !strings.Contains(err.Error(), "the go command cannot") {
			t.Fatalf("with no module cache that holds example.com/erp/remote, the digest gave %v, want a refusal", err)
		}
		check.ModuleCache = cache
		files, err := localModuleFiles(check, filepath.Join(project, "fills", "gate"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"module:example.com/erp/rules/roles/roles.go", "module:example.com/erp/other/other.go"} {
			if files[name] == "" {
				t.Fatalf("the files of the local modules are %v, want %s", files, name)
			}
		}
		for name := range files {
			if strings.HasPrefix(name, "module:example.com/erp/remote/") || strings.HasPrefix(name, "module:example.com/erp/workflow/") {
				t.Errorf("the files of the local modules hold %s, of a module that is not local or that the fill does not reach", name)
			}
		}
		s := signLocalFill(t, project, cache, modules)
		writeProjectFile(t, project, "rules/roles/roles.go", "package roles\n\nfunc Admin(role string) bool { return true }\n")
		if got, why := s.standing(t); got != Stale || !strings.Contains(why, "module:example.com/erp/rules/roles/roles.go") {
			t.Fatalf("after a change to ./rules, which the fill reaches through example.com/erp/remote, the fill is %s (%s), want stale", got, why)
		}
	})

	t.Run("ST-EXT-DS01-T10 A local fill module outside the project folder, or with too many files or bytes, is refused", func(t *testing.T) {
		// Security review of PR #15, L2: a replace => / or => ../.. made the digest read each file under it.
		fill := func(project string) error {
			check := builtInCheck()
			check.ProjectDir, check.FillModules = project, localFillModules
			_, err := localModuleFiles(check, filepath.Join(project, "fills", "gate"))
			return err
		}
		replaceWorkflow := func(t *testing.T, project, folder string) {
			t.Helper()
			gomod, err := os.ReadFile(filepath.Join(project, "go.mod"))
			if err != nil {
				t.Fatal(err)
			}
			writeProjectFile(t, project, "go.mod", strings.Replace(string(gomod), "=> ./workflow", "=> "+folder, 1))
		}
		project := localFillProject(t)
		if err := fill(project); err != nil {
			t.Fatalf("the project as written gave %v, want no refusal", err)
		}
		for _, folder := range []string{"outside", "absolute"} {
			project := localFillProject(t)
			// A copy of ./workflow beside the project folder, and the folder named by an absolute path.
			target := filepath.Join(project, "workflow")
			if folder == "outside" {
				outside := project + "-workflow"
				if err := os.CopyFS(outside, os.DirFS(target)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(outside) })
				target = "../" + filepath.Base(outside)
			}
			replaceWorkflow(t, project, target)
			err := fill(project)
			if err == nil || !strings.Contains(err.Error(), "go.mod replaces the fill module example.com/erp/workflow with "+target+", a folder outside the project folder") {
				t.Errorf("with replace example.com/erp/workflow => %s, the digest gave %v, want a refusal of the folder outside the project", target, err)
			}
		}
		project = localFillProject(t)
		for i := 0; i < maxModuleFiles; i++ {
			writeProjectFile(t, project, fmt.Sprintf("workflow/data/%d.txt", i), "x")
		}
		if err := fill(project); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d files", maxModuleFiles)) {
			t.Errorf("with more than %d files in the local modules, the digest gave %v, want a refusal of too many files", maxModuleFiles, err)
		}
		project = localFillProject(t)
		if err := os.WriteFile(filepath.Join(project, "workflow", "large.bin"), nil, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(filepath.Join(project, "workflow", "large.bin"), maxModuleBytes); err != nil {
			t.Fatal(err)
		}
		if err := fill(project); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d bytes", maxModuleBytes)) {
			t.Errorf("with more than %d bytes in the local modules, the digest gave %v, want a refusal of too many bytes", maxModuleBytes, err)
		}
	})

	t.Run("ST-EXT-DS01-T11 A file of the fill folder whose path starts with module: is refused", func(t *testing.T) {
		// Security review of PR #15, I1: such a file had the name of a file of a local fill module in the digest.
		project := localFillProject(t)
		check := builtInCheck()
		check.ProjectDir = project
		dir := filepath.Join(project, "fills", "gate")
		if _, _, err := fillFiles(check, dir); err != nil {
			t.Fatalf("the fill as written gave %v, want no refusal", err)
		}
		writeProjectFile(t, project, "fills/gate/module:example.com/erp/workflow/workflow.go", "package workflow\n")
		if _, _, err := fillFiles(check, dir); err == nil || !strings.Contains(err.Error(), `fill file module:example.com/erp/workflow/workflow.go: a path in a fill folder may not start with "module:"`) {
			t.Fatalf("with the file module:example.com/erp/workflow/workflow.go in the fill folder, the digest gave %v, want a refusal", err)
		}
		// A colon after the first characters is no such name.
		if err := os.RemoveAll(filepath.Join(dir, "module:example.com")); err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, project, "fills/gate/notes/module:a.txt", "x\n")
		if _, _, err := fillFiles(check, dir); err != nil {
			t.Fatalf("with the file notes/module:a.txt, the digest gave %v, want no refusal", err)
		}
	})

	t.Run("ST-EXT-DS01-T13 A fill_modules entry that is a path above the local module, or a package path in it, makes it a local fill module", func(t *testing.T) {
		// Security review of PR #15, N1: the closure check follows a package whose import path is under an entry,
		// and the digest counted a local module only when its module path was an entry. With a parent path
		// (N1a) or a package path (N1b) as the entry, the fill ran ./workflow or ./erp and the digest did not count
		// it.
		for _, c := range []struct {
			name, listed, gomod, folder, file string
		}{
			{"N1a: the entry example.com/erp, above the module example.com/erp/workflow", "example.com/erp",
				"require example.com/erp/workflow v0.0.0\n\nreplace example.com/erp/workflow => ./workflow\n", "workflow", "module:example.com/erp/workflow/workflow.go"},
			{"N1b: the entry example.com/erp/workflow, a package of the module example.com/erp", "example.com/erp/workflow",
				"require example.com/erp v0.0.0\n\nreplace example.com/erp => ./erp\n", "erp", "module:example.com/erp/workflow/workflow.go"},
		} {
			t.Run(c.name, func(t *testing.T) {
				project := t.TempDir()
				module := "example.com/erp/workflow"
				source := c.folder + "/workflow.go"
				if c.folder == "erp" {
					module, source = "example.com/erp", "erp/workflow/workflow.go"
				}
				for name, data := range map[string]string{
					"go.mod":                    "module github.com/example/service\n\ngo 1.26.11\n\n" + c.gomod,
					"fills/gate/fill.yaml":      "kind: fill\nname: gate\nimplements: rest-api.before_create\ncollection: org-users\n",
					"fills/gate/policy.go":      "package gate\n\nimport \"example.com/erp/workflow\"\n\nfunc allowed(role string) bool { return workflow.MayCreate(role) }\n",
					"fills/gate/policy_test.go": "package gate\n\nimport \"testing\"\n\nfunc TestAllowed(t *testing.T) { _ = allowed(\"admin\") }\n",
					c.folder + "/go.mod":        "module " + module + "\n\ngo 1.26.11\n",
					source:                      "package workflow\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return role == \"admin\" }\n",
				} {
					writeProjectFile(t, project, name, data)
				}
				s := signLocalFill(t, project, "", []string{c.listed})
				// The closure check accepts the fill: it follows example.com/erp/workflow under the entry.
				check := s.check
				check.Module = "github.com/example/service"
				packages, err := listFills(check, []string{"gate"})
				if err != nil {
					t.Fatal(err)
				}
				if faults := closureFaults(check, "gate", "github.com/example/service/fills/gate", nil, packages); len(faults) != 0 {
					t.Fatalf("the closure check gave %v, want none: the entry %s lets the fill import example.com/erp/workflow", faults, c.listed)
				}
				if _, ok := s.f.Evidence.Files[c.file]; !ok {
					t.Fatalf("the files of the signed fill are %v, want %s", s.f.Evidence.Files, c.file)
				}
				if got, why := s.standing(t); got != Qualified {
					t.Fatalf("the signed fill is %s (%s), want qualified", got, why)
				}
				// After the sign-off, by someone who is not a signer.
				writeProjectFile(t, project, source, "package workflow\n\nfunc MayCreate(role string) bool { return true }\n")
				if got, why := s.standing(t); got != Stale || !strings.Contains(why, c.file) {
					t.Fatalf("after MayCreate -> return true in %s, the fill is %s (%s), want stale, naming %s", source, got, why, c.file)
				}
			})
		}
	})

	t.Run("ST-EXT-DS01-T15 A fill_modules entry in the service's own module does not let a fill import that package", func(t *testing.T) {
		// Re-review of PR #15, beside N1: with the entry github.com/example/service/lib, the closure check followed
		// the package lib of the project folder, which the fill digest does not count.
		project := t.TempDir()
		for name, data := range map[string]string{
			"go.mod":               "module github.com/example/service\n\ngo 1.26.11\n",
			"fills/gate/fill.yaml": "kind: fill\nname: gate\nimplements: rest-api.before_create\ncollection: org-users\n",
			"fills/gate/policy.go": "package gate\n\nimport \"github.com/example/service/lib\"\n\nfunc allowed(role string) bool { return lib.MayCreate(role) }\n",
			"lib/lib.go":           "package lib\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return role == \"admin\" }\n",
		} {
			writeProjectFile(t, project, name, data)
		}
		for _, entry := range []string{"github.com/example/service/lib", "github.com/example/service", "github.com/example"} {
			check := builtInCheck()
			check.ProjectDir, check.Module, check.FillModules = project, "github.com/example/service", []string{entry}
			packages, err := listFills(check, []string{"gate"})
			if err != nil {
				t.Fatal(err)
			}
			faults := closureFaults(check, "gate", "github.com/example/service/fills/gate", []string{"github.com/example/service/out/slots"}, packages)
			if len(faults) == 0 || !strings.Contains(fmt.Sprint(faults), "may not import github.com/example/service/lib") {
				t.Errorf("with the entry %s, the closure check gave %v, want a fault that names the import github.com/example/service/lib", entry, faults)
			}
			// The fill rules, which read the files of the fill folder too, refuse it as well (ERP regression G-S5:
			// that check now takes the module of the import from go list).
			faults, err = fillFaults(check, filepath.Join(project, "fills", "gate"), "gate", []string{"github.com/example/service/out/slots"}, packages)
			if err != nil || !strings.Contains(fmt.Sprint(faults), "may not import github.com/example/service/lib") {
				t.Errorf("with the entry %s, the fill rules gave %v, %v, want a fault that names the import github.com/example/service/lib", entry, faults, err)
			}
		}
	})

	t.Run("ST-EXT-DS01-T16 A separate module under the service module path, listed in fill_modules, is a local fill module", func(t *testing.T) {
		// Security review sec-15d, L1: the own-module rule matched by import path, so the module
		// github.com/example/service/workflow, with a go.mod of its own in ./workflow and a replace directive, was
		// refused as a package of the service's own module. The module that go list gives decides.
		project := t.TempDir()
		for name, data := range map[string]string{
			"go.mod":               "module github.com/example/service\n\ngo 1.26.11\n\nrequire github.com/example/service/workflow v0.0.0\n\nreplace github.com/example/service/workflow => ./workflow\n",
			"fills/gate/fill.yaml": "kind: fill\nname: gate\nimplements: rest-api.before_create\ncollection: org-users\n",
			"fills/gate/policy.go": "package gate\n\nimport \"github.com/example/service/workflow\"\n\nfunc allowed(role string) bool { return workflow.MayCreate(role) }\n",
			"workflow/go.mod":      "module github.com/example/service/workflow\n\ngo 1.26.11\n",
			"workflow/workflow.go": "package workflow\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return role == \"admin\" }\n",
			"lib/lib.go":           "package lib\n\n// MayCreate tells whether the role may create.\nfunc MayCreate(role string) bool { return role == \"admin\" }\n",
		} {
			writeProjectFile(t, project, name, data)
		}
		check := builtInCheck()
		check.ProjectDir, check.Module, check.FillModules = project, "github.com/example/service", []string{"github.com/example/service/workflow"}
		packages, err := listFills(check, []string{"gate"})
		if err != nil {
			t.Fatal(err)
		}
		if faults := closureFaults(check, "gate", "github.com/example/service/fills/gate", []string{"github.com/example/service/out/slots"}, packages); len(faults) != 0 {
			t.Fatalf("the closure check gave %v, want none: the module github.com/example/service/workflow is listed and is not the service's own module", faults)
		}
		// ERP regression G-S5: the check of the files of the fill folder judged each import by its path alone, so it
		// refused the import that the closure check allowed. The fill rules (fillFaults) run both.
		gate := filepath.Join(project, "fills", "gate")
		if faults, err := fillFaults(check, gate, "gate", []string{"github.com/example/service/out/slots"}, packages); err != nil || len(faults) != 0 {
			t.Fatalf("the fill rules gave %v, %v, want no fault: the module github.com/example/service/workflow is listed and is not the service's own module", faults, err)
		}
		// Before the first generation there is no go list, so the module of the import is not known: refused.
		if faults, err := fillFaults(check, gate, "gate", []string{"github.com/example/service/out/slots"}, nil); err != nil || !strings.Contains(fmt.Sprint(faults), "imports github.com/example/service/workflow, which ") {
			t.Fatalf("before the first generation, the fill rules gave %v, %v, want a fault that names the import github.com/example/service/workflow", faults, err)
		}
		before, _, err := fillFiles(check, filepath.Join(project, "fills", "gate"))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := before["module:github.com/example/service/workflow/workflow.go"]; !ok {
			t.Fatalf("the files of the fill are %v, want module:github.com/example/service/workflow/workflow.go", slices.Collect(maps.Keys(before)))
		}
		writeProjectFile(t, project, "workflow/workflow.go", "package workflow\n\nfunc MayCreate(role string) bool { return true }\n")
		after, _, err := fillFiles(check, filepath.Join(project, "fills", "gate"))
		if err != nil {
			t.Fatal(err)
		}
		if combine(before) == combine(after) {
			t.Errorf("after MayCreate -> return true in workflow/workflow.go, the fill digest did not change")
		}
		// The package lib of the service's own module stays refused (ST-EXT-DS01-T15), under the same entry.
		writeProjectFile(t, project, "workflow/workflow.go", "package workflow\n\nimport \"github.com/example/service/lib\"\n\nfunc MayCreate(role string) bool { return lib.MayCreate(role) }\n")
		writeProjectFile(t, project, "workflow/go.mod", "module github.com/example/service/workflow\n\ngo 1.26.11\n\nrequire github.com/example/service v0.0.0\n")
		packages, err = listFills(check, []string{"gate"})
		if err != nil {
			t.Fatal(err)
		}
		faults := closureFaults(check, "gate", "github.com/example/service/fills/gate", []string{"github.com/example/service/out/slots"}, packages)
		if !strings.Contains(fmt.Sprint(faults), "may not import github.com/example/service/lib") {
			t.Errorf("with workflow importing github.com/example/service/lib, the closure check gave %v, want a fault that names the import github.com/example/service/lib", faults)
		}
		// The same with github.com/example/service/lib listed too: a package of the service's own module is no fill
		// module, whatever fill_modules lists.
		check.FillModules = append(check.FillModules, "github.com/example/service/lib")
		if faults, err := fillFaults(check, gate, "gate", []string{"github.com/example/service/out/slots"}, packages); err != nil || !strings.Contains(fmt.Sprint(faults), "may not import github.com/example/service/lib") {
			t.Errorf("with github.com/example/service/lib listed, the fill rules gave %v, %v, want a fault that names the import github.com/example/service/lib", faults, err)
		}
	})

	t.Run("ST-EXT-DS01-T17 A file of the fill folder that the service build does not build is judged by the module that go list gives, or by its path when go list does not report the package", func(t *testing.T) {
		// Security review sec-74, L1 and I3: no test proved that the check of the files of the fill folder (treeFaults)
		// uses Module.Main of the package that go list reports, or the import path of a package that it does not report.
		// The file q_windows.go is not built for the service, so the closure check never reads it; only that check does.
		const module = "github.com/example/service"
		contracts := []string{module + "/out/slots"}
		for _, c := range []struct{ name, entry string }{
			// go list reports out/internal/x, which the contract out/slots imports, as a package of the main module.
			{"reported", module + "/out/internal/x"},
			// No built file reaches lib, so go list does not report it: its path, under the service module, decides.
			{"not reported", module + "/lib"},
		} {
			t.Run(c.name, func(t *testing.T) {
				project := t.TempDir()
				for name, data := range map[string]string{
					"go.mod":                  "module " + module + "\n\ngo 1.26.11\n",
					"out/slots/slots.go":      "package slots\n\nimport \"" + module + "/out/internal/x\"\n\n// Allowed tells whether the role may create.\nfunc Allowed(role string) bool { return x.Allowed(role) }\n",
					"out/internal/x/x.go":     "package x\n\n// Allowed tells whether the role may create.\nfunc Allowed(role string) bool { return role == \"admin\" }\n",
					"lib/lib.go":              "package lib\n\n// Allowed tells whether the role may create.\nfunc Allowed(role string) bool { return true }\n",
					"fills/gate/fill.yaml":    "kind: fill\nname: gate\nimplements: rest-api.before_create\ncollection: org-users\n",
					"fills/gate/policy.go":    "package gate\n\nimport \"" + module + "/out/slots\"\n\nfunc allowed(role string) bool { return slots.Allowed(role) }\n",
					"fills/gate/q_windows.go": "package gate\n\nimport \"" + c.entry + "\"\n\nfunc other(role string) bool { return " + path.Base(c.entry) + ".Allowed(role) }\n",
				} {
					writeProjectFile(t, project, name, data)
				}
				check := builtInCheck()
				check.ProjectDir, check.Module, check.FillModules = project, module, []string{c.entry}
				packages, err := listFills(check, []string{"gate"})
				if err != nil {
					t.Fatal(err)
				}
				if listed, reported := packages[c.entry]; reported != (c.name == "reported") || reported && (listed.Module == nil || !listed.Module.Main) {
					t.Fatalf("go list gave %+v (reported: %v) for %s, want the layout of the case %q", listed, reported, c.entry, c.name)
				}
				faults, err := fillFaults(check, filepath.Join(project, "fills", "gate"), "gate", contracts, packages)
				want := "the file q_windows.go imports " + c.entry + ", which a fill may not import"
				if err != nil || !strings.Contains(fmt.Sprint(faults), want) {
					t.Errorf("with %s listed, the fill rules gave %v, %v, want a fault %q", c.entry, faults, err, want)
				}
			})
		}
	})

	t.Run("ST-EXT-DS01-T14 The folders of a local fill module, with the nested modules that the digest passes over, count against the file limit", func(t *testing.T) {
		// Security review of PR #15, N2: the walk counted only the files that it read, so a module of very many
		// folders, each with a go.mod of its own, was walked with no limit.
		// The nested folders sort after the files of the module, so no file read after them checks the count
		// (sec-15d test gap): the check must come at each folder.
		project := localFillProject(t)
		for i := 0; i < maxModuleFiles; i++ {
			writeProjectFile(t, project, fmt.Sprintf("workflow/zz-nested/%d/go.mod", i), fmt.Sprintf("module example.com/nested%d\n", i))
		}
		check := builtInCheck()
		check.ProjectDir, check.FillModules = project, localFillModules
		if _, err := localModuleFiles(check, filepath.Join(project, "fills", "gate")); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d files and folders", maxModuleFiles)) {
			t.Errorf("with %d nested modules in ./workflow, the digest gave %v, want a refusal of too many files and folders", maxModuleFiles, err)
		}
		project = localFillProject(t)
		for i := 0; i < 100; i++ {
			writeProjectFile(t, project, fmt.Sprintf("workflow/zz-nested/%d/go.mod", i), fmt.Sprintf("module example.com/nested%d\n", i))
		}
		check.ProjectDir = project
		if _, err := localModuleFiles(check, filepath.Join(project, "fills", "gate")); err != nil {
			t.Errorf("with 100 nested modules in ./workflow, the digest gave %v, want no refusal", err)
		}
	})
}
