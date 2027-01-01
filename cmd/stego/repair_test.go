package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/declaration"
	"gopkg.in/yaml.v3"
)

// The fixtures of Declaring's system tests (ST-DECL-TD01, ST-DECL-TD02). Each test runs the stego binary that
// stegoBinary builds once from the commit under test, in a new project folder, with no network.

var declaringRegistryFixture onceFixture
var declaringRegistryDir, declaringRegistryCommit string

// declaringRegistry is the registry of ST-DECL-TD01: a copy of registry/ at the commit under test, committed in its
// own Git checkout, so that a project configuration pins it at its full commit. Tests read it and never change it.
func declaringRegistry(t *testing.T) (string, string) {
	t.Helper()
	declaringRegistryFixture.get(t, func() (string, error) {
		// ST-DECL-TD01 is a rest-crud service of the GORM store path until the store path is removed
		// (ST-SUP-RC20-OC39).
		source := filepath.Join(fixtureRoot, "declaring-store-registry")
		if err := shippedRegistryInto(source); err != nil {
			return "", err
		}
		declaringRegistryDir = filepath.Join(fixtureRoot, "declaring-registry")
		if output, err := exec.Command("cp", "-R", source, declaringRegistryDir).CombinedOutput(); err != nil {
			return "", fmt.Errorf("copy the registry: %v\n%s", err, output)
		}
		git(t, declaringRegistryDir, "init", "-q")
		git(t, declaringRegistryDir, "add", "-A")
		git(t, declaringRegistryDir, "commit", "-q", "-m", "fixture registry")
		declaringRegistryCommit = git(t, declaringRegistryDir, "rev-parse", "HEAD")
		return "", nil
	})
	return declaringRegistryDir, declaringRegistryCommit
}

// putFile writes a file of a test project, with the folders it is in.
func putFile(t *testing.T, folder, name, data string) {
	t.Helper()
	path := filepath.Join(folder, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	withRuntimeSchema(t, folder, name, data)
}

// declaringConfig is the project configuration of ST-DECL-TD01: the fixture registry as a local source pinned at
// its full commit.
func declaringConfig(t *testing.T) string {
	t.Helper()
	registry, commit := declaringRegistry(t)
	return fmt.Sprintf("registry:\n  - url: %s\n    ref: %s\n", registry, commit)
}

// declaringProject makes an empty project folder with the configuration of ST-DECL-TD01.
func declaringProject(t *testing.T) string {
	t.Helper()
	project := serviceFolder(t)
	putFile(t, project, ".stego/config.yaml", declaringConfig(t))
	return project
}

// serviceFolder makes an empty project folder whose name is a service name: the folder of t.TempDir is a number,
// which a service name may not be (ST-DECL-INV86, ST-DECL-Q43).
func serviceFolder(t *testing.T) string {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "service")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	return folder
}

// td02 is the accepted rest-crud declaration of ST-DECL-TD02. The entity id is implicit in the declaration
// format, which has no uuid field type, so the declaration does not list it.
const td02Plain = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
rate_limits: {mode: enforce}
entities:
  - name: Todo
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: done, type: bool, default: false}
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
`

// td02 is td02Plain with the settings of the runtime data path, the only data path (ST-SUP-RC20-OC39). Nothing in it
// writes the relation owner, so checking accepts it with the warning permission-ungranted (ST-DECL-UC06-R02).
var td02 = onRuntimePath(td02Plain)

// td02Owned is td02 with the relationship owner from the caller of the create, so checking gives no warning. A test
// that reads all that checking prints takes it. A test that runs the service and writes the relation owner itself takes
// td02: a new row of td02Owned gives 404 until the relay lands its owner.
var td02Owned = ownedByCaller(td02)

// publicCreate is the line that onRuntimePath gives each entity after its permissions.
var publicCreate = regexp.MustCompile(`(?m)^    public_reasons: \{create: a new \w+ has no resource to decide on before it exists\}\n`)

// ownedByCaller gives a declaration of onRuntimePath with the relationship owner, from the caller of the create, on
// each entity that onRuntimePath completed.
func ownedByCaller(declaration string) string {
	return publicCreate.ReplaceAllString(declaration, "$0    relationships:\n      - {relation: owner, subject_source: caller, subject_type: user}\n")
}

// threeFaults is ST-DECL-TD02 changed in three places: a second entity named Todo, a binding on todos at
// before_create with the operator merge, and the type strng on the field done.
const threeFaultsPlain = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
entities:
  - name: Todo
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: done, type: strng, default: false}
  - name: Todo
    fields:
      - {name: note, type: string}
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
slots:
  - collection: todos
    slot: before_create
    merge: [policy]
rate_limits: {mode: enforce}
`

// threeFaults is threeFaultsPlain with the settings of the runtime data path.
var threeFaults = onRuntimePath(threeFaultsPlain)

// td02Project makes the project of ST-DECL-TD02 with the declaration given, and an empty fills folder.
func td02Project(t *testing.T, service string) string {
	t.Helper()
	project := declaringProject(t)
	putFile(t, project, "service.yaml", service)
	if err := os.MkdirAll(filepath.Join(project, "fills"), 0755); err != nil {
		t.Fatal(err)
	}
	return project
}

var qualifiedPolicyFixture onceFixture
var qualifiedPolicyDir string

// qualifiedPolicy is the fill policy of ST-DECL-TD02 at the slot before_create of todos, qualified: it has a
// test, its evidence and a sign-off by a key of ST-EXT-TD02 that the SIGNERS file it comes with lists. It is made
// once, in a project of its own whose declaration has no fault, because stego test and stego fill sign need one.
func qualifiedPolicy(t *testing.T) string {
	t.Helper()
	keys := testFillKeys(t)
	qualifiedPolicyFixture.get(t, func() (string, error) {
		p := &fillProject{dir: filepath.Join(fixtureRoot, "qualified-policy", "fills"), keys: keys}
		if err := os.MkdirAll(p.dir, 0755); err != nil {
			return "", err
		}
		run := func(key string, args ...string) error {
			if stdout, stderr, err := p.stego(t, key, args...); err != nil {
				return fmt.Errorf("stego %s: %v\n%s\n%s", strings.Join(args, " "), err, stdout, stderr)
			}
			return nil
		}
		if err := run("no-key", "init", "--archetype", "rest-crud"); err != nil {
			return "", err
		}
		// Apply runs before the binding, because generation stops on a bound fill that is not qualified.
		p.write(t, "service.yaml", td02)
		p.write(t, "SIGNERS", keys.signers)
		p.addFill(t, "policy", "before_create", "todos", true)
		for _, step := range []struct{ key, args string }{{"no-key", "apply"}, {"no-key", "test"}, {"listed-ssh", "fill sign policy"}} {
			if err := run(step.key, strings.Fields(step.args)...); err != nil {
				return "", err
			}
		}
		p.write(t, "service.yaml", td02+"slots:\n  - collection: todos\n    slot: before_create\n    gate: [policy]\n")
		if err := run("no-key", "validate"); err != nil {
			return "", err
		}
		qualifiedPolicyDir = p.dir
		return "", nil
	})
	return qualifiedPolicyDir
}

// putQualifiedPolicy copies the qualified fill policy and the SIGNERS file that lists its key into the project.
func putQualifiedPolicy(t *testing.T, project string) {
	t.Helper()
	source := qualifiedPolicy(t)
	if output, err := exec.Command("cp", "-a", filepath.Join(source, "fills", "policy"), filepath.Join(project, "fills", "policy")).CombinedOutput(); err != nil {
		t.Fatalf("copy the fill policy: %v\n%s", err, output)
	}
	data, err := os.ReadFile(filepath.Join(source, "SIGNERS"))
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, project, "SIGNERS", string(data))
	// The fills import the contract of the module example.com/fills, where they were qualified. The project names
	// that module in its go.mod, so the fill check can hold their imports before the first generation.
	putFile(t, project, "go.mod", "module example.com/fills\n\ngo 1.26.12\n")
}

// stegoRun is one run of the stego binary: what it printed and its exit code.
type stegoRun struct {
	stdout, stderr string
	code           int
}

// stegoIn runs the stego binary in the folder, with a home folder of the test and with no registry override, so
// that the project configuration names the registry. Each extra environment entry is added.
func stegoIn(t *testing.T, folder string, environment []string, args ...string) stegoRun {
	t.Helper()
	binary := stegoBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = folder
	home := filepath.Join(fixtureRoot, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	// An empty STEGO_REGISTRY is no registry override, as an unset one is.
	command.Env = stegoEnv(append([]string{"STEGO_REGISTRY=", "HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(home, ".cache")}, environment...)...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	run := stegoRun{stdout: stdout.String(), stderr: stderr.String()}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		run.code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("stego %s: %v", strings.Join(args, " "), err)
	}
	return run
}

// validateJSON runs stego validate with its structured output and reads the one JSON document it prints.
func validateJSON(t *testing.T, project string) (declaration.FaultsDocument, stegoRun) {
	t.Helper()
	run := stegoIn(t, project, nil, "validate", "--json")
	var document declaration.FaultsDocument
	decoder := json.NewDecoder(strings.NewReader(run.stdout))
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("stego validate --json printed no JSON document: %v\nstdout:\n%s\nstderr:\n%s", err, run.stdout, run.stderr)
	}
	if rest := strings.TrimSpace(run.stdout[decoder.InputOffset():]); rest != "" {
		t.Fatalf("stego validate --json printed more than one JSON document on standard output; after it:\n%s", rest)
	}
	return document, run
}

// warningsHeading is the line of the prose after which the warnings stand, which are no faults.
var warningsHeading = regexp.MustCompile(`^\d+ warning\(s\):$`)

// proseFaults gives the fault lines of the prose that stego validate prints for a person: the lines before the
// heading of the warnings.
func proseFaults(output string) []string {
	var faults []string
	for _, line := range strings.Split(output, "\n") {
		if warningsHeading.MatchString(line) {
			break
		}
		if strings.HasPrefix(line, "  [") {
			faults = append(faults, strings.TrimSpace(line))
		}
	}
	return faults
}

// pathSegment is one step of a fault path: a key, with an index when the key holds a list.
var pathSegment = regexp.MustCompile(`^([^\[\]]+)(?:\[(\d+)\])?$`)

// resolvePath follows a fault path, such as entities[1].name, in the declaration, and gives the key node and the
// value node it leads to.
func resolvePath(t *testing.T, service []byte, path string) (*yaml.Node, *yaml.Node) {
	t.Helper()
	var document yaml.Node
	if err := yaml.Unmarshal(service, &document); err != nil {
		t.Fatal(err)
	}
	return resolvePathNode(t, &document, path)
}

// faultKey is what an agent compares between two checks: every structured field of a fault.
func faultKey(fault declaration.ValidationError) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s", fault.Rule, fault.Path, fault.Found, strings.Join(fault.Allowed, ","), fault.Message)
}

func faultKeys(document declaration.FaultsDocument) []string {
	keys := make([]string, 0, len(document.Faults))
	for _, fault := range document.Faults {
		keys = append(keys, faultKey(fault))
	}
	return keys
}

func TestRepairARefusedDeclaration(t *testing.T) {
	t.Parallel()
	t.Run("ST-DECL-UC02-R02-T02 stego validate --json of an accepted declaration prints only its JSON document on standard output", func(t *testing.T) {
		document, run := validateJSON(t, td02Project(t, td02))
		if run.code != 0 || !document.Accepted {
			t.Fatalf("stego validate refused the declaration (exit %d):\n%s%s", run.code, run.stdout, run.stderr)
		}
		if !strings.Contains(run.stderr, "Pin standing:") {
			t.Fatalf("stego validate --json printed no pin standing on standard error:\n%s", run.stderr)
		}
	})
	t.Run("ST-DECL-UC04-R01-T01 Each fault is in the structured output, and no fault is only in prose", func(t *testing.T) {
		project := td02Project(t, threeFaults)
		document, run := validateJSON(t, project)
		if run.code == 0 || document.Accepted || len(document.Faults) != 3 {
			t.Fatalf("want a refusal with three faults, got exit %d:\n%s", run.code, run.stdout)
		}
		for _, fault := range document.Faults {
			if fault.Rule == "" || fault.Path == "" || fault.Found == "" || fault.Message == "" {
				t.Errorf("fault lacks its rule, path, value found or message: %+v", fault)
			}
		}
		allowed := 0
		for _, fault := range document.Faults {
			if len(fault.Allowed) > 0 {
				allowed++
			}
		}
		if allowed == 0 {
			t.Errorf("no fault names what is allowed: %+v", document.Faults)
		}
		prose := stegoIn(t, project, nil, "validate")
		lines := proseFaults(prose.stdout)
		if prose.code == 0 || len(lines) != len(document.Faults) {
			t.Fatalf("the prose names %d faults, the structured document %d:\n%s", len(lines), len(document.Faults), prose.stdout)
		}
		for _, line := range lines {
			held := false
			for _, fault := range document.Faults {
				held = held || strings.HasPrefix(line, "["+fault.Rule+"] "+fault.Path+": ")
			}
			if !held {
				t.Errorf("the prose names a fault that the structured document does not hold: %s", line)
			}
		}
	})

	t.Run("ST-DECL-UC04-R02-T01 Each fault names the rule it breaks and the path where it is", func(t *testing.T) {
		project := td02Project(t, threeFaults)
		document, _ := validateJSON(t, project)
		if len(document.Faults) != 3 {
			t.Fatalf("want three faults, got %+v", document.Faults)
		}
		rules := map[string]bool{}
		leads := map[string]bool{}
		for _, fault := range document.Faults {
			rules[fault.Rule] = true
			key, value := resolvePath(t, []byte(threeFaults), fault.Path)
			switch {
			case key != nil && key.Value == "merge":
				leads["operator"] = true
			case key != nil && key.Value == "name" && value.Value == "Todo" && strings.HasPrefix(fault.Path, "entities[1]"):
				leads["second entity"] = true
			case key != nil && key.Value == "type" && value.Value == "strng":
				leads["field type"] = true
			default:
				t.Errorf("the path %q of fault %+v leads to no value that breaks the rule", fault.Path, fault)
			}
		}
		if len(leads) != 3 {
			t.Errorf("the paths lead to %v, want the second entity, the operator and the field type", leads)
		}
		if len(rules) != 3 {
			t.Errorf("the faults name the rules %v, want a different rule for each", rules)
		}
	})

	t.Run("ST-DECL-UC04-R04-T01 The prose names what the structured faults name, in the same order", func(t *testing.T) {
		project := td02Project(t, threeFaults)
		document, _ := validateJSON(t, project)
		prose := stegoIn(t, project, nil, "validate")
		lines := proseFaults(prose.stdout)
		if len(lines) != len(document.Faults) {
			t.Fatalf("the prose names %d faults, the structured document %d:\n%s", len(lines), len(document.Faults), prose.stdout)
		}
		for i, fault := range document.Faults {
			line := lines[i]
			for _, part := range append([]string{"[" + fault.Rule + "]", fault.Path, fault.Found}, fault.Allowed...) {
				if !strings.Contains(line, part) {
					t.Errorf("prose fault %d does not name %q of its structured fault: %s", i, part, line)
				}
			}
		}
	})

	t.Run("ST-DECL-UC04-R05-T01 Two checks of one declaration against one registry give the same faults in the same order", func(t *testing.T) {
		project := td02Project(t, threeFaults)
		for _, name := range []string{"alpha", "beta", "gamma"} {
			putFile(t, project, filepath.Join("fills", name, "notes.txt"), name)
		}
		first, _ := validateJSON(t, project)
		// Make the fills folder again with its files in the other order, and move every modification time.
		if err := os.RemoveAll(filepath.Join(project, "fills")); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"gamma", "beta", "alpha"} {
			putFile(t, project, filepath.Join("fills", name, "notes.txt"), name)
		}
		later := time.Now().Add(-48 * time.Hour)
		if err := filepath.WalkDir(project, func(name string, _ os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Chtimes(name, later, later)
		}); err != nil {
			t.Fatal(err)
		}
		second, _ := validateJSON(t, project)
		if len(first.Faults) != 3 || strings.Join(faultKeys(first), "\n") != strings.Join(faultKeys(second), "\n") {
			t.Fatalf("the two checks differ:\n%s\n---\n%s", strings.Join(faultKeys(first), "\n"), strings.Join(faultKeys(second), "\n"))
		}
	})

	t.Run("ST-DECL-UC04-R05-T02 Repairing one fault leaves the other faults as they were, in the same order", func(t *testing.T) {
		project := td02Project(t, threeFaults)
		putQualifiedPolicy(t, project)
		first, _ := validateJSON(t, project)
		putFile(t, project, "service.yaml", strings.Replace(threeFaults, "merge: [policy]", "gate: [policy]", 1))
		second, _ := validateJSON(t, project)
		var kept []string
		for _, fault := range first.Faults {
			if fault.Rule != "slot-operator" {
				kept = append(kept, faultKey(fault))
			}
		}
		if len(first.Faults) != 3 || len(kept) != 2 || strings.Join(kept, "\n") != strings.Join(faultKeys(second), "\n") {
			t.Fatalf("after the repair, want the other two faults as they were:\nfirst:\n%s\nsecond:\n%s", strings.Join(faultKeys(first), "\n"), strings.Join(faultKeys(second), "\n"))
		}
	})

	t.Run("ST-DECL-UC04-R06-T01 An unreadable declaration gives one fault with its line and position, and no semantic fault", func(t *testing.T) {
		lines := strings.Split(threeFaultsPlain, "\n")
		if lines[6] != "  - name: Todo" {
			t.Fatalf("line 7 is %q", lines[6])
		}
		lines[6] = "\t- name: Todo"
		project := td02Project(t, strings.Join(lines, "\n"))
		document, run := validateJSON(t, project)
		if run.code == 0 || len(document.Faults) != 1 {
			t.Fatalf("want one fault, got exit %d:\n%s", run.code, run.stdout)
		}
		fault := document.Faults[0]
		if fault.Line != 7 || fault.Position != 1 {
			t.Errorf("the fault names line %d position %d, want line 7 position 1: %+v", fault.Line, fault.Position, fault)
		}
		if fault.Rule == "unique-entity-name" || strings.Contains(fault.Message, "more than once") {
			t.Errorf("the fault is a semantic fault: %+v", fault)
		}
	})

	t.Run("ST-DECL-UC04-FL-T An agent repairs a refused declaration from the structured faults alone", func(t *testing.T) {
		project := td02Project(t, threeFaults)
		putQualifiedPolicy(t, project)
		previous := map[string]bool{}
		for attempt := 1; attempt <= 3; attempt++ {
			document, run := validateJSON(t, project)
			if document.Accepted {
				if run.code != 0 || attempt == 1 {
					t.Fatalf("accepted at run %d with exit %d", attempt, run.code)
				}
				return
			}
			if attempt == 3 {
				t.Fatalf("not accepted by the third run:\n%s", run.stdout)
			}
			for _, fault := range document.Faults {
				if previous[faultKey(fault)] {
					t.Logf("fault remains after its repair: %+v", fault)
				}
				previous[faultKey(fault)] = true
			}
			service, err := os.ReadFile(filepath.Join(project, "service.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			putFile(t, project, "service.yaml", string(repairFaults(t, service, document.Faults)))
		}
	})
}

// repairFaults is the scripted agent of ST-DECL-UC04-FL-T. It reads nothing but the structured faults: at the
// path of each fault it puts the first value the fault allows, or, when the fault allows no stated set, a new
// name made from the value found.
func repairFaults(t *testing.T, service []byte, faults []declaration.ValidationError) []byte {
	t.Helper()
	var document yaml.Node
	if err := yaml.Unmarshal(service, &document); err != nil {
		t.Fatal(err)
	}
	for _, fault := range faults {
		key, value := resolvePathNode(t, &document, fault.Path)
		replacement := fault.Found + "2"
		if len(fault.Allowed) > 0 {
			replacement = fault.Allowed[0]
		}
		if key != nil && key.Value == fault.Found {
			key.Value = replacement
		} else {
			value.Value = replacement
		}
	}
	repaired, err := yaml.Marshal(&document)
	if err != nil {
		t.Fatal(err)
	}
	return repaired
}

// resolvePathNode follows a fault path in a parsed declaration, as resolvePath does, so that the node can be
// changed.
func resolvePathNode(t *testing.T, document *yaml.Node, path string) (*yaml.Node, *yaml.Node) {
	t.Helper()
	node := document.Content[0]
	var key *yaml.Node
	for _, segment := range strings.Split(path, ".") {
		match := pathSegment.FindStringSubmatch(segment)
		if match == nil || node.Kind != yaml.MappingNode {
			t.Fatalf("path %q does not lead into the declaration at %q", path, segment)
		}
		found := false
		for i := 0; i < len(node.Content); i += 2 {
			if node.Content[i].Value == match[1] {
				key, node, found = node.Content[i], node.Content[i+1], true
				break
			}
		}
		if !found {
			t.Fatalf("path %q names %q, which the declaration does not hold", path, match[1])
		}
		if match[2] != "" {
			index, _ := strconv.Atoi(match[2])
			if node.Kind != yaml.SequenceNode || index >= len(node.Content) {
				t.Fatalf("path %q names item %d of %q, which the declaration does not hold", path, index, match[1])
			}
			key, node = nil, node.Content[index]
		}
	}
	return key, node
}
