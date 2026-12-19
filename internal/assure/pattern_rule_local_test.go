package assure

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The proofs of the pattern ST-PAT-LOCAL-TEST in one domain: its rules R01 to R06 hold the rules of ST-STD-LOCAL
// for the tests of the domain. Each proof reads what can be read before a run: the test records of the domain in
// the pinned lathe check --json, and the test files that those records name, from the git objects at HEAD. The
// runs themselves, on a workstation and in CI, are the proof run's (ST-ASR-UC01). Each domain's test names each
// subtest with its test record, numbered by the domain's position: ST-ASR 1, ST-BLD 2, ST-DECL 3, ST-DIS 4,
// ST-DLV 5, ST-EXT 6, ST-GEN 7 and ST-SUP 8.
//
// The proofs of the domains and of the standard run in parallel: each only reads the spec and the tree at HEAD, which
// the test binary reads once (headTree, checkedWorkspace), and sets no environment and no working folder.

// localTest is one test record of a domain: its ID, what it proves, its fields, and its file when it is automated.
type localTest struct {
	id, parent, file string
	fields           map[string]any
}

// text gives the text of the test record that says what it needs: its given, when, then and notes.
func (test localTest) text() string {
	var parts []string
	for _, field := range []string{"given", "when", "then", "notes"} {
		if value, ok := test.fields[field].(string); ok {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, " ")
}

// external tells if the test record says that it reaches a system outside the product.
func (test localTest) external() bool {
	value, _ := test.fields["external"].(bool)
	return value
}

// localProof holds what the six proofs of one domain read: the domain's automated test records, the test files
// they name, the other test files of the same packages (a test file runs with each file of its package, so a helper
// that starts a service or reads its address is in another file), and the tree at HEAD.
type localProof struct {
	domain string
	tests  []localTest
	files  map[string][]byte
	tree   Tree
	suites []localSuite
	// head is set when tree is the tree at HEAD (newLocalProof), and nil for a planted tree: it holds what the proofs
	// of every domain read of that one tree, computed once for the test binary.
	head *headScan
}

// headScan is the tree at HEAD with what the proofs read of it that depends on the tree alone, not on a domain: the
// suite of each file, the variables that the tests of each suite set and the names of the Go files (the scan of
// every Go file of the tree, which each of the nine proofs of the domains and the standard read again before), and
// the faults of each file that a check finds from the file's name and bytes alone. Each is computed once and only
// read after, so the proofs of the domains run in parallel on it. The faults of a proof are the same as when each
// computes them itself: each memo holds a pure function of the tree (or of one file of it), and the tree at HEAD is
// one per test binary.
type headScan struct {
	tree   Tree
	suites []localSuite
	err    error

	envOnce sync.Once
	set     map[string]map[string]bool
	names   *goNames

	suiteMemo sync.Map // file -> suiteResult
	faultMemo sync.Map // check + "\x00" + file -> []string
}

// suiteResult is a memo of suiteOf.
type suiteResult struct {
	suite localSuite
	ok    bool
}

// head is the scan of the tree at HEAD, read once for the test binary.
var head struct {
	once sync.Once
	scan *headScan
}

// headTree reads the tree at HEAD once, as readHead does: the spec at HEAD must read too.
func headTree(t *testing.T) *headScan {
	t.Helper()
	head.once.Do(func() {
		scan := &headScan{}
		root, err := RepositoryRoot(".")
		if err == nil {
			_, err = ReadCommittedSpec(root, "HEAD")
		}
		if err == nil {
			scan.tree, err = ReadCommittedTree(root, "HEAD")
		}
		if err == nil {
			scan.suites = localSuites(scan.tree)
		}
		scan.err = err
		head.scan = scan
	})
	if head.scan.err != nil {
		t.Fatal(head.scan.err)
	}
	return head.scan
}

// fileFaults gives the faults that the check finds in the file, from its name and bytes alone: computed once per
// file of the tree at HEAD, and each time for a planted tree. The caller appends them to its own faults.
func (p localProof) fileFaults(check, file string, compute func() []string) []string {
	if p.head == nil {
		return compute()
	}
	key := check + "\x00" + file
	if faults, ok := p.head.faultMemo.Load(key); ok {
		return faults.([]string)
	}
	faults, _ := p.head.faultMemo.LoadOrStore(key, compute())
	return faults.([]string)
}

// packageFiles gives each test file of the tree in the folder of a named test file: the named files and the other
// _test.go files beside them. A Python test file stands alone.
func (p localProof) packageFiles() map[string][]byte {
	folders := map[string]bool{}
	all := map[string][]byte{}
	for file, data := range p.files {
		all[file] = data
		if path.Ext(file) == ".go" {
			folders[path.Dir(file)] = true
		}
	}
	for _, name := range p.tree.paths() {
		if folders[path.Dir(name)] && strings.HasSuffix(name, "_test.go") {
			data, _ := p.tree.File(name)
			all[name] = data
		}
	}
	return all
}

// newLocalProof reads the test records of the domain from the pinned Lathe and their files from the tree at HEAD;
// with no domain, those of the whole product, also of the records that sit under no domain. A record is automated
// when its state is automated, or when its kind has no state (a contract test of the product's own kind) and it
// names a file.
func newLocalProof(t *testing.T, domain string) localProof {
	t.Helper()
	workspace := checkedWorkspace(t)
	testKinds := map[string]bool{}
	for _, kind := range workspace.Kinds {
		if kind.Stage == "test-plan" && kind.Kind != "test_data_set" {
			testKinds[kind.Kind] = true
		}
	}
	scan := headTree(t)
	tree := scan.tree
	proof := localProof{domain: domain, files: map[string][]byte{}, tree: tree, suites: scan.suites, head: scan}
	for _, record := range workspace.Records {
		if domain != "" && record.Domain != domain || !testKinds[record.Kind] {
			continue
		}
		file, _ := record.Fields["file"].(string)
		state, stated := record.Fields["state"].(string)
		if file == "" || stated && state != "automated" {
			continue
		}
		proof.tests = append(proof.tests, localTest{id: record.ID, parent: record.Parent, file: file, fields: record.Fields})
		if data, held := tree.File(file); held {
			proof.files[file] = data
		}
	}
	if len(proof.tests) == 0 {
		t.Fatalf("the spec names no automated test of %q", domain)
	}
	return proof
}

// report fails the test with each fault, sorted, or passes when there is none.
func report(t *testing.T, rule string, faults []string) {
	t.Helper()
	slices.Sort(faults)
	faults = slices.Compact(faults)
	for _, fault := range faults {
		t.Errorf("%s: %s", rule, fault)
	}
}

// localTestsFile is the file of these checks.
const localTestsFile = "internal/assure/pattern_rule_local_test.go"

// ownCheck tells if the file is one of Assuring's own files of checks, which write the text that they look for in
// regular expressions (review of PR #504, L3).
func ownCheck(name string) bool {
	return strings.HasPrefix(name, "internal/assure/") && strings.HasSuffix(name, "_test.go")
}

// codeLines gives the lines of a test file that are code: a Go or Python comment line is not. In Assuring's own files
// of checks, where a check writes the text that it looks for in a regular expression, the bytes of each string
// literal of the pattern of a call of regexp.MustCompile are blanked, as the parser finds them, and the rest of their
// lines is read: the text regexp.MustCompile( in a comment or in another string hides nothing (security review of PR
// #10, L3), and neither does code on the line of the pattern or in the arguments of a call whose arguments are not
// only string literals (security review of the PR #10 confirmation, F3).
func codeLines(name string, data []byte) []string {
	lines, _ := codeLinesAt(name, data)
	return lines
}

// codeLinesAt is codeLines with the number of each line in the file, from 1.
func codeLinesAt(name string, data []byte) ([]string, []int) {
	if ownCheck(name) {
		data = blankPatterns(name, data)
	}
	var lines []string
	var numbers []int
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		lines = append(lines, line)
		numbers = append(numbers, i+1)
	}
	return lines, numbers
}

// blankPatterns gives the Go file data with each byte of each string literal of the pattern of a call of
// regexp.MustCompile replaced by a space, and its line breaks kept. A call counts only when regexp names the file's
// import of the package regexp, not a local name, and when each of its arguments is a string literal or a + chain of
// string literals. A file that does not parse is given as it is, so each of its lines is read.
func blankPatterns(name string, data []byte) []byte {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, name, data, 0)
	if err != nil {
		return data
	}
	importName := ""
	for _, spec := range parsed.Imports {
		if path, err := strconv.Unquote(spec.Path.Value); err == nil && path == "regexp" {
			importName = "regexp"
			if spec.Name != nil {
				importName = spec.Name.Name
			}
		}
	}
	if importName == "" || importName == "_" || importName == "." {
		return data
	}
	out := append([]byte(nil), data...)
	ast.Inspect(parsed, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "MustCompile" {
			return true
		}
		// The parser resolves a local name: an identifier with an object is not the import.
		pkg, isIdent := selector.X.(*ast.Ident)
		if !isIdent || pkg.Name != importName || pkg.Obj != nil {
			return true
		}
		var literals []*ast.BasicLit
		for _, argument := range call.Args {
			found, only := stringLiterals(argument)
			if !only {
				return true
			}
			literals = append(literals, found...)
		}
		for _, lit := range literals {
			for i := fset.Position(lit.Pos()).Offset; i < fset.Position(lit.End()).Offset && i < len(out); i++ {
				if out[i] != '\n' {
					out[i] = ' '
				}
			}
		}
		return true
	})
	return out
}

// stringLiterals gives the string literals of expr when it is a string literal, a + chain of them or one in
// brackets, and false for any other expression.
func stringLiterals(expr ast.Expr) ([]*ast.BasicLit, bool) {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return []*ast.BasicLit{e}, e.Kind == token.STRING
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return nil, false
		}
		left, ok := stringLiterals(e.X)
		if !ok {
			return nil, false
		}
		right, ok := stringLiterals(e.Y)
		return append(left, right...), ok
	}
	return nil, false
}

// The things a test that runs on a workstation must not need (ST-STD-LOCAL-R01): a privileged container, the
// host's network, process or IPC namespace, an added capability or device, the Docker socket, no seccomp or no
// AppArmor profile, a cluster that a kube configuration names, or a credential of a hosted service read from the
// environment or the home folder. A line that compiles a regular expression is not read (codeLines).
var workstationFaults = []struct {
	pattern *regexp.Regexp
	why     string
}{
	{regexp.MustCompile(`"--privileged(=[^"]*)?"|\bPrivileged:\s*true\b|\b(docker|podman)\s+(container\s+)?(run|create)\b[^"\n]*\s--privileged\b`), "starts a privileged container"},
	// The root folder of the host given to a container as a volume, as an argument or in a shell script (security
	// review of PR #504).
	{regexp.MustCompile(`"(-v|--volume|--mount)",\s*"(type=bind,\s*source=)?/:|"(-v|--volume)=/:|\s(-v|--volume)[\s=]+/:/`), "gives a container the root folder of the host"},
	{regexp.MustCompile(`"--(network|net|pid|ipc|uts|userns|cgroupns)(=|",\s*")"?host"|\b(NetworkMode|PidMode|IpcMode|UTSMode|UsernsMode):\s*"host"`), "starts a container in a namespace of the host"},
	{regexp.MustCompile(`"--cap-add|\bCapAdd:`), "adds a capability to a container"},
	{regexp.MustCompile(`"--device|\bDevices:`), "gives a container a device of the host"},
	{regexp.MustCompile(`docker\.sock|podman\.sock`), "gives a container the socket of the container engine"},
	{regexp.MustCompile(`(seccomp|apparmor)[=:]unconfined`), "starts a container with no seccomp or AppArmor profile"},
	{regexp.MustCompile(`(Getenv|LookupEnv|environ\.get|environ\[)\(?\s*["'](KUBECONFIG|GH_TOKEN|GITHUB_TOKEN|DOCKER_CONFIG|REGISTRY_AUTH_FILE|AWS_ACCESS_KEY_ID|GOOGLE_APPLICATION_CREDENTIALS)["']`), "reads a cluster configuration or a credential of a hosted service from the environment"},
	{regexp.MustCompile(`(UserHomeDir\(\)|Getenv\("HOME"\)|LookupEnv\("HOME"\)|Path\.home\(\)|expanduser\(|\$HOME|"~/)[^\n]*(\.kube|\.docker|\.config/gh|\.netrc)`), "reads a cluster configuration or a credential from the user's home folder"},
	{regexp.MustCompile(`subprocess\.\w+\(\s*\[\s*["'](\S*/)?(kubectl|oc|helm|argocd|gh|kind)["']`), "runs the client of a cluster or of a hosted service"},
}

// clusterClients are the programs of a cluster or of a hosted service that a test on a workstation must not run.
var clusterClients = map[string]bool{"kubectl": true, "oc": true, "helm": true, "argocd": true, "gh": true, "kind": true}

// commandFaults parses a Go test file and gives each call of exec.Command or exec.CommandContext that runs a client
// of a cluster or of a hosted service: as the program, by any path, also through a constant or a variable of the
// file that holds its name, or as the first word of a shell's -c script; and each exec.LookPath of such a client.
func commandFaults(file string, data []byte) []string {
	if path.Ext(file) != ".go" {
		return nil
	}
	parsed, err := parser.ParseFile(token.NewFileSet(), file, data, parser.SkipObjectResolution)
	if err != nil {
		return []string{file + " does not parse: " + err.Error()}
	}
	var faults []string
	// named holds the string literals that the file gives a name to, in a constant, a variable or an assignment, so
	// that a program held in a name is read too (security review of PR #504).
	named := map[string][]string{}
	var literal func(ast.Expr) (string, bool)
	literal = func(expr ast.Expr) (string, bool) {
		if id, ok := expr.(*ast.Ident); ok {
			for _, text := range named[id.Name] {
				if clusterClients[path.Base(text)] {
					return text, true
				}
			}
			if texts := named[id.Name]; len(texts) > 0 {
				return texts[0], true
			}
			return "", false
		}
		lit, ok := expr.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(lit.Value)
		return text, err == nil
	}
	ast.Inspect(parsed, func(node ast.Node) bool {
		bind := func(names []*ast.Ident, values []ast.Expr) {
			for i, name := range names {
				if i < len(values) {
					if lit, ok := values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if text, err := strconv.Unquote(lit.Value); err == nil {
							named[name.Name] = append(named[name.Name], text)
						}
					}
				}
			}
		}
		switch n := node.(type) {
		case *ast.ValueSpec:
			bind(n.Names, n.Values)
		case *ast.AssignStmt:
			var names []*ast.Ident
			for _, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					names = append(names, id)
				} else {
					names = append(names, &ast.Ident{})
				}
			}
			bind(names, n.Rhs)
		}
		return true
	})
	ast.Inspect(parsed, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if ok && selector.Sel.Name == "LookPath" && len(call.Args) == 1 {
			if program, ok := literal(call.Args[0]); ok && clusterClients[path.Base(program)] {
				faults = append(faults, fmt.Sprintf("%s looks up the client %s of a cluster or of a hosted service", file, program))
			}
			return true
		}
		if !ok || selector.Sel.Name != "Command" && selector.Sel.Name != "CommandContext" {
			return true
		}
		args := call.Args
		if selector.Sel.Name == "CommandContext" && len(args) > 0 {
			args = args[1:]
		}
		if len(args) == 0 {
			return true
		}
		program, ok := literal(args[0])
		if !ok {
			return true
		}
		if clusterClients[path.Base(program)] {
			faults = append(faults, fmt.Sprintf("%s runs the client %s of a cluster or of a hosted service", file, program))
		}
		if (path.Base(program) == "sh" || path.Base(program) == "bash") && len(args) >= 3 {
			if flag, _ := literal(args[1]); flag == "-c" {
				if script, ok := literal(args[2]); ok {
					if words := strings.Fields(script); len(words) > 0 && clusterClients[path.Base(words[0])] {
						faults = append(faults, fmt.Sprintf("%s runs the client %s of a cluster or of a hosted service through a shell", file, words[0]))
					}
				}
			}
		}
		return true
	})
	return faults
}

// runsOnAWorkstation proves ST-PAT-LOCAL-TEST-R01 in the domain: no test file of the domain's packages needs a
// privileged container, a namespace of the host, a cluster or a credential of a hosted service, and the file of
// each automated test record is in the tree.
func (p localProof) runsOnAWorkstation(t *testing.T) {
	var faults []string
	for _, test := range p.tests {
		if _, held := p.files[test.file]; !held {
			faults = append(faults, fmt.Sprintf("%s names %s, which the tree at HEAD does not hold", test.id, test.file))
		}
	}
	for file, data := range p.packageFiles() {
		faults = append(faults, p.fileFaults("R01", file, func() []string {
			var fileFaults []string
			for _, line := range codeLines(file, data) {
				for _, fault := range workstationFaults {
					if fault.pattern.MatchString(line) {
						fileFaults = append(fileFaults, fmt.Sprintf("%s %s: %s", file, fault.why, strings.TrimSpace(line)))
					}
				}
			}
			return append(fileFaults, commandFaults(file, data)...)
		})...)
	}
	report(t, "ST-STD-LOCAL-R01", faults)
}

// localSuite is one documented suite command: the folder of its Go module, or the folder of the Python suites.
type localSuite struct {
	folder, command string
}

// localSuites gives the documented suite commands: go test ./... in the folder of each Go module of the tree,
// which README.md documents for the root module and the proof run (ST-ASR-TOOL02) for each module, and
// scripts/run-python-tests.py (ST-ASR-TOOL01) for the Python suites of scripts.
func localSuites(tree Tree) []localSuite {
	var suites []localSuite
	for _, name := range tree.paths() {
		if path.Base(name) == "go.mod" {
			suites = append(suites, localSuite{folder: path.Dir(name), command: "go test ./..."})
		}
	}
	suites = append(suites, localSuite{folder: "scripts", command: "python3 scripts/run-python-tests.py"})
	return suites
}

// suiteOf gives the suite that runs the test file: the Python suite for scripts/test_*.py, and otherwise the Go
// module whose folder holds the file most closely. A test file under a testdata folder, in Go or in JavaScript, is
// copied into a module that a test generates, and runs in the suite of the module that holds that test: the suite
// holds the file only when a Go test file of the same module names its folder above testdata, or the file itself.
func (p localProof) suiteOf(file string) (localSuite, bool) {
	if p.head == nil {
		return p.findSuite(file)
	}
	if found, ok := p.head.suiteMemo.Load(file); ok {
		return found.(suiteResult).suite, found.(suiteResult).ok
	}
	suite, ok := p.findSuite(file)
	p.head.suiteMemo.Store(file, suiteResult{suite, ok})
	return suite, ok
}

// findSuite is suiteOf with no memo.
func (p localProof) findSuite(file string) (localSuite, bool) {
	if path.Dir(file) == "scripts" && strings.HasPrefix(path.Base(file), "test_") && path.Ext(file) == ".py" {
		return p.suites[len(p.suites)-1], true
	}
	inTestdata := strings.Contains(file, "/testdata/")
	if !inTestdata && path.Ext(file) != ".go" {
		return localSuite{}, false
	}
	var best localSuite
	found := false
	for _, suite := range p.suites[:len(p.suites)-1] {
		if (suite.folder == "." || strings.HasPrefix(file, suite.folder+"/")) && (!found || best.folder == "." || len(suite.folder) > len(best.folder)) {
			best, found = suite, true
		}
	}
	if found && inTestdata && !p.namedInSuite(best, file) {
		return localSuite{}, false
	}
	return best, found
}

// namedInSuite tells if a Go test file of the suite's module, outside any testdata folder, names the test file: its
// base name or its path under testdata as the end of a string, the testdata folder of its host folder, or, in the
// host folder, the testdata folder itself.
func (p localProof) namedInSuite(suite localSuite, file string) bool {
	host, inside, _ := strings.Cut(file, "/testdata/")
	words := []string{`"` + path.Base(file) + `"`, "/" + path.Base(file) + `"`, path.Base(host) + "/testdata", "testdata/" + inside}
	for _, name := range p.tree.paths() {
		if !strings.HasSuffix(name, "_test.go") || strings.Contains(name, "/testdata/") || suite.folder != "." && !strings.HasPrefix(name, suite.folder+"/") {
			continue
		}
		if other, ok := p.suiteOf(name); !ok || other.folder != suite.folder {
			continue
		}
		data, _ := p.tree.File(name)
		for _, word := range words {
			if bytes.Contains(data, []byte(word)) || path.Dir(name) == host && (bytes.Contains(data, []byte(`"testdata"`)) || bytes.Contains(data, []byte(`"testdata/`))) {
				return true
			}
		}
	}
	return false
}

// oneCommandRunsEachSuite proves ST-PAT-LOCAL-TEST-R02 in the domain: each test file of the domain belongs to
// exactly one documented suite, and README.md documents the command of the root module's suite.
func (p localProof) oneCommandRunsEachSuite(t *testing.T) {
	var faults []string
	readme, _ := p.tree.File("README.md")
	if !strings.Contains(string(readme), "go test ./...") {
		faults = append(faults, "README.md documents no go test ./... command")
	}
	if _, held := p.tree.File("scripts/run-python-tests.py"); !held {
		faults = append(faults, "the tree holds no scripts/run-python-tests.py, the command of the Python suites")
	}
	for file := range p.files {
		if _, ok := p.suiteOf(file); !ok {
			faults = append(faults, file+" belongs to no documented suite")
		}
	}
	faults = append(faults, p.undocumentedEnvironment(string(readme))...)
	report(t, "ST-STD-LOCAL-R02", faults)
}

// testGlob gives the regular expression of a test glob of lathe.config.json: ** and the slash after it match any
// folders, * any part of one name, and ? one character of a name.
func testGlob(glob string) *regexp.Regexp {
	var expression strings.Builder
	expression.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch {
		case strings.HasPrefix(glob[i:], "**/"):
			expression.WriteString("(?:.*/)?")
			i += 2
		case glob[i] == '*':
			expression.WriteString("[^/]*")
		case glob[i] == '?':
			expression.WriteString("[^/]")
		default:
			expression.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	expression.WriteString("$")
	return regexp.MustCompile(expression.String())
}

// documentedSuiteFaults gives each fault of ST-STD-LOCAL-R02 over the whole tree: each file that a test glob of the
// config matches belongs to exactly one suite, and README.md documents the one command of each suite. The suites
// are the Python suite (scripts/run-python-tests.py) and each Go module outside a testdata folder, whose command is
// go test ./... in its folder: README.md documents that command, and names the folder of each module but the root.
func documentedSuiteFaults(p localProof, config []byte, readme string) []string {
	var settings struct {
		Tests []string `json:"tests"`
	}
	if err := json.Unmarshal(config, &settings); err != nil || len(settings.Tests) == 0 {
		return []string{fmt.Sprintf("lathe.config.json gives no test globs: %v", err)}
	}
	var faults []string
	globs := make([]*regexp.Regexp, 0, len(settings.Tests))
	for _, glob := range settings.Tests {
		globs = append(globs, testGlob(glob))
	}
	for _, name := range p.tree.paths() {
		if !slices.ContainsFunc(globs, func(glob *regexp.Regexp) bool { return glob.MatchString(name) }) {
			continue
		}
		if _, ok := p.suiteOf(name); !ok {
			faults = append(faults, name+" belongs to no documented suite")
		}
	}
	if !strings.Contains(readme, "go test ./...") {
		faults = append(faults, "README.md documents no go test ./... command")
	}
	for _, suite := range p.suites {
		switch {
		case suite.folder == "scripts":
			if _, held := p.tree.File("scripts/run-python-tests.py"); !held {
				faults = append(faults, "the tree holds no scripts/run-python-tests.py, the command of the Python suite")
			}
			if !strings.Contains(readme, "scripts/run-python-tests.py") {
				faults = append(faults, "README.md documents no command of the Python suite (scripts/run-python-tests.py)")
			}
		case suite.folder == "." || strings.Contains("/"+suite.folder+"/", "/testdata/"):
		case !strings.Contains(readme, "`"+suite.folder+"`"):
			faults = append(faults, "README.md does not name the Go module "+suite.folder+", whose suite is go test ./... in its folder")
		}
	}
	return faults
}

// testEnvironmentSection is the heading of the section of README.md that names the variables of the tests. A
// variable is documented only when this section names it as a whole word (review of PR #504, L1).
const testEnvironmentSection = "### The environment of the tests"

// documentedSection gives the text of the section of README.md that starts at the heading, up to the next heading
// of the same or a higher level, or "" when README.md has no such heading.
func documentedSection(readme, heading string) string {
	lines := strings.Split(readme, "\n")
	level := len(heading) - len(strings.TrimLeft(heading, "#"))
	for i, line := range lines {
		if strings.TrimSpace(line) != heading {
			continue
		}
		var section []string
		for _, next := range lines[i+1:] {
			if hashes := len(next) - len(strings.TrimLeft(next, "#")); hashes > 0 && hashes <= level && strings.HasPrefix(next[hashes:], " ") {
				break
			}
			section = append(section, next)
		}
		return strings.Join(section, "\n")
	}
	return ""
}

// namesWord tells if the text holds the name as a whole word: not as a part of a longer name (review of PR #504, L1).
func namesWord(text, name string) bool {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(name) + `($|[^A-Za-z0-9_])`).MatchString(text)
}

// A read of an environment variable of the product: each Getenv or LookupEnv of a STEGO_ variable, in any form
// (review of PR #504, M1).
var readsVariable = regexp.MustCompile(`(?:Getenv|LookupEnv)\("(STEGO_[A-Z0-9_]+)"\)`)

// An assignment of the value of a read to names, with := or =; the names on its left side.
var assignsRead = regexp.MustCompile(`^\s*(?:if\s+|var\s+)?([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*:?=[^=]`)

// A failure or a skip of a test, or a bare return out of it, which a missing variable leads to within a few lines.
var stopsTest = regexp.MustCompile(`(?m)\bt\.(Fatal|Fatalf|Skip|Skipf|SkipNow|FailNow)\(|^\s*return\s*$`)

// A set of a variable by a test of the tree: Setenv, or an entry of the environment of a command it runs.
var setsVariable = regexp.MustCompile(`Setenv\("([A-Z0-9_]+)"|"([A-Z0-9_]+)="\s*\+|"([A-Z0-9_]+)=[^"]*"`)

// optInVariables are the STEGO_ variables that a test reads only to do more than its proof, so that the documented
// command proves the same without them. Each has its reason. A new variable that a test stops on fails the test
// until README.md names it or this list holds it with a reason.
var optInVariables = map[string]string{
	"STEGO_UPDATE_GOLDEN":      "writes the golden files again in place of a comparison with them",
	"STEGO_TEST_REACH_SCHEMAS": "changes the count of random schemas from its default; it stops the test only on a value that is not a count",
	"STEGO_TEST_NO_CONTAINERS": "turns the failure of a test with no container engine into a skip; without it the test fails, as R02 asks",
}

// copyVariables are the opt-in variables that copy what a test made to a folder, for a person or a CI job to read:
// the test proves the same without them. Each is named, so a new variable with such an ending that a test stops on
// is not let through by its name alone (security review of PR #504, N3).
var copyVariables = []string{"STEGO_ALLOCATION_ARTIFACTS", "STEGO_ALLOCATION_ENDPOINT_ARTIFACTS", "STEGO_BROWSER_LOGOUT_ARTIFACTS",
	"STEGO_COMMAND_DUMP", "STEGO_CRUD_DUMP", "STEGO_DEPLOYMENT_ARTIFACTS", "STEGO_KEYCLOAK_PROVIDER_ARTIFACTS",
	"STEGO_KUBERNETES_ROTATION_ARTIFACTS", "STEGO_PINNED_POLICY_ARTIFACTS"}

// optIn tells if the variable is an opt-in one.
func optIn(name string) bool {
	_, held := optInVariables[name]
	return held || slices.Contains(copyVariables, name)
}

// A set of a variable through a name: an entry of the environment of a command, name+"=...", or a Setenv of the name.
var setsNamed = regexp.MustCompile(`(?:\b([A-Za-z_][A-Za-z0-9_]*)\.)?\b([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*"=|Setenv\(\s*(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)\s*,`)

// A read of a variable through a name, also of another package, such as Getenv(DSNVariable) or
// Getenv(pgtest.DSNVariable).
var readsNamed = regexp.MustCompile(`(?:Getenv|LookupEnv)\((?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)\)`)

// goNames resolves a name that holds a STEGO_ variable as the Go scope of the file that uses it does, from the parse of
// each Go file of the tree (security review of PR #10, L2; of its confirmation, F2): a name that a function defines,
// as a variable, a constant or a parameter, holds in that function only, so a name of the same text in another function
// of the package is another name; else a constant or a variable of the package of the file, the folder; else one of a
// package that the file imports with a dot. A qualified name resolves through the import of the file whose name, or
// whose package name when it gives none, is the qualifier, also a package whose name is not the last element of its
// path. A name has the STEGO_ variables of the string literals that its definitions and assignments give it.
type goNames struct {
	// pkg are the package-level names of each folder.
	pkg map[string]map[string][]string
	// pkgName is the package name of the Go files of each folder.
	pkgName map[string]string
	// scopes are the function scopes of each file.
	scopes map[string][]nameScope
	// imports are the imports of the repository of each file.
	imports map[string][]fileImport
}

// nameScope is one function of a file: its lines, and the names that it defines with their STEGO_ variables.
type nameScope struct {
	from, to int
	names    map[string][]string
}

// fileImport is one import of a package of this repository: its folder, and its name as the file gives it.
type fileImport struct{ name, dir string }

// repositoryPrefix starts the import path of each package of this repository.
const repositoryPrefix = "github.com/910-software-solutions/stego/"

// add reads the Go file. A file that does not parse adds nothing.
func (g *goNames) add(name string, data []byte) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, data, 0)
	if err != nil {
		return
	}
	dir := path.Dir(name)
	if g.pkg == nil {
		g.pkg, g.pkgName, g.scopes, g.imports = map[string]map[string][]string{}, map[string]string{}, map[string][]nameScope{}, map[string][]fileImport{}
	}
	if g.pkg[dir] == nil {
		g.pkg[dir] = map[string][]string{}
	}
	if !strings.HasSuffix(file.Name.Name, "_test") {
		g.pkgName[dir] = file.Name.Name
	}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil || !strings.HasPrefix(importPath, repositoryPrefix) {
			continue
		}
		imported := fileImport{dir: strings.TrimPrefix(importPath, repositoryPrefix)}
		if spec.Name != nil {
			imported.name = spec.Name.Name
		}
		g.imports[name] = append(g.imports[name], imported)
	}
	line := func(pos token.Pos) int { return fset.Position(pos).Line }
	var scopes []nameScope
	scopeOf := func(pos token.Pos) *nameScope {
		var inner *nameScope
		for i := range scopes {
			if l := line(pos); scopes[i].from <= l && l <= scopes[i].to && (inner == nil || scopes[i].to-scopes[i].from < inner.to-inner.from) {
				inner = &scopes[i]
			}
		}
		return inner
	}
	// The function scopes first, each with its parameters, so that a definition finds its scope.
	ast.Inspect(file, func(node ast.Node) bool {
		var kind *ast.FuncType
		var body *ast.BlockStmt
		switch fn := node.(type) {
		case *ast.FuncDecl:
			kind, body = fn.Type, fn.Body
		case *ast.FuncLit:
			kind, body = fn.Type, fn.Body
		}
		if body == nil {
			return true
		}
		scope := nameScope{from: line(kind.Pos()), to: line(body.End()), names: map[string][]string{}}
		for _, list := range []*ast.FieldList{kind.Params, kind.Results} {
			if list == nil {
				continue
			}
			for _, field := range list.List {
				for _, id := range field.Names {
					scope.names[id.Name] = nil
				}
			}
		}
		scopes = append(scopes, scope)
		return true
	})
	define := func(id *ast.Ident, value ast.Expr, declared bool) {
		if id == nil || id.Name == "_" {
			return
		}
		variable := ""
		if lit, ok := value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if text, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(text, "STEGO_") {
				variable = text
			}
		}
		// The scope of the name is the scope of its declaration: the parse resolves a name of the file, and a name
		// that it does not resolve is of the package.
		at := id.Pos()
		if !declared {
			if id.Obj == nil {
				at = token.NoPos
			} else if decl, ok := id.Obj.Decl.(ast.Node); ok {
				at = decl.Pos()
			}
		}
		var names map[string][]string
		if scope := scopeOf(at); at != token.NoPos && scope != nil {
			names = scope.names
		} else {
			names = g.pkg[dir]
		}
		if _, held := names[id.Name]; !held {
			names[id.Name] = nil
		}
		if variable != "" {
			names[id.Name] = append(names[id.Name], variable)
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			for i, left := range n.Lhs {
				id, _ := left.(*ast.Ident)
				var value ast.Expr
				if len(n.Rhs) == len(n.Lhs) {
					value = n.Rhs[i]
				}
				define(id, value, n.Tok == token.DEFINE)
			}
		case *ast.ValueSpec:
			for i, id := range n.Names {
				var value ast.Expr
				if i < len(n.Values) {
					value = n.Values[i]
				}
				define(id, value, true)
			}
		}
		return true
	})
	g.scopes[name] = scopes
}

// resolve gives the variables that the name, with the qualifier or none, names on the line of the file.
func (g *goNames) resolve(file string, lineNumber int, qualifier, name string) []string {
	if qualifier != "" {
		for _, imported := range g.imports[file] {
			pkgName, known := g.pkgName[imported.dir]
			if !known {
				pkgName = path.Base(imported.dir)
			}
			if imported.name == qualifier || imported.name == "" && pkgName == qualifier {
				return g.pkg[imported.dir][name]
			}
		}
		return nil
	}
	var inner *nameScope
	for i, scope := range g.scopes[file] {
		if _, defined := scope.names[name]; defined && scope.from <= lineNumber && lineNumber <= scope.to && (inner == nil || scope.to-scope.from < inner.to-inner.from) {
			inner = &g.scopes[file][i]
		}
	}
	if inner != nil {
		return inner.names[name]
	}
	if variables, ok := g.pkg[path.Dir(file)][name]; ok {
		return variables
	}
	var variables []string
	for _, imported := range g.imports[file] {
		if imported.name == "." {
			variables = append(variables, g.pkg[imported.dir][name]...)
		}
	}
	return variables
}

// A function of a Go file whose body reads the variable that its string parameter names, and one that returns the
// read of a STEGO_ variable: their calls read the variable too.
var (
	readerFunction   = regexp.MustCompile(`(?m)^func\s+([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)[^{\n]*\{`)
	returnsRead      = regexp.MustCompile(`^\s*return\s+(?:os\.)?(?:Getenv|LookupEnv)\("(STEGO_[A-Z0-9_]+)"\)`)
	stringParameters = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s+string\b`)
)

// variableReads gives, for each line of the code lines of a file, the STEGO_ variables that the line reads: a read
// by its literal name; a read through a name that a Go file of the tree gives to the variable (names); a call of a
// function of the same folder that reads the variable that its parameter names, with the name as a literal, and
// which stops the test itself (wrappers, whose call is its own condition); and a call of a function of the same
// folder that returns the read of the variable (returners), such as dsn() for Getenv("STEGO_X") (security review of
// PR #504, N3). stopsHere tells, for each read, whether the line itself stops the test, as a wrapper does.
type variableRead struct {
	name      string
	stopsHere bool
}

// readerFunctions finds the wrappers and the returners of the code lines of the files of one folder.
func readerFunctions(files map[string][]string) (wrappers map[string]bool, returners map[string]string) {
	wrappers, returners = map[string]bool{}, map[string]string{}
	for _, lines := range files {
		for i, line := range lines {
			match := readerFunction.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			end := i + 1
			for end < len(lines) && !strings.HasPrefix(lines[end], "}") {
				end++
			}
			body := strings.Join(lines[i+1:min(end, len(lines))], "\n")
			if end == i+1 {
				body = line
			}
			for _, parameter := range stringParameters.FindAllStringSubmatch(match[2], -1) {
				for _, name := range strings.Split(strings.TrimSuffix(strings.TrimSpace(parameter[0]), "string"), ",") {
					if name = strings.TrimSpace(name); name != "" && regexp.MustCompile(`(?:Getenv|LookupEnv)\(`+regexp.QuoteMeta(name)+`\)`).MatchString(body) && stopsTest.MatchString(body) {
						wrappers[match[1]] = true
					}
				}
			}
			for _, bodyLine := range strings.Split(body, "\n") {
				if read := returnsRead.FindStringSubmatch(bodyLine); read != nil {
					returners[match[1]] = read[1]
				}
			}
		}
	}
	return wrappers, returners
}

// conditionLine gives the line that tests the value of the read on line i: line i when it is an if statement or
// holds the condition itself; else the first if statement of the next ten lines that names, as a whole word, a name
// that line i assigns the value to. It gives -1 when nothing tests the value.
func conditionLine(lines []string, i int) int {
	line := lines[i]
	if strings.Contains(line, "if ") || strings.Contains(line, "==") || strings.Contains(line, "!=") || strings.Contains(line, "!ok") {
		return i
	}
	match := assignsRead.FindStringSubmatch(line)
	if match == nil {
		return -1
	}
	var names []string
	for _, name := range strings.Split(match[1], ",") {
		if name = strings.TrimSpace(name); name != "_" && name != "" {
			names = append(names, name)
		}
	}
	for j := i + 1; j < min(i+11, len(lines)); j++ {
		if !strings.Contains(lines[j], "if ") && !strings.Contains(lines[j], "switch ") {
			continue
		}
		for _, name := range names {
			if namesWord(lines[j], name) {
				return j
			}
		}
	}
	return -1
}

// environmentScan gives what undocumentedEnvironment reads of the whole tree: the variables that the tests of each
// suite set, and the names of the Go files. It reads every Go file of the tree, the same for each domain, so for the
// tree at HEAD it runs once for the test binary, and each time for a planted tree.
func (p localProof) environmentScan() (map[string]map[string]bool, *goNames) {
	if p.head == nil {
		return p.scanEnvironment()
	}
	p.head.envOnce.Do(func() { p.head.set, p.head.names = p.scanEnvironment() })
	return p.head.set, p.head.names
}

// scanEnvironment is environmentScan with no memo.
func (p localProof) scanEnvironment() (map[string]map[string]bool, *goNames) {
	// A test sets a variable for the tests of its own module only: a child process that it runs, or the tests of the
	// process. So a set counts only in the suite of the file that sets it (security review of PR #504, L2).
	set := map[string]map[string]bool{}
	names := &goNames{}
	// namedSet is the code of a file that can set a variable through a name, such as marker+"=1" or
	// t.Setenv(consoleSetting, ...), which is read when all the names are known.
	type namedSet struct {
		folder, file string
		lines        []string
		numbers      []int
	}
	var sets []namedSet
	for _, name := range p.tree.paths() {
		if path.Ext(name) != ".go" {
			continue
		}
		data, _ := p.tree.File(name)
		names.add(name, data)
		lines, numbers := codeLinesAt(name, data)
		text := strings.Join(lines, "\n")
		if strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "registry/runtime/internal/pgtest/") || strings.HasPrefix(name, "registry/runtime/kafkatest/") {
			suite, ok := p.suiteOf(name)
			if !ok {
				continue
			}
			if set[suite.folder] == nil {
				set[suite.folder] = map[string]bool{}
			}
			for _, match := range setsVariable.FindAllStringSubmatch(text, -1) {
				set[suite.folder][match[1]+match[2]+match[3]] = true
			}
			sets = append(sets, namedSet{suite.folder, name, lines, numbers})
		}
	}
	for _, named := range sets {
		for i, line := range named.lines {
			for _, match := range setsNamed.FindAllStringSubmatch(line, -1) {
				for _, name := range names.resolve(named.file, named.numbers[i], match[1]+match[3], match[2]+match[4]) {
					set[named.folder][name] = true
				}
			}
		}
	}
	return set, names
}

// undocumentedEnvironment gives each STEGO_ variable that a test file of the domain's packages needs and the test
// environment section of README.md does not name: the test reads the variable, directly or through a name it
// assigns the value to, and fails, skips or returns within a few lines of the condition on it; no test of the tree
// sets it for the test (as a parent test sets the path of a binary for the child process it runs); and it is not an
// opt-in variable. The documented command go test ./... runs the test with no such variable, so the test does not
// run from the documented command alone (review of PR #502, L4; review of PR #504, M1).
func (p localProof) undocumentedEnvironment(readme string) []string {
	set, names := p.environmentScan()
	section := documentedSection(readme, testEnvironmentSection)
	var faults []string
	if section == "" {
		faults = append(faults, "README.md has no section "+testEnvironmentSection+" that names the variables of the tests")
	}
	files := p.packageFiles()
	folders := map[string]map[string][]string{}
	lineNumbers := map[string][]int{}
	for file, data := range files {
		if folders[path.Dir(file)] == nil {
			folders[path.Dir(file)] = map[string][]string{}
		}
		folders[path.Dir(file)][file], lineNumbers[file] = codeLinesAt(file, data)
	}
	for _, lineSets := range folders {
		wrappers, returners := readerFunctions(lineSets)
		for file, lines := range lineSets {
			suite, _ := p.suiteOf(file)
			for i, line := range lines {
				var reads []variableRead
				for _, match := range readsVariable.FindAllStringSubmatch(line, -1) {
					reads = append(reads, variableRead{name: match[1]})
				}
				for _, match := range readsNamed.FindAllStringSubmatch(line, -1) {
					for _, name := range names.resolve(file, lineNumbers[file][i], match[1], match[2]) {
						reads = append(reads, variableRead{name: name})
					}
				}
				for wrapper := range wrappers {
					for _, match := range regexp.MustCompile(`\b`+regexp.QuoteMeta(wrapper)+`\([^)\n]*"(STEGO_[A-Z0-9_]+)"`).FindAllStringSubmatch(line, -1) {
						reads = append(reads, variableRead{name: match[1], stopsHere: true})
					}
				}
				for returner, name := range returners {
					if regexp.MustCompile(`\b` + regexp.QuoteMeta(returner) + `\(\)`).MatchString(line) {
						reads = append(reads, variableRead{name: name})
					}
				}
				for _, read := range reads {
					if set[suite.folder][read.name] || optIn(read.name) || namesWord(section, read.name) {
						continue
					}
					if !read.stopsHere {
						condition := conditionLine(lines, i)
						if condition < 0 || !stopsTest.MatchString(strings.Join(lines[condition:min(condition+4, len(lines))], "\n")) {
							continue
						}
					}
					faults = append(faults, fmt.Sprintf("%s needs %s, which the section %s of README.md does not name", file, read.name, testEnvironmentSection))
				}
			}
		}
	}
	return faults
}

// The signs in the code of a test file that it reaches a system outside the product (ST-STD-LOCAL-R03): a request
// to a host that is not loopback, a module proxy that is not off, a fetch of modules that falls back to the proxy of
// the environment, and an address of a hosted service read from the environment.
var outsideFaults = []struct {
	pattern *regexp.Regexp
	why     string
}{
	{regexp.MustCompile(`http\.(Get|Head|Post|NewRequest(WithContext)?)\([^\n]*"https?://(proxy\.golang\.org|sum\.golang\.org|github\.com|api\.github\.com|quay\.io|ghcr\.io|registry\.npmjs\.org|pypi\.org)|urlopen\(\s*["']https?://(?:proxy\.golang\.org|github\.com|api\.github\.com|quay\.io|ghcr\.io|pypi\.org)`), "sends a request to a hosted service"},
	{regexp.MustCompile(`"GOPROXY=(https?:|direct)`), "fetches modules from a hosted proxy"},
	{regexp.MustCompile(`"mod",\s*"(download|tidy)"|"go",\s*"get"|"-mod=mod"|GOFLAGS=-mod=mod`), "fetches or resolves modules, which reaches the proxy of the environment unless the test sets GOPROXY off"},
	{regexp.MustCompile(`(Getenv|LookupEnv)\("(GITHUB_API_URL|ACTIONS_ID_TOKEN_REQUEST_URL|SIGSTORE_[A-Z_]*|COSIGN_[A-Z_]*)"\)`), "reads the address of a hosted service from the environment"},
}

// localModuleProxy is the text that shows that a test file runs its module fetches with no hosted proxy: GOPROXY off,
// a file proxy that the test writes, a proxy that the test serves on loopback (GOPROXY= and the URL of an httptest
// server), or the environment of localtest.GoEnv (ST-SUP-TOOL16), which sets GOPROXY off over the module cache that
// it fills once per test binary.
var localModuleProxy = regexp.MustCompile(`"GOPROXY=off"|"GOPROXY",\s*"off"|GOPROXY=file://|"file://"\s*\+|runtimeProxy\(|localtest\.GoEnv\(|"GOPROXY="\s*\+\s*\w+\.URL\b`)

// reachesOutside gives each sign that the test file reaches a system outside the product, with no local module proxy
// in the file for a module fetch.
func reachesOutside(file string, data []byte) []string {
	lines := codeLines(file, data)
	local := localModuleProxy.MatchString(strings.Join(lines, "\n"))
	var signs []string
	for _, line := range lines {
		for i, fault := range outsideFaults {
			if i == 2 && local {
				continue
			}
			if fault.pattern.MatchString(line) {
				signs = append(signs, fmt.Sprintf("%s %s: %s", file, fault.why, strings.TrimSpace(line)))
			}
		}
	}
	return signs
}

// hasLocalStandIn proves ST-PAT-LOCAL-TEST-R03 in the domain: each automated test whose file reaches a system outside
// the product is marked external, and each obligation of the domain that an external test proves also has an
// automated test that is not external, which runs against a local stand-in.
func (p localProof) hasLocalStandIn(t *testing.T) {
	report(t, "ST-STD-LOCAL-R03", p.standInFaults())
}

// standInFaults gives the faults of ST-PAT-LOCAL-TEST-R03 in the domain, for hasLocalStandIn.
func (p localProof) standInFaults() []string {
	local := map[string]bool{}
	external := map[string][]string{}
	// signs holds the signs of each file that a test that is not external names: many tests name one file, and the
	// signs of a file depend on its bytes alone, so each file is read once (the reading of each test again took
	// minutes in Supplying, whose 2,500 tests name a few hundred files).
	signs := map[string][]string{}
	var faults []string
	for _, test := range p.tests {
		if test.external() {
			external[test.parent] = append(external[test.parent], test.id)
			continue
		}
		local[test.parent] = true
		if data, held := p.files[test.file]; held {
			fileSigns, read := signs[test.file]
			if !read {
				fileSigns = reachesOutside(test.file, data)
				signs[test.file] = fileSigns
			}
			for _, sign := range fileSigns {
				faults = append(faults, fmt.Sprintf("%s is not external, but %s", test.id, sign))
			}
		}
	}
	for parent, tests := range external {
		if !local[parent] {
			faults = append(faults, fmt.Sprintf("%s is proved only by tests that reach an outside system: %s", parent, strings.Join(tests, ", ")))
		}
	}
	return faults
}

// An image that a test names: a reference with a tag or a digest, with or without a registry host and a repository
// path, such as postgres:17, authzed/spicedb:v1.57.1 or docker.io/library/postgres@sha256:<digest>.
var imageReference = regexp.MustCompile(`"((?:[a-z0-9.-]+\.[a-z]{2,}(?::[0-9]+)?/)?[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]*)?)"`)

// A container that a test starts: a docker or podman run, or a start through the harness of the runtime module.
var containerRun = regexp.MustCompile(`"(docker|podman)",\s*"run"|\[\]string\{"run",|args := \[\]string\{"run"|ContainerCreate\(`)

// pinnedImage tells if an image reference is pinned by a whole sha256 digest.
var pinnedImage = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// A service address that a test reads from the environment: a variable whose name ends in _DSN, _ENDPOINT, _ADDRESS
// or _ADDR.
var serviceVariable = regexp.MustCompile(`(?:Getenv|LookupEnv)\("([A-Z0-9_]*(?:_DSN|_ENDPOINT|_ADDRESS|_ADDR))"\)`)

// startsPinnedServices proves ST-PAT-LOCAL-TEST-R04 in the domain: each test file of the domain's packages that
// starts a container names each image it can start by a whole digest; no test connects to a service at a fixed
// local port; and no test needs a service that runs already: one that reads a service address from the environment
// and fails or skips without it, when no file of its package starts the service and sets the variable. For a test
// file under a testdata folder, a test file of the host folder above testdata that sets the variable counts too.
func (p localProof) startsPinnedServices(t *testing.T) {
	report(t, "ST-STD-LOCAL-R04", p.pinnedServiceFaults())
}

// pinnedServiceFaults gives the faults of ST-PAT-LOCAL-TEST-R04 in the domain, for startsPinnedServices.
func (p localProof) pinnedServiceFaults() []string {
	var faults []string
	files := p.packageFiles()
	sets := map[string]map[string]bool{} // folder -> variables that a file of the folder sets
	setter := regexp.MustCompile(`Setenv\("([A-Z0-9_]+)"|"([A-Z0-9_]+)="\s*\+`)
	record := func(folder string, data []byte, name string) {
		text := strings.Join(codeLines(name, data), "\n")
		if sets[folder] == nil {
			sets[folder] = map[string]bool{}
		}
		for _, match := range setter.FindAllStringSubmatch(text, -1) {
			sets[folder][match[1]+match[2]] = true
		}
		// localtest.PostgresEnv (ST-SUP-TOOL16) starts the PostgreSQL server and gives STEGO_TEST_POSTGRES_DSN to
		// the module that a test generates.
		if strings.Contains(text, "localtest.PostgresEnv(") {
			sets[folder]["STEGO_TEST_POSTGRES_DSN"] = true
		}
		// localtest.GlibcPostgresEnv and localtest.GlibcPostgresDSN start the PostgreSQL server of a glibc locale and give
		// STEGO_TEST_GLIBC_POSTGRES_DSN to the module that a test generates (ST-SUP-RC01-OC57-T03).
		if strings.Contains(text, "localtest.GlibcPostgresEnv(") || strings.Contains(text, "localtest.GlibcPostgresDSN(") {
			sets[folder]["STEGO_TEST_GLIBC_POSTGRES_DSN"] = true
		}
		// localtest.PostgresVersionsEnv starts the servers of the version tests of the provisioning lifecycle.
		if strings.Contains(text, "localtest.PostgresVersionsEnv(") {
			for _, variable := range []string{"STEGO_TEST_POSTGRES16_DSN", "STEGO_TEST_POSTGRES_NEWEST_DSN", "STEGO_TEST_POSTGRES15_DSN"} {
				sets[folder][variable] = true
			}
		}
	}
	for file, data := range files {
		record(path.Dir(file), data, file)
	}
	// A test file under a testdata folder runs in a module that a test of the host folder, the folder above testdata,
	// generates and starts: the variables that a test file of the host folder sets reach it, so they count for it too.
	// The test files of each folder of the tree are listed once, not once for each file under testdata: the listing
	// of the whole tree for each such file took most of a minute in Supplying on the proof run.
	treeTests := map[string][]string{} // folder -> its _test.go files in the tree
	for _, name := range p.tree.paths() {
		if strings.HasSuffix(name, "_test.go") {
			treeTests[path.Dir(name)] = append(treeTests[path.Dir(name)], name)
		}
	}
	// The files of one testdata folder take the same variables of the host: they are recorded for the folder once.
	hosted := map[[2]string]bool{}
	for file := range files {
		host, _, inTestdata := strings.Cut(file, "/testdata/")
		if !inTestdata || hosted[[2]string{path.Dir(file), host}] {
			continue
		}
		hosted[[2]string{path.Dir(file), host}] = true
		for _, name := range treeTests[host] {
			data, _ := p.tree.File(name)
			record(path.Dir(file), data, name)
		}
	}
	for file, data := range files {
		lines := codeLines(file, data)
		text := strings.Join(lines, "\n")
		if containerRun.MatchString(text) {
			for _, match := range imageReference.FindAllStringSubmatch(text, -1) {
				image := match[1]
				if strings.Contains(image, "example.") || !strings.ContainsAny(image, ":@") {
					continue
				}
				if containerImage(text, image) && !pinnedImage.MatchString(image) {
					faults = append(faults, fmt.Sprintf("%s starts the image %s, which no whole sha256 digest pins", file, image))
				}
			}
		}
		for i, line := range lines {
			if fixedService.MatchString(line) {
				faults = append(faults, fmt.Sprintf("%s expects a service that runs already at a fixed address: %s", file, strings.TrimSpace(line)))
			}
			for _, match := range serviceVariable.FindAllStringSubmatch(line, -1) {
				end := min(i+4, len(lines))
				if !regexp.MustCompile(`\bt\.(Fatal|Fatalf|Skip|Skipf|SkipNow)\(`).MatchString(strings.Join(lines[i:end], "\n")) || sets[path.Dir(file)][match[1]] {
					continue
				}
				faults = append(faults, fmt.Sprintf("%s needs a service that runs already: it reads %s and fails or skips without it, and no file of its package starts the service", file, match[1]))
			}
		}
	}
	return faults
}

// containerImage tells if the text uses the image as the image of a container: in a constant or a variable whose
// name holds Image, in an Image field, or next to a run.
func containerImage(text, image string) bool {
	quoted := regexp.QuoteMeta(`"` + image + `"`)
	return regexp.MustCompile(`(?i)image\w*\s*(:?=|,|:)\s*` + quoted + `|"run"[^\n]*` + quoted).MatchString(text)
}

// A service address that a test expects to find running: a database, a broker or a server on a fixed local port
// that the test does not start, with no environment variable that names it in its place.
var fixedService = regexp.MustCompile(`(Open|Connect|Dial|DialContext|sql\.Open|pgx\.Connect|NewClient)\([^\n]*"(postgres(ql)?|kafka|redis|grpc|http)://[^"]*(localhost|127\.0\.0\.1):(5432|9092|6379|50051|8080)\b`)

// leavesNoState proves ST-PAT-LOCAL-TEST-R05 in the domain: no test of the domain writes into the user's home folder
// or a fixed folder of the host, and each container that a test starts is removed when it ends (--rm, a cleanup
// that removes it, or the reaper of pgtest).
func (p localProof) leavesNoState(t *testing.T) {
	var faults []string
	for file, data := range p.packageFiles() {
		lines := codeLines(file, data)
		text := strings.Join(lines, "\n")
		for _, line := range lines {
			if hostWrite.MatchString(line) {
				faults = append(faults, fmt.Sprintf("%s writes outside a temporary folder: %s", file, strings.TrimSpace(line)))
			}
		}
		if regexp.MustCompile(`"(docker|podman)",\s*"run"|dockerCommand\([^\n]*"run"|args := \[\]string\{"run"`).MatchString(text) &&
			!regexp.MustCompile(`"--rm"|"rm",\s*"(-f|--force)"|"rm", "--force"|Reap\(`).MatchString(text) {
			faults = append(faults, file+" starts a container that it does not remove when the test ends")
		}
	}
	report(t, "ST-STD-LOCAL-R05", faults)
}

// A write outside a temporary folder: a create, a write or a mkdir of a path in the user's home folder (as the
// process finds it, not a folder that the test names home) or under a fixed folder of the host.
var hostWrite = regexp.MustCompile(`(os\.(WriteFile|Create|Mkdir|MkdirAll|OpenFile)|open)\(\s*(filepath\.Join\(\s*)?(os\.UserHomeDir\(\)|os\.Getenv\("HOME"\)|"/(tmp|var|etc|usr|opt|home|root)/|Path\.home\(\)|os\.path\.expanduser\()`)

// A test that needs a shared cluster: its record names the OpenShift jshell cluster or a shared cluster, in a sentence
// that is not one of the explicit forms of a second proof: "MAY follow", "a second, platform-level proof" or "as a
// second proof".
var sharedCluster = regexp.MustCompile(`(?i)[^.]*\b(jshell|shared cluster|OpenShift cluster)\b[^.]*`)

// needsCluster tells if the test record says that it needs a shared cluster. A unit test of this file reads records
// that name a cluster; it needs none itself (review of PR #504, L2).
func (test localTest) needsCluster() bool {
	if test.file == localTestsFile && test.fields["level"] == "unit" {
		return false
	}
	for _, sentence := range sharedCluster.FindAllString(test.text(), -1) {
		if !regexp.MustCompile(`(?i)\bMAY follow\b|\bsecond(,| and)? platform-level proof\b|\bas a second proof\b`).MatchString(sentence) {
			return true
		}
	}
	return false
}

// neverOnlyClusterProof proves ST-PAT-LOCAL-TEST-R06 in the domain: each obligation of the domain whose automated
// tests need a shared cluster, or are of size volume or worst case at a level that runs the product (service,
// system or browser), also has an automated test that is neither. A test of size worst case at level unit or
// integration runs in process on a workstation, so it is itself a test that runs on a workstation.
func (p localProof) neverOnlyClusterProof(t *testing.T) {
	heavy := map[string][]string{}
	light := map[string]bool{}
	for _, test := range p.tests {
		size, _ := test.fields["size"].(string)
		level, _ := test.fields["level"].(string)
		if size != "" && level != "unit" && level != "integration" || test.needsCluster() {
			heavy[test.parent] = append(heavy[test.parent], test.id)
		} else {
			light[test.parent] = true
		}
	}
	var faults []string
	for parent, tests := range heavy {
		if !light[parent] {
			faults = append(faults, fmt.Sprintf("%s is proved only by tests of volume, worst case or a shared cluster: %s", parent, strings.Join(tests, ", ")))
		}
	}
	report(t, "ST-STD-LOCAL-R06", faults)
}

func TestAssuringFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-ASR")
	t.Run("ST-PAT-LOCAL-TEST-R01-T01 Assuring's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T01 Each test file of Assuring belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R03-T01 Each obligation of Assuring that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R04-T01 Each container that a test of Assuring starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R05-T01 Assuring's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T01 Each obligation of Assuring with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestBuildingFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-BLD")
	t.Run("ST-PAT-LOCAL-TEST-R01-T02 Building's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T02 Each test file of Building belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R03-T02 Each obligation of Building that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R04-T02 Each container that a test of Building starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R05-T02 Building's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T02 Each obligation of Building with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestDeclaringFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-DECL")
	t.Run("ST-PAT-LOCAL-TEST-R01-T03 Declaring's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T03 Each test file of Declaring belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R04-T03 Each container that a test of Declaring starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R03-T03 Each obligation of Declaring that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R05-T03 Declaring's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T03 Each obligation of Declaring with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestDistributingFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-DIS")
	t.Run("ST-PAT-LOCAL-TEST-R01-T04 Distributing's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T04 Each test file of Distributing belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R04-T04 Each container that a test of Distributing starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R03-T04 Each obligation of Distributing that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R05-T04 Distributing's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T04 Each obligation of Distributing with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestDeliveringFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-DLV")
	t.Run("ST-PAT-LOCAL-TEST-R01-T05 Delivering's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T05 Each test file of Delivering belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R04-T05 Each container that a test of Delivering starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R03-T05 Each obligation of Delivering that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R05-T05 Delivering's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T05 Each obligation of Delivering with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestExtendingFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-EXT")
	t.Run("ST-PAT-LOCAL-TEST-R01-T06 Extending's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T06 Each test file of Extending belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R03-T06 Each obligation of Extending that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R04-T06 Each container that a test of Extending starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R05-T06 Extending's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T06 Each obligation of Extending with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestGeneratingFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-GEN")
	t.Run("ST-PAT-LOCAL-TEST-R01-T07 Generating's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T07 Each test file of Generating belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R03-T07 Each obligation of Generating that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R04-T07 Each container that a test of Generating starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R05-T07 Generating's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T07 Each obligation of Generating with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

func TestSupplyingFollowsTheLocalTestPattern(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "ST-SUP")
	t.Run("ST-PAT-LOCAL-TEST-R01-T08 Supplying's tests need no privileged container, cluster or hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-PAT-LOCAL-TEST-R02-T08 Each test file of Supplying belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-PAT-LOCAL-TEST-R03-T08 Each obligation of Supplying that an external test proves has a local test", proof.hasLocalStandIn)
	t.Run("ST-PAT-LOCAL-TEST-R04-T08 Each container that a test of Supplying starts is pinned by digest", proof.startsPinnedServices)
	t.Run("ST-PAT-LOCAL-TEST-R05-T08 Supplying's tests leave no container or file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-PAT-LOCAL-TEST-R06-T08 Each obligation of Supplying with a cluster or volume test has a workstation test", proof.neverOnlyClusterProof)
}

// TestLocalDevelopmentStandard runs the checks of the pattern ST-PAT-LOCAL-TEST on every automated test of the
// product at once, so a test that no domain owns, such as a test of a shared generator library, is also held.
func TestLocalDevelopmentStandard(t *testing.T) {
	t.Parallel()
	proof := newLocalProof(t, "")
	t.Run("ST-STD-LOCAL-R01-T02 No automated test of the product needs a privileged container, a cluster or a hosted credential", proof.runsOnAWorkstation)
	t.Run("ST-STD-LOCAL-R02-T01 Each test file belongs to one suite that one documented command runs", func(t *testing.T) {
		config, held := proof.tree.File("lathe.config.json")
		if !held {
			t.Fatal("the tree holds no lathe.config.json")
		}
		readme, _ := proof.tree.File("README.md")
		// The check finds what it must: a planted tree with a test file in no module, a module that README.md does
		// not name and no command of the Python suite.
		planted := localProof{tree: NewTree(map[string][]byte{
			"go.mod": nil, "a_test.go": nil, "lib/go.mod": nil, "lib/b_test.go": nil, "scripts/test_c.py": nil,
			"scripts/run-python-tests.py": nil, "docs/d_test.go.txt": nil, "z/testdata/e_test.go": nil})}
		planted.suites = localSuites(planted.tree)
		got := documentedSuiteFaults(planted, config, "Run `go test ./...`.\n")
		want := []string{"README.md does not name the Go module lib, whose suite is go test ./... in its folder",
			"README.md documents no command of the Python suite (scripts/run-python-tests.py)",
			"z/testdata/e_test.go belongs to no documented suite"}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("the check of a planted tree gives\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		report(t, "ST-STD-LOCAL-R02", documentedSuiteFaults(proof, config, string(readme)))
	})
	t.Run("ST-STD-LOCAL-R02-T02 Each test file of the product belongs to one documented suite", proof.oneCommandRunsEachSuite)
	t.Run("ST-STD-LOCAL-R05-T03 No test of the product leaves a container or a file outside a temporary folder", proof.leavesNoState)
	t.Run("ST-STD-LOCAL-R06-T02 Each obligation with a cluster or volume test also has a test that runs on a workstation", proof.neverOnlyClusterProof)
}

// TestLocalChecks gives the checks of R01 and R02 planted files, so that each form that a review found is held by
// a test of the check, and not only by the tree at HEAD, which holds none of them (security review of PR #504).
func TestLocalChecks(t *testing.T) {
	t.Run("ST-STD-LOCAL-R04-T05 The checks of R03 and R04 give the exact faults of a planted proof, with files named by many tests, testdata folders under one host, an unpinned image and a fixed service", func(t *testing.T) {
		// Security review of PR #16, L1: the real tree has no fault of R03 or R04, so a cache of the checks that drops
		// a fault passed each test. Each plant is written in two pieces, so the scan of this file does not read it.
		reads := func(variables ...string) []byte {
			var b strings.Builder
			b.WriteString("package y\n\nfunc r(t *testing.T) {\n")
			for _, variable := range variables {
				b.WriteString("\tv := os.Getenv(\"" + variable + "\")\n\tif v == \"\" {\n\t\tt.Skip(\"no\")\n\t}\n")
			}
			b.WriteString("}\n")
			return []byte(b.String())
		}
		files := map[string][]byte{
			// R03: one file that two tests name, with a request to a hosted service.
			"a/shared_test.go": []byte("package a\n\nfunc f() { _, _ = http.Get(\"https://git" + "hub.com/x\") }\n"),
			"a/clean_test.go":  []byte("package a\n\nfunc g() {}\n"),
			// R04: an image that no digest pins, and a service at a fixed local port.
			"a/image_test.go": []byte("package a\n\nconst postgresImage = \"postgres:" + "17\"\n\nfunc c() {\n\t_ = exec.Command(\"docker\", \"run\", postgresImage)\n\t_, _ = sql.Open(\"pgx\", \"postgres://local" + "host:5432/x\")\n}\n"),
			// R04: the host folder b, whose test file no record names, sets PLANT_HOSTED_DSN for the modules under its
			// testdata folders; PLANT_UNSET_ENDPOINT is set nowhere.
			"b/host_test.go":                         []byte("package b\n\nfunc h(t *testing.T) { t.Setenv(\"PLANT_HOSTED_DSN\", \"x\") }\n"),
			"b/testdata/svc/one_test.go":             reads("PLANT_HOSTED_DSN", "PLANT_UNSET_ENDPOINT"),
			"b/testdata/svc/two_test.go":             reads("PLANT_HOSTED_DSN"),
			"b/testdata/other/three_test.go":         reads("PLANT_HOSTED_DSN", "PLANT_UNSET_ENDPOINT"),
			"b/testdata/svc/testdata/deep/x_test.go": reads("PLANT_HOSTED_DSN", "PLANT_UNSET_ENDPOINT"),
			// A testdata folder whose own test file sets a variable that the host does not.
			"c/testdata/m/set_test.go":  []byte("package m\n\nfunc s(t *testing.T) { t.Setenv(\"PLANT_LOCAL_ADDR\", \"x\") }\n"),
			"c/testdata/m/read_test.go": reads("PLANT_LOCAL_ADDR"),
		}
		tree := NewTree(files)
		proof := localProof{domain: "PLANT", files: map[string][]byte{}, tree: tree}
		for i, test := range []struct {
			parent, file string
			external     bool
		}{
			{"P1", "a/shared_test.go", false}, {"P1", "a/shared_test.go", false}, {"P2", "a/shared_test.go", false},
			{"P2", "a/clean_test.go", false}, {"P1", "a/clean_test.go", false},
			{"P1", "a/clean_test.go", true}, {"P3", "a/clean_test.go", true}, {"P4", "a/absent_test.go", false},
			{"P5", "a/image_test.go", false}, {"P6", "b/testdata/svc/one_test.go", false}, {"P6", "b/testdata/other/three_test.go", false},
			{"P6", "b/testdata/svc/testdata/deep/x_test.go", false}, {"P7", "c/testdata/m/read_test.go", false},
		} {
			fields := map[string]any{}
			if test.external {
				fields["external"] = true
			}
			proof.tests = append(proof.tests, localTest{id: fmt.Sprintf("T%d", i), parent: test.parent, file: test.file, fields: fields})
			if data, ok := files[test.file]; ok {
				proof.files[test.file] = data
			}
		}
		request := `a/shared_test.go sends a request to a hosted service: func f() { _, _ = http.Get("https://git` + `hub.com/x") }`
		want3 := []string{"P3 is proved only by tests that reach an outside system: T6", "T0 is not external, but " + request,
			"T1 is not external, but " + request, "T2 is not external, but " + request}
		got3 := slices.Clone(proof.standInFaults())
		slices.Sort(got3)
		if !slices.Equal(got3, want3) {
			t.Errorf("the faults of R03 are\n%s\nwant\n%s", strings.Join(got3, "\n"), strings.Join(want3, "\n"))
		}
		unset := func(file string) string {
			return file + " needs a service that runs already: it reads PLANT_UNSET_ENDPOINT and fails or skips without it, and no file of its package starts the service"
		}
		want4 := []string{
			"a/image_test.go expects a service that runs already at a fixed address: " + `_, _ = sql.Open("pgx", "postgres://local` + `host:5432/x")`,
			"a/image_test.go starts the image postgres:" + "17, which no whole sha256 digest pins",
			unset("b/testdata/other/three_test.go"), unset("b/testdata/svc/one_test.go"), unset("b/testdata/svc/testdata/deep/x_test.go"),
		}
		got4 := slices.Clone(proof.pinnedServiceFaults())
		slices.Sort(got4)
		if !slices.Equal(got4, want4) {
			t.Errorf("the faults of R04 are\n%s\nwant\n%s", strings.Join(got4, "\n"), strings.Join(want4, "\n"))
		}
	})
	t.Run("ST-STD-LOCAL-R01-T04 The checks of R01 find a privileged container in a shell script, a cluster client held in a name or looked up, a kube configuration under HOME and the root folder of the host as a volume", func(t *testing.T) {
		for _, c := range []struct {
			source string
			fault  bool
		}{
			// Each plant that a check of a line finds is written in two pieces, so that the scan of this file does not
			// read it as a fault (security review of PR #10, L3).
			{`exec.Command("sh", "-c", "docker run --rm --privi` + `leged busybox true")`, true},
			{`exec.Command("docker", "run", "--rm", "-v", "/` + `:/host", "busybox", "true")`, true},
			{`exec.Command("sh", "-c", "podman run --rm -v /:` + `/host busybox true")`, true},
			{"kubectl := \"kubectl\"\n\t_ = exec.Command(kubectl, \"get\", \"pods\")", true},
			{"const client = \"/usr/local/bin/oc\"\n\t_ = exec.Command(client, \"whoami\")", true},
			{`_, _ = exec.LookPath("kubectl")`, true},
			{`_, _ = os.ReadFile(os.Getenv("HOME") + "/.ku` + `be/config")`, true},
			{`_, _ = os.ReadFile(filepath.Join(os.Getenv("HOME"), ".dock` + `er", "config.json"))`, true},
			{`exec.Command("sh", "-c", "cat $HOME/.ku` + `be/config")`, true},
			{`exec.Command("docker", "run", "--rm", "-v", dir+":/work", "busybox", "true")`, false},
			{"program := \"go\"\n\t_ = exec.Command(program, \"version\")", false},
		} {
			data := []byte("package plant\n\nfunc TestPlant(t *testing.T) {\n\t" + c.source + "\n}\n")
			var faults []string
			for _, line := range codeLines("plant/plant_test.go", data) {
				for _, fault := range workstationFaults {
					if fault.pattern.MatchString(line) {
						faults = append(faults, fault.why)
					}
				}
			}
			faults = append(faults, commandFaults("plant/plant_test.go", data)...)
			if (len(faults) > 0) != c.fault {
				t.Errorf("%s: the checks give %v, want a fault: %t", c.source, faults, c.fault)
			}
		}
		// In Assuring's own files of checks, only the pattern of a call of regexp.MustCompile is not read: a line that
		// names it in a comment, or ends with any mark, is read (security review of PR #10, L3).
		own := []byte("package assure\n\nimport \"regexp\"\n\nvar checked = regexp.MustCompile(`--cap-` + `add`)\n\nvar _ = []string{\"--cap-" + "add\"} // regexp.MustCompile(\nvar _ = []string{\"--cap-" + "add\", \"x\"} // a plant of a test of a check\n")
		var found []string
		for _, line := range codeLines("internal/assure/plant_test.go", own) {
			for _, fault := range workstationFaults {
				if fault.pattern.MatchString(line) {
					found = append(found, strings.TrimSpace(line))
				}
			}
		}
		if len(found) != 2 || strings.Contains(strings.Join(found, "\n"), "var checked") {
			t.Errorf("the checks of an own file of checks find %q, want the two marked lines and not the pattern of regexp.MustCompile", found)
		}
		// Only the bytes of a pattern of literals are blanked: code on its line or in the arguments of a call of
		// MustCompile whose arguments are not only literals is read, and so is a call through a local name regexp
		// (security review of the PR #10 confirmation, F3).
		privileged := "--privi" + "leged"
		for name, body := range map[string]string{
			"code on the line of a pattern":       "\t_ = regexp.MustCompile(`x`); _ = exec.Command(\"docker\", \"run\", \"" + privileged + "\", \"busybox\")\n",
			"a call in the argument":              "\t_ = regexp.MustCompile(run(exec.Command(\"docker\", \"run\", \"" + privileged + "\", \"busybox\")))\n",
			"a call in an argument of many lines": "\t_ = regexp.MustCompile(run(\n\t\texec.Command(\"docker\", \"run\", \"" + privileged + "\", \"busybox\"),\n\t))\n",
			"a local name regexp":                 "\tregexp := fake{}\n\tregexp.MustCompile(\"docker run " + privileged + " busybox\")\n",
			"a read of HOME in the argument":      "\t_ = regexp.MustCompile(os.Getenv(\"HOME\") + \"/.ku" + "be/config\")\n",
		} {
			data := []byte("package assure\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\t\"regexp\"\n\t\"testing\"\n)\n\nfunc TestPlant(t *testing.T) {\n" + body + "}\n")
			var faults []string
			for _, line := range codeLines("internal/assure/plant_test.go", data) {
				for _, fault := range workstationFaults {
					if fault.pattern.MatchString(line) {
						faults = append(faults, fault.why)
					}
				}
			}
			if len(faults) == 0 {
				t.Errorf("%s: the checks of an own file of checks find no fault, want the line of the plant read", name)
			}
		}
		// A pattern of literals across lines, with its import under another name, is blanked whole.
		renamed := []byte("package assure\n\nimport re \"regexp\"\n\nvar checked = re.MustCompile(`a\n" + privileged + " docker run` +\n\t\"--cap-\" + \"add\")\n")
		for _, line := range codeLines("internal/assure/plant_test.go", renamed) {
			for _, fault := range workstationFaults {
				if fault.pattern.MatchString(line) {
					t.Errorf("the pattern of re.MustCompile is read: %q", line)
				}
			}
		}
	})
	t.Run("ST-STD-LOCAL-R02-T03 The check of R02 counts a set of a variable only in the module of the test that sets it, and finds a read through a constant, a wrapper, a helper and an unlisted copy variable", func(t *testing.T) {
		skip := "\tif %s == \"\" {\n\t\tt.Skip(\"not set\")\n\t}\n"
		plantFile := func(body string) []byte {
			return []byte("package plant\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestPlant(t *testing.T) {\n" + body + "}\n")
		}
		files := map[string][]byte{
			"go.mod":               []byte("module example.com/plant\n"),
			"other/go.mod":         []byte("module example.com/other\n"),
			"other/sets_test.go":   plantFile("\t_ = []string{\"STEGO_PLANT_OTHER=\" + \"x\", \"STEGO_PLANT_SAME=1\"}\n"),
			"other/reads_test.go":  plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_PLANT_SAME")`)),
			"a/other_test.go":      plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_PLANT_OTHER")`)),
			"a/constant_test.go":   append(plantFile(fmt.Sprintf(skip, `os.Getenv(plantVariable)`)), []byte("\nconst plantVariable = \"STEGO_PLANT_CONSTANT\"\n")...),
			"a/wrapper_test.go":    append(plantFile("\t_ = need(t, \"STEGO_PLANT_WRAPPED\")\n"), []byte("\nfunc need(t *testing.T, name string) string {\n\tvalue := os.Getenv(name)\n\tif value == \"\" {\n\t\tt.Skip(\"not set\")\n\t}\n\treturn value\n}\n")...),
			"a/helper_test.go":     append(plantFile(fmt.Sprintf(skip, "plantDSN()")), []byte("\nfunc plantDSN() string {\n\treturn os.Getenv(\"STEGO_PLANT_HELPER\")\n}\n")...),
			"a/copy_test.go":       plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_PLANT_DUMP")`)),
			"a/documented_test.go": plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_PLANT_DOCUMENTED")`)),
			// Security review of PR #10, L2: a name of another package that holds a STEGO_ variable, and a name of the
			// same text that a test of this module sets with a value other than a STEGO_ variable.
			"other/names.go":        []byte("package other\n\nfunc names() string {\n\tkey := \"STEGO_PLANT_COLLIDE\"\n\treturn key\n}\n"),
			"a/unrelated_test.go":   plantFile("\tkey := \"HOME\"\n\t_ = []string{key + \"=/x\"}\n"),
			"a/collide_test.go":     plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_PLANT_COLLIDE")`)),
			"a/child_test.go":       append(plantFile(fmt.Sprintf(skip, `os.Getenv(childVariable)`)+"\t_ = []string{childVariable + \"=1\"}\n"), []byte("\nconst childVariable = \"STEGO_PLANT_CHILD\"\n")...),
			"a/listed_copy_test.go": plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_CRUD_DUMP")`)),
			// Security review of the PR #10 confirmation, F2: a name of the same text in another function of the same
			// package, a read through a dot import, and a qualifier that is the package name, not the last element of
			// the import path.
			"a/pkgcollide.go":      []byte("package plant\n\nfunc names() string {\n\tkey := \"STEGO_PLANT_PKGCOLLIDE\"\n\treturn key\n}\n"),
			"a/pkgcollide_test.go": plantFile(fmt.Sprintf(skip, `os.Getenv("STEGO_PLANT_PKGCOLLIDE")`)),
			"lib/pgx/vars.go":      []byte("package pgx\n\nconst Dot = \"STEGO_PLANT_DOT\"\n"),
			"lib/v2/vars.go":       []byte("package pgxv2\n\nconst Name = \"STEGO_PLANT_RENAMED\"\n"),
			"a/dot_test.go":        []byte("package plant\n\nimport (\n\t\"os\"\n\t\"testing\"\n\n\t. \"" + repositoryPrefix + "lib/pgx\"\n)\n\nfunc TestPlant(t *testing.T) {\n" + fmt.Sprintf(skip, `os.Getenv(Dot)`) + "}\n"),
			// Security review after the merge of PR #18, F2: a name that a function defines holds a STEGO_ variable,
			// and the function reads the variable through it.
			"a/local_test.go":   plantFile("\tv := \"STEGO_PLANT_LOCAL\"\n" + fmt.Sprintf(skip, `os.Getenv(v)`)),
			"a/renamed_test.go": []byte("package plant\n\nimport (\n\t\"os\"\n\t\"testing\"\n\n\t\"" + repositoryPrefix + "lib/v2\"\n)\n\nfunc TestPlant(t *testing.T) {\n" + fmt.Sprintf(skip, `os.Getenv(pgxv2.Name)`) + "}\n"),
		}
		tree := NewTree(files)
		proof := localProof{files: map[string][]byte{}, tree: tree, suites: localSuites(tree)}
		for name, data := range files {
			if strings.HasSuffix(name, "_test.go") {
				proof.files[name] = data
			}
		}
		faults := proof.undocumentedEnvironment(testEnvironmentSection + "\n\n`STEGO_PLANT_DOCUMENTED`: a plant.\n")
		var needed []string
		for _, fault := range faults {
			if _, name, ok := strings.Cut(fault, " needs "); ok {
				needed = append(needed, strings.TrimSuffix(strings.Fields(name)[0], ","))
			}
		}
		slices.Sort(needed)
		want := []string{"STEGO_PLANT_COLLIDE", "STEGO_PLANT_CONSTANT", "STEGO_PLANT_DOT", "STEGO_PLANT_DUMP", "STEGO_PLANT_HELPER", "STEGO_PLANT_LOCAL", "STEGO_PLANT_OTHER", "STEGO_PLANT_PKGCOLLIDE", "STEGO_PLANT_RENAMED", "STEGO_PLANT_WRAPPED"}
		if !slices.Equal(needed, want) {
			t.Errorf("the check finds %v, want %v: %v", needed, want, faults)
		}
	})
}
