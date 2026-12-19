package controller

import (
	_ "embed"
	"fmt"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/localtest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) {
	code := localtest.MainModules(m)
	for _, build := range []*controllerBuild{&controllerPlain, &controllerTraced, &controllerRuntime} {
		if build.root != "" {
			if err := os.RemoveAll(build.root); err != nil {
				fmt.Fprintln(os.Stderr, err)
				code = 1
			}
		}
	}
	os.Exit(code)
}

//go:embed testdata/telemetry_test.go
var telemetryTests []byte

//go:embed testdata/helper_telemetry_test.go
var helperTelemetryTests []byte

//go:embed testdata/run_telemetry_test.go
var runTelemetryTests []byte

//go:embed testdata/process_test.go
var processTests []byte

//go:embed testdata/monitor_test.go
var monitorTests []byte

// movedTestFiles are the test files of the controller runtime that moved from this generator's testdata to the
// runtime library's package registry/runtime/controller with the code that they test (ST-STD-RUNTIME-R05). A pattern
// of testGeneratedController runs their tests there too, at the runtime library that the generated module requires.
var movedTestFiles = []string{"admission_test.go", "checkpoint_test.go", "cursor_scan_test.go", "cycle_budget_test.go", "cycle_parallel_test.go", "cycle_retry_test.go", "cycle_test.go", "health_test.go", "keyed_test.go", "metrics_test.go", "observation_test.go", "pending_test.go", "runtime_test.go", "sequence_test.go", "state_journal_test.go", "state_protection_test.go", "stream_test.go", "sweep_test.go", "watch_keyed_test.go"}

// runtimeDir is this checkout's registry/runtime folder, which the generated module requires by a replace.
func runtimeDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// movedTests gives the names of the test functions of movedTestFiles, as one -run pattern.
func movedTests(t *testing.T) string {
	t.Helper()
	var names []string
	for _, name := range movedTestFiles {
		data, err := os.ReadFile(filepath.Join(runtimeDir(t), "controller", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if rest, ok := strings.CutPrefix(line, "func Test"); ok {
				if name, _, ok := strings.Cut(rest, "("); ok {
					names = append(names, "Test"+name)
				}
			}
		}
	}
	if len(names) == 0 {
		t.Fatal("no moved controller test found")
	}
	return "^(" + strings.Join(names, "|") + ")$"
}

func TestGeneratedCycleParallel(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry, "^TestCycleParallel") })
	}
}

func TestGeneratedCycleRetry(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry, "^TestCycleRetry") })
	}
}

func TestGeneratedSweep(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry, "^TestSweep") })
	}
}

func TestGeneratedCycleActionBudget(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry, "^TestCycleActionBudget") })
	}
}

func TestGeneratedCycleWindow(t *testing.T) {
	testGeneratedController(t, false, "^TestCycleWindow")
}

func TestGeneratedRunTelemetry(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) {
			testGeneratedController(t, telemetry, "^(TestRunOwnsLogsMetricsAndIndependentTraces|TestRunTelemetryFailureStopsBeforeSource|TestWatchBeforeScanAndSerialActions|TestTransientFailureIsRecoveredByScan|TestSlowScanCompletesWithoutOverlap|TestOverflowCancelsActionJoinsWorkersAndRescans|TestPermissionFailureIsNotHiddenByCancellation|TestActionDeadlineAndCancellationJoin|TestDisconnectRecoversBeforeRetry|TestInvalidOptionsDoNotOpenSource|TestActionTimeoutSchedulesAnotherPass|TestWatchSetupHasDeadline|TestEmptyReceiverStops)$")
		})
	}
}

func TestGeneratedControllerTraceBoundaries(t *testing.T) {
	testGeneratedController(t, true, "^TestControllerCleanupWorkTelemetry$")
}

func TestGeneratedHelperTelemetry(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) {
			testGeneratedController(t, telemetry, "^TestHelperTelemetry")
		})
	}
}

func TestGeneratedPendingResult(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) {
			testGeneratedController(t, telemetry, "^(TestPendingResult|TestKey|TestMultipleKeyed|TestInvalidKeyed)")
		})
	}
}

func TestGeneratedController(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry) })
	}
}
func TestGeneratedSequenceScan(t *testing.T) { testGeneratedController(t, false, "^TestSequenceScan") }

func TestGeneratedScanCheckpoint(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) {
			testGeneratedController(t, telemetry, "^(TestCheckpointedScan|TestScanRejectsUnstorable|TestScanCycle)")
		})
	}
}

func TestGeneratedStateJournal(t *testing.T) {
	t.Run("ST-SUP-RC05-OC17-T02 The generated module passes its state journal checks with and without telemetry", func(t *testing.T) {
		for _, telemetry := range []bool{false, true} {
			t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry, "^TestStateJournal") })
		}
	})
}
func TestGeneratedStateProtection(t *testing.T) {
	t.Run("ST-SUP-RC05-OC22-T02 The generated module passes its state record checks with and without telemetry", func(t *testing.T) {
		for _, telemetry := range []bool{false, true} {
			t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedController(t, telemetry, "^TestStateProtection") })
		}
	})
}
func TestGeneratedControllerProcessTelemetry(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) {
			testGeneratedController(t, telemetry, "^(TestMonitorOwnsSetupAndCleanupTelemetry|TestProcessSignalAndErrorPrivacy|TestProcessProbesDoNotStartApplication)$")
		})
	}
}

// Only the test selection changes between runs of a given module. Keep a
// separate race build for each generated module and the runtime library.
// Start a new process for each selection, in its package folder.
type controllerBuild struct {
	once              sync.Once
	root, dir, binary string
}

var controllerPlain, controllerTraced, controllerRuntime controllerBuild

func (b *controllerBuild) run(t *testing.T, telemetry bool, pattern string, verbose bool) []byte {
	t.Helper()
	b.once.Do(func() {
		var err error
		b.root, err = os.MkdirTemp("", "stego-controller-")
		if err != nil {
			t.Fatal(err)
		}
		project, packages := b.root, "./..."
		if b == &controllerRuntime {
			project, packages = runtimeDir(t), "./controller"
		} else {
			writeController(t, project, telemetry)
		}
		binaries := filepath.Join(b.root, ".tests")
		if err := os.Mkdir(binaries, 0700); err != nil {
			t.Fatal(err)
		}
		build := exec.Command("go", "test", "-race", "-c", "-ldflags=-w", "-o", binaries, packages)
		build.Dir = project
		build.Env = localtest.GoEnv()
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build the controller tests: %v\n%s", err, out)
		}
		// If another package gains tests, require a runner for it too.
		entries, err := os.ReadDir(binaries)
		if err != nil || len(entries) != 1 || entries[0].Name() != "controller.test" {
			t.Fatalf("want only controller.test in %s, got %v (%v)", binaries, entries, err)
		}
		b.dir = filepath.Join(project, "controller")
		b.binary = filepath.Join(binaries, "controller.test")
	})
	if b.binary == "" {
		t.Fatal("the controller tests did not build")
	}
	cmd := exec.Command(b.binary, "-test.count=1", "-test.timeout=45s", "-test.run="+pattern)
	if verbose {
		cmd.Args = append(cmd.Args, "-test.v")
	}
	cmd.Dir = b.dir
	cmd.Env = localtest.GoEnv()
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("controller tests in %s: %v\n%s", b.dir, err, output)
	}
	return output
}

func writeController(t *testing.T, project string, telemetry bool) {
	t.Helper()
	ctx := gen.Context{OutputNamespace: "controller", ModuleName: "example.com/records", ServiceName: "records"}
	if telemetry {
		ctx.PeerNamespaces = map[string]string{"otel-tracing": "telemetry"}
	}
	files, _, err := new(Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, gen.File{Path: "controller/process_test.go", Content: processTests}, gen.File{Path: "controller/monitor_test.go", Content: monitorTests})
	var module strings.Builder
	runtime := runtimeDir(t)
	module.WriteString("module example.com/records\n")
	module.WriteString("go " + new(Generator).MinimumGoVersion() + "\n")
	module.WriteString("require github.com/910-software-solutions/stego/registry/runtime v0.2.0\n")
	module.WriteString("replace github.com/910-software-solutions/stego/registry/runtime => " + runtime + "\n")
	if telemetry {
		ctx.OutputNamespace = "telemetry"
		generated, wiring, err := new(oteltracing.Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, generated...)
		files = append(files, gen.File{Path: "controller/telemetry_test.go", Content: telemetryTests}, gen.File{Path: "controller/run_telemetry_test.go", Content: runTelemetryTests})
		files = append(files, gen.File{Path: "controller/helper_telemetry_test.go", Content: helperTelemetryTests})
		var names []string
		for name := range wiring.GoModRequires {
			names = append(names, name)
		}
		sort.Strings(names)
		module.WriteString("require (\n")
		for _, name := range names {
			fmt.Fprintf(&module, "%s %s\n", name, wiring.GoModRequires[name])
		}
		module.WriteString(")\n")
	}
	for _, file := range files {
		name := filepath.Join(project, file.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(module.String()), 0644); err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(runtime, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "go.sum"), sums, 0644); err != nil {
		t.Fatal(err)
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir = project
	tidy.Env = localtest.GoEnv("GOFLAGS=-mod=mod")
	if output, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("resolve modules: %v %s", err, output)
	}
	localtest.CheckSums(t, project)
}

func testGeneratedController(t *testing.T, telemetry bool, patterns ...string) {
	t.Helper()
	runtime := runtimeDir(t)
	retryCheck := len(patterns) == 1 && patterns[0] == "^TestCycleRetry"
	traceCheck := len(patterns) == 1 && patterns[0] == "^TestControllerCleanupWorkTelemetry$"
	runCheck := len(patterns) == 1 && strings.Contains(patterns[0], "TestRunOwnsLogsMetricsAndIndependentTraces")
	verbose := retryCheck || traceCheck || runCheck
	build := &controllerPlain
	if telemetry {
		build = &controllerTraced
	}
	pattern := strings.Join(patterns, "|")
	generated := build.run(t, telemetry, pattern, verbose)
	if len(patterns) == 0 {
		pattern = movedTests(t)
	}
	runtimeOutput := controllerRuntime.run(t, false, pattern, verbose)
	output := append(generated, runtimeOutput...)
	if runCheck {
		required := []string{"TestWatchBeforeScanAndSerialActions", "TestTransientFailureIsRecoveredByScan", "TestSlowScanCompletesWithoutOverlap", "TestOverflowCancelsActionJoinsWorkersAndRescans", "TestPermissionFailureIsNotHiddenByCancellation", "TestActionDeadlineAndCancellationJoin", "TestDisconnectRecoversBeforeRetry", "TestInvalidOptionsDoNotOpenSource", "TestActionTimeoutSchedulesAnotherPass", "TestWatchSetupHasDeadline", "TestEmptyReceiverStops"}
		if telemetry {
			required = append(required, "TestRunOwnsLogsMetricsAndIndependentTraces", "TestRunOwnsLogsMetricsAndIndependentTraces/ST-SUP-RC05-OC16-T01_Run_owns_its_telemetry_and_excludes_private_data", "TestRunOwnsLogsMetricsAndIndependentTraces/ST-SUP-RC05-OC16-T01_Run_owns_its_telemetry_and_excludes_private_data/1", "TestRunOwnsLogsMetricsAndIndependentTraces/ST-SUP-RC05-OC16-T01_Run_owns_its_telemetry_and_excludes_private_data/0", "TestRunTelemetryFailureStopsBeforeSource", "TestRunTelemetryFailureStopsBeforeSource/invalid_exporter", "TestRunTelemetryFailureStopsBeforeSource/queue_limit")
		}
		for _, name := range required {
			if !strings.Contains(string(output), "--- PASS: "+name+" ") {
				t.Fatalf("required Run result is absent: %s\n%s", name, output)
			}
		}
		t.Logf("generated Run results:\n%s", output)
	} else if traceCheck {
		for _, name := range []string{"TestControllerCleanupWorkTelemetry", "TestControllerCleanupWorkTelemetry/false", "TestControllerCleanupWorkTelemetry/true"} {
			if !strings.Contains(string(output), "--- PASS: "+name+" ") {
				t.Fatalf("required cleanup result is absent: %s\n%s", name, output)
			}
		}
		if strings.Contains(string(output), "--- SKIP:") {
			t.Fatalf("cleanup check skipped a case: %s", output)
		}
		t.Logf("generated cleanup trace results:\n%s", output)
	} else if retryCheck {
		for _, name := range []string{"ResolvesCurrentFailureBeforeCursorAdvance", "LimitsAndErrorSelection", "DeadlineRequiresFullReserve", "CancellationStopsDelayAndSave", "DoesNotRetryCheckpointConflict", "RejectsInvalidPolicyBeforeStorage", "RetainsKeyOrderWithIndependentWork", "PeerFailureCancelsWaitingRetry"} {
			if !strings.Contains(string(output), "--- PASS: TestCycleRetry"+name+" ") {
				t.Fatalf("required generated retry result is absent: %s\n%s", name, output)
			}
		}
		if strings.Contains(string(output), "--- SKIP:") {
			t.Fatalf("generated retry check skipped a case:\n%s", output)
		}
		t.Logf("generated retry results:\n%s", output)
	}
	if os.Getenv("STEGO_STRESS_CONTROLLER") == "1" {
		for _, procs := range []string{"1", "4"} {
			stress := exec.Command("go", "test", "-race", "-count=100", "-timeout=30s", "-run=^TestKeyedWatchReconnectJoinsActionsAndRepeatsDiscovery$", "./controller")
			stress.Dir = runtime
			stress.Env = localtest.GoEnv("GOMAXPROCS=" + procs)
			if output, err := stress.CombinedOutput(); err != nil {
				t.Fatalf("reconnect stress with GOMAXPROCS=%s: %v\n%s", procs, err, output)
			}
			t.Logf("reconnect stress passed: GOMAXPROCS=%s, 100 runs", procs)
		}
	}
	if os.Getenv("STEGO_BENCH_CONTROLLER") == "1" {
		bench := exec.Command("go", "test", "-run=^$", "-bench=^Benchmark(KeyQueueWorkers|KeyAdmission|StreamScan|ControllerMetrics|KeyReconnect)$", "-benchtime=200ms", "-count=3", "./controller")
		bench.Dir = runtime
		bench.Env = localtest.GoEnv()
		output, err := bench.CombinedOutput()
		if err != nil {
			t.Fatalf("generated controller benchmark: %v\n%s", err, output)
		}
		t.Logf("generated controller benchmark:\n%s", output)
	}
	if os.Getenv("STEGO_BENCH_OBSERVATION") == "1" {
		bench := exec.Command("go", "test", "-run=^$", "-bench=^BenchmarkObservation$", "-benchtime=200ms", "-count=3", "./controller")
		bench.Dir = runtime
		bench.Env = localtest.GoEnv()
		output, err := bench.CombinedOutput()
		if err != nil {
			t.Fatalf("generated observation benchmark: %v\n%s", err, output)
		}
		t.Logf("generated observation benchmark:\n%s", output)
	}
}
func TestRejectInvalidGeneration(t *testing.T) {
	for _, ctx := range []gen.Context{{}, {OutputNamespace: "../escape"}, {OutputNamespace: "controller", ComponentConfig: map[string]any{"workers": 0}}, {OutputNamespace: "controller", PeerNamespaces: map[string]string{"otel-tracing": "../outside"}}, {OutputNamespace: "controller", PeerNamespaces: map[string]string{"otel-tracing": "tracing"}}} {
		if _, _, err := new(Generator).Generate(ctx); err == nil {
			t.Fatal("invalid generation accepted")
		}
	}
}

func TestNestedControllerLibraryCanBeImported(t *testing.T) {
	for _, namespace := range []string{"go-services/worker", "libs/init", "libs/string"} {
		t.Run(namespace, func(t *testing.T) {
			files, _, err := new(Generator).Generate(gen.Context{OutputNamespace: namespace})
			if err != nil {
				t.Fatal(err)
			}
			project := t.TempDir()
			runtime := runtimeDir(t)
			sums, err := os.ReadFile(filepath.Join(runtime, "go.sum"))
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, gen.File{Path: "go.mod", Content: []byte("module example.com/controllernamespace\ngo 1.26.12\nrequire github.com/910-software-solutions/stego/registry/runtime v0.2.0\nreplace github.com/910-software-solutions/stego/registry/runtime => " + runtime + "\n")}, gen.File{Path: "go.sum", Content: sums}, gen.File{Path: "main.go", Content: []byte("package main\nimport runtime \"example.com/controllernamespace/" + namespace + "\"\nfunc main(){_=runtime.Main}\n")})
			for _, file := range files {
				name := filepath.Join(project, file.Path)
				if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, file.Content, 0644); err != nil {
					t.Fatal(err)
				}
			}
			tidy := exec.Command("go", "mod", "tidy")
			tidy.Dir = project
			tidy.Env = localtest.GoEnv("GOFLAGS=-mod=mod")
			if output, err := tidy.CombinedOutput(); err != nil {
				t.Fatalf("resolve modules: %v\n%s", err, output)
			}
			command := exec.Command("go", "build", "-mod=readonly", "./...")
			command.Dir = project
			command.Env = localtest.GoEnv()
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("nested library import failed: %v\n%s", err, output)
			}
		})
	}
}

// TestGeneratedFilesVaryWithTheDeclaration renders two declarations that differ in each input that the generator
// reads (module, service name, otel-tracing peer or none) and fails when a Go file that both emit is the same once
// the module path and the package name are normalised, as registry.fileIsStatic does (ST-STD-RUNTIME-R05). The code
// that is the same for every declaration is in registry/runtime/controller.
func TestGeneratedFilesVaryWithTheDeclaration(t *testing.T) {
	declarations := [2]gen.Context{
		{OutputNamespace: "controller", ModuleName: "example.com/alpha", ServiceName: "alpha"},
		{OutputNamespace: "reconcile", ModuleName: "example.com/beta", ServiceName: "beta", PeerNamespaces: map[string]string{"otel-tracing": "telemetry"}},
	}
	var renders [2]map[string][]byte
	for i, ctx := range declarations {
		files, _, err := new(Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		renders[i] = map[string][]byte{}
		for _, file := range files {
			renders[i][strings.TrimPrefix(file.Path, ctx.OutputNamespace+"/")] = file.Content
		}
	}
	normalise := func(data []byte, ctx gen.Context) string {
		text := strings.ReplaceAll(string(data), ctx.ModuleName, "\x00module\x00")
		return regexp.MustCompile(`\b`+regexp.QuoteMeta(ctx.OutputNamespace)+`\b`).ReplaceAllString(text, "\x00package\x00")
	}
	compared := 0
	for name, first := range renders[0] {
		second, ok := renders[1][name]
		if !ok || !strings.HasSuffix(name, ".go") {
			continue
		}
		compared++
		if normalise(first, declarations[0]) == normalise(second, declarations[1]) {
			t.Errorf("%s is the same for both declarations; it belongs in registry/runtime/controller", name)
		}
	}
	if compared == 0 {
		t.Fatal("the two declarations emit no common Go file")
	}
	if _, ok := renders[0]["telemetry.go"]; ok {
		t.Fatal("telemetry.go is emitted without an otel-tracing peer")
	}
}

// TestGeneratedMainTurnsTheReconnectDrainOff checks that the generated Main turns the reconnect drain of the runtime
// library off before it starts the process, with and without otel-tracing, so the keyed watches of a generated service
// run no action between a failed session and the next (ST-SUP-RC05, ST-SUP-RP02-LC10).
func TestGeneratedMainTurnsTheReconnectDrainOff(t *testing.T) {
	for _, peers := range []map[string]string{nil, {"otel-tracing": "telemetry"}} {
		files, _, err := new(Generator).Generate(gen.Context{OutputNamespace: "controller", ModuleName: "example.com/records", ServiceName: "records", PeerNamespaces: peers})
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if file.Path != "controller/process.go" {
				continue
			}
			code := string(file.Content)
			drain, process := strings.Index(code, "stegocontroller.UseReconnectDrain(false)"), strings.Index(code, "controllerProcess(ctx, os.Args[1:]")
			if drain < 0 || process < 0 || drain > process {
				t.Fatalf("Main does not turn the reconnect drain off before the process starts:\n%s", code)
			}
		}
	}
}
