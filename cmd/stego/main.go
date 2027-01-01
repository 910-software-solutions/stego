package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/910-software-solutions/stego/internal/buildidentity"
	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/delivery"
	"github.com/910-software-solutions/stego/internal/fill"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/auditlog"
	"github.com/910-software-solutions/stego/internal/generator/browserbackend"
	"github.com/910-software-solutions/stego/internal/generator/browsertelemetry"
	"github.com/910-software-solutions/stego/internal/generator/cliapplication"
	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/generator/controller"
	"github.com/910-software-solutions/stego/internal/generator/domainprobe"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/grpcapplication"
	"github.com/910-software-solutions/stego/internal/generator/healthcheck"
	"github.com/910-software-solutions/stego/internal/generator/httpapplication"
	"github.com/910-software-solutions/stego/internal/generator/httpsdestination"
	"github.com/910-software-solutions/stego/internal/generator/idempotency"
	"github.com/910-software-solutions/stego/internal/generator/jwtauth"
	"github.com/910-software-solutions/stego/internal/generator/kafkaconsumer"
	"github.com/910-software-solutions/stego/internal/generator/kafkaproducer"
	"github.com/910-software-solutions/stego/internal/generator/keycloakprovider"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesclient"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesservice"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesworkload"
	"github.com/910-software-solutions/stego/internal/generator/ledger"
	"github.com/910-software-solutions/stego/internal/generator/namespaceallocation"
	"github.com/910-software-solutions/stego/internal/generator/oidcauth"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/generator/outbox"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/generator/postgresclient"
	querygen "github.com/910-software-solutions/stego/internal/generator/query"
	"github.com/910-software-solutions/stego/internal/generator/restapi"
	"github.com/910-software-solutions/stego/internal/generator/rhssoauth"
	"github.com/910-software-solutions/stego/internal/generator/runtimeconfig"
	"github.com/910-software-solutions/stego/internal/generator/spicedbauthz"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
	workergen "github.com/910-software-solutions/stego/internal/generator/worker"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/slot"
	"gopkg.in/yaml.v3"
)

// version is the release that this program is, vX.Y.Z, or dev for a build that is no release. The release build sets
// it at link time (-X main.version, scripts/check-compiler-artifact.py --version), so that the program and its signed
// build record name the release (ST-DIS-UC11-R07).
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]

	// Handle --help and -h at top level.
	if cmd == "--help" || cmd == "-h" {
		printUsage()
		return
	}

	var err error
	switch cmd {
	case "image":
		err = runImage(os.Args[2:])
	case "build":
		err = runBuild(os.Args[2:])
	case "assets":
		err = runAssets(os.Args[2:])
	case "version":
		err = runVersion(os.Args[2:], os.Stdout, os.Stderr)
	case "init":
		err = runInit(os.Args[2:])
	case "plan":
		err = runPlan(os.Args[2:])
	case "apply":
		err = runApply(os.Args[2:])
	case "recover":
		err = runRecover(os.Args[2:])
	case "deps":
		err = runDependencies(os.Args[2:])
	case "validate":
		err = runValidate(os.Args[2:])
	case "fix":
		err = runFix(os.Args[2:])
	case "drift":
		err = runDrift(os.Args[2:])
	case "compat":
		err = runCompat(os.Args[2:], os.Stdout)
	case "architecture":
		err = runArchitecture(os.Args[2:], os.Stdout)
	case "test":
		err = runTest(os.Args[2:])
	case "fill":
		err = runFill(os.Args[2:])
	case "registry":
		err = runRegistry(os.Args[2:])
	case "lifecycle":
		err = runLifecycle(os.Args[2:])
	case "fleet":
		err = runFleet(os.Args[2:])
	case "env":
		err = runEnv(os.Args[2:])
	case "migration":
		err = runMigration(os.Args[2:], os.Stdout, os.Stderr)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		var status exitStatus
		if errors.As(err, &status) {
			os.Exit(status.code)
		}
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: stego <command> [options]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Project lifecycle:")
	fmt.Fprintln(os.Stderr, "  init            Create project from archetype")
	fmt.Fprintln(os.Stderr, "  fill create     Create a fill with shared slot contracts")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Reconciliation:")
	fmt.Fprintln(os.Stderr, "  plan            Diff desired vs current, show changeset")
	fmt.Fprintln(os.Stderr, "  apply           Generate/update code")
	fmt.Fprintln(os.Stderr, "  recover         Complete an interrupted apply")
	fmt.Fprintln(os.Stderr, "  assets          Pack a checked browser asset bundle")
	fmt.Fprintln(os.Stderr, "  image           Build and verify static Go application images")
	fmt.Fprintln(os.Stderr, "  build           Build and verify recorded application artifacts")
	fmt.Fprintln(os.Stderr, "  deps            Resolve and check project dependencies")
	fmt.Fprintln(os.Stderr, "  drift           Detect hand-edits to generated files")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Architecture:")
	fmt.Fprintln(os.Stderr, "  architecture export  Print the architecture as Structurizr DSL or Mermaid text")
	fmt.Fprintln(os.Stderr, "  architecture facts   Print the facts of a topic, such as personal data, with their sources")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Validation:")
	fmt.Fprintln(os.Stderr, "  validate        Check service.yaml against registry")
	fmt.Fprintln(os.Stderr, "  fix             Rewrite service.yaml to the next declaration version")
	fmt.Fprintln(os.Stderr, "  compat          Check service.yaml against the version that runs now")
	fmt.Fprintln(os.Stderr, "  test            Run all fill tests and record their evidence")
	fmt.Fprintln(os.Stderr, "  fill sign       Sign a fill's evidence with your key")
	fmt.Fprintln(os.Stderr, "  fill status     Show the qualification of each bound fill")
	fmt.Fprintln(os.Stderr, "  fill upgrade    Remove old fields from each fill manifest")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Registry:")
	fmt.Fprintln(os.Stderr, "  registry search     Query components by provides/requires/slots")
	fmt.Fprintln(os.Stderr, "  registry inspect    Show component details")
	fmt.Fprintln(os.Stderr, "  registry fills      Find existing fills for a slot")
	fmt.Fprintln(os.Stderr, "  lifecycle supersede Record the successor of a digest, with its fail date")
	fmt.Fprintln(os.Stderr, "  lifecycle withdraw  Record that a digest must not be used, with its fail date")
	fmt.Fprintln(os.Stderr, "  fleet               Name every service that pins a component digest")
	fmt.Fprintln(os.Stderr, "  fleet vex           Print an OpenVEX statement per service and advisory")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Delivery:")
	fmt.Fprintln(os.Stderr, "  env check       Check an environment file against the platform requirements")
	fmt.Fprintln(os.Stderr, "  migration identity  Print the digest of all that the migration job of the release does")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Other:")
	fmt.Fprintln(os.Stderr, "  version         Print version")
}

// runInit implements `stego init --archetype <name>`.
func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	archetype := fs.String("archetype", "", "archetype name (required)")
	empty := fs.Bool("empty", false, "write no example content, and name each setting the author must supply")
	moduleFlag := fs.String("module", "", "module path of the service, for the go.mod that init writes when the folder holds none (default: STEGO_MODULE, then github.com/example/service)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *archetype == "" {
		fs.Usage()
		return fmt.Errorf("--archetype is required")
	}

	if fs.NArg() != 0 {
		return fmt.Errorf("init does not accept positional arguments")
	}
	projectDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}
	// The module comes from --module, then STEGO_MODULE, then the project's go.mod or the default. Init writes it in
	// a new go.mod, and each later command reads it from there (walkthrough-7 B12, decision A).
	module, source := *moduleFlag, "--module"
	if module == "" {
		module, source = os.Getenv("STEGO_MODULE"), "STEGO_MODULE"
	}
	if module == "" {
		source = "the default"
	}
	result, err := compiler.Initialize(compiler.InitOptions{ProjectDir: projectDir, Archetype: *archetype, Empty: *empty, Module: module, GoVersion: os.Getenv("STEGO_GO_VERSION"), Stderr: os.Stderr})
	if err != nil {
		return err
	}
	fmt.Printf("Initialized stego project %q with archetype %q\n", result.Name, *archetype)
	// The module path and where it came from, so that a STEGO_MODULE left set from another project shows.
	if result.ModuleFromProject {
		source = "the go.mod of the folder"
	}
	fmt.Printf("Module: %s (from %s)\n", result.Module, source)
	fmt.Println("Created:")
	for _, path := range result.Created {
		fmt.Printf("  %s\n", path)
	}
	// An empty scaffold names each setting that the archetype's components mark as author supplied: checking
	// refuses the declaration until it gives them (ST-DECL-UC01-R05, ST-DECL-INV90).
	if len(result.Owed) > 0 {
		fmt.Println("Give these settings in service.yaml before stego validate accepts it:")
		for _, setting := range result.Owed {
			fmt.Printf("  %s\n", setting)
		}
	}
	// Plan and apply check each release against the record of the default branch, and a repository with no
	// commit holds none (decision on finding G1 of the walkthrough re-run, 2026-11-14).
	fmt.Println("Commit the service folder to Git before its first release: plan and apply check each release against the default branch.")
	return nil
}

// runFill dispatches fill subcommands.
func runFill(args []string) error {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: stego fill <subcommand>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Subcommands:")
		fmt.Fprintln(os.Stderr, "  create    Scaffold a new fill with generated interface")
		fmt.Fprintln(os.Stderr, "  sign      Sign a fill's test evidence with your key")
		fmt.Fprintln(os.Stderr, "  status    Show the qualification of each bound fill")
		fmt.Fprintln(os.Stderr, "  upgrade   Remove the old fields qualified_by and qualified_at from each fill manifest")
		return fmt.Errorf("fill subcommand required")
	}
	switch args[0] {
	case "create":
		return runFillCreate(args[1:])
	case "sign":
		return runFillSign(args[1:])
	case "status":
		return runFillStatus(args[1:])
	case "upgrade":
		return runFillUpgrade(args[1:])
	case "--help", "-h":
		fmt.Fprintln(os.Stderr, "Usage: stego fill <subcommand>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Subcommands:")
		fmt.Fprintln(os.Stderr, "  create    Scaffold a new fill with generated interface")
		fmt.Fprintln(os.Stderr, "  sign      Sign a fill's test evidence with your key")
		fmt.Fprintln(os.Stderr, "  status    Show the qualification of each bound fill")
		fmt.Fprintln(os.Stderr, "  upgrade   Remove the old fields qualified_by and qualified_at from each fill manifest")
		return nil
	default:
		return fmt.Errorf("unknown fill subcommand: %s", args[0])
	}
}

// runFillCreate implements `stego fill create <name> --slot <s> [--collection <c>]`.
// Supports both `fill create <name> --slot <s>` and `fill create --slot <s> <name>`.
func runFillCreate(args []string) error {
	fs := flag.NewFlagSet("fill create", flag.ContinueOnError)
	slotName := fs.String("slot", "", "slot to implement (required)")
	componentName := fs.String("component", "", "component that owns the slot (required when slot name is ambiguous)")
	collectionName := fs.String("collection", "", "collection this fill is scoped to")

	// Extract the fill name from args, which may appear before flags.
	// Collect non-flag args and flag args separately, then parse flags.
	var positional []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
			// If this flag takes a value, consume the next arg too.
			if i+1 < len(args) && !strings.Contains(args[i], "=") {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			positional = append(positional, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	// Append any remaining args from flag parsing.
	positional = append(positional, fs.Args()...)

	if len(positional) != 1 {
		fs.Usage()
		return fmt.Errorf("fill name is required")
	}
	fillName := positional[0]
	packageName, err := fillPackageName(fillName)
	if err != nil {
		return err
	}
	if *slotName == "" {
		fs.Usage()
		return fmt.Errorf("--slot is required")
	}

	projectDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}
	if capabilitySlots[*slotName] != "" {
		// The slot of a command, query or worker fill is a Go contract that generation writes from the
		// declaration, not a slot of a registry component (ST-EXT-UC01-R01).
		if *componentName != "" || *collectionName != "" {
			return fmt.Errorf("the slot %s takes no --component and no --collection: the declaration names the %s that the fill serves", *slotName, capabilitySlots[*slotName])
		}
		return createCapabilityFill(projectDir, fillName, packageName, *slotName)
	}

	// Load registry to find the slot's proto definition.
	result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: projectDir})
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(result.Dirs...)
	if err != nil {
		return err
	}

	// Find which component(s) own this slot. Multiple components can define
	// slots with the same name (spec: "duplication is cheaper than coupling").
	var matchingComps []*registry.Component
	for _, comp := range reg.Components() {
		for _, s := range comp.Slots {
			if s.Name == *slotName {
				matchingComps = append(matchingComps, comp)
				break
			}
		}
	}

	if len(matchingComps) == 0 {
		if capabilitySlots[*slotName+"."+*slotName] != "" {
			return fmt.Errorf("slot %q not found in any component; the fill of a %s implements the slot %s.%s", *slotName, *slotName, *slotName, *slotName)
		}
		return fmt.Errorf("slot %q not found in any component", *slotName)
	}

	var ownerComp *registry.Component
	if len(matchingComps) > 1 {
		if *componentName == "" {
			names := make([]string, len(matchingComps))
			for i, c := range matchingComps {
				names[i] = c.Name
			}
			sort.Strings(names)
			return fmt.Errorf("slot %q is defined by multiple components: %s — specify --component to disambiguate", *slotName, strings.Join(names, ", "))
		}
		for _, c := range matchingComps {
			if c.Name == *componentName {
				ownerComp = c
				break
			}
		}
		if ownerComp == nil {
			return fmt.Errorf("component %q does not define slot %q", *componentName, *slotName)
		}
	} else {
		ownerComp = matchingComps[0]
		// Validate --component even when unambiguous: if the user explicitly
		// specified a component, verify it actually defines the slot.
		if *componentName != "" && *componentName != ownerComp.Name {
			return fmt.Errorf("component %q does not define slot %q (slot is defined by %q)", *componentName, *slotName, ownerComp.Name)
		}
	}

	// Build the scaffold before creating application files.
	for _, name := range []string{ownerComp.Name, *slotName} {
		if err := gen.ValidatePath(name); err != nil || strings.Contains(name, "/") {
			return fmt.Errorf("invalid component or slot path %q", name)
		}
	}
	protoPath := filepath.ToSlash(filepath.Join("components", ownerComp.Name, "slots", *slotName+".proto"))
	protoData, err := reg.ReadFile(protoPath)
	if err != nil {
		return fmt.Errorf("opening slot contract: %w", err)
	}
	proto, err := slot.ParseProto(bytes.NewReader(protoData))
	if err != nil {
		return fmt.Errorf("reading slot contract: %w", err)
	}
	moduleName, _, err := compiler.ProjectModuleSettings(projectDir, os.Getenv("STEGO_MODULE"), os.Getenv("STEGO_GO_VERSION"))
	if err != nil {
		return err
	}
	source, err := slot.GenerateFill(packageName, moduleName+"/out/slots", proto)
	if err != nil {
		return err
	}
	manifest := fill.Fill{
		Kind: "fill", Name: fillName,
		Implements: ownerComp.Name + "." + *slotName,
		Collection: *collectionName,
	}
	fillData, err := yaml.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encoding fill.yaml: %w", err)
	}
	if err := reg.Verify(); err != nil {
		return err
	}
	if err := writeFillScaffold(projectDir, fillName, fillData, source); err != nil {
		return err
	}
	fmt.Printf("Created fill %q for slot %q\n", fillName, *slotName)
	fmt.Printf("  fills/%s/fill.yaml\n  fills/%s/fill.go\n", fillName, fillName)
	fmt.Println("Run stego apply to create the slot contracts, write the fill's tests, run stego test to record its evidence and stego fill sign to sign it, then bind the fill in service.yaml.")
	fmt.Println("Implement the fill methods before use. Unfinished methods return an error.")
	return nil
}

// runPlan implements `stego plan`.
func runPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	show := fs.Bool("show", false, "print the saved plan and whether it still applies, and save no plan")
	baseRef := fs.String("base", "", "the commit or branch of the version that runs now; the default branch when left out")
	fs.BoolVar(&strictSecretSources, "strict", false, strictUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("plan takes no arguments")
	}
	var gate baseGate
	if !*show {
		var err error
		gate, err = checkBaseBeforePlan(*baseRef, os.Stdout)
		if err != nil {
			return err
		}
		if len(gate.steps) > 0 {
			// Plan saves no plan here, so it does not reconcile; it runs the checks of stego validate instead, so it
			// never exits 0 on a declaration that validate refuses (ST-DECL-UC03-R03; N2 of the walkthrough re-run).
			if err := checkBeforeSteps(os.Stdout); err != nil {
				return err
			}
			// The SIGNERS check runs also before the stop at the add steps, so plan --strict never exits 0 on a
			// branch whose fills count only because of a key that it adds (walkthrough 22, T-G).
			input, err := buildReconcilerInput()
			if err != nil {
				return err
			}
			if err := checkAddedKeys(input, *baseRef, os.Stdout); err != nil {
				return err
			}
			printSchemaSteps(os.Stdout, "Apply writes the", gate.steps)
			if strictSecretSources {
				// A branch whose declaration needs add steps did not run stego apply, so its generated files are not
				// those of its declaration (walkthrough 23, T-N).
				return fmt.Errorf("--strict refuses: the declaration needs %d add step(s) that service.yaml does not hold, so the generated files are not those of the declaration; run stego apply and commit the files it writes", len(gate.steps))
			}
			fmt.Println("\nThe declaration needs these add steps, so plan saved no plan; run stego apply, which writes them in service.yaml.")
			return nil
		}
	}

	input, err := buildReconcilerInput()
	if err != nil {
		return err
	}

	if *show {
		saved, err := compiler.LoadPlan(input.ProjectDir)
		if err != nil {
			return err
		}
		fmt.Print(compiler.FormatSavedPlan(saved))
		plan, err := compiler.Reconcile(input)
		if err == nil {
			err = saved.StillApplies(plan)
		}
		if err != nil {
			fmt.Printf("The saved plan does not apply: %v\n", err)
			if strictSecretSources {
				// A check that reads the saved plan with --strict must not pass a plan that apply would refuse
				// (security review of PR #490, I4).
				return fmt.Errorf("--strict refuses: the saved plan does not apply; run stego plan again to save a new plan")
			}
			return nil
		}
		fmt.Println("The saved plan still applies.")
		return nil
	}

	plan, err := compiler.Reconcile(input)
	if err != nil {
		return err
	}
	if err := checkPinStanding(input, plan, os.Stdout); err != nil {
		return err
	}
	if err := checkDeclarationStanding(input, plan, os.Stdout); err != nil {
		return err
	}
	if err := checkAddedKeys(input, *baseRef, os.Stdout); err != nil {
		return err
	}
	if err := refuseChangedBodies(gate, plan, os.Stdout); err != nil {
		return err
	}
	// An API that breaks a client of the release at the base is refused too (ST-GEN-INV46).
	if err := refuseBrokenAPI(gate, plan, input.ProjectDir, os.Stdout); err != nil {
		return err
	}
	if strictSecretSources && plan.HasChanges() {
		fmt.Print(compiler.FormatPlan(plan))
		return refusePendingPlan(plan)
	}
	if err := compiler.SavePlan(plan, input.ProjectDir); err != nil {
		return err
	}

	fmt.Print(compiler.FormatPlan(plan))
	printNewSchemaSteps(os.Stdout, gate, plan)
	printOpenSeals(os.Stdout, gate)
	// A permission of a scoped collection that does not need the read of its parent opens the row to a grant on it
	// alone (ST-SUP-Q156): plan warns as stego validate does.
	if warnings := compiler.ScopedAccessWarnings(input); len(warnings) > 0 {
		fmt.Printf("\n%d warning(s):\n\n", len(warnings))
		for _, warning := range warnings {
			fmt.Println("  " + warning.Prose())
		}
	}
	fmt.Println("\nSaved the plan in .stego/plan.yaml; stego apply --saved-plan carries it out.")
	return nil
}

// refusePendingPlan is the refusal of plan --strict for a plan that would change a generated file or the record: in
// a check of a pull request, the generated files of the branch must be those that its declaration gives, so the
// refusal names the count of each action and the remedy, and plan saves no plan (ST-GEN-CLI03; walkthrough 23, T-N).
func refusePendingPlan(plan *compiler.Plan) error {
	var generate, update, remove int
	for _, f := range plan.Files {
		switch f.Action {
		case compiler.ActionGenerate:
			generate++
		case compiler.ActionUpdate:
			update++
		case compiler.ActionDelete:
			remove++
		}
	}
	record := "unchanged"
	if plan.StateChanged {
		record = "changed"
	}
	return fmt.Errorf("--strict refuses: apply would create %d, update %d and delete %d generated file(s), and the record is %s, so the generated files are not those of the declaration; run stego apply and commit the files it writes, so plan saved no plan", generate, update, remove, record)
}

// checkBeforeSteps runs the checks of stego validate on the declaration in the working folder, and prints the faults
// and refuses when it has one: the declaration checks, then the check plan, which derives the platform requirements,
// so that --strict refuses a secret source that the run does not keep (#375 security review L1).
func checkBeforeSteps(stdout io.Writer) error {
	input, err := buildReconcilerInput()
	if err != nil {
		return err
	}
	result, err := compiler.Validate(input)
	if err != nil {
		return err
	}
	if result.HasErrors() {
		fmt.Fprint(stdout, declaration.NewFaultsReader(result).Prose())
		return fmt.Errorf("validation failed with %d error(s), so plan saved no plan", len(result.Errors))
	}
	input.CheckOnly = true
	if _, err := compiler.Reconcile(input); err != nil {
		return fmt.Errorf("the check of the declaration failed, so plan saved no plan: %w", err)
	}
	return nil
}

// runApply implements `stego apply`.
func runApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	replaceHandEdits := fs.Bool("replace-hand-edits", false, "let this apply replace generated files that were edited by hand")
	savedPlan := fs.Bool("saved-plan", false, "carry out the plan that stego plan saved, or refuse it when it is stale")
	baseRef := fs.String("base", "", "the commit or branch of the version that runs now; the default branch when left out")
	unconfined := fs.Bool(unconfinedFlag, false, unconfinedHelp)
	fs.BoolVar(&strictSecretSources, "strict", false, strictUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("apply takes no arguments")
	}
	gate, err := checkBaseBeforePlan(*baseRef, os.Stdout)
	if err != nil {
		return err
	}
	if len(gate.steps) > 0 {
		if *savedPlan {
			return savedPlanNeedsSteps(gate)
		}
		restore, err := writeSchemaSteps(gate.data)
		if err != nil {
			return err
		}
		// Check the declaration as written, against the same base: it needs no more steps and has no fault.
		again, err := checkBaseBeforePlan(gate.ref, io.Discard)
		if err == nil && len(again.steps) > 0 {
			err = fmt.Errorf("service.yaml still lacks %d add step(s) after apply wrote them", len(again.steps))
		}
		if err != nil {
			restore()
			return fmt.Errorf("the declaration that apply wrote does not pass the base check, so apply wrote the old one back: %w", err)
		}
		printSchemaSteps(os.Stdout, "Wrote the", gate.steps)
		if started, err := applyPlanned(gate, *replaceHandEdits, *savedPlan, *unconfined); err != nil {
			// Once Apply starts, its journal names the new declaration, and stego recover completes it.
			if !started {
				restore()
				return fmt.Errorf("apply wrote the old service.yaml back, without the add steps: %w", err)
			}
			return err
		}
		return nil
	}
	_, err = applyPlanned(gate, *replaceHandEdits, *savedPlan, *unconfined)
	return err
}

// savedPlanNeedsSteps is the refusal of apply --saved-plan when the declaration needs add steps: it names each step,
// tells that stego plan saved no plan for such a declaration, and gives the two ways on (walkthrough 11, rank 3).
func savedPlanNeedsSteps(gate baseGate) error {
	var steps []string
	for _, step := range gate.steps {
		target := step.Entity
		if step.Field != "" {
			target += "." + step.Field
		}
		steps = append(steps, fmt.Sprintf("%s (add %s at expand)", step.ID, target))
	}
	base, against := "", ""
	if gate.ref != "" {
		base, against = " --base "+gate.ref, " against the base "+gate.ref
	}
	return fmt.Errorf("apply --saved-plan refused: the declaration needs the add step(s) %s, which service.yaml does not declare%s. "+
		"stego plan saves no plan until service.yaml declares them, so no saved plan holds them. "+
		"Run stego apply%s without --saved-plan: it writes the steps in service.yaml and applies. Then commit service.yaml, and the next stego plan%s saves a plan again",
		strings.Join(steps, ", "), against, base, base)
}

// writeSchemaSteps writes the declaration with its new add steps over service.yaml, with the file's mode, and
// gives the function that writes the old bytes back when apply then fails. Each write goes to a new file beside
// service.yaml, which then replaces it, so a crash leaves the old or the new declaration whole.
func writeSchemaSteps(data []byte) (func(), error) {
	info, err := os.Stat("service.yaml")
	if err != nil {
		return nil, err
	}
	old, err := os.ReadFile("service.yaml")
	if err != nil {
		return nil, err
	}
	if err := replaceDeclaration(data, info.Mode().Perm()); err != nil {
		return nil, err
	}
	return func() { _ = replaceDeclaration(old, info.Mode().Perm()) }, nil
}

// replaceDeclaration writes service.yaml through a new file in the same folder and a rename.
func replaceDeclaration(data []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(".", ".service.yaml.*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(name, "service.yaml")
}

// applyPlanned plans from the files on disk, refuses a changed body of a migration that the base of gate lists
// (ST-GEN-INV38), and carries the plan out. started tells whether Apply ran, after which
// its journal, not the old declaration, is what stego recover completes.
func applyPlanned(gate baseGate, replaceHandEdits, savedPlan, unconfined bool) (started bool, err error) {
	input, err := buildReconcilerInput()
	if err != nil {
		return false, err
	}

	plan, err := compiler.Reconcile(input)
	if err != nil {
		return false, err
	}

	if err := checkPinStanding(input, plan, os.Stdout); err != nil {
		return false, err
	}
	if err := checkDeclarationStanding(input, plan, os.Stdout); err != nil {
		return false, err
	}
	// A changed body of a released migration is refused before anything is written (ST-GEN-INV38).
	if err := refuseChangedBodies(gate, plan, os.Stdout); err != nil {
		return false, err
	}
	// An API that breaks a client of the release at the base is refused too (ST-GEN-INV46).
	if err := refuseBrokenAPI(gate, plan, input.ProjectDir, os.Stdout); err != nil {
		return false, err
	}
	if savedPlan {
		saved, err := compiler.LoadPlan(input.ProjectDir)
		if err != nil {
			return false, err
		}
		plan.UseSavedPlan(saved)
	} else if !plan.HasChanges() {
		fmt.Println("No changes. Infrastructure is up-to-date.")
		// A service that the last apply reported as one that stops at its start is reported again.
		return false, checkAppliedStart(input.ProjectDir, input.OutDir, unconfined, os.Stdout)
	}

	plan.ReplaceHandEdits = replaceHandEdits
	_, statErr := os.Stat(filepath.Join(input.ProjectDir, "go.mod"))
	firstGeneration := errors.Is(statErr, os.ErrNotExist)
	if err := compiler.Apply(plan, input.ProjectDir, input.OutDir); err != nil {
		return true, err
	}

	fmt.Print(compiler.FormatPlan(plan))
	if firstGeneration {
		if err := recheckFills(); err != nil {
			return true, err
		}
	}
	if err := codelessFills(input); err != nil {
		return true, err
	}
	if err := checkAppliedStart(input.ProjectDir, input.OutDir, unconfined, os.Stdout); err != nil {
		return true, err
	}
	fmt.Println("\nApply complete!")
	return true, nil
}

// codelessFills names each fill of a command, query or worker that holds no Go code yet, once apply has written the
// contract that the fill is written against (ST-EXT-UC01-R01, ST-GEN-UC04). Such a fill does not stop generation, so
// a command, query or worker that a later change declares gets its contract, but the service does not build without
// it, so apply fails.
func codelessFills(input compiler.ReconcilerInput) error {
	check, err := compiler.ResolveFillCheck(input)
	if err != nil {
		return err
	}
	faults := fill.CodelessFills(check)
	if len(faults) == 0 {
		return nil
	}
	lines := make([]string, len(faults))
	for i, fault := range faults {
		lines[i] = "  [" + fault.Rule + "] " + fault.Path + ": " + fault.Message
	}
	return fmt.Errorf("apply wrote the generated code, but the service does not build until these fills hold their code; write each fill, then run stego test, stego fill sign and stego apply:\n%s", strings.Join(lines, "\n"))
}

// runValidate implements `stego validate`.
func runValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	structured := fs.Bool("json", false, "print the faults as one JSON document")
	fs.BoolVar(&strictSecretSources, "strict", false, strictUsage)
	baseRef := fs.String("base", "", signersBaseUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("validate does not accept positional arguments")
	}

	input, err := buildReconcilerInput()
	if err != nil {
		return err
	}
	// A fill with no evidence or no sign-off is a warning of validate that names stego test and stego fill sign;
	// plan, apply, build and deps refuse it (ST-DECL-UC01-R01, ST-GEN-INV10).
	input.WarnUnproved = true

	result, err := compiler.Validate(input)
	if err != nil {
		return err
	}
	if !result.HasErrors() {
		// A sign-off that counts only because of a key that the change adds to SIGNERS is a warning, and a fault
		// with --strict (walkthrough 21, T-D; decision ST-EXT-Q31).
		added, err := addedKeyFaults(input, *baseRef)
		if err != nil {
			return err
		}
		if strictSecretSources {
			result.Errors = append(result.Errors, added...)
		} else {
			result.Warnings = append(result.Warnings, added...)
		}
	}
	// A fill manifest that holds an old field of an earlier STEGO loads with a warning that names the fill, each
	// old field and stego fill upgrade (ST-EXT-UC04-R04).
	notices, err := fill.OldFieldNotices(input.ProjectDir)
	if err != nil {
		return err
	}
	for _, notice := range notices {
		result.Warnings = append(result.Warnings, declaration.ValidationError{Rule: "ST-EXT-UC04-R04", Path: "fills/" + notice.Fill + "/" + fill.ManifestFile, Message: notice.String()})
	}

	// The check plan and the standing of the pins are parts of the check, so the faults are printed only after both:
	// no output says that validation passed, or that the declaration is accepted, before the whole check is done
	// (ST-DECL-UC03-R03).
	var standing *pinReport
	var standingErr error
	if !result.HasErrors() {
		plan, faults := compiler.CheckPlan(input)
		result.Errors = append(result.Errors, faults...)
		if len(faults) == 0 {
			report := readPinStanding(input, plan, time.Now())
			standing = &report
			if problems := report.problems(); len(problems) > 0 {
				result.Errors = append(result.Errors, report.faults()...)
				standingErr = fmt.Errorf("a pin does not stand: %s", strings.Join(problems, "; "))
			}
		}
	}
	reader := declaration.NewFaultsReader(result)
	if *structured {
		// With --json, standard output holds only the one JSON document (ST-DECL-CLI02), so the pin standing goes to
		// standard error.
		document, err := reader.JSON()
		if err != nil {
			return err
		}
		if standing != nil {
			standing.write(os.Stderr)
		}
		fmt.Println(string(document))
	} else {
		fmt.Print(reader.Prose())
		if standing != nil {
			standing.write(os.Stdout)
		}
	}
	if standingErr != nil {
		return standingErr
	}
	if result.HasErrors() {
		return fmt.Errorf("validation failed with %d error(s)", len(result.Errors))
	}
	return nil
}

// runDrift implements `stego drift`.
func runDrift(args []string) error {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	projectDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}
	outDir := filepath.Join(projectDir, "out")

	result, err := compiler.DetectDrift(projectDir, outDir)
	if err != nil {
		return err
	}

	fmt.Print(compiler.FormatDrift(result))
	if result.HasDrift() {
		return fmt.Errorf("drift detected in %d file(s) and %d input(s)", len(result.Modified)+len(result.Deleted), len(result.Inputs))
	}
	return nil
}

// runTest implements `stego test` (ST-EXT-CMD02): it runs the tests of each
// fill and records the evidence of each fill whose tests pass in its fill
// manifest. Arguments after -- go to go test. It names each fill for which
// it records no evidence, and why, and exits non-zero when a test fails or
// when it records no evidence for a fill.
func runTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), testUsage) }
	// stego test has no flags of its own: each flag is a flag of go test, before or after "--" (walkthrough 7, B11).
	// Only -h and -help ask for the usage.
	testArgs := args
	switch {
	case len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help"):
		fs.Usage()
		return nil
	case len(args) > 0 && args[0] == "--":
		testArgs = args[1:]
	}
	if err := checkTestArgs(testArgs); err != nil {
		return err
	}
	input, err := buildReconcilerInput()
	if err != nil {
		return err
	}
	check, err := compiler.ResolveFillCheck(input)
	if err != nil {
		return err
	}
	// The fills are tested against the generated code that apply writes, so that the fill of a command, query or
	// worker is tested before the apply that writes its contract, which apply writes only for a qualified fill
	// (ST-GEN-INV10, decision on ST-EXT-Q30). Go reads the planned files through -overlay; the project's files do
	// not change.
	planned := input
	planned.QualifyFills = nil
	if plan, err := compiler.Reconcile(planned); err != nil {
		fmt.Printf("The fills are tested against the generated code as it is, because the plan cannot be made: %v\n", err)
	} else if check.Planned, err = compiler.PlannedGoFiles(plan, input.ProjectDir, input.OutDir); err != nil {
		return err
	}
	overlayArgs, testEnv, removeStage, err := fill.GoTestSetup(check)
	if err != nil {
		return err
	}
	defer removeStage()
	if newFolders(check.Planned) {
		// go vet reads each package from its folder, which a package that apply has not written yet lacks.
		fmt.Println("The fills are tested without go vet, because apply has not written each package of their contracts yet.")
		overlayArgs = append(overlayArgs, "-vet=off")
	}
	run := func(dir string) error {
		relative, err := filepath.Rel(input.ProjectDir, dir)
		if err != nil {
			return err
		}
		goArgs := append(append([]string{"test", "-json"}, overlayArgs...), "./"+filepath.ToSlash(relative)+"/...")
		goArgs = append(goArgs, testArgs...)
		cmd := exec.Command("go", goArgs...)
		cmd.Dir = input.ProjectDir
		cmd.Env = append(os.Environ(), testEnv...)
		cmd.Stderr = os.Stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		// The report of go test, not only its exit status, decides: a run in which no test of the fill passed
		// records no evidence (fill.ReadTestReport).
		report := fill.ReadTestReport(stdout, os.Stdout)
		if err := cmd.Wait(); err != nil {
			return err
		}
		return report
	}
	results, err := fill.RecordEvidence(check, run, buildidentity.Current(), time.Now)
	if err != nil {
		return err
	}
	var failed, unrecorded []string
	for _, result := range results {
		switch {
		case result.Kept:
			fmt.Printf("fill %s: tests passed; its evidence is current and stays as it is\n", result.Fill)
		case result.Passed != nil:
			fmt.Printf("fill %s: tests passed; evidence recorded (fill digest %s, contract digest %s)\n", result.Fill, result.Passed.FillDigest, result.Passed.ContractDigest)
		default:
			fmt.Printf("fill %s: no evidence recorded: %s\n", result.Fill, result.Reason)
		}
		switch {
		case result.Failed:
			failed = append(failed, result.Fill)
		case result.Passed == nil:
			unrecorded = append(unrecorded, result.Fill)
		}
	}
	// A fill with no evidence is not proved, so a run that records none for it fails, as a failed test does: a CI
	// step of stego test does not pass on a declaration that is not valid or on a refused import (walkthrough 19,
	// W19-T3).
	var faults []string
	if len(failed) > 0 {
		faults = append(faults, fmt.Sprintf("the tests of %d fill(s) failed: %s", len(failed), strings.Join(failed, ", ")))
	}
	if len(unrecorded) > 0 {
		faults = append(faults, fmt.Sprintf("no evidence is recorded for %d fill(s): %s; correct each cause that its line names, then run stego test again", len(unrecorded), strings.Join(unrecorded, ", ")))
	}
	if len(faults) > 0 {
		return errors.New(strings.Join(faults, "; "))
	}
	return nil
}

// testFlags are the go test flags that stego test passes on: they change how the tests of a fill run and report, not
// which tests run or which files they build, so the evidence still covers every test of the fill's files.
// testUsage is the help of stego test (walkthrough 7, B11).
const testUsage = `Usage: stego test [--] [go test flags]

Runs the tests of each fill of the project with go test, against the generated
code that apply plans to write, and records the evidence of each fill that
passed in its fill.yaml. Then run stego fill sign <fill> for each fill. It
exits non-zero when a test fails or when it records no evidence for a fill.

Only these go test flags are passed, before or after "--":
  -v              print each test
  -race           run with the race detector
  -count n        run each test n times; n is 1 or more
  -timeout d      stop the tests after the time d, such as 2m
  -failfast       stop at the first failed test

Other flags, such as -run, -skip, -short or -tags, are refused, because the
evidence must cover every test of a fill. Example: stego test -count=1 -v
`

var testFlags = map[string]bool{"v": false, "race": false, "count": true, "timeout": true, "failfast": false}

// checkTestArgs refuses each argument of stego test that is not a flag of testFlags, such as -run, -skip, -short,
// -tags or -overlay, which change which tests run or which files they build, and names it (decision on ST-EXT-Q30).
func checkTestArgs(args []string) error {
	for i := 0; i < len(args); i++ {
		name, value, valued := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		takesValue, known := testFlags[name]
		if !strings.HasPrefix(args[i], "-") || !known {
			return fmt.Errorf("stego test does not pass %q to go test: evidence must cover every test of the fill as its files are; only -v, -race, -count, -timeout and -failfast are passed", args[i])
		}
		if takesValue && !valued && i+1 < len(args) {
			i++
			value = args[i]
		}
		if name == "count" {
			// A count below 1 runs no test, so go test passes with nothing tested.
			if n, err := strconv.Atoi(value); err != nil || n < 1 {
				return fmt.Errorf("stego test does not pass -count=%s to go test: the count must be a whole number of 1 or more, so each test runs", value)
			}
		}
	}
	return nil
}

// newFolders tells whether a planned file goes into a folder that the project does not hold yet.
func newFolders(planned map[string][]byte) bool {
	for name := range planned {
		if _, err := os.Stat(filepath.Dir(name)); err != nil {
			return true
		}
	}
	return false
}

// recheckFills holds the fills to the fill rules again after the project's first generation, now that go.mod exists
// and go list can follow their import closure (ST-EXT-UC01-R03): before it, the check reads only the fills' own
// files. A fault fails the apply, so no fill reaches stego build unchecked.
func recheckFills() error {
	input, err := buildReconcilerInput()
	if err != nil {
		return err
	}
	check, err := compiler.ResolveFillCheck(input)
	if err != nil {
		return err
	}
	faults, err := input.QualifyFills(check)
	if err != nil {
		return fmt.Errorf("checking the fills after the first generation: %w", err)
	}
	if len(faults) == 0 {
		fmt.Println("\nThe fills were checked again with the go.mod of the first generation.")
		return nil
	}
	lines := make([]string, len(faults))
	for i, fault := range faults {
		lines[i] = "  [" + fault.Rule + "] " + fault.Path + ": " + fault.Message
	}
	return fmt.Errorf("the first generation is written, but its fills break the fill rules now that go.mod exists; fix them before stego build:\n%s", strings.Join(lines, "\n"))
}

// runRegistry dispatches registry subcommands.
func runRegistry(args []string) error {
	if len(args) < 1 {
		printRegistryUsage()
		return fmt.Errorf("registry subcommand required")
	}
	switch args[0] {
	case "search":
		return runRegistrySearch(args[1:])
	case "inspect":
		return runRegistryInspect(args[1:])
	case "fills":
		return runRegistryFills(args[1:])
	case "compose":
		return runRegistryCompose(args[1:], os.Stdout, os.Stderr)
	case "consumers":
		return runRegistryConsumers(args[1:], os.Stdout, os.Stderr)
	case "sunsets":
		return runRegistrySunsets(args[1:], os.Stdout, os.Stderr, time.Now())
	case "add":
		return runRegistryAdd(args[1:], os.Stdout, os.Stderr)
	case "release":
		return runRegistryRelease(args[1:], os.Stdout, os.Stderr)
	case "define-port":
		return runRegistryDefinePort(args[1:], os.Stdout, os.Stderr)
	case "evidence":
		return runRegistryEvidence(args[1:], os.Stdout, os.Stderr, time.Now())
	case "introduce":
		return runRegistryIntroduce(args[1:], os.Stdout, os.Stderr, time.Now())
	case "graduate":
		return runRegistryGraduate(args[1:], os.Stdout, os.Stderr)
	case "retire":
		return runRegistryRetire(args[1:], os.Stdout, os.Stderr)
	case "promote":
		return runRegistryPromote(args[1:], os.Stdout, os.Stderr, time.Now())
	case "curate":
		return runRegistryCurate(args[1:], os.Stdout, os.Stderr)
	case "declare-slot":
		return runRegistryDeclareSlot(args[1:], os.Stdout, os.Stderr)
	case "--help", "-h":
		printRegistryUsage()
		return nil
	default:
		return fmt.Errorf("unknown registry subcommand: %s", args[0])
	}
}

func printRegistryUsage() {
	fmt.Fprintln(os.Stderr, "Usage: stego registry <subcommand> [options]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Subcommands:")
	fmt.Fprintln(os.Stderr, "  search     Query components by provides/requires/slots")
	fmt.Fprintln(os.Stderr, "  inspect    Show component details")
	fmt.Fprintln(os.Stderr, "  fills      Find existing fills for a slot")
	fmt.Fprintln(os.Stderr, "  compose    Compose the pinned registry sources into the active set")
	fmt.Fprintln(os.Stderr, "  consumers  List the recorded services that use a component")
	fmt.Fprintln(os.Stderr, "  sunsets    List the recorded services that use a component past its sunset")
	fmt.Fprintln(os.Stderr, "  add        Check a new component folder of a registry checkout and record its first version")
	fmt.Fprintln(os.Stderr, "  release    Check a component of a registry checkout and record its new version")
	fmt.Fprintln(os.Stderr, "  define-port  Check a port folder and define the port in a registry checkout")
	fmt.Fprintln(os.Stderr, "  evidence   Record quality evidence of a component at its current digest")
	fmt.Fprintln(os.Stderr, "  introduce  Add an experimental component at alpha or beta, with its sunset, outcome, references and promise list")
	fmt.Fprintln(os.Stderr, "  graduate   Move a component one stage up, to ga only with the quality bar")
	fmt.Fprintln(os.Stderr, "  retire     Remove an alpha or beta component from a registry checkout and name the services that use it")
	fmt.Fprintln(os.Stderr, "  promote    Copy a local component into a common registry checkout at alpha, for review")
	fmt.Fprintln(os.Stderr, "  curate     Check an archetype folder of a registry checkout and print the provider of each port")
	fmt.Fprintln(os.Stderr, "  declare-slot  Put the contract of a slot into a component of a registry checkout")
}

// runRegistrySearch implements `stego registry search`.
func runRegistrySearch(args []string) error {
	fs := flag.NewFlagSet("registry search", flag.ContinueOnError)
	provides := fs.String("provides", "", "filter by provided port")
	requires := fs.String("requires", "", "filter by required port")
	slotFilter := fs.String("slot", "", "filter by slot name")
	if err := fs.Parse(args); err != nil {
		return err
	}

	projectDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}

	result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: projectDir})
	if err != nil {
		return err
	}
	reg, err := registry.LoadSources(result.Sources...)
	if err != nil {
		return err
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "NAME\tVERSION\tSTAGE\tSOURCE\tPROVIDES\tREQUIRES\tSLOTS\n")

	// The trust of the source that supplies each component.
	sourceOf := map[string]registry.Trust{}
	for _, source := range reg.Sources() {
		for _, part := range source.Parts {
			sourceOf[part] = source.Trust
		}
	}

	components := reg.Components()
	compNames := make([]string, 0, len(components))
	for name := range components {
		compNames = append(compNames, name)
	}
	sort.Strings(compNames)

	for _, name := range compNames {
		comp := components[name]
		if *provides != "" && !portListContains(comp.Provides, *provides) {
			continue
		}
		if *requires != "" && !portListContains(comp.Requires, *requires) {
			continue
		}
		if *slotFilter != "" && !slotListContains(comp.Slots, *slotFilter) {
			continue
		}

		provideNames := portNames(comp.Provides)
		requireNames := portNames(comp.Requires)
		slotNames := slotDefNames(comp.Slots)

		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			name, comp.Version, comp.Stage, sourceOf["component "+name],
			strings.Join(provideNames, ","),
			strings.Join(requireNames, ","),
			strings.Join(slotNames, ","),
		)
	}
	w.Flush()
	return nil
}

// runRegistryInspect implements `stego registry inspect <component>`.
func runRegistryInspect(args []string) error {
	fs := flag.NewFlagSet("registry inspect", flag.ContinueOnError)
	archetype := fs.String("archetype", "", "report every input a declaration may give the archetype's active component set")
	structured := fs.Bool("json", false, "print the report as one JSON document")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *archetype != "" && fs.NArg() != 0 {
		return fmt.Errorf("give a component name or --archetype, not both")
	}
	if *archetype == "" && fs.NArg() < 1 {
		return fmt.Errorf("component name is required")
	}

	projectDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}

	result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: projectDir})
	if err != nil {
		return err
	}
	reg, err := registry.LoadDirectories(result.Dirs...)
	if err != nil {
		return err
	}
	if *archetype != "" {
		return reportDeclarableInputs(reg, *archetype, *structured)
	}
	compName := fs.Arg(0)

	comp := reg.Component(compName)
	if comp == nil {
		return fmt.Errorf("component %q not found", compName)
	}

	fmt.Printf("Name:      %s\n", comp.Name)
	fmt.Printf("Version:   %s\n", comp.Version)
	fmt.Printf("Stage:     %s\n", comp.Stage)
	if comp.Sunset != "" {
		fmt.Printf("Sunset:    %s\n", comp.Sunset)
	}
	fmt.Printf("Namespace: %s\n", comp.OutputNamespace)

	if len(comp.Provides) > 0 {
		fmt.Printf("Provides:  %s\n", strings.Join(portNames(comp.Provides), ", "))
	}
	if len(comp.Requires) > 0 {
		fmt.Printf("Requires:  %s\n", strings.Join(portNames(comp.Requires), ", "))
	}
	// The runtime package that holds the provider of the ports the component provides (ST-SUP-UC11-R01).
	if comp.RuntimeProvider != "" {
		fmt.Printf("Runtime provider: %s\n", comp.RuntimeProvider)
	}
	if len(comp.Slots) > 0 {
		fmt.Println("Slots:")
		for _, s := range comp.Slots {
			fmt.Printf("  - %s (proto: %s, default: %s)\n", s.Name, s.Proto, s.Default)
		}
	}
	if len(comp.Config) > 0 {
		fmt.Println("Config:")
		configKeys := make([]string, 0, len(comp.Config))
		for key := range comp.Config {
			configKeys = append(configKeys, key)
		}
		sort.Strings(configKeys)
		for _, key := range configKeys {
			field := comp.Config[key]
			if field.Default != nil {
				fmt.Printf("  %s: type=%s, default=%v\n", key, field.Type, field.Default)
			} else {
				fmt.Printf("  %s: type=%s\n", key, field.Type)
			}
		}
	}
	return nil
}

// reportDeclarableInputs prints what may be declared for an archetype (ST-SUP-QRY01): every component of its
// active component set as checking reads it, each setting with its type, allowed values, default and whether it is
// optional, and each slot with its contract. With structured it prints only one JSON document.
func reportDeclarableInputs(reg *registry.Registry, archetype string, structured bool) error {
	components, err := compiler.ActiveComponents(reg, archetype)
	if err != nil {
		return err
	}
	inputs := registry.NewInputsReader(archetype, components)
	if structured {
		document, err := inputs.JSON()
		if err != nil {
			return err
		}
		fmt.Println(string(document))
		return nil
	}
	writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "COMPONENT\tVERSION\tSETTING\tTYPE\tALLOWED\tOPTIONAL\tDEFAULT\tSLOT\tCONTRACT")
	for _, row := range inputs.Rows() {
		optional, value := "", ""
		if row.Optional != nil {
			optional = fmt.Sprint(*row.Optional)
		}
		if row.Default != nil {
			value = fmt.Sprint(row.Default)
		}
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", row.Component, row.ComponentVersion, row.Setting, row.SettingType, strings.Join(row.AllowedValues, ","), optional, value, row.Slot, row.SlotContract)
	}
	return writer.Flush()
}

// runRegistryFills implements `stego registry fills --slot <s> [--component <c>]`
// (ST-SUP-CLI06, ST-EXT-QRY01): it lists each fill of the project that
// implements the slot of the active component set, with its collection and
// its qualification standing, and each fill folder whose manifest it cannot
// read. It writes nothing.
func runRegistryFills(args []string) error {
	fs := flag.NewFlagSet("registry fills", flag.ContinueOnError)
	slotName := fs.String("slot", "", "slot name to search fills for (required)")
	componentName := fs.String("component", "", "component that owns the slot (required when more than one component of the active set declares it)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *slotName == "" {
		fs.Usage()
		return fmt.Errorf("--slot is required")
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("registry fills takes no positional arguments")
	}
	input, err := buildReconcilerInput()
	if err != nil {
		return err
	}
	check, err := compiler.ResolveFillCheck(input)
	if err != nil {
		return err
	}
	ref, err := fill.ResolveSlot(check, *slotName, *componentName)
	if err != nil {
		return err
	}
	entries, err := fill.ListCatalog(check, ref)
	if err != nil {
		return err
	}
	readable := 0
	for _, entry := range entries {
		if entry.Unreadable == "" {
			readable++
		}
	}
	if readable == 0 {
		fmt.Printf("No fill implements the slot %s (%s). Run stego fill create <name> --slot %s --component %s --collection <collection> to add one.\n", *slotName, ref, ref.Slot, ref.Component)
	} else {
		fmt.Printf("Fills that implement the slot %s (%s):\n", *slotName, ref)
	}
	if len(entries) == 0 {
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "FILL\tCOLLECTION\tSTANDING\tREASON\n")
	for _, entry := range entries {
		if entry.Unreadable != "" {
			fmt.Fprintf(w, "%s\t-\tunreadable\t%s\n", entry.Fill, entry.Unreadable)
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", entry.Fill, entry.Collection, entry.Standing, entry.Reason)
	}
	return w.Flush()
}

// buildReconcilerInput creates a ReconcilerInput from environment and filesystem.
func buildReconcilerInput() (compiler.ReconcilerInput, error) {
	projectDir, err := os.Getwd()
	if err != nil {
		return compiler.ReconcilerInput{}, fmt.Errorf("getting working directory: %w", err)
	}
	return reconcilerInputAt(projectDir)
}

// reconcilerInputAt creates a ReconcilerInput for the project in projectDir from the environment.
func reconcilerInputAt(projectDir string) (compiler.ReconcilerInput, error) {
	return reconcilerInputWith(projectDir, os.Getenv)
}

// reconcilerInputWith creates a ReconcilerInput for the project in projectDir, with getenv reading the variables
// STEGO_REGISTRY, STEGO_MODULE and STEGO_GO_VERSION, so a test can plan in process without the environment of the
// process.
func reconcilerInputWith(projectDir string, getenv func(string) string) (compiler.ReconcilerInput, error) {
	result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: projectDir, Getenv: getenv})
	if err != nil {
		return compiler.ReconcilerInput{}, &registryResolveError{err: err}
	}

	moduleName, goVersion, err := compiler.ProjectModuleSettings(projectDir, getenv("STEGO_MODULE"), getenv("STEGO_GO_VERSION"))
	if err != nil {
		return compiler.ReconcilerInput{}, err
	}

	outDir := filepath.Join(projectDir, "out")
	commits := make([]string, len(result.Sources))
	for i, source := range result.Sources {
		commits[i] = source.Commit
	}

	return compiler.ReconcilerInput{
		ProjectDir:      projectDir,
		RegistryDir:     result.Dir,
		RegistryDirs:    result.Dirs,
		RegistryCommits: commits,
		Generators:      defaultGenerators(),
		GoVersion:       goVersion,
		ModuleName:      moduleName,
		RegistrySHA:     result.Ref,
		OutDir:          outDir,
		ReadFill:        fill.DecodeCollection,
		ReadFillSlot:    fill.DecodeImplements,
		QualifyFills:    fill.QualificationFaults,

		WriteRequirements: writeRequirements,
		WriteDeployment:   writeDeployment,
	}, nil
}

// registryResolveError is a registry that the resolver could not resolve for the project, such as a source that
// cannot be read. Its text is the text of the error of the resolver.
type registryResolveError struct{ err error }

func (e *registryResolveError) Error() string { return e.err.Error() }
func (e *registryResolveError) Unwrap() error { return e.err }

// writeDeployment gives the compiler's port for the Kubernetes base and the delivery object to Delivering
// (delivery.WriteDeployment, ST-DLV-CMD03, ST-DLV-PO04): the platform requirements of the run and the probes of the
// active set. It gives the files in path order.
func writeDeployment(input compiler.DeploymentInput) (compiler.DeploymentFiles, error) {
	var probes *delivery.ProbeSource
	if input.Probes != nil {
		probes = &delivery.ProbeSource{Liveness: input.Probes.Liveness, Readiness: input.Probes.Readiness, PortVariable: input.Probes.PortVariable}
	}
	var stanza *delivery.ArgoCDStanza
	if input.Delivery != nil && input.Delivery.ArgoCD != nil {
		argo := input.Delivery.ArgoCD
		stanza = &delivery.ArgoCDStanza{Project: argo.Project, SourceRepo: argo.Source.Repo, SourcePath: argo.Source.Path,
			EnvironmentRepo: argo.Environments.Repo, EnvironmentRevision: argo.Environments.Revision, EnvironmentPath: argo.Environments.Path}
	}
	provider := ""
	if input.Delivery != nil {
		provider = input.Delivery.CI
	}
	pins := map[string]delivery.PipelinePins{}
	for name, stated := range input.Pipelines {
		pins[name] = delivery.PipelinePins{Pipeline: stated.Pipeline, Checks: stated.Checks, Signer: stated.Signer}
	}
	source := delivery.ContainerSource{OutputDir: input.OutputDir, Fills: input.HoldsFills, Replacements: input.LocalModules}
	shutdown := delivery.WorkerShutdown{DrainBound: input.Shutdown.DrainBound, LeaseRelease: input.Shutdown.LeaseRelease}
	written, err := delivery.WriteDelivery(input.Service, input.Release, input.Requirements, probes, input.Modes, shutdown, source, stanza, provider, pins)
	if err != nil {
		return compiler.DeploymentFiles{}, err
	}
	files := make([]gen.File, 0, len(written.Files))
	for _, name := range slices.Sorted(maps.Keys(written.Files)) {
		files = append(files, gen.File{Path: name, Content: written.Files[name]})
	}
	return compiler.DeploymentFiles{Files: files, Notes: written.Notes}, nil
}

// strictSecretSources is the flag --strict of stego validate, plan and apply: a secret source of an environment
// variable that names a secret need that the service does not state with that key is a fault, not a warning
// (ST-DLV-UC01-R06).
var strictSecretSources bool

// strictUsage is the help of the flag --strict.
const strictUsage = "refuse a secret source of an environment variable whose secret need the service does not state with that key, and in validate and plan a sign-off that counts only because of a key that the change adds to SIGNERS, in place of a warning; in plan, also refuse a plan that would change a generated file"

// writeRequirements gives the compiler's port for the platform requirements to Delivering
// (delivery.WriteRequirements, ST-DLV-CMD01): the needs, the environment variables that each component declares,
// and those that the declaration gives it. A setting that is not one scalar value gives no value to a need name.
func writeRequirements(service string, components []compiler.ComponentNeeds) (compiler.RequirementsFiles, error) {
	stated := make([]delivery.ComponentNeeds, 0, len(components))
	for _, component := range components {
		needs := make([]delivery.Need, 0, len(component.Needs))
		for _, need := range component.Needs {
			needs = append(needs, delivery.Need{Kind: need.Kind, Name: need.Name, Keys: need.Keys, Engine: need.Engine, Port: need.Port,
				APIGroup: need.APIGroup, Resource: need.Resource, Verbs: need.Verbs, ResourceNames: need.ResourceNames, Level: need.Level,
				Variable: need.Variable, Value: need.Value, Access: need.Access})
		}
		settings := map[string]string{}
		for key, value := range component.Settings {
			switch value := value.(type) {
			case string:
				settings[key] = value
			case int, int64, uint64, float64, bool:
				settings[key] = fmt.Sprint(value)
			}
		}
		variables := make([]delivery.Variable, 0, len(component.Variables))
		for _, variable := range component.Variables {
			var source *delivery.SecretSource
			if variable.SecretSource != nil {
				source = &delivery.SecretSource{Name: variable.SecretSource.Name, Key: variable.SecretSource.Key}
			}
			variables = append(variables, delivery.Variable{Name: variable.Name, Type: variable.Type, Required: variable.IsRequired(),
				Default: variable.Default, Description: variable.Description, Secret: variable.IsSecret(), Example: variable.Example,
				Allowed: variable.Allowed.Text(), SecretSource: source, RefusedAtStart: gen.RefusedVariable(variable.Name),
				ReadByMode: variable.ReadByMode, OneOf: variable.OneOf, RequiredWhen: variable.RequiredWhen})
		}
		declared := make([]delivery.DeclaredVariables, 0, len(component.Declared))
		for _, group := range component.Declared {
			list := make([]delivery.Variable, 0, len(group.Variables))
			for _, variable := range group.Variables {
				list = append(list, delivery.Variable{Name: variable.Name, Type: variable.Type, Required: variable.Required, Default: variable.Default,
					Description: variable.Description, Secret: variable.Secret, Allowed: variable.Allowed, RefusedAtStart: gen.RefusedVariable(variable.Name)})
			}
			declared = append(declared, delivery.DeclaredVariables{Group: group.Group, Variables: list})
		}
		stated = append(stated, delivery.ComponentNeeds{Component: component.Component, Needs: needs, Settings: settings,
			Variables: variables, Declared: declared})
	}
	files, err := delivery.WriteRequirements(service, stated)
	if err != nil {
		return compiler.RequirementsFiles{}, err
	}
	// A secret source that the run does not keep is named on standard error, by validate, plan and apply alike
	// (ST-DLV-Q19). With --strict, the run refuses it and writes nothing (ST-DLV-UC01-R06, #370 security re-review
	// L3).
	if strictSecretSources && len(files.Warnings) > 0 {
		return compiler.RequirementsFiles{}, fmt.Errorf("--strict refuses %d secret source(s) that the run does not keep; state the secret need with that key in a component of the active set, or run without --strict to go on with a warning:\n  %s",
			len(files.Warnings), strings.Join(files.Warnings, "\n  "))
	}
	for _, warning := range files.Warnings {
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", warning)
	}
	return compiler.RequirementsFiles{Requirements: files.Requirements, Reference: files.Reference}, nil
}

// testGenerators adds the generators of the fixture components to the generator table. It is nil in a product
// build; a test build (the build tag stegotesthook) sets it (registry_fixture_hook.go).
var testGenerators func(map[string]gen.Generator)

func defaultGenerators() map[string]gen.Generator {
	generators := productGenerators()
	if testGenerators != nil {
		testGenerators(generators)
	}
	return generators
}

// productGenerators is the generator table of the product: the generator code of each component of the shipped
// registry, selected by the component's name.
func productGenerators() map[string]gen.Generator {
	return map[string]gen.Generator{
		"rest-api":              &restapi.Generator{},
		"browser-backend":       &browserbackend.Generator{},
		"browser-telemetry":     &browsertelemetry.Generator{},
		"http-application":      &httpapplication.Generator{},
		"go-sdk":                &gosdk.Generator{},
		"typescript-sdk":        &typescriptsdk.Generator{},
		"cli-application":       &cliapplication.Generator{},
		"kubernetes-client":     &kubernetesclient.Generator{},
		"kubernetes-workload":   &kubernetesworkload.Generator{},
		"runtime-configuration": &runtimeconfig.Generator{},
		"keycloak-provider":     &keycloakprovider.Generator{},
		"kubernetes-service":    &kubernetesservice.Generator{Allocation: namespaceallocation.Extension{}},
		"namespace-allocation":  &namespaceallocation.Generator{},
		"postgres-client":       &postgresclient.Generator{},
		"controller":            &controller.Generator{},
		"grpc-application":      &grpcapplication.Generator{},
		"grpc-processes":        &grpcapplication.ProcessGenerator{},
		"outbox":                &outbox.Generator{},
		"kafka-consumer":        &kafkaconsumer.Generator{},
		"ledger":                &ledger.Generator{},
		"kafka-producer":        &kafkaproducer.Generator{},
		"https-destination":     &httpsdestination.Generator{},
		"postgres-adapter":      &postgresadapter.Generator{},
		"tenancy":               &tenancy.Generator{},
		"jwt-auth":              &jwtauth.Generator{},
		"oidc-auth":             &oidcauth.Generator{},
		"rh-sso-auth":           &rhssoauth.Generator{},
		"otel-tracing":          &oteltracing.Generator{},
		"health-check":          &healthcheck.Generator{},
		"audit-log":             &auditlog.Generator{},
		"domain-probe":          &domainprobe.Generator{},
		"idempotency":           &idempotency.Generator{},
		"query":                 &querygen.Generator{},
		"spicedb-authz":         &spicedbauthz.Generator{},
		"command":               &command.Generator{},
		"worker":                &workergen.Generator{},
	}
}

// portListContains checks if a port list contains a port with the given name.
func portListContains(ports []registry.Port, name string) bool {
	for _, p := range ports {
		if p.Name == name {
			return true
		}
	}
	return false
}

// slotListContains checks if a slot definition list contains a slot with the given name.
func slotListContains(slots []registry.SlotDefinition, name string) bool {
	for _, s := range slots {
		if s.Name == name {
			return true
		}
	}
	return false
}

// portNames returns the names from a port list.
func portNames(ports []registry.Port) []string {
	names := make([]string, len(ports))
	for i, p := range ports {
		names[i] = p.Name
	}
	return names
}

// slotDefNames returns the names from a slot definition list.
func slotDefNames(slots []registry.SlotDefinition) []string {
	names := make([]string, len(slots))
	for i, s := range slots {
		names[i] = s.Name
	}
	return names
}

// runVersion preserves the short version form and supplies a structured record. When the build records no commit,
// it tells why on notes, standard error, so that the output stays the identity alone (walkthrough 9, rank 3).
func runVersion(args []string, output, notes io.Writer) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "--json" {
		return fmt.Errorf("usage: stego version [--json]")
	}
	identity := currentIdentity(version)
	var err error
	if len(args) == 0 {
		_, err = fmt.Fprintln(output, "stego", version)
	} else {
		err = json.NewEncoder(output).Encode(identity)
	}
	if err != nil {
		return err
	}
	if note := versionNote(identity.Build); note != "" {
		_, _ = fmt.Fprintln(notes, note)
	}
	return nil
}

// versionNote tells why a build identity names no commit, or gives "" when it names one. The Go toolchain records
// the commit only when it finds a .git folder: in a git worktree .git is a file, and -buildvcs=false records none.
func versionNote(build buildidentity.Record) string {
	if build.VCS != "unknown" {
		return ""
	}
	return "note: this build records no commit (vcs unknown), so its version names no source. go build records the commit only in a clone, where .git is a folder; in a git worktree .git is a file. Build from a clone with -buildvcs=true to record it."
}
