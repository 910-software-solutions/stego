// Package compiler assembles component wirings, slot bindings, and fill
// declarations into shared generated files (main.go, go.mod).
package compiler

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"path"
	"sort"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// AssemblerInput carries everything needed to assemble shared files.
type AssemblerInput struct {
	// ModuleName is the Go module path (e.g. "github.com/myorg/user-service").
	ModuleName string

	// ServiceName is the service name from the service declaration.
	ServiceName string

	// GoVersion is the Go version for go.mod (e.g. "1.22").
	GoVersion string

	// Wirings from component generators, in dependency order.
	Wirings []ComponentWiring

	// SlotBindings from the service declaration.
	SlotBindings []types.SlotDeclaration

	// SlotsPackage is the relative import path (under ModuleName) for the
	// generated slot operators package. If empty, slot wiring is omitted.
	SlotsPackage string

	// OutDirName is the name of the output directory relative to the project
	// root (e.g. "out"). With go.mod at the project root, import paths for
	// generated packages must include this prefix so they resolve correctly
	// (e.g. "<module>/out/internal/api" instead of "<module>/internal/api").
	// Fill imports do NOT include this prefix since fills live at the project
	// root level (e.g. "<module>/fills/<name>").
	OutDirName string

	// Runtime is the archetype's runtime library pin when generated code
	// imports the runtime library, and nil otherwise. go.mod then requires
	// exactly that version (ST-GEN-INV13).
	Runtime *registry.RuntimePin
}

// ComponentWiring pairs a component name with its generator's wiring output.
type ComponentWiring struct {
	Name   string
	Wiring *gen.Wiring
}

// Assemble produces the shared generated files from component wirings and
// slot bindings. Currently produces main.go and go.mod. No files are
// ever generated under fills/ — that directory is human-owned.
func Assemble(input AssemblerInput) ([]gen.File, error) {
	if err := validateBuildTarget(input.ModuleName, input.GoVersion); err != nil {
		return nil, err
	}
	routeGroups := map[string][]gen.HTTPRoute{}
	for _, component := range input.Wirings {
		routes, err := gen.WiringHTTPRoutes(component.Wiring)
		if err != nil {
			return nil, fmt.Errorf("component %q HTTP routes: %w", component.Name, err)
		}
		routeGroups[component.Name] = append(routeGroups[component.Name], routes...)
	}
	if err := gen.ValidateHTTPRouteGroups(routeGroups); err != nil {
		return nil, err
	}

	accessFiles, err := generateDatabaseAccess(input.Wirings)
	if err != nil {
		return nil, err
	}
	backupFiles, err := generateBackupContract(input.Wirings)
	if err != nil {
		return nil, err
	}
	mainGo, err := generateMainGo(input)
	if err != nil {
		return nil, fmt.Errorf("generating main.go: %w", err)
	}

	goMod, err := generateGoMod(input)
	if err != nil {
		return nil, err
	}

	files := []gen.File{mainGo, goMod}
	files = append(files, accessFiles...)
	files = append(files, backupFiles...)
	if hasAnyRoutes(input) {
		files = append(files, httpTLSFiles()...)
	}
	// Invariant: never generate under fills/.
	for _, f := range files {
		if strings.HasPrefix(f.Path, "fills/") {
			return nil, fmt.Errorf("assembler bug: generated file %q under fills/ directory", f.Path)
		}
	}

	return files, nil
}

func generateGoMod(input AssemblerInput) (gen.File, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "module %s\n\n", input.ModuleName)
	fmt.Fprintf(&buf, "go %s\n", input.GoVersion)

	// go.mod is placed at the project root (not inside out/) so that both
	// generated packages (under out/) and fill packages (under fills/) are
	// within the module root. This makes all import paths resolvable as
	// intra-module packages without requiring replace directives.

	// Collect module dependencies from all component wirings.
	requires, err := moduleRequirements(input.Wirings, input.Runtime)
	if err != nil {
		return gen.File{}, err
	}

	if len(requires) > 0 {
		// Deterministic ordering for reproducible output.
		mods := make([]string, 0, len(requires))
		for mod := range requires {
			mods = append(mods, mod)
		}
		sort.Strings(mods)

		fmt.Fprintf(&buf, "\nrequire (\n")
		for _, mod := range mods {
			fmt.Fprintf(&buf, "\t%s %s\n", mod, requires[mod])
		}
		fmt.Fprintf(&buf, ")\n")
	}

	return gen.File{
		Path:    "go.mod",
		Content: buf.Bytes(),
	}, nil
}

func generateMainGo(input AssemblerInput) (gen.File, error) {
	var buf bytes.Buffer

	buf.WriteString("package main\n\n")

	hasRoutes := hasAnyRoutes(input)
	hasTasks := hasBackgroundTasks(input)
	hasSlots := len(input.SlotBindings) > 0 && input.SlotsPackage != ""

	// Validate no duplicate (slot, collection, operator) triples before processing.
	if err := validateSlotBindingUniqueness(input.SlotBindings); err != nil {
		return gen.File{}, err
	}

	// Validate no derived variable name collisions (distinct raw composite
	// keys that normalize to the same camelCase identifier, e.g.
	// "before_create" and "before__create" both produce "beforeCreate").
	if err := validateSlotVarNameUniqueness(input.SlotBindings); err != nil {
		return gen.File{}, err
	}

	// Validate no intra-wiring constructor base name collisions.
	if err := validateConstructorUniqueness(input.Wirings); err != nil {
		return gen.File{}, err
	}

	if err := validateConstructorMetadata(input.Wirings); err != nil {
		return gen.File{}, err
	}

	// Compute which constructor entries are consumed (transitively reachable
	// from routes, middleware, or background tasks). Constructors without any
	// downstream consumer would produce "declared and not used" compile errors.
	// Effective hasDB is true only if at least one consumed constructor needs DB.
	consumed, effectiveHasDB := computeConsumedConstructors(input, hasRoutes)
	hasDB := effectiveHasDB

	// Build slot operator variable names by collection so we can inject them
	// into handler constructor calls.
	slotVarsByCollection := buildSlotVarsByCollection(input.SlotBindings, hasSlots)
	// Collect ALL slot var names (including collection-less ones) so constructor
	// disambiguation can avoid collisions with slot operators.
	allSlotVarNames := collectAllSlotVarNames(input.SlotBindings, hasSlots)

	// Compute which wirings have at least one consumed constructor so
	// that writeMainImports only emits imports for packages that are
	// actually referenced. An unconsumed wiring's imports would be
	// unused — a Go compile error (finding 30).
	consumedWirings := make(map[int]bool)
	for key := range consumed {
		consumedWirings[key.WiringIndex] = true
	}

	waits := startWaits(input)
	fallible := hasRoutes || hasTasks || hasDB || hasFallibleConstructor(input, consumed)
	imports := writeMainImports(&buf, input, hasRoutes, hasDB, hasSlots, fallible, consumedWirings)
	if err := validateConstructorDependencies(input.Wirings, imports.PackageAliases); err != nil {
		return gen.File{}, err
	}

	migration, migrationStage, err := migrationJobExpression(input, imports, consumedWirings)
	if err != nil {
		return gen.File{}, err
	}
	if migration != "" && (!fallible || !(hasRoutes || hasTasks)) {
		return gen.File{}, fmt.Errorf("the migration job needs a service with routes or background tasks")
	}
	modeSelection, err := modeSelectionExpression(input, imports, consumedWirings)
	if err != nil {
		return gen.File{}, err
	}
	if modeSelection != "" && !fallible {
		return gen.File{}, fmt.Errorf("the mode selection needs a service that can fail")
	}
	startCheck, err := startCheckExpressions(input, imports, consumedWirings)
	if err != nil {
		return gen.File{}, err
	}
	if !hasRoutes && !hasTasks {
		// A main.go that starts nothing, such as the one of the contract of a fill, has no start to check.
		startCheck = startCheckCalls{}
	}
	// The start of main, the end of the stage process.init of the start (startStagesSource).
	mainStart := ""
	if hasRoutes {
		mainStart = "\tstegoMainStarted = time.Now()\n"
	}
	if fallible {
		parameter, argument, panicShown := "", "", "false"
		if startCheck.begin != "" {
			parameter, argument, panicShown = "stegoCheck bool", "false", "stegoCheck"
		}
		buf.WriteString("func main() {\n" + mainStart)
		writeStartCheck(&buf, startCheck.begin)
		buf.WriteString("\tstegoRefuseEnvironment()\n")
		writeMigrationJob(&buf, migration, migrationStage)
		fmt.Fprintf(&buf, "\tif err := run(%s); err != nil {\n\t\tstegoReportFailure(os.Stderr, err)\n\t\tos.Exit(1)\n\t}\n}\n\nfunc run(%s) (stegoErr error) {\n\tstegoStage := \"startup\"\n", argument, parameter)
		if modeSelection != "" {
			buf.WriteString("\tvar stegoModes []string\n")
		}
		fmt.Fprintf(&buf, "\tdefer func() { if value := recover(); value != nil { stegoErr = stegoPanicked(value, %s) };", panicShown)
		if waits {
			// A process that is told to stop while its start waits ends with the exit code 0.
			buf.WriteString(" if errors.Is(stegoErr, stegohealth.ErrStopped) { stegoErr = nil };")
		}
		buf.WriteString(" if stegoErr != nil { stegoErr = &stegoServiceFailure{stage: stegoStage, cause: stegoErr")
		if hasTasks {
			buf.WriteString(", tasks: stegoTaskNames(stegoErr), abortedTasks: stegoAbortedTaskNames(stegoErr)")
		}
		if modeSelection != "" {
			buf.WriteString(", modes: stegoModes")
		}
		if startCheck.begin != "" {
			buf.WriteString(", check: stegoCheck")
		}
		buf.WriteString("} } }()\n")
		writeModeSelection(&buf, modeSelection, startCheck.begin != "")
	} else {
		buf.WriteString("func main() {\n" + mainStart + "\tstegoRefuseEnvironment()\n")
	}

	if hasRoutes || hasTasks {
		writeSignalContext(&buf, waits)
	}
	if waits {
		// The process answers its probes from here on, while the steps below wait for a part that is away.
		writeHTTPStart(&buf, startCheck.begin != "")
	}

	if hasDB {
		opener := databaseOpenExpression(input, imports)
		parent := "context.Background()"
		if hasRoutes || hasTasks {
			parent = "ctx"
		}
		writeStartCheckDatabase(&buf, startCheck.database)
		writeDBSetup(&buf, opener, databaseOpenerComponent(input), parent, waits, startCheck.begin != "")

		check, err := schemaCheckCall(input, imports, consumedWirings, parent, waits)
		if err != nil {
			return gen.File{}, err
		}
		buf.WriteString(check)
		if needsDatabaseAccessCheck(input, consumedWirings) {
			writeDatabaseAccessCheck(&buf, imports.DatabaseAccessAlias, parent, waits)
		}

		// Emit post-DB-setup calls (e.g. migrations) from consumed wirings.
		writePostDBCalls(&buf, input, consumedWirings, imports)
		if startCheck.begin != "" {
			buf.WriteString("\t}\n")
		}
	}

	// Slot wiring — create operators before constructors so they can be
	// injected as handler constructor arguments.
	if hasSlots {
		writeSlotWiring(&buf, input, slotVarsByCollection, imports.FillAliases)
	}

	wiringRenames, err := writeConstructors(&buf, input, slotVarsByCollection, allSlotVarNames, hasDB, hasRoutes, imports, consumed)
	if err != nil {
		return gen.File{}, err
	}

	if hasRoutes {
		writeRouteRegistration(&buf, input, wiringRenames)
		writeServerStart(&buf, input, wiringRenames, startCheck.begin)
	} else if hasTasks {
		writeStartCheckEnd(&buf, startCheck.begin)
		writeBackgroundStart(&buf, input, wiringRenames, "")
	}

	if fallible && !hasRoutes && !hasTasks {
		buf.WriteString("\treturn nil\n")
	}
	buf.WriteString("}\n")
	// The guard against variables that a library reads and the service does not take (gen.EnvironmentGuardSource).
	buf.WriteString(gen.EnvironmentGuardSource)
	if hasDB {
		buf.WriteString(databaseConfigSource)
	}
	if fallible || hasRoutes {
		// The service name of the failure record and of the diagnostics of the HTTP server (walkthrough 25, L-1).
		fmt.Fprintf(&buf, "\n// stegoServiceName is the declared name of the service, which the failure record and the HTTP diagnostics name.\nconst stegoServiceName = %q\n", input.ServiceName)
	}
	if fallible {
		buf.WriteString(serviceFailureSource)
		buf.WriteString(startPanicSource)
	}
	if hasRoutes {
		buf.WriteString(httpLifecycleSource)
		buf.WriteString(httpTLSSource)
		buf.WriteString(httpAddressSource)
		if waits {
			buf.WriteString(httpStartSource)
		}
		// The stages of the start, which main logs when the server listens.
		buf.WriteString(startStagesSource)
	}

	if hasTasks {
		buf.WriteString(taskLifecycleSource)
	}

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting main.go: %w (raw:\n%s)", err, buf.String())
	}

	return gen.File{
		Path:    "main.go",
		Content: formatted,
	}, nil
}

// importResult bundles the outputs of writeMainImports: per-wiring import alias
// renames and the complete set of non-stdlib import aliases assigned. The alias
// set is used to seed constructor variable disambiguation maps so that
// constructor variables cannot shadow component, fill, or slots import aliases.
type importResult struct {
	// DatabaseAccessAlias identifies the common runtime permission check.
	DatabaseAccessAlias string
	// Renames maps wiring index → (original base name → disambiguated alias)
	// for cases where a component's import alias was disambiguated.
	Renames map[int]map[string]string

	// NonStdlibAliases is the set of all non-stdlib import aliases assigned
	// during import block construction (component aliases, fill aliases, and
	// the slots alias when present). Constructor variable disambiguation must
	// reserve all of these to prevent shadowing.
	NonStdlibAliases map[string]bool

	// PackageAliases includes standard library and generated package aliases.
	PackageAliases map[string]bool

	// FillAliases shares the exact assigned imports with slot construction.
	FillAliases map[string]string
}

// writeMainImports writes the import block and returns per-wiring import alias
// renames plus the complete set of non-stdlib import aliases. The renames allow
// constructor and route expressions to be updated when their component's import
// alias is disambiguated. The alias set allows constructor variable
// disambiguation to avoid shadowing import aliases.
func writeMainImports(buf *bytes.Buffer, input AssemblerInput, hasRoutes, hasDB, hasSlots, fallible bool, consumedWirings map[int]bool) importResult {
	hasTasks := hasBackgroundTasks(input)
	buf.WriteString("import (\n")

	// Collect additional stdlib imports requested by consumed component wirings.
	extraStdlib := make(map[string]bool)
	for i, cw := range input.Wirings {
		if cw.Wiring == nil || !consumedWirings[i] {
			continue
		}
		for _, pkg := range cw.Wiring.StdlibImports {
			extraStdlib[pkg] = true
		}
	}

	// Failure output also applies to services with only a fallible constructor.
	if fallible {
		for _, pkg := range []string{"context", "crypto/x509", "encoding/json", "errors", "fmt", "io", "io/fs", "net", "os", "strings", "syscall", "time"} {
			extraStdlib[pkg] = true
		}
	}
	if hasDB {
		for _, pkg := range []string{"errors", "context", "time", "io", "path/filepath", "strings", "syscall"} {
			extraStdlib[pkg] = true
		}
	}
	// Standard library imports.
	stdlibNeeded := make(map[string]bool)
	if hasDB && databaseOpenExpression(input, importResult{}) == "" {
		stdlibNeeded["database/sql"] = true
	}
	// log reports the HTTP listener.
	if hasRoutes {
		stdlibNeeded["log"] = true
		for _, pkg := range []string{"crypto/tls", "path/filepath", "io", "log/slog"} {
			extraStdlib[pkg] = true
		}
	}
	if hasRoutes {
		for _, pkg := range httpLifecycleImports {
			stdlibNeeded[pkg] = true
		}
	}
	if hasTasks {
		for _, pkg := range taskLifecycleImports {
			stdlibNeeded[pkg] = true
		}
	}
	// os is used by the environment guard that main calls first, by writeDBSetup (DATABASE_URL) and by
	// writeServerStart (PORT).
	stdlibNeeded["os"] = true
	// The failure record of the environment guard holds the time.
	stdlibNeeded["time"] = true
	// Add component-requested stdlib imports.
	for pkg := range extraStdlib {
		stdlibNeeded[pkg] = true
	}
	// Sort for deterministic output.
	var stdImports []string
	for pkg := range stdlibNeeded {
		stdImports = append(stdImports, fmt.Sprintf("%q", pkg))
	}
	sort.Strings(stdImports)
	for _, imp := range stdImports {
		fmt.Fprintf(buf, "\t%s\n", imp)
	}

	// All non-stdlib imports share a SINGLE disambiguation namespace so that
	// component, fill, and slots aliases cannot collide with each other.
	var compImports []string
	if hasDB && databaseOpenExpression(input, importResult{}) == "" {
		compImports = append(compImports, "\t_ \"github.com/jackc/pgx/v5/stdlib\"")
	}
	seen := make(map[string]bool)   // full import path → already added
	aliases := make(map[string]int) // base alias → count (for disambiguation)
	aliasUsed := reservedImportNames()
	for name := range aliasUsed {
		aliases[name] = 1
	}
	fillAliases := make(map[string]string)

	// Seed the disambiguation maps with stdlib import aliases so that
	// non-stdlib imports cannot shadow them. A component import like
	// "internal/sql" would otherwise get alias "sql", shadowing the
	// stdlib "database/sql" import.
	for _, name := range stdlibAliases(hasRoutes, hasBackgroundTasks(input), hasDB, extraStdlib) {
		aliases[name]++
		aliasUsed[name] = true
	}

	// Track ALL non-stdlib import aliases for constructor var disambiguation.
	nonStdlibAliases := make(map[string]bool)

	// Track per-wiring import alias renames for propagation to constructor
	// and route expressions.
	importRenames := make(map[int]map[string]string)

	// Track per-path alias assignments so that when multiple wirings declare
	// the same import path, the rename mapping from the representative entry
	// is propagated to all duplicate entries (finding 22).
	pathRenames := make(map[string]map[string]string) // fullPath → (base → alias) rename, nil if no rename needed
	databaseAccessAlias := ""
	if hasDB && needsDatabaseAccessCheck(input, consumedWirings) {
		fullPath := generatedImportPath(input.ModuleName, input.OutDirName, gen.DatabaseAccessNamespace)
		databaseAccessAlias = disambiguateAlias("stegodatabaseaccess", aliases, aliasUsed)
		seen[fullPath] = true
		nonStdlibAliases[databaseAccessAlias] = true
		pathRenames[fullPath] = map[string]string{"databaseaccess": databaseAccessAlias}
		compImports = append(compImports, fmt.Sprintf("\t%s %q", databaseAccessAlias, fullPath))
	}

	// The process of an archetype with a runtime library waits for a part that is away with the health runtime
	// (startWaits).
	if startWaits(input) {
		for _, runtime := range []struct{ alias, folder string }{{"stegohealth", "health"}, {"stegootel", "otel"}} {
			nonStdlibAliases[runtime.alias] = true
			compImports = append(compImports, fmt.Sprintf("\t%s %q", runtime.alias, input.Runtime.Module+"/"+runtime.folder))
		}
	}

	// Slots package import — registered first so its hardcoded alias "slots"
	// is reserved before any dynamic disambiguation runs.
	if hasSlots {
		fullPath := generatedImportPath(input.ModuleName, input.OutDirName, input.SlotsPackage)
		if !seen[fullPath] {
			seen[fullPath] = true
			slotsAlias := disambiguateAlias("slots", aliases, aliasUsed)
			nonStdlibAliases[slotsAlias] = true
			compImports = append(compImports, fmt.Sprintf("\t%s %q", slotsAlias, fullPath))
		}
	}

	// Import packages consumed by constructors or by the process pool factory.
	// Other imports from an unused component must remain absent.
	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for _, imp := range cw.Wiring.Imports {
			// The process pool consumes its factory even when no constructor from
			// that component is used. Import only that factory's package in this case.
			factoryUsed := hasDB && cw.Wiring.DatabaseOpener != nil && cw.Wiring.DatabaseOpener.Namespace == imp
			if !consumedWirings[i] && !factoryUsed {
				continue
			}
			fullPath := generatedImportPath(input.ModuleName, input.OutDirName, imp)
			base := path.Base(imp)
			if seen[fullPath] {
				// Propagate rename from the representative entry so this
				// wiring's constructor and route expressions are updated to
				// use the disambiguated alias.
				if renames, ok := pathRenames[fullPath]; ok && renames != nil {
					if importRenames[i] == nil {
						importRenames[i] = make(map[string]string)
					}
					for oldBase, newAlias := range renames {
						importRenames[i][oldBase] = newAlias
					}
				}
				continue
			}
			seen[fullPath] = true
			alias := disambiguateAlias(base, aliases, aliasUsed)
			nonStdlibAliases[alias] = true
			compImports = append(compImports, fmt.Sprintf("\t%s %q", alias, fullPath))
			if alias != base {
				if importRenames[i] == nil {
					importRenames[i] = make(map[string]string)
				}
				importRenames[i][base] = alias
				pathRenames[fullPath] = map[string]string{base: alias}
			} else {
				pathRenames[fullPath] = nil
			}
		}
	}

	// Fill imports — deduplicated across all slot bindings.
	// Gated on hasSlots: fill aliases are only referenced by writeSlotWiring,
	// which is also gated on hasSlots. When SlotsPackage is empty, slot wiring
	// is omitted entirely, so fill imports would be unused — a Go compile
	// error (finding 31, checklist item 120).
	if hasSlots {
		fillNames := collectFillNames(input.SlotBindings)
		for _, name := range fillNames {
			baseAlias := rawFillImportAlias(name)
			alias := disambiguateAlias(baseAlias, aliases, aliasUsed)
			fillAliases[name] = alias
			nonStdlibAliases[alias] = true
			fullPath := input.ModuleName + "/fills/" + name
			compImports = append(compImports, fmt.Sprintf("\t%s %q", alias, fullPath))
		}
	}

	if len(compImports) > 0 {
		buf.WriteString("\n")
		for _, imp := range compImports {
			fmt.Fprintln(buf, imp)
		}
	}

	buf.WriteString(")\n\n")

	packageAliases := make(map[string]bool)
	for pkg := range stdlibNeeded {
		packageAliases[path.Base(pkg)] = true
	}
	for name := range nonStdlibAliases {
		packageAliases[name] = true
	}
	return importResult{
		DatabaseAccessAlias: databaseAccessAlias,
		PackageAliases:      packageAliases,
		FillAliases:         fillAliases,
		Renames:             importRenames,
		NonStdlibAliases:    nonStdlibAliases,
	}
}

func writeDBSetup(buf *bytes.Buffer, opener, component, parent string, waits, declared bool) {
	writeDatabaseConfiguration(buf, component)
	buf.WriteString("\tstegoStage = \"database.open\"\n")
	if opener == "" {
		opener = "sql.Open(\"pgx\", dsn)"
	}
	assign := ":="
	if declared {
		assign = "="
	}
	fmt.Fprintf(buf, "\tdb, err %s %s\n", assign, opener)
	buf.WriteString("\tif err != nil {\n")
	buf.WriteString("\t\treturn &stegoDatabaseFault{cause: err}\n")
	buf.WriteString("\t}\n")
	buf.WriteString("\tdefer db.Close()\n\n")
	writeDatabasePing(buf, "db", parent, waits)
}

func writeDatabasePing(buf *bytes.Buffer, handle, parent string, waits bool) {
	buf.WriteString("\tstegoStage = \"database.ping\"\n")
	if waits {
		// A database that is away does not stop the process: the runtime library asks it again until it answers.
		buf.WriteString(waitingStep(parent, fmt.Sprintf("\t\tctx, cancel := context.WithTimeout(ctx, 5*time.Second)\n\t\tdefer cancel()\n\t\tif err := %s.PingContext(ctx); err != nil { return struct{}{}, &stegoDatabaseFault{cause: err} }\n", handle)))
		return
	}
	fmt.Fprintf(buf, "\t{\n\t\tctx, cancel := context.WithTimeout(%s, 5*time.Second)\n", parent)
	fmt.Fprintf(buf, "\t\terr := %s.PingContext(ctx)\n", handle)
	buf.WriteString("\t\tcancel()\n\t\tif err != nil { return &stegoDatabaseFault{cause: err} }\n\t}\n")
}

// waitingStep gives the statements of a step of the start that asks the database. try is the body of one try, which
// returns on an error; the runtime library runs it again without end while the database is away, and gives each other
// error at once.
func waitingStep(parent, try string) string {
	return fmt.Sprintf("\tif _, err := stegohealth.Await(%s, func(error) string { return stegoStage }, func(struct{}) {}, func(ctx context.Context) (struct{}, error) {\n%s\t\treturn struct{}{}, nil\n\t}); err != nil { return err }\n", parent, try)
}

// writePostDBCalls emits post-database-setup calls from consumed component
// wirings (e.g. storage.Migrate(db)). Each call is wrapped in error handling.
// Import alias renames are applied so that package-qualified references match
// the disambiguated import aliases (e.g. "storage.Migrate(db)" →
// "storage2.Migrate(db)" when the storage alias was disambiguated).
func writePostDBCalls(buf *bytes.Buffer, input AssemblerInput, consumedWirings map[int]bool, imports importResult) {
	for i, cw := range input.Wirings {
		if !consumedWirings[i] || cw.Wiring == nil {
			continue
		}
		for callIndex, call := range cw.Wiring.PostDBCalls {
			fmt.Fprintf(buf, "\tstegoStage = %q\n", componentStage(i, cw.Name, "database", callIndex))
			resolvedCall := call
			if renames, ok := imports.Renames[i]; ok {
				for oldBase, newAlias := range renames {
					resolvedCall = replaceIdentRef(resolvedCall, oldBase, newAlias)
				}
			}
			fmt.Fprintf(buf, "\tif err := %s; err != nil {\n", resolvedCall)
			buf.WriteString("\t\treturn err\n")
			buf.WriteString("\t}\n")
		}
	}
}

// collectAllSlotVarNames returns the set of all slot operator variable names
// that will be emitted by writeSlotWiring. This is used to seed the constructor
// variable disambiguation maps so that constructor vars cannot collide with
// slot operator vars in the same function scope.
func collectAllSlotVarNames(bindings []types.SlotDeclaration, hasSlots bool) map[string]bool {
	result := make(map[string]bool)
	if !hasSlots {
		return result
	}
	for _, sb := range bindings {
		if len(sb.Gate) > 0 {
			result[slotVarName(sb.Slot, sb.Collection, "Gate")] = true
		}
		if len(sb.Chain) > 0 {
			result[slotVarName(sb.Slot, sb.Collection, "Chain")] = true
		}
		if len(sb.FanOut) > 0 {
			result[slotVarName(sb.Slot, sb.Collection, "FanOut")] = true
		}
	}
	return result
}

// assemblerInternalVars returns the set of variable names that assembler-
// internal emitter functions (writeDBSetup, writeRouteRegistration,
// writeServerStart) introduce into the main() function scope, PLUS standard
// library import aliases that are used after constructor declarations (and
// would be shadowed by a local variable of the same name). Constructor
// variable disambiguation must reserve all of these to prevent collisions.
func assemblerInternalVars(hasDB, hasRoutes, hasDiscovery, hasTasks bool) map[string]bool {
	vars := make(map[string]bool)
	for _, name := range []string{"stegoStage", "stegoErr", "stegoCheck", "stegoPanic", "stegoPanicked", "stegoGuard", "stegoServiceFailure", "stegoServiceName", "stegoReportFailure",
		"stegoMainStarted", "stegoStartMark", "stegoStartMarks", "stegoStartStage", "stegoLogStartStages", "stegoProcessAge"} {
		vars[name] = true
	}
	if hasDB {
		vars["dsn"] = true
		vars["db"] = true
		vars["err"] = true
		// stdlib import alias used in writeDBSetup.
		vars["sql"] = true
	}
	if hasRoutes {
		for _, name := range []string{"ctx", "stop", "listener", "err", "stegoHTTP", "stegoHTTPServer", "stegoHTTPServerWithErrorLog", "stegoServeHTTP", "stegoHTTPError", "stegoHTTPRequests", "stegoHTTPDiagnostics", "stegoNewHTTPErrorLog", "stegoCloseHTTPDiagnostics"} {
			vars[name] = true
		}
		for _, pkg := range httpLifecycleImports {
			vars[path.Base(pkg)] = true
		}
		vars["mux"] = true
		vars["httpTLS"] = true
		vars["tls"] = true
		vars["addr"] = true
		// stdlib import aliases used in writeRouteRegistration and
		// writeServerStart, which run AFTER constructors. A constructor
		// variable with the same name (e.g. logger.NewLog() → "log")
		// would shadow the import, breaking post-constructor references.
		vars["http"] = true
	}
	if hasTasks {
		for _, name := range []string{"ctx", "stop", "err", "stegoTask", "stegoRunTasks"} {
			vars[name] = true
		}
		for _, pkg := range taskLifecycleImports {
			vars[path.Base(pkg)] = true
		}
	}
	if hasDiscovery {
		vars["topMux"] = true
	}
	// "os" is used in writeDBSetup (DATABASE_URL) and writeServerStart (PORT).
	if hasDB || hasRoutes || hasTasks {
		vars["os"] = true
	}
	if hasDB || hasRoutes || hasTasks {
		// "log" is used in writeServerStart (after constructors) when
		// hasRoutes, and in writeDBSetup (before constructors) when hasDB.
		// Reserve whenever it is imported.
		vars["log"] = true
	}
	return vars
}

// constructorRename tracks a single constructor variable's original and
// disambiguated names, along with the constructor index within its wiring.
type constructorRename struct {
	ConstructorIndex int
	OriginalVar      string
	FinalVar         string
	// PreReserved is true when the rename was caused by collision with an
	// assembler-internal variable (mux, addr, db, dsn, err) or stdlib
	// import alias (log, http, os, sql). Pre-reserved renames must
	// NOT be applied to route expressions because the route's reference
	// to the identifier (e.g. mux.HandleFunc) refers to the assembler's
	// own variable, not the constructor. The constructor was directly
	// emitted as FinalVar; no route was ever written referencing the
	// constructor by OriginalVar.
	PreReserved bool
}

// writeConstructors emits constructor variable declarations and returns
// per-wiring rename lists. Each entry maps a wiring index to the list of
// constructors that were renamed (original → final variable name), keyed by
// constructor index within the wiring. Using a per-constructor-index structure
// (instead of map[string]string keyed by base name) avoids overwrite when two
// constructors in the same wiring derive the same base variable name.
// imports carries per-wiring import alias renames and the complete set of
// constructorKey uniquely identifies a constructor within the assembler input
// by its wiring index and constructor index within that wiring.
type constructorKey struct {
	WiringIndex      int
	ConstructorIndex int
}

// computeConsumedConstructors determines which constructors are transitively
// reachable from routes, middleware, or background tasks.
// A constructor is consumed if:
//  1. Its raw variable name appears in a route expression (routes reference
//     constructor variables like "userHandler.Create"), OR
//  2. It is the middleware constructor (used by writeServerStart), OR
//  3. It is a declared background task, OR
//  4. It is a dependency of another consumed constructor (via ConstructorDeps
//     or by referencing another constructor's variable in its expression).
//
// Constructors not in the returned set have no consumer in the generated code
// and must not be emitted (Go rejects unused local variables).
//
// Also returns effectiveHasDB: true only if at least one consumed constructor
// declares NeedsDB. This prevents emitting writeDBSetup when the only
// NeedsDB constructor is itself unconsumed.
func computeConsumedConstructors(input AssemblerInput, hasRoutes bool) (map[constructorKey]bool, bool) {
	// Build all constructor entries with their base var names.
	type entry struct {
		key     constructorKey
		baseVar string
		deps    []string
		expr    string
		needsDB bool
	}
	var entries []entry
	varToEntries := make(map[string][]int) // baseVar → entry indices

	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for j, constructor := range cw.Wiring.Constructors {
			baseVar := rawConstructorVarName(constructor)
			var deps []string
			if cw.Wiring.ConstructorDeps != nil {
				deps = cw.Wiring.ConstructorDeps[j]
			}
			idx := len(entries)
			entries = append(entries, entry{
				key:     constructorKey{WiringIndex: i, ConstructorIndex: j},
				baseVar: baseVar,
				deps:    deps,
				expr:    constructor,
				needsDB: cw.Wiring.NeedsDB || constructorUsesResource(cw.Wiring, j, gen.SQLDatabase),
			})
			varToEntries[baseVar] = append(varToEntries[baseVar], idx)
		}
	}

	consumed := make(map[constructorKey]bool)

	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for _, index := range cw.Wiring.BackgroundTasks {
			consumed[constructorKey{WiringIndex: i, ConstructorIndex: index}] = true
		}
	}

	// Step 1: Mark constructors directly consumed by routes.
	// Route expressions reference constructor variables by their raw name
	// (e.g. "userHandler.Create" references the "userHandler" variable).
	// Routes are generated by a specific wiring's generator and reference
	// that wiring's constructors — so only same-wiring constructors are
	// marked. When multiple wirings produce constructors with the same
	// baseVar, a route from wiring[i] referencing "store" means wiring[i]'s
	// constructor, not another wiring's. After disambiguation, routes are
	// updated via applyConstructorRenames to reference the disambiguated
	// name — see checklist item 123.
	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for _, route := range cw.Wiring.Routes {
			for baseVar, indices := range varToEntries {
				if containsIdentRef(route, baseVar) {
					for _, idx := range indices {
						// Only mark constructors from the same wiring as the route.
						if entries[idx].key.WiringIndex == i {
							consumed[entries[idx].key] = true
						}
					}
				}
			}
		}
		// Discovery routes also consume constructors.
		for _, route := range cw.Wiring.DiscoveryRoutes {
			for baseVar, indices := range varToEntries {
				if containsIdentRef(route, baseVar) {
					for _, idx := range indices {
						if entries[idx].key.WiringIndex == i {
							consumed[entries[idx].key] = true
						}
					}
				}
			}
		}
	}

	// Step 2: Mark middleware constructors as consumed (used by writeServerStart).
	for i, cw := range input.Wirings {
		if cw.Wiring == nil || !hasRoutes {
			continue
		}
		// The HTTP logger is also a constructor consumer.
		if cw.Wiring.HTTPErrorLogger != nil {
			consumed[constructorKey{WiringIndex: i, ConstructorIndex: *cw.Wiring.HTTPErrorLogger}] = true
		}
		// Primary auth middleware.
		if cw.Wiring.MiddlewareConstructor != nil {
			idx := *cw.Wiring.MiddlewareConstructor
			if idx >= 0 && idx < len(cw.Wiring.Constructors) {
				consumed[constructorKey{WiringIndex: i, ConstructorIndex: idx}] = true
			}
		}
		// Additional middlewares.
		for _, ms := range cw.Wiring.Middlewares {
			if ms.ConstructorIndex >= 0 && ms.ConstructorIndex < len(cw.Wiring.Constructors) {
				consumed[constructorKey{WiringIndex: i, ConstructorIndex: ms.ConstructorIndex}] = true
			}
		}
		// Outer middlewares (e.g. CORS — outermost layer).
		for _, ms := range cw.Wiring.OuterMiddlewares {
			if ms.ConstructorIndex >= 0 && ms.ConstructorIndex < len(cw.Wiring.Constructors) {
				consumed[constructorKey{WiringIndex: i, ConstructorIndex: ms.ConstructorIndex}] = true
			}
		}
	}

	// Step 3: Transitively mark dependencies of consumed constructors.
	// Uses both ConstructorDeps (structured metadata) and expression-based
	// variable reference detection as a fallback.
	//
	// When multiple entries share the same baseVar (e.g. two wirings both
	// produce "store"), only the FIRST (canonical) entry retains the
	// original variable name after disambiguation — subsequent entries
	// get numeric suffixes ("store2", "store3"). Dependency expressions
	// reference the original name, so they depend on the canonical entry.
	// Marking all entries with the same baseVar would cause non-canonical
	// entries (which are renamed and never referenced) to be emitted as
	// unused variables — a Go compile error. See checklist item 123.
	//
	// Iterate until no new entries are added (fixed-point).
	changed := true
	for changed {
		changed = false
		for _, e := range entries {
			if !consumed[e.key] {
				continue
			}
			// Mark explicit deps from ConstructorDeps.
			for _, dep := range e.deps {
				if depIndices, ok := varToEntries[dep]; ok {
					// Only mark the canonical (first) entry for this baseVar.
					// After disambiguation, only the first entry retains the
					// original variable name that the expression references.
					depKey := entries[depIndices[0]].key
					if !consumed[depKey] {
						consumed[depKey] = true
						changed = true
					}
				}
			}
			// Also check if the constructor expression references other
			// constructor variables by name (fallback for when ConstructorDeps
			// is not set). Uses word-boundary-aware matching to prevent
			// "store" from matching within "datastore" — see checklist item 122.
			if argStart := strings.Index(e.expr, "("); argStart >= 0 {
				args := e.expr[argStart:]
				for depVar, depIndices := range varToEntries {
					if depVar == e.baseVar {
						continue // skip self-reference
					}
					if containsBareIdent(args, depVar) {
						// Only the canonical (first) entry retains the name.
						depKey := entries[depIndices[0]].key
						if !consumed[depKey] {
							consumed[depKey] = true
							changed = true
						}
					}
				}
			}
		}
	}

	// Compute effective hasDB: true only if at least one consumed constructor
	// has NeedsDB set.
	effectiveHasDB := false
	for _, e := range entries {
		if consumed[e.key] && e.needsDB {
			effectiveHasDB = true
			break
		}
	}

	return consumed, effectiveHasDB
}

// containsIdentRef finds variable references in a Go expression. String values
// and selector member names are not variable references.
func containsIdentRef(s, name string) bool {
	expr, _, err := parseWiringExpression(s)
	if err != nil {
		return false
	}
	found := false
	visitVariableReferences(expr, func(value *ast.Ident) {
		if value.Name == name {
			found = true
		}
	})
	return found
}

// Wiring can contain an expression or a comma-separated expression list.
func parseWiringExpression(source string) (ast.Expr, int, error) {
	expr, err := parser.ParseExpr(source)
	if err == nil {
		return expr, 1, nil
	}
	expr, err = parser.ParseExpr("f(" + source + ")")
	if err != nil {
		return nil, 0, err
	}
	return &ast.CompositeLit{Elts: expr.(*ast.CallExpr).Args}, 3, nil
}

func visitVariableReferences(expr ast.Expr, use func(*ast.Ident)) {
	var visit func(ast.Node) bool
	visit = func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.SelectorExpr:
			ast.Inspect(value.X, visit)
			return false
		case *ast.Ident:
			use(value)
		}
		return true
	}
	ast.Inspect(expr, visit)
}

// non-stdlib import aliases from writeMainImports; constructor expressions are
// updated to reference the disambiguated aliases, and constructor variable
// names are disambiguated against all import aliases to prevent shadowing.
// constructorEntry holds metadata for a single constructor during topological
// sorting. It preserves the wiring and constructor indices needed for rename
// tracking and slot injection after sorting.
type constructorEntry struct {
	WiringIndex      int
	ConstructorIndex int
	RawExpr          string   // original constructor expression
	BaseVar          string   // derived variable name before disambiguation
	Deps             []string // variable names this constructor depends on
}

func writeConstructors(buf *bytes.Buffer, input AssemblerInput, slotVarsByCollection map[string][]string, slotVarNames map[string]bool, hasDB, hasRoutes bool, imports importResult, consumed map[constructorKey]bool) (map[int][]constructorRename, error) {
	varNames := make(map[string]int) // for collision detection
	varUsed := make(map[string]bool)
	wiringRenames := make(map[int][]constructorRename)

	// Track assembler-internal identifiers that the assembler itself emits
	// into the function body (mux, addr, db, dsn, err) and stdlib import
	// aliases (log, http, os, sql). Renames caused by collision with
	// these identifiers must NOT be applied to route expressions because
	// the route's reference to the identifier (e.g. mux.HandleFunc) refers
	// to the assembler's own variable, not the constructor. The constructor
	// was directly emitted with its disambiguated name; no route was ever
	// written referencing the constructor by the pre-reserved name.
	//
	// This does NOT include non-stdlib import aliases or slot operator vars:
	// - Non-stdlib aliases: routes reference constructor variables by name,
	//   not import aliases (finding 23 removed import renames from routes).
	//   When a constructor collides with an import alias, the route still
	//   references the constructor by its original name and the rename MUST
	//   be applied to update the route.
	// - Slot operator vars: these never appear in route expressions.
	preReserved := make(map[string]bool)
	if hasFallibleConstructor(input, consumed) {
		varNames["err"]++
		varUsed["err"] = true
		preReserved["err"] = true
	}

	// Seed with slot operator variable names so constructor vars are
	// disambiguated against them (they share the same function scope).
	for name := range slotVarNames {
		varNames[name]++
		varUsed[name] = true
	}

	// Seed with assembler-internal template variables (mux, addr, db, dsn,
	// err) and standard library import aliases (log, http, os, sql)
	// that are emitted by writeDBSetup, writeRouteRegistration, and
	// writeServerStart into the same function scope.
	hasDiscovery := hasAnyDiscoveryRoutes(input)
	for name := range assemblerInternalVars(hasDB, hasRoutes, hasDiscovery, hasBackgroundTasks(input)) {
		varNames[name]++
		varUsed[name] = true
		preReserved[name] = true
	}

	// Seed with non-stdlib import aliases (component, fill, and slots
	// aliases) assigned during writeMainImports. A constructor variable
	// with the same name (e.g. cache.NewStorage() → "storage") would
	// shadow the import alias from its declaration point onward, causing
	// later constructor expressions referencing that import to resolve to
	// the local variable instead — producing an unused-import compile error
	// or wrong-package reference.
	for name := range imports.NonStdlibAliases {
		varNames[name]++
		varUsed[name] = true
	}
	// This helper is called by run. A component can use the same derived
	// constructor name, but its route references must follow the new name.
	// It is not an assembler route variable such as mux.
	if hasRoutes {
		varNames["stegoHTTPTransport"]++
		varUsed["stegoHTTPTransport"] = true
	}

	// Flatten all constructors into a single list with dependency metadata.
	var entries []constructorEntry
	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for j, constructor := range cw.Wiring.Constructors {
			var deps []string
			if cw.Wiring.ConstructorDeps != nil {
				deps = cw.Wiring.ConstructorDeps[j]
			}
			entries = append(entries, constructorEntry{
				WiringIndex:      i,
				ConstructorIndex: j,
				RawExpr:          constructor,
				BaseVar:          rawConstructorVarName(constructor),
				Deps:             deps,
			})
		}
	}

	// Topologically sort constructors so that each variable is declared
	// before any constructor that references it. This is necessary because
	// the archetype's component order is conceptual — it does not encode
	// dependency information.
	provided := map[string]bool{"db": hasDB, "ctx": hasRoutes || hasBackgroundTasks(input)}
	sorted, err := topoSortConstructors(entries, provided)
	if err != nil {
		return nil, err
	}

	canonical := make(map[string]constructorKey)
	for _, entry := range entries {
		if _, exists := canonical[entry.BaseVar]; !exists {
			canonical[entry.BaseVar] = constructorKey{entry.WiringIndex, entry.ConstructorIndex}
		}
	}
	constructorValues := make(map[string]string)

	for _, entry := range sorted {
		// Skip constructors that have no downstream consumer (no route
		// references them, they are not the middleware, and no consumed
		// constructor depends on them). Emitting an unused constructor
		// variable would produce a Go compile error.
		key := constructorKey{WiringIndex: entry.WiringIndex, ConstructorIndex: entry.ConstructorIndex}
		if consumed != nil && !consumed[key] {
			continue
		}

		// Apply import alias renames to the constructor expression so
		// that package-qualified references match the disambiguated
		// import aliases (e.g. "models.NewBar()" → "models2.NewBar()").
		resolvedExpr, err := renameConstructorReferences(entry.RawExpr, constructorValues, imports.Renames[entry.WiringIndex], imports.PackageAliases, entry.Deps)
		if err != nil {
			return nil, fmt.Errorf("component %q: %w", input.Wirings[entry.WiringIndex].Name, err)
		}

		varName := disambiguateAlias(entry.BaseVar, varNames, varUsed)
		if canonical[entry.BaseVar] == key && varName != entry.BaseVar {
			constructorValues[entry.BaseVar] = varName
		}

		if varName != entry.BaseVar {
			wiringRenames[entry.WiringIndex] = append(wiringRenames[entry.WiringIndex], constructorRename{
				ConstructorIndex: entry.ConstructorIndex,
				OriginalVar:      entry.BaseVar,
				FinalVar:         varName,
				PreReserved:      preReserved[entry.BaseVar],
			})
		}

		// Inject slot operators into handler constructors using
		// structured metadata rather than naming convention matching.
		expr := resolvedExpr
		cw := input.Wirings[entry.WiringIndex]
		for _, resource := range cw.Wiring.ConstructorResources[entry.ConstructorIndex] {
			switch resource {
			case gen.ServiceContext:
				expr = injectConstructorArgs(expr, []string{"ctx"})
			case gen.SQLDatabase, gen.OptionalSQLDatabase:
				name := "db"
				if resource == gen.OptionalSQLDatabase && !hasDB {
					name = "nil"
				}
				expr = injectConstructorArgs(expr, []string{name})
			}
		}
		if collection, ok := cw.Wiring.ConstructorCollections[entry.ConstructorIndex]; ok && collection != "" {
			if slotVars, ok := slotVarsByCollection[collection]; ok && len(slotVars) > 0 {
				expr = injectConstructorArgs(expr, slotVars)
			}
		}

		if cw.Wiring.ConstructorReturnsError[entry.ConstructorIndex] {
			// The stage names the component, so a refused start tells which component refused it (ST-GEN-INV16).
			fmt.Fprintf(buf, "\tstegoStage = %q\n", componentStage(entry.WiringIndex, cw.Name, "constructor", entry.ConstructorIndex))
			if hasRoutes {
				buf.WriteString("\tstegoStartStage(stegoStage)\n")
			}
			fmt.Fprintf(buf, "\t%s, err := %s\n", varName, expr)
			if stage := cw.Wiring.ConstructorStages[entry.ConstructorIndex]; stage != "" {
				// The constructor's package names the stage of a refused start, with no error text (ST-SUP-RP14-LC05).
				stage, err := renameConstructorReferences(stage, constructorValues, imports.Renames[entry.WiringIndex], imports.PackageAliases, nil)
				if err != nil {
					return nil, fmt.Errorf("component %q: %w", cw.Name, err)
				}
				fmt.Fprintf(buf, "\tif err != nil {\n\t\tif stage := %s; stage != \"\" {\n\t\t\tstegoStage = stage\n\t\t}\n\t\treturn err\n\t}\n", stage)
			} else {
				buf.WriteString("\tif err != nil {\n\t\treturn err\n\t}\n")
			}
		} else {
			if hasRoutes {
				// A constructor that cannot fail sets no stage of the failure record, but its time is a stage.
				fmt.Fprintf(buf, "\tstegoStartStage(%q)\n", componentStage(entry.WiringIndex, cw.Name, "constructor", entry.ConstructorIndex))
			}
			fmt.Fprintf(buf, "\t%s := %s\n", varName, expr)
		}

		// Emit deferred cleanup calls for this constructor if specified.
		if deferCall, ok := cw.Wiring.ConstructorDeferCalls[entry.ConstructorIndex]; ok && deferCall != "" {
			fmt.Fprintf(buf, "\tdefer %s.%s\n", varName, deferCall)
		}
	}
	buf.WriteString("\n")
	return wiringRenames, nil
}

// topoSortConstructors topologically sorts constructor entries so that
// each constructor is emitted after all constructors whose variables it
// depends on. Returns an error if a cycle is detected.
func topoSortConstructors(entries []constructorEntry, provided map[string]bool) ([]constructorEntry, error) {
	if len(entries) == 0 {
		return entries, nil
	}

	// Build a map from base variable name to entry index. When multiple
	// entries have the same base var name (which is handled by disambiguation),
	// the first one is the canonical producer of that variable name.
	varToIdx := make(map[string]int)
	for i, e := range entries {
		if _, exists := varToIdx[e.BaseVar]; !exists {
			varToIdx[e.BaseVar] = i
		}
	}

	// Build adjacency list: edges[i] = list of indices that entry i depends on
	// (i.e., must be emitted before entry i).
	n := len(entries)
	edges := make([][]int, n) // edges[i] = dependencies of i
	inDegree := make([]int, n)

	for i, e := range entries {
		for _, dep := range e.Deps {
			if j, ok := varToIdx[dep]; ok {
				if j == i {
					return nil, fmt.Errorf("constructor %q depends on itself", e.BaseVar)
				}
				edges[i] = append(edges[i], j)
				inDegree[i]++ // i depends on j, so i has one more incoming edge
			} else if !provided[dep] {
				return nil, fmt.Errorf("constructor %q requires missing dependency %q", e.BaseVar, dep)
			}
		}
	}

	// Kahn's algorithm for topological sort.
	// Queue entries with zero in-degree (no dependencies).
	var queue []int
	for i := 0; i < n; i++ {
		if inDegree[i] == 0 {
			queue = append(queue, i)
		}
	}

	// Build reverse adjacency for "who depends on me?" to decrement in-degree.
	revEdges := make([][]int, n)
	for i, deps := range edges {
		for _, j := range deps {
			revEdges[j] = append(revEdges[j], i)
		}
	}

	var sorted []constructorEntry
	for len(queue) > 0 {
		idx := queue[0]
		queue = queue[1:]
		sorted = append(sorted, entries[idx])

		// Decrement in-degree of all entries that depend on this one.
		for _, dependent := range revEdges[idx] {
			inDegree[dependent]--
			if inDegree[dependent] == 0 {
				queue = append(queue, dependent)
			}
		}
	}

	if len(sorted) != n {
		// Cycle detected — find the entries involved.
		var cycleEntries []string
		for i := 0; i < n; i++ {
			if inDegree[i] > 0 {
				cycleEntries = append(cycleEntries, fmt.Sprintf("%s (deps: %v)", entries[i].RawExpr, entries[i].Deps))
			}
		}
		return nil, fmt.Errorf("circular constructor dependency detected among: %s", strings.Join(cycleEntries, "; "))
	}

	return sorted, nil
}

func writeSlotWiring(buf *bytes.Buffer, input AssemblerInput, slotVarsByCollection map[string][]string, fillAliasMap map[string]string) {
	buf.WriteString("\t// Slot wiring — fills composed via operators.\n")

	// Build a set of operator variable names that will be injected into
	// handler constructors. Variables NOT in this set need `_ =` to prevent
	// unused variable errors (e.g. when a slot has no collection association).
	injected := make(map[string]bool)
	for _, vars := range slotVarsByCollection {
		for _, v := range vars {
			injected[v] = true
		}
	}

	for _, sb := range input.SlotBindings {
		slotPascal := snakeToPascal(sb.Slot)
		entityComment := ""
		if sb.Collection != "" {
			entityComment = fmt.Sprintf(" for %s", sb.Collection)
		}

		if len(sb.Gate) > 0 {
			varName := slotVarName(sb.Slot, sb.Collection, "Gate")
			fmt.Fprintf(buf, "\t// Slot: %s (gate)%s\n", sb.Slot, entityComment)
			fmt.Fprintf(buf, "\t%s := slots.New%sGate(\n", varName, slotPascal)
			for _, fillName := range sb.Gate {
				alias := fillAliasMap[fillName]
				fmt.Fprintf(buf, "\t\t%s.New(),\n", alias)
			}
			fmt.Fprintf(buf, "\t)\n")
			if !injected[varName] {
				fmt.Fprintf(buf, "\t_ = %s\n", varName)
			}
			buf.WriteString("\n")
		}

		if len(sb.Chain) > 0 {
			varName := slotVarName(sb.Slot, sb.Collection, "Chain")
			scStr := "false"
			if sb.ShortCircuit {
				scStr = "true"
			}
			fmt.Fprintf(buf, "\t// Slot: %s (chain, short_circuit=%s)%s\n", sb.Slot, scStr, entityComment)
			fmt.Fprintf(buf, "\t%s := slots.New%sChain(%s,\n", varName, slotPascal, scStr)
			for _, fillName := range sb.Chain {
				alias := fillAliasMap[fillName]
				fmt.Fprintf(buf, "\t\t%s.New(),\n", alias)
			}
			fmt.Fprintf(buf, "\t)\n")
			if !injected[varName] {
				fmt.Fprintf(buf, "\t_ = %s\n", varName)
			}
			buf.WriteString("\n")
		}

		if len(sb.FanOut) > 0 {
			varName := slotVarName(sb.Slot, sb.Collection, "FanOut")
			fmt.Fprintf(buf, "\t// Slot: %s (fan-out)%s\n", sb.Slot, entityComment)
			fmt.Fprintf(buf, "\t%s := slots.New%sFanOut(\n", varName, slotPascal)
			for _, fillName := range sb.FanOut {
				alias := fillAliasMap[fillName]
				fmt.Fprintf(buf, "\t\t%s.New(),\n", alias)
			}
			fmt.Fprintf(buf, "\t)\n")
			if !injected[varName] {
				fmt.Fprintf(buf, "\t_ = %s\n", varName)
			}
			buf.WriteString("\n")
		}
	}
}

func writeRouteRegistration(buf *bytes.Buffer, input AssemblerInput, wiringRenames map[int][]constructorRename) {
	// A route pattern that two parts register stops here with a panic; the stage names the place.
	buf.WriteString("\tstegoStage = \"http.handler\"\n\tmux := http.NewServeMux()\n")
	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for _, route := range cw.Wiring.Routes {
			// Route expressions reference constructor variables (e.g.
			// "userHandler.Create"), not packages. Only constructor variable
			// renames are applied — import alias renames must NOT be applied
			// to routes because they would corrupt variable references when
			// a constructor's derived variable name matches an import base
			// name (finding 23: multi-pass rename interference).
			updatedRoute := applyConstructorRenames(route, wiringRenames[i])
			fmt.Fprintf(buf, "\t%s\n", updatedRoute)
		}
	}
	buf.WriteString("\n")
}

// applyConstructorRenames replaces variable references in a route expression
// when constructor variable names were disambiguated. Each rename is applied
// independently using word-boundary-safe replacement.
//
// Renames where PreReserved is true are skipped — these arose from collision
// with a pre-reserved identifier (assembler-internal vars, import aliases,
// slot operator vars), meaning the constructor was never named OriginalVar in
// the generated code. Applying such a rename to routes would corrupt
// references to the pre-reserved identifier (e.g. turning mux.HandleFunc
// into mux2.HandleFunc when "mux" was reserved by writeRouteRegistration).
func applyConstructorRenames(route string, renames []constructorRename) string {
	for _, r := range renames {
		if r.PreReserved {
			continue
		}
		route = replaceIdentRef(route, r.OriginalVar, r.FinalVar)
	}
	return route
}

// replaceIdentRef replaces variable references without changing string values
// or selector member names. Source positions preserve the original formatting.
func replaceIdentRef(s, oldName, newName string) string {
	if oldName == newName {
		return s
	}
	expr, base, err := parseWiringExpression(s)
	if err != nil {
		return s
	}
	var offsets []int
	visitVariableReferences(expr, func(value *ast.Ident) {
		if value.Name == oldName {
			if int(value.Pos()) >= base {
				offsets = append(offsets, int(value.Pos())-base)
			}
		}
	})
	sort.Sort(sort.Reverse(sort.IntSlice(offsets)))
	for _, offset := range offsets {
		s = s[:offset] + newName + s[offset+len(oldName):]
	}
	return s
}

// isIdentChar returns true if b is a valid Go identifier character.
func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// containsBareIdent checks whether s contains the identifier name as a
// standalone token (surrounded by non-identifier characters). Unlike
// containsIdentRef which looks for "name." (method/field access), this
// looks for the bare identifier — e.g. "store" inside "(store, cache)".
func containsBareIdent(s, name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := 0; i <= len(s)-len(name); {
		idx := strings.Index(s[i:], name)
		if idx < 0 {
			return false
		}
		absIdx := i + idx
		endIdx := absIdx + len(name)
		leftOk := absIdx == 0 || !isIdentChar(s[absIdx-1])
		rightOk := endIdx >= len(s) || !isIdentChar(s[endIdx])
		if leftOk && rightOk {
			return true
		}
		i = absIdx + 1
	}
	return false
}

func writeServerStart(buf *bytes.Buffer, input AssemblerInput, wiringRenames map[int][]constructorRename, startCheck string) {
	// Check if there's an auth middleware to wrap the mux.
	middlewareVar, wrapExpr, wiringIdx, constructorIdx := findMiddlewareVar(input)
	// Apply disambiguation renames to the middleware variable reference,
	// matching by constructor index to avoid misdirection when multiple
	// constructors in the same wiring share the same base variable name.
	for _, r := range wiringRenames[wiringIdx] {
		if r.ConstructorIndex == constructorIdx {
			middlewareVar = r.FinalVar
			break
		}
	}

	// Collect additional middlewares from all wirings.
	type resolvedMiddleware struct {
		varName  string
		wrapExpr string
	}
	var additionalMiddlewares []resolvedMiddleware
	var outerMiddlewares []resolvedMiddleware
	for i, cw := range input.Wirings {
		if cw.Wiring == nil {
			continue
		}
		for _, ms := range cw.Wiring.Middlewares {
			if ms.ConstructorIndex < 0 || ms.ConstructorIndex >= len(cw.Wiring.Constructors) {
				continue
			}
			varName := rawConstructorVarName(cw.Wiring.Constructors[ms.ConstructorIndex])
			// Apply disambiguation renames.
			for _, r := range wiringRenames[i] {
				if r.ConstructorIndex == ms.ConstructorIndex {
					varName = r.FinalVar
					break
				}
			}
			additionalMiddlewares = append(additionalMiddlewares, resolvedMiddleware{
				varName:  varName,
				wrapExpr: ms.WrapExpr,
			})
		}
		for _, ms := range cw.Wiring.OuterMiddlewares {
			if ms.ConstructorIndex < 0 || ms.ConstructorIndex >= len(cw.Wiring.Constructors) {
				continue
			}
			varName := rawConstructorVarName(cw.Wiring.Constructors[ms.ConstructorIndex])
			// Apply disambiguation renames.
			for _, r := range wiringRenames[i] {
				if r.ConstructorIndex == ms.ConstructorIndex {
					varName = r.FinalVar
					break
				}
			}
			outerMiddlewares = append(outerMiddlewares, resolvedMiddleware{
				varName:  varName,
				wrapExpr: ms.WrapExpr,
			})
		}
	}

	// The handler: the middleware that wraps the routes, which may wait for work that a constructor started, such
	// as the load of the document of the validation middleware.
	buf.WriteString("\tstegoStartStage(\"http.handler\")\n")

	// Build the handler expression by chaining middlewares.
	// Inner middlewares (e.g. validation) wrap mux first, then auth wraps
	// those, then outer middlewares (e.g. CORS) wrap outermost.
	// Final order: outer(auth(inner(mux))).
	handlerExpr := "mux"
	for _, m := range additionalMiddlewares {
		handlerExpr = fmt.Sprintf(m.wrapExpr, m.varName, handlerExpr)
	}
	if middlewareVar != "" {
		handlerExpr = fmt.Sprintf(wrapExpr, middlewareVar, handlerExpr)
	}
	for _, m := range outerMiddlewares {
		handlerExpr = fmt.Sprintf(m.wrapExpr, m.varName, handlerExpr)
	}

	// When discovery routes exist, create a topMux that registers
	// unauthenticated discovery endpoints alongside the middleware-wrapped
	// handler for all other routes.
	hasDiscovery := hasAnyDiscoveryRoutes(input)
	if hasDiscovery {
		buf.WriteString("\ttopMux := http.NewServeMux()\n")
		for i, cw := range input.Wirings {
			if cw.Wiring == nil {
				continue
			}
			for _, route := range cw.Wiring.DiscoveryRoutes {
				updatedRoute := applyConstructorRenames(route, wiringRenames[i])
				fmt.Fprintf(buf, "\t%s\n", updatedRoute)
			}
		}
		fmt.Fprintf(buf, "\ttopMux.Handle(\"/\", %s)\n", handlerExpr)
		handlerExpr = "topMux"
	}
	for i, cw := range input.Wirings {
		if cw.Wiring != nil && cw.Wiring.HandlerConstructor != nil {
			name := rawConstructorVarName(cw.Wiring.Constructors[*cw.Wiring.HandlerConstructor])
			for _, r := range wiringRenames[i] {
				if r.ConstructorIndex == *cw.Wiring.HandlerConstructor {
					name = r.FinalVar
				}
			}
			handlerExpr = fmt.Sprintf(cw.Wiring.HandlerWrapExpr, name, handlerExpr)
		}
	}
	writeStartCheckEnd(buf, startCheck)
	if startWaits(input) {
		logger := "nil"
		if name := httpErrorLogger(input, wiringRenames); name != "" {
			logger = name + ".HTTPErrorLog()"
		}
		// The service is built: its handler takes the requests from the gate, and the start is complete.
		fmt.Fprintf(buf, "\tstegoHTTP.open(%s, %s)\n\tstegoLogStartStages(ctx)\n", handlerExpr, logger)
		if hasBackgroundTasks(input) {
			writeBackgroundStart(buf, input, wiringRenames, "stegoHTTP.run")
		} else {
			buf.WriteString("\tstegoStage = \"http.serve\"\n\treturn stegoHTTP.run(ctx)\n")
		}
		return
	}
	writeHTTPListen(buf)
	// The duration of each stage of the start, once the server listens (startStagesSource).
	buf.WriteString("\tstegoLogStartStages(ctx)\n")
	serve := fmt.Sprintf("stegoServeHTTP(ctx, listener, %s, 10*time.Second)", httpServerExpression(input, wiringRenames, handlerExpr))
	if hasBackgroundTasks(input) {
		buf.WriteString("\tdefer listener.Close()\n")
		writeBackgroundStart(buf, input, wiringRenames, "func(ctx context.Context) error { return "+serve+" }")
	} else {
		fmt.Fprintf(buf, "\tstegoStage = \"http.serve\"\n\treturn %s\n", serve)
	}
}

// hasAnyRoutes returns true if any component wiring has routes or discovery routes.
func hasAnyRoutes(input AssemblerInput) bool {
	for _, cw := range input.Wirings {
		if cw.Wiring != nil && (len(cw.Wiring.Routes) > 0 || len(cw.Wiring.DiscoveryRoutes) > 0) {
			return true
		}
	}
	return false
}

// hasAnyDiscoveryRoutes returns true if any component wiring has discovery routes.
func hasAnyDiscoveryRoutes(input AssemblerInput) bool {
	for _, cw := range input.Wirings {
		if cw.Wiring != nil && len(cw.Wiring.DiscoveryRoutes) > 0 {
			return true
		}
	}
	return false
}

// findMiddlewareVar returns the variable name of an auth middleware
// constructor, the wrap expression, the wiring index it belongs to, and
// the constructor index within that wiring.
// Returns ("", "", -1, -1) if none exists.
// Uses structured MiddlewareConstructor metadata rather than string matching.
func findMiddlewareVar(input AssemblerInput) (string, string, int, int) {
	for i, cw := range input.Wirings {
		if cw.Wiring == nil || cw.Wiring.MiddlewareConstructor == nil {
			continue
		}
		idx := *cw.Wiring.MiddlewareConstructor
		if idx >= 0 && idx < len(cw.Wiring.Constructors) {
			return rawConstructorVarName(cw.Wiring.Constructors[idx]), cw.Wiring.MiddlewareWrapExpr, i, idx
		}
	}
	return "", "", -1, -1
}

// rawConstructorVarName derives a base Go variable name from a constructor expression.
// "pkg.NewFooBar(args)" → "fooBar"
// "pkg.NewQueue(db)" → "queue"
// "auth.NewJWTHandler().WithKeysFile(...)" → "jWTHandler"
func rawConstructorVarName(expr string) string {
	// Find the function name portion: the text between the last dot before
	// the first '(' and the first '(' itself. Using the first '(' (not the
	// last dot across the whole expression) avoids matching dots inside
	// string arguments like "/etc/keys/jwk.json".
	funcName := expr
	prefix := expr
	if parenIdx := strings.Index(expr, "("); parenIdx >= 0 {
		prefix = expr[:parenIdx]
	}
	if dotIdx := strings.LastIndex(prefix, "."); dotIdx >= 0 {
		funcName = prefix[dotIdx+1:]
	} else {
		funcName = prefix
	}

	// Strip "New" prefix.
	if strings.HasPrefix(funcName, "New") {
		funcName = strings.TrimPrefix(funcName, "New")
	}

	if len(funcName) == 0 {
		return "v"
	}

	// Lower first letter for camelCase.
	return strings.ToLower(funcName[:1]) + funcName[1:]
}

// rawFillImportAlias converts a fill name (e.g. "admin-creation-policy") to a
// base Go import alias (e.g. "admincreationpolicy") before disambiguation.
func rawFillImportAlias(fillName string) string {
	s := strings.ReplaceAll(fillName, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return strings.ToLower(s)
}

// disambiguateAlias returns a unique alias given a base alias. If the base
// alias has been seen before, a numeric suffix is appended (e.g. "store2").
// The counts and used maps are mutated to track state across calls.
func disambiguateAlias(base string, counts map[string]int, used map[string]bool) string {
	counts[base]++
	if counts[base] == 1 && !used[base] {
		used[base] = true
		return base
	}
	if counts[base] < 2 {
		counts[base] = 2
	}
	alias := fmt.Sprintf("%s%d", base, counts[base])
	for used[alias] {
		counts[base]++
		alias = fmt.Sprintf("%s%d", base, counts[base])
	}
	used[alias] = true
	return alias
}

// injectConstructorArgs inserts additional arguments into a constructor
// expression before its closing parenthesis.
func injectConstructorArgs(expr string, args []string) string {
	if len(args) == 0 {
		return expr
	}
	closeIdx := strings.LastIndex(expr, ")")
	if closeIdx < 0 {
		return expr
	}
	openIdx := strings.Index(expr, "(")
	if openIdx < 0 {
		return expr
	}

	prefix := expr[:closeIdx]
	suffix := expr[closeIdx:]

	inner := strings.TrimSpace(expr[openIdx+1 : closeIdx])
	if inner == "" {
		return prefix + strings.Join(args, ", ") + suffix
	}
	return prefix + ", " + strings.Join(args, ", ") + suffix
}

// buildSlotVarsByCollection returns a map from collection name to a list of slot
// operator variable names for that collection. These variables are created by
// writeSlotWiring and injected into handler constructors by writeConstructors.
func buildSlotVarsByCollection(bindings []types.SlotDeclaration, hasSlots bool) map[string][]string {
	result := make(map[string][]string)
	if !hasSlots {
		return result
	}
	for _, sb := range bindings {
		if sb.Collection == "" {
			continue
		}
		if len(sb.Gate) > 0 {
			result[sb.Collection] = append(result[sb.Collection], slotVarName(sb.Slot, sb.Collection, "Gate"))
		}
		if len(sb.Chain) > 0 {
			result[sb.Collection] = append(result[sb.Collection], slotVarName(sb.Slot, sb.Collection, "Chain"))
		}
		if len(sb.FanOut) > 0 {
			result[sb.Collection] = append(result[sb.Collection], slotVarName(sb.Slot, sb.Collection, "FanOut"))
		}
	}
	return result
}

// collectFillNames returns a deduplicated, sorted list of fill names from
// all slot bindings.
func collectFillNames(bindings []types.SlotDeclaration) []string {
	seen := make(map[string]bool)
	var names []string
	for _, sb := range bindings {
		for _, n := range sb.Gate {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		for _, n := range sb.Chain {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		for _, n := range sb.FanOut {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	return names
}

// snakeToPascal converts a snake_case string to PascalCase.
// "before_create" → "BeforeCreate"
func snakeToPascal(s string) string {
	parts := strings.Split(s, "_")
	var result strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		result.WriteString(strings.ToUpper(p[:1]) + p[1:])
	}
	return result.String()
}

// snakeToCamel converts a snake_case string to camelCase.
// "before_create" → "beforeCreate"
func snakeToCamel(s string) string {
	pascal := snakeToPascal(s)
	if len(pascal) == 0 {
		return ""
	}
	return strings.ToLower(pascal[:1]) + pascal[1:]
}

// validateConstructorUniqueness checks that within each wiring, no two
// constructors derive the same base variable name. Intra-wiring name
// collisions make route-to-constructor binding ambiguous — the assembler
// cannot determine which constructor a route expression references when
// multiple constructors share the same derived variable name.
func validateConstructorUniqueness(wirings []ComponentWiring) error {
	for _, cw := range wirings {
		if cw.Wiring == nil {
			continue
		}
		seen := make(map[string]string) // base var name → first constructor expression
		for _, constructor := range cw.Wiring.Constructors {
			baseVar := rawConstructorVarName(constructor)
			if predeclaredName(baseVar) {
				return fmt.Errorf("component %q constructor derives predeclared Go name %q; use a distinct constructor name", cw.Name, baseVar)
			}
			if first, ok := seen[baseVar]; ok {
				return fmt.Errorf("component %q has multiple constructors deriving variable name %q: %q and %q — constructor names within a component must be distinct",
					cw.Name, baseVar, first, constructor)
			}
			seen[baseVar] = constructor
		}
	}
	return nil
}

// validateSlotBindingUniqueness checks that no two slot bindings share the same
// (slot, collection, operator) composite key. Duplicate bindings would produce
// duplicate variable declarations in the generated main.go.
func validateSlotBindingUniqueness(bindings []types.SlotDeclaration) error {
	type compositeKey struct {
		slot, collection, operator string
	}
	seen := make(map[compositeKey]bool)

	for _, sb := range bindings {
		operators := []struct {
			name string
			has  bool
		}{
			{"gate", len(sb.Gate) > 0},
			{"chain", len(sb.Chain) > 0},
			{"fan-out", len(sb.FanOut) > 0},
		}
		for _, op := range operators {
			if !op.has {
				continue
			}
			key := compositeKey{slot: sb.Slot, collection: sb.Collection, operator: op.name}
			if seen[key] {
				collectionDesc := ""
				if sb.Collection != "" {
					collectionDesc = fmt.Sprintf(" for collection %q", sb.Collection)
				}
				return fmt.Errorf("duplicate slot binding: slot %q%s with operator %q appears more than once", sb.Slot, collectionDesc, op.name)
			}
			seen[key] = true
		}
	}
	return nil
}

// stdlibAliases returns the set of implicit package-name aliases introduced by
// conditionally-imported standard library packages. These must be seeded into
// import alias disambiguation maps to prevent non-stdlib imports from shadowing
// them (e.g. component "internal/sql" getting alias "sql" and shadowing
// "database/sql").
func stdlibAliases(hasRoutes, hasTasks, hasDB bool, extraStdlib map[string]bool) []string {
	var names []string
	if hasDB {
		names = append(names, "context", "time")
	}
	if hasDB {
		names = append(names, "sql")
	}
	// os is used by the environment guard, writeDBSetup (DATABASE_URL) and writeServerStart (PORT).
	names = append(names, "os", "time")
	if hasRoutes {
		for _, pkg := range httpLifecycleImports {
			names = append(names, path.Base(pkg))
		}
		names = append(names, "stegoHTTPServer", "stegoHTTPServerWithErrorLog", "stegoServeHTTP", "stegoHTTPError", "stegoHTTPRequests", "stegoHTTPDiagnostics", "stegoNewHTTPErrorLog", "stegoCloseHTTPDiagnostics")
	}
	if hasDB || hasRoutes || hasTasks {
		names = append(names, "log")
	}
	if hasTasks {
		for _, pkg := range taskLifecycleImports {
			names = append(names, path.Base(pkg))
		}
		names = append(names, "stegoTask", "stegoRunTasks")
	}
	if extraStdlib["strings"] {
		names = append(names, "strings")
	}
	// Include aliases for any remaining extra stdlib packages not already
	// covered by the conditions above.
	covered := map[string]bool{"os": true, "strings": true, "http": true, "log": true, "sql": true}
	for pkg := range extraStdlib {
		alias := path.Base(pkg)
		if !covered[alias] {
			names = append(names, alias)
		}
	}
	return names
}

// validateSlotVarNameUniqueness checks that no two slot bindings produce the
// same derived variable name. Distinct raw composite keys (slot, collection, operator)
// can normalize to the same camelCase identifier when the slot names differ only
// in underscore structure (e.g. "before_create" and "before__create" both produce
// "beforeCreate" via snakeToCamel). This would produce duplicate := declarations
// in the generated main.go.
func validateSlotVarNameUniqueness(bindings []types.SlotDeclaration) error {
	type varSource struct {
		slot, collection, operator string
	}
	seen := make(map[string]varSource) // derived var name → first source

	for _, sb := range bindings {
		operators := []struct {
			name   string
			suffix string
			has    bool
		}{
			{"gate", "Gate", len(sb.Gate) > 0},
			{"chain", "Chain", len(sb.Chain) > 0},
			{"fan-out", "FanOut", len(sb.FanOut) > 0},
		}
		for _, op := range operators {
			if !op.has {
				continue
			}
			varName := slotVarName(sb.Slot, sb.Collection, op.suffix)
			source := varSource{slot: sb.Slot, collection: sb.Collection, operator: op.name}
			if first, ok := seen[varName]; ok {
				// Only report if the raw composite keys differ — if they're
				// identical, validateSlotBindingUniqueness already catches it.
				if first.slot != source.slot || first.collection != source.collection || first.operator != source.operator {
					return fmt.Errorf("slot bindings %q (collection %q, operator %q) and %q (collection %q, operator %q) produce the same variable name %q — slot names must be distinct after normalization",
						first.slot, first.collection, first.operator,
						source.slot, source.collection, source.operator,
						varName)
				}
			}
			seen[varName] = source
		}
	}
	return nil
}

// generatedImportPath constructs a full Go import path for a generated package.
// With go.mod at the project root, generated packages live under the output
// directory (e.g. "out/internal/api") and their import paths must include the
// output directory name. If outDirName is empty, no prefix is added.
func generatedImportPath(moduleName, outDirName, relativePath string) string {
	if outDirName != "" {
		return moduleName + "/" + outDirName + "/" + relativePath
	}
	return moduleName + "/" + relativePath
}

// kebabToPascal converts a kebab-case string to PascalCase.
// "org-users" → "OrgUsers", "all-users" → "AllUsers"
func kebabToPascal(s string) string {
	parts := strings.Split(s, "-")
	var result strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		result.WriteString(strings.ToUpper(p[:1]) + p[1:])
	}
	return result.String()
}

// slotVarName derives a unique slot operator variable name from the slot name,
// collection name (may be empty), and operator type suffix ("Gate", "Chain", "FanOut").
// When a collection is set, the collection name is sanitized (kebab-case → PascalCase)
// and included to disambiguate per-collection bindings of the same slot
// (e.g. "beforeCreateOrgUsersGate" vs "beforeCreateAllUsersGate").
func slotVarName(slot, collection, operatorSuffix string) string {
	base := snakeToCamel(slot)
	if collection != "" {
		base += kebabToPascal(collection)
	}
	return base + operatorSuffix
}
