package compiler

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

type resolvedCompilation struct {
	Components                       map[string]*registry.Component
	Names                            []string
	Contexts                         map[string]gen.Context
	HTTPRoutes                       map[string][]gen.HTTPRoute
	GoModelSources                   map[string]gen.GoModelSource
	InputSnapshots                   map[string]fileSnapshot
	OutDir, OutDirName, SlotsPackage string
	HoldsFills                       bool
	// RuntimeData is true when the compiler wires the runtime library into the service (runtimeDataPath).
	RuntimeData bool
	// QueryStreams are the queries whose gRPC method is a server stream (ST-SUP-RC33-OC08), which get no HTTP route.
	QueryStreams map[string]bool
	// CheckOnly is true when the contexts are those of a run that only checks, which leave out parts of the
	// declaration (prepareComponents). Reconcile never makes a plan that is written from them.
	CheckOnly bool
}

// prepareComponents resolves each context once. All checks finish before rendering.
func prepareComponents(input ReconcilerInput, source *compilationSource, baselineNames []string, components map[string]*registry.Component) (*resolvedCompilation, error) {
	svcDecl := source.Service
	archetype := source.Registry.Archetype(svcDecl.Archetype)
	conventions := applyConventionOverrides(archetype.Conventions, svcDecl.Overrides)
	componentNames := make([]string, 0, len(components))
	for _, name := range baselineNames {
		if _, ok := components[name]; ok {
			componentNames = append(componentNames, name)
		}
	}
	// Append override components that were loaded by the resolver and are
	// not already in the ordered list (i.e. they were not in the baseline).
	// Sort for deterministic ordering.
	baselineSet := make(map[string]bool, len(baselineNames))
	for _, name := range baselineNames {
		baselineSet[name] = true
	}
	var newOverrides []string
	for name := range components {
		if !baselineSet[name] {
			newOverrides = append(newOverrides, name)
		}
	}
	sort.Strings(newOverrides)
	componentNames = append(componentNames, newOverrides...)

	// Determine the slots package path. Slots are placed outside internal/
	// so that fills (which live at the project root, outside out/) can import
	// the generated slot interfaces.
	// A project that holds fills gets the package too, before any fill is
	// bound, so that its fills compile and their tests run (ST-EXT-INV05).
	slotsPackage := ""
	fills := holdsFills(input.ProjectDir)
	if len(svcDecl.Slots) > 0 || fills {
		slotsPackage = "slots"
	}

	// Compute the output directory name relative to the project root.
	// go.mod is placed at the project root so that both generated packages
	// (under out/) and fill packages (under fills/) are within the module
	// root. Import paths for generated packages must include this prefix.
	outDir := input.OutDir
	if outDir == "" {
		outDir = filepath.Join(input.ProjectDir, "out")
	}
	outDirName, err := outputRelative(input.ProjectDir, outDir)
	if err != nil {
		return nil, err
	}
	if err := gen.ValidateGoImportNamespace(outDirName); err != nil {
		return nil, err
	}

	// Resolve the auth package import path for generators that need to
	// extract caller identity from the request context (e.g. rest-api
	// populating Caller on slot requests via auth.IdentityFromContext).
	authPackage := ""
	for _, compName := range componentNames {
		comp := components[compName]
		for _, p := range comp.Provides {
			if p.Name == "auth-provider" && comp.OutputNamespace != "" {
				authPackage = input.ModuleName + "/" + outDirName + "/" + comp.OutputNamespace
				break
			}
		}
		if authPackage != "" {
			break
		}
	}

	// Build peer namespace map so generators can reference types from other
	// components (e.g. storage adapter imports API package's ListOptions).
	peerNamespaces := make(map[string]string, len(componentNames))
	peerConfigs := make(map[string]map[string]any, len(componentNames))
	for _, compName := range componentNames {
		comp := components[compName]
		peerConfigs[compName] = resolveComponentConfig(comp, svcDecl)
		if comp.OutputNamespace != "" {
			peerNamespaces[compName] = comp.OutputNamespace
		}
	}

	// The ports that the declaration binds: each override whose value is a
	// component name (ST-DECL-EN10 binds the audit sink this way).
	portBindings := map[string]string{}
	for key, value := range svcDecl.Overrides {
		if component, ok := value.(string); ok && !declaration.IsConventionOverrideKey(key) {
			portBindings[key] = component
		}
	}

	tenancy := pooledTenancy(svcDecl, componentNames)
	noData := len(svcDecl.Entities) == 0 && len(svcDecl.Commands) == 0 && len(svcDecl.Queries) == 0
	runtimeData := runtimeDataPath(noData, componentNames)
	if runtimeData {
		// The verifier of the runtime library binds the identity on the runtime data path; no generator imports the
		// auth provider's package.
		authPackage = ""
	}
	facts, err := compositionFacts(input, svcDecl, components)
	if err != nil {
		return nil, err
	}
	resolved := &resolvedCompilation{CheckOnly: input.CheckOnly, Components: components, Names: componentNames, Contexts: map[string]gen.Context{}, InputSnapshots: map[string]fileSnapshot{}, OutDir: outDir, OutDirName: outDirName, SlotsPackage: slotsPackage, HoldsFills: fills, RuntimeData: runtimeData, QueryStreams: declaration.QueryStreams(svcDecl, facts)}
	// A check (stego validate) reconciles a declaration whose schema changes generation does not carry out yet, and
	// writes nothing, so its generators get the stored shape with no schema step: the reconciler refuses such a
	// declaration in every run that writes (unbuiltSchemaChanges).
	schemaChanges, schemaHistory := svcDecl.SchemaChanges, svcDecl.SchemaHistory
	if input.CheckOnly && unbuiltSchemaChanges(svcDecl) != nil {
		schemaChanges, schemaHistory = nil, nil
	}
	// Checking takes a declared invariant on its form alone (ST-DECL-INV30); the fields that its emission needs and
	// the kinds that a generator emits are for generation (ST-STD-TXN-R17), so a run that only checks gives the
	// generators none.
	invariants := svcDecl.Invariants
	if input.CheckOnly {
		invariants = nil
	}
	// A renamed field keeps its API name, the name before its first rename, and is stored in the column of its
	// declared name (ST-GEN-UC12-R04).
	entities, dropped, err := storedEntities(svcDecl, schemaChanges)
	if err != nil {
		return nil, err
	}
	// The patchable fields of a collection name a renamed field by its declared name; the generators read its API
	// name.
	collections := gen.StoredCollections(svcDecl.Collections, schemaChanges)
	droppedCollections := gen.StoredCollections(svcDecl.DroppedCollections, schemaChanges)
	// The ledger component alone serves the entities of kind ledger and the collections over them: the other
	// components get the data entities only, so no plain table, CRUD route or command of a ledger is made
	// (ST-SUP-RC31-OC14).
	dataEntities, dataCollections := withoutLedgers(entities, collections)
	for _, compName := range componentNames {
		comp := components[compName]
		generator := input.Generators[compName]
		componentEntities, componentCollections := dataEntities, dataCollections
		if compName == ledgerComponent {
			componentEntities, componentCollections = entities, collections
		}
		ctx := gen.Context{
			Conventions:     conventions,
			Entities:        componentEntities,
			Collections:     componentCollections,
			SchemaChanges:   schemaChanges,
			SchemaHistory:   schemaHistory,
			Invariants:      invariants,
			SlotBindings:    svcDecl.Slots,
			Observations:    svcDecl.Observations,
			Emitters:        declaredEmitters(svcDecl),
			ModuleName:      input.ModuleName,
			GoVersion:       input.GoVersion,
			SlotsPackage:    slotsPackage,
			ComponentConfig: peerConfigs[compName],
			OutputNamespace: comp.OutputNamespace,
			// The template data of the component's folder, which its generator in the stego binary renders
			// (decision of 2026-12-01 on the registry authoring commands).
			Templates:       source.Registry.ComponentTemplates(compName),
			OutDirName:      outDirName,
			AuthPackage:     authPackage,
			BasePath:        svcDecl.BasePath,
			EarlierVersions: svcDecl.EarlierVersions,
			ServiceName:     svcDecl.Name,
			ErrorTypeBase:   svcDecl.ErrorTypeBase,
			Audit:           svcDecl.Audit,
			PortBindings:    portBindings,
			Idempotency:     svcDecl.Idempotency,
			Authorization:   svcDecl.Authorization,
			PeerNamespaces:  peerNamespaces,
			PeerConfigs:     peerConfigs,
			Tenancy:         tenancy,
			Queries:         svcDecl.Queries,
			FillSlots:       maps.Clone(facts.FillSlots),
			Commands:        declaredCommands(svcDecl, facts.FillSlots),
			Workers:         declaredWorkers(svcDecl, facts.FillSlots),
			Subscriptions:   svcDecl.Subscriptions,
			Destinations:    declaredDestinations(svcDecl, componentNames),
			QueryStreams:    declaration.QueryStreams(svcDecl, facts),
			NoRateLimits:    svcDecl.ResolvedRateLimits().Mode == types.RateLimitsNone,
			// The entities with dropped_by and their collections only give back the stored shape of the steps
			// before their drop (ST-GEN-Q47).
			DroppedEntities:    dropped,
			DroppedCollections: droppedCollections,
			EntityOrder:        svcDecl.EntityOrder,
			CollectionOrder:    svcDecl.CollectionOrder,
		}
		var inputs []gen.InputFile
		if schemaReader[compName] && svcDecl.Authorization != nil && svcDecl.Authorization.SchemaPath != "" {
			// The authorization component reads the schema that the declaration names (ST-SUP-RC29), and the command
			// and rest-api components read the relations of each resource type from it, which a delete of a row
			// clears (ST-SUP-Q118).
			inputs = append(inputs, gen.InputFile{Path: svcDecl.Authorization.SchemaPath, MaxBytes: declaration.MaxSchemaBytes})
		}
		if provider, ok := generator.(gen.InputProvider); ok {
			names, err := provider.InputFiles(ctx.ComponentConfig)
			if err != nil {
				return nil, fmt.Errorf("generator %q inputs: %w", compName, err)
			}
			inputs = append(inputs, names...)
		}
		if compName == restAPIComponent {
			// The rest-api component describes the request and the response of each command in its OpenAPI document,
			// so it reads the proto files of the command messages too (ST-SUP-RC20-OC53).
			if provider, ok := input.Generators[commandComponent].(gen.InputProvider); ok && components[commandComponent] != nil {
				names, err := provider.InputFiles(peerConfigs[commandComponent])
				if err != nil {
					return nil, fmt.Errorf("generator %q inputs: %w", compName, err)
				}
				inputs = append(inputs, names...)
			}
		}
		if len(inputs) > 0 {
			ctx.Inputs, err = captureGeneratorInputs(input.ProjectDir, outDirName, inputs, resolved.InputSnapshots)
			if err != nil {
				return nil, fmt.Errorf("generator %q inputs: %w", compName, err)
			}
		}

		resolved.Contexts[compName] = ctx
	}
	if err := resolveGoModelSources(input, resolved); err != nil {
		return nil, err
	}
	if err := serviceOpenAPI(input, resolved); err != nil {
		return nil, err
	}
	for _, name := range componentNames {
		if validator, ok := input.Generators[name].(gen.ContextValidator); ok {
			if err := validator.ValidateContext(resolved.Contexts[name]); err != nil {
				return nil, fmt.Errorf("component %q preflight: %w", name, err)
			}
		}
	}
	// The settings that become the start configuration of the service are held to their form here, and not only when
	// the plan writes the runtime wiring and the platform requirements, so checking names a wrong setting by its path.
	for _, name := range componentNames {
		if err := checkSettingDefaults(components[name], publicSettings(components[name], svcDecl)); err != nil {
			return nil, err
		}
	}
	if runtimeData && svcDecl.Tenancy != nil {
		wiring := runtimeWiringInput{Service: svcDecl, Components: components, Names: componentNames, Generators: input.Generators, Contexts: resolved.Contexts}
		if err := declaredAuthentication(wiring, &runtimeWiringData{}); err != nil {
			return nil, err
		}
	}
	resolved.HTTPRoutes = map[string][]gen.HTTPRoute{}
	for _, name := range componentNames {
		if provider, ok := input.Generators[name].(gen.HTTPRouteProvider); ok {
			routes, err := provider.HTTPRoutes(resolved.Contexts[name])
			if err != nil {
				return nil, fmt.Errorf("component %q HTTP routes: %w", name, err)
			}
			resolved.HTTPRoutes[name] = append([]gen.HTTPRoute(nil), routes...)
		}
	}
	if err := gen.ValidateHTTPRouteGroups(resolved.HTTPRoutes); err != nil {
		return nil, err
	}
	return resolved, nil
}

// holdsFills tells if the fills folder of the project holds at least one
// fill folder. An empty fills folder, as stego init makes it, does not count:
// Git keeps no empty folder, so a clone of the project would generate other
// files.
func holdsFills(projectDir string) bool {
	entries, err := os.ReadDir(filepath.Join(projectDir, "fills"))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return true
		}
	}
	return false
}

// declaredCommands gives the declared commands, each with the slot that its fill implements as the project's
// fill.yaml names it (ST-SUP-RC32-OC02).
func declaredCommands(svcDecl *types.ServiceDeclaration, fillSlots map[string]string) []gen.Command {
	if len(svcDecl.Commands) == 0 {
		return nil
	}
	commands := make([]gen.Command, len(svcDecl.Commands))
	for i, command := range svcDecl.Commands {
		commands[i] = gen.Command{Command: command}
		if len(command.Fill) == 1 {
			commands[i].FillSlot = fillSlots[command.Fill[0]]
		}
	}
	return commands
}

// declaredWorkers gives the declared workers, each with the slot that its fill implements as the project's fill.yaml
// names it (ST-SUP-RC35-OC02).
func declaredWorkers(svcDecl *types.ServiceDeclaration, fillSlots map[string]string) []gen.Worker {
	if len(svcDecl.Workers) == 0 {
		return nil
	}
	workers := make([]gen.Worker, len(svcDecl.Workers))
	for i, worker := range svcDecl.Workers {
		workers[i] = gen.Worker{Worker: worker}
		if len(worker.Fill) == 1 {
			workers[i].FillSlot = fillSlots[worker.Fill[0]]
		}
	}
	return workers
}

// declaredEmitters lists the commands, queries, workers and slot bindings of the declaration, in this order and in
// declaration order, with the names that an observation's Emitted by uses: a slot binding as collection.slot
// (ST-DECL-INV54, ST-SUP-RC34-OC03).
func declaredEmitters(svcDecl *types.ServiceDeclaration) []gen.Emitter {
	var emitters []gen.Emitter
	for _, command := range svcDecl.Commands {
		emitters = append(emitters, gen.Emitter{Name: command.Name, Kind: gen.EmitterCommand})
	}
	for _, query := range svcDecl.Queries {
		emitters = append(emitters, gen.Emitter{Name: query.Name, Kind: gen.EmitterQuery})
	}
	for _, worker := range svcDecl.Workers {
		emitters = append(emitters, gen.Emitter{Name: worker.Name, Kind: gen.EmitterWorker})
	}
	for _, binding := range svcDecl.Slots {
		if binding.Collection == "" {
			continue
		}
		emitters = append(emitters, gen.Emitter{Name: binding.Collection + "." + binding.Slot, Kind: gen.EmitterSlotBinding})
	}
	return emitters
}

// pooledTenancy gives the tenancy that the generators read: the key of a pooled tenancy, tenant_id when the
// declaration omits it, for a service that has the tenancy component, and nil for any other service
// (ST-SUP-RC01-OC40, ST-DECL-INV18).
func pooledTenancy(service *types.ServiceDeclaration, componentNames []string) *gen.Tenancy {
	present := false
	for _, name := range componentNames {
		if name == gen.TenancyComponent {
			present = true
		}
	}
	if !present {
		return nil
	}
	pooled := &gen.Tenancy{Key: "tenant_id"}
	if tenancy := service.Tenancy; tenancy != nil {
		if tenancy.Kind != "" && tenancy.Kind != "pooled" {
			return nil
		}
		if tenancy.Key != "" {
			pooled.Key = tenancy.Key
		}
		if p := tenancy.Provisioning; p != nil {
			provisioning := *p
			pooled.Provisioning = &provisioning
		}
		pooled.Members = tenancy.Members
	}
	return pooled
}

// declaredDestinations gives the outbox destinations that the components of the service declare in their setting
// destinations, with the declared must_land and idempotent of each, nil when the setting leaves one out
// (ST-SUP-RC32-OC12), in the order of the components and of the setting.
func declaredDestinations(svcDecl *types.ServiceDeclaration, componentNames []string) []gen.Destination {
	var out []gen.Destination
	for _, name := range componentNames {
		config, _ := svcDecl.Overrides[name].(map[string]any)
		items, _ := config["destinations"].([]any)
		for _, item := range items {
			destination, ok := item.(map[string]any)
			if !ok {
				continue
			}
			d := gen.Destination{Component: name}
			d.Name, _ = destination["name"].(string)
			if v, ok := destination["must_land"].(bool); ok {
				d.MustLand = &v
			}
			if v, ok := destination["idempotent"].(bool); ok {
				d.Idempotent = &v
			}
			if d.Name != "" {
				out = append(out, d)
			}
		}
	}
	// The destination that a worker consumes is the service's own: its one handler is the worker, which the outbox
	// gives each message until it lands, and which runs a message once (ST-SUP-RC35-OC06).
	if slices.Contains(componentNames, workerComponent) {
		landing := true
		for _, worker := range svcDecl.Workers {
			if destination, ok := strings.CutPrefix(worker.Trigger, "consumes "); ok {
				out = append(out, gen.Destination{Name: destination, Component: workerComponent, MustLand: &landing, Idempotent: &landing})
			}
		}
	}
	return out
}

// unemittedInvariants refuses, for generation, each declared invariant (ST-DECL-EN17) that no selected generator
// emits as the constraint of the store that ST-STD-TXN-R17 names, so a generation that went on would give a service
// that does not enforce a rule that checking accepted. From postgres-adapter 6.41.0 the adapter emits unique as a
// partial unique index (ST-SUP-RC01-OC17) and sum_limit as a constraint trigger (ST-SUP-RC01-OC19); no_overlap is
// not emitted yet, because the schema check of the runtime library takes no exclusion index over a range of two
// fields on a table with row-level security, so it is refused, and so is every invariant of a service whose
// components hold no postgres-adapter. The error names each invariant, its kind and its entity, and no file is
// written.
// postgresAdapter is the component that emits the declared invariants of the kinds it knows.
const postgresAdapter = "postgres-adapter"

func unemittedInvariants(invariants []types.DeclaredInvariant, components []string) error {
	stored := slices.Contains(components, postgresAdapter)
	var names []string
	for _, invariant := range invariants {
		if stored && (invariant.Kind == "unique" || invariant.Kind == "sum_limit") {
			continue
		}
		names = append(names, fmt.Sprintf("%s (%s on %s)", invariant.Name, invariant.Kind, invariant.On))
	}
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("no generator of this service emits %s as a constraint of the store, so the service would not enforce it; postgres-adapter emits the kinds unique and sum_limit, and no_overlap stays a slot binding until a generator emits it (ST-STD-TXN-R17)",
		strings.Join(names, ", "))
}

// unmountedLedgers refuses, for generation, each entity of kind ledger (ST-SUP-RC31-OC14): the ledger component emits
// its migration, its endpoints and its jobs, but no service wiring calls them yet, so a generation that went on would
// give a service with a half-wired ledger: no ledger tables, a plain table of the entity with every write granted to
// the runtime role, and an access contract that names four tables that no migration creates. The error names each
// ledger entity, and no file is written.
func unmountedLedgers(svcDecl *types.ServiceDeclaration) error {
	var names []string
	for _, e := range svcDecl.AllEntities() {
		if e.Kind == types.EntityKindLedger {
			names = append(names, strconv.Quote(e.Name))
		}
	}
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("the service does not mount the ledger component yet, so it would hold the ledger entity %s half wired: no ledger tables, no ledger endpoints and no ledger jobs; remove the entities of kind ledger until the service wiring of the ledger lands (ST-SUP-RC31-OC14)",
		strings.Join(names, ", "))
}

// withoutLedgers gives the entities that are not of kind ledger and the collections that are not over a ledger
// entity, in their order.
func withoutLedgers(entities []types.Entity, collections []types.Collection) ([]types.Entity, []types.Collection) {
	ledgers := map[string]bool{}
	var data []types.Entity
	for _, e := range entities {
		if e.Kind == types.EntityKindLedger {
			ledgers[e.Name] = true
			continue
		}
		data = append(data, e)
	}
	if len(ledgers) == 0 {
		return entities, collections
	}
	var over []types.Collection
	for _, c := range collections {
		if !ledgers[c.Entity] {
			over = append(over, c)
		}
	}
	return data, over
}

// storedEntities gives the live entities and the entities with dropped_by of the declaration with the stored names of
// their fields (gen.StoredNames, gen.SealedNames), read together, so that a rename names a field of either.
func storedEntities(svcDecl *types.ServiceDeclaration, changes []types.SchemaChange) (live, dropped []types.Entity, err error) {
	all, err := gen.StoredNames(svcDecl.AllEntities(), svcDecl.Invariants, svcDecl.AllCollections(), changes)
	if err != nil {
		return nil, nil, err
	}
	// A field that a seal moves is stored in its sealed column, and in its clear column too while the seal is open
	// (ST-SUP-RC01-OC49).
	all = gen.SealedNames(all, changes, svcDecl.SchemaHistory)
	// A field that an open retype from int32 widens holds the int32 bounds in its API and its commands while the
	// release before runs (ST-DECL-Q48).
	all = gen.HeldBounds(all, changes, svcDecl.SchemaHistory)
	for _, entity := range all {
		if entity.DroppedBy != "" {
			dropped = append(dropped, entity)
		} else {
			live = append(live, entity)
		}
	}
	return live, dropped, nil
}

// clientComponents are the components whose client is generated from the service's own OpenAPI document when the
// declaration names no document of their own: the setting that names the document or the definitions, by component
// (ST-SUP-RC06-OC09, ST-SUP-RC04-OC32, ST-SUP-RC24-OC14).
var clientComponents = map[string]string{"go-sdk": "document", "cli-application": "factory_package", "typescript-sdk": "document"}

// serviceOpenAPI gives each active client component whose declaration does not set its setting of clientComponents
// the OpenAPI document of the service, in ServiceOpenAPI: the document that the rest-api component emits, made from
// the context of the rest-api component, so it is the document of the same generation. With no rest-api component,
// it is the document of the command and query routes, made from the context of the command component, which the
// command component then writes too (ST-SUP-RC32-OC29).
func serviceOpenAPI(input ReconcilerInput, resolved *resolvedCompilation) error {
	var document []byte
	made := false
	build := func() error {
		if made {
			return nil
		}
		made = true
		if rest, ok := resolved.Contexts[restAPIComponent]; ok {
			provider, built := input.Generators[restAPIComponent].(gen.OpenAPIProvider)
			if !built {
				return nil
			}
			var err error
			document, err = provider.OpenAPIDocument(rest)
			return err
		}
		command, ok := resolved.Contexts[commandComponent]
		provider, built := input.Generators[restAPIComponent].(gen.RouteOpenAPIProvider)
		if !ok || !built {
			return nil
		}
		var err error
		if document, err = provider.RouteOpenAPIDocument(command); err != nil || document == nil {
			return err
		}
		for _, version := range command.EarlierVersionNumbers() {
			earlier, err := provider.EarlierRouteOpenAPIDocument(command, version)
			if err != nil {
				return err
			}
			if command.EarlierOpenAPI == nil {
				command.EarlierOpenAPI = map[int][]byte{}
			}
			command.EarlierOpenAPI[version] = earlier
		}
		command.ServiceOpenAPI = document
		resolved.Contexts[commandComponent] = command
		return nil
	}
	if _, rest := resolved.Contexts[restAPIComponent]; !rest {
		// The command component writes the document of its routes also when no client takes it.
		if err := build(); err != nil {
			return fmt.Errorf("component %q: the OpenAPI document of the command and query routes: %w", commandComponent, err)
		}
	}
	for _, name := range sortedKeys(clientComponents) {
		ctx, active := resolved.Contexts[name]
		if !active {
			continue
		}
		if value, set := ctx.ComponentConfig[clientComponents[name]]; set && value != nil && value != "" {
			continue
		}
		if err := build(); err != nil {
			return fmt.Errorf("component %q: the OpenAPI document of the service: %w", name, err)
		}
		if document == nil {
			continue
		}
		ctx.ServiceOpenAPI = document
		resolved.Contexts[name] = ctx
	}
	return nil
}
