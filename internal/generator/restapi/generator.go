// Package restapi implements the rest-api component Generator. It produces
// HTTP handler files, route registration, middleware wiring, and an OpenAPI
// spec from the service declaration's entities and collections.
package restapi

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"go/format"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/generator/query"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/types"
)

// Generator produces the rest-api component's generated code.
type Generator struct{}

// MinimumGoVersion includes the request validator's supported Go target.
func (*Generator) MinimumGoVersion() string { return "1.25.0" }

// consumedSlots are the slot names the generated handlers invoke. A binding
// to any other slot is rejected: the operator would be wired but never run.
// before_upsert and after_upsert are not in it: only the store path called
// them, and that path is removed (ST-SUP-RC20-OC39); an upsert calls validate
// and on_entity_changed.
var consumedSlots = []string{
	"before_create",
	"before_patch",
	"before_delete",
	"validate",
	"on_entity_changed",
	"after_create",
	"after_patch",
	"after_delete",
}

// ConsumedSlots implements gen.SlotConsumer.
func (*Generator) ConsumedSlots() []string {
	return append([]string(nil), consumedSlots...)
}

// ValidateContext checks collection capabilities, fields, names, and routes, and makes the generated data package,
// whose commands and queries refuse an entity that they cannot read or write.
func (*Generator) ValidateContext(ctx gen.Context) error {
	ctx.Entities = fileValues(ctx.Entities)
	if err := validateContext(ctx); err != nil || len(ctx.Collections) == 0 {
		return err
	}
	entities, first := collectionEntities(ctx)
	collections, err := runtimeCollections(ctx, entities, first)
	if err != nil {
		return err
	}
	_, _, err = generateRuntimeData(ctx, collections)
	return err
}

// collectionEntities gives the entities by name, and the first collection of each entity.
func collectionEntities(ctx gen.Context) (map[string]types.Entity, map[string]types.Collection) {
	entities := make(map[string]types.Entity, len(ctx.Entities))
	for _, entity := range ctx.Entities {
		entities[entity.Name] = entity
	}
	first := make(map[string]types.Collection, len(ctx.Collections))
	for _, collection := range ctx.Collections {
		if _, exists := first[collection.Entity]; !exists {
			first[collection.Entity] = collection
		}
	}
	return entities, first
}

// validateContext holds the checks of ValidateContext that make no file.
func validateContext(ctx gen.Context) error {
	if err := gen.ValidateHTTPBasePath(ctx.BasePath); err != nil {
		return err
	}
	for _, collection := range ctx.Collections {
		for _, entity := range ctx.Entities {
			if collection.Entity == entity.Name && len(entity.Observations) > 0 {
				return fmt.Errorf("collection %s: rest-api does not yet enforce observation ownership and current-generation presentation; use an application policy", collection.Name)
			}
		}
	}
	if len(ctx.Collections) == 0 {
		return nil
	}

	// Validate collection names are unique. Collection names drive handler
	// type names, file names, and wiring variable names.
	if err := validateCollectionNameUniqueness(ctx.Collections); err != nil {
		return err
	}

	// A field of a served entity has no name of a member that the handler sets itself (ST-SUP-RC20-OC52).
	if err := validateEnvelopeMembers(ctx.Collections, ctx.Entities); err != nil {
		return err
	}

	// Check for collection-derived identifier collisions with generator-internal
	// identifiers, entity struct names, and cross-collection derived names.
	if err := checkCollectionNameCollisions(ctx.Collections, ctx.Entities); err != nil {
		return err
	}

	// Check for collections whose derived PascalCase identifiers collide.
	// Two collections like "org-users" and "org_users" both produce
	// "OrgUsers", causing colliding handler types, file paths, and
	// variable declarations.
	if err := validateCollectionDerivedUniqueness(ctx.Collections); err != nil {
		return err
	}

	// Build entity lookup for field resolution.
	entityMap := make(map[string]types.Entity, len(ctx.Entities))
	for _, e := range ctx.Entities {
		entityMap[e.Name] = e
	}

	// Build parent lookup: entity name → its first collection (for nested routing).
	// When multiple collections reference the same entity, the first one
	// provides the path for parent resolution.
	collectionMap := make(map[string]types.Collection, len(ctx.Collections))
	for _, eb := range ctx.Collections {
		if _, exists := collectionMap[eb.Entity]; !exists {
			collectionMap[eb.Entity] = eb
		}
	}

	// Validate that every collection has at least one operation. An empty
	// operations list produces unused imports and handler variables — Go
	// compile errors.
	if err := validateCollectionOperations(ctx.Collections); err != nil {
		return err
	}

	// Validate that no collection contains duplicate operations. Duplicate
	// operations produce duplicate method declarations (compile error),
	// duplicate route registrations (runtime panic), and duplicate OpenAPI
	// operation entries (silent overwrite).
	if err := validateOperationUniqueness(ctx.Collections); err != nil {
		return err
	}

	// Validate that all parent cross-references resolve within the collections list.
	if err := validateParentReferences(ctx.Collections, collectionMap); err != nil {
		return err
	}

	// Validate that every entity with a parent declaration has exactly one
	// ref field pointing to the parent. This is a structural invariant of the
	// parent declaration itself — it must hold regardless of which operations
	// are exposed. Lazy validation inside operation methods would miss
	// read-only or delete-only entities.
	if err := validateParentRefFields(ctx.Collections, entityMap); err != nil {
		return err
	}

	// Validate that scope and upsert_key field-name references resolve to
	// actual entity fields. The generator is the first consumer that knows
	// both the collection and the entity's field definitions.
	if err := validateFieldReferences(ctx.Collections, entityMap); err != nil {
		return err
	}

	// Validate that when scope and parent are both set, the scope field is
	// the entity's ref field pointing to the parent. Otherwise the generated
	// list handler extracts the parent ID from the URL and passes it as the
	// filter for a different field — semantically wrong.
	if err := validateScopeParentConsistency(ctx.Collections, entityMap); err != nil {
		return err
	}

	// Validate that no two collections produce the same route path. Collisions
	// cause runtime panics (Go 1.22 ServeMux) and OpenAPI path overwrites.
	if err := validateRouteCollisions(ctx.Collections, collectionMap); err != nil {
		return err
	}

	for _, collection := range ctx.Collections {
		if _, ok := entityMap[collection.Entity]; !ok {
			return fmt.Errorf("collection %q references unknown entity %q", collection.Name, collection.Entity)
		}
		if _, err := collectionBasePath(collection, collectionMap); err != nil {
			return fmt.Errorf("resolving path for collection %s: %w", collection.Name, err)
		}
	}

	if err := validateOldAddresses(ctx, collectionMap, entityMap); err != nil {
		return err
	}
	if err := validateHTTPRoutePatterns(ctx, collectionMap); err != nil {
		return err
	}
	if err := validateRuntimeData(ctx, entityMap); err != nil {
		return err
	}
	if err := generationDefaults(ctx.Entities); err != nil {
		return err
	}
	return gen.ValidateGoPackageNamespace(ctx.OutputNamespace)
}
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	ctx.Entities = fileValues(ctx.Entities)
	if err := validateContext(ctx); err != nil {
		return nil, nil, err
	}
	if len(ctx.Collections) == 0 {
		return nil, nil, nil
	}
	entityMap, collectionMap := collectionEntities(ctx)
	var files []gen.File
	wiring := &gen.Wiring{}

	// Compute the slots import path. Handlers that have slot bindings need
	// to import the slots package to reference slot interface types.
	// With go.mod at the project root, generated packages live under the
	// output directory, so the import path must include the OutDirName prefix.
	slotsImportPath := ""
	if ctx.SlotsPackage != "" && ctx.ModuleName != "" {
		if ctx.OutDirName != "" {
			slotsImportPath = ctx.ModuleName + "/" + ctx.OutDirName + "/" + ctx.SlotsPackage
		} else {
			slotsImportPath = ctx.ModuleName + "/" + ctx.SlotsPackage
		}
	}

	// Each collection operation is a generated command or query on the runtime data path, the one data path, and its
	// handler calls Run (ST-SUP-RC20-OC37, ST-SUP-RC20-OC39). Each handler takes the Runtime that the compiler's
	// runtime wiring builds, the value service.CollectionRuntime() of main.go, and the operators of its bound slots.
	collections, err := runtimeCollections(ctx, entityMap, collectionMap)
	if err != nil {
		return nil, nil, err
	}
	runtimeFiles, err := generateRuntimeHandlers(ctx, collections, slotsImportPath)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, runtimeFiles...)
	if err := runtimeWiring(ctx, collections, wiring); err != nil {
		return nil, nil, err
	}

	// Generate router file.
	routerFile, err := generateRouter(ctx.OutputNamespace, ctx.Entities, ctx.Collections, ctx.Conventions.ResponseFormat)
	if err != nil {
		return nil, nil, fmt.Errorf("generating router: %w", err)
	}
	files = append(files, routerFile)

	// Generate errors file with RFC 9457 Problem Details support.
	errorsFile, err := generateErrors(ctx.OutputNamespace, ctx.ServiceName, ctx.ErrorTypeBase, len(ctx.EarlierVersions) > 0, marked(ctx.Entities))
	if err != nil {
		return nil, nil, fmt.Errorf("generating errors: %w", err)
	}
	files = append(files, errorsFile)

	// Generate OpenAPI spec.
	openapiFile, err := serviceOpenAPIFile(ctx, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("generating openapi spec: %w", err)
	}
	files = append(files, openapiFile)
	// The documents of the earlier versions, and the request checks that read them (ST-DECL-INV129).
	earlierFiles := map[int]gen.File{}
	for _, version := range ctx.EarlierVersionNumbers() {
		file, err := serviceOpenAPIFile(ctx, version)
		if err != nil {
			return nil, nil, fmt.Errorf("generating the openapi spec of version %d: %w", version, err)
		}
		earlierFiles[version] = file
		files = append(files, file)
	}

	wiring.Imports = []string{ctx.OutputNamespace}

	// When envelope format is enabled and any collection has create or upsert,
	// the generated handler imports github.com/google/uuid for ID generation.
	if ctx.Conventions.ResponseFormat == "envelope" {
		for _, eb := range ctx.Collections {
			for _, op := range eb.Operations {
				if op == types.OpCreate || op == types.OpUpsert {
					if wiring.GoModRequires == nil {
						wiring.GoModRequires = make(map[string]string)
					}
					wiring.GoModRequires["github.com/google/uuid"] = "v1.6.0"
					break
				}
			}
		}
	}

	// Generate validation middleware when request_validation: openapi-schema
	// is set in the archetype conventions.
	if ctx.Conventions.RequestValidation == "openapi-schema" {
		// Only generate if there are operations with request bodies.
		hasBodyOps := false
		for _, eb := range ctx.Collections {
			for _, op := range eb.Operations {
				if op == types.OpCreate || op == types.OpUpdate || op == types.OpUpsert || op == types.OpPatch {
					hasBodyOps = true
					break
				}
			}
			if hasBodyOps {
				break
			}
		}
		if hasBodyOps {
			validationFile, err := generateValidation(ctx.OutputNamespace, uploads(ctx.Collections, ctx.Entities), ctx.EarlierVersionNumbers())
			if err != nil {
				return nil, nil, fmt.Errorf("generating validation middleware: %w", err)
			}
			document, err := validationDocument(openapiFile.Content, oldKinds(ctx)...)
			if err != nil {
				return nil, nil, fmt.Errorf("generating the document of the validation middleware: %w", err)
			}
			files = append(files, validationFile, gen.File{Path: path.Join(ctx.OutputNamespace, "validation.json"), Content: document})

			for _, version := range ctx.EarlierVersionNumbers() {
				document, err := validationDocument(earlierFiles[version].Content, oldKinds(gen.APIView(ctx, version))...)
				if err != nil {
					return nil, nil, fmt.Errorf("generating the document of the validation middleware of version %d: %w", version, err)
				}
				files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, earlierValidation(version)), Content: document})
			}

			// Add validation middleware constructor and wiring.
			validationIdx := len(wiring.Constructors)
			wiring.Constructors = append(wiring.Constructors,
				fmt.Sprintf("%s.NewValidationMiddleware()", path.Base(ctx.OutputNamespace)))
			wiring.Middlewares = append(wiring.Middlewares, gen.MiddlewareSpec{
				ConstructorIndex: validationIdx,
				WrapExpr:         "%s(%s)",
			})

			if wiring.GoModRequires == nil {
				wiring.GoModRequires = make(map[string]string)
			}
			wiring.GoModRequires["github.com/getkin/kin-openapi"] = "v0.149.0"
		}
	}

	// Generate CORS middleware when cors: enabled is set in the archetype
	// conventions. CORS is wired as the outermost middleware layer so it
	// runs before auth and before validation on every request.
	if ctx.Conventions.CORS == "enabled" {
		corsFile, err := generateCORS(ctx.OutputNamespace, ctx.Tenancy != nil, len(ctx.EarlierVersions) > 0)
		if err != nil {
			return nil, nil, fmt.Errorf("generating CORS middleware: %w", err)
		}
		files = append(files, corsFile)

		corsIdx := len(wiring.Constructors)
		wiring.Constructors = append(wiring.Constructors,
			fmt.Sprintf("%s.NewCORSMiddleware()", path.Base(ctx.OutputNamespace)))
		wiring.OuterMiddlewares = append(wiring.OuterMiddlewares, gen.MiddlewareSpec{
			ConstructorIndex: corsIdx,
			WrapExpr:         "%s(%s)",
		})
	}

	// The old addresses of the collections go outermost: every other part of the service sees one address.
	door, err := generateDoor(ctx, collectionMap, entityMap)
	if err != nil {
		return nil, nil, fmt.Errorf("generating the old addresses: %w", err)
	}
	if door != nil {
		files = append(files, *door)
		for i := range files {
			if path.Base(files[i].Path) == "errors.go" {
				files[i].Content = instanceAsSent(files[i].Content)
			}
		}
		index := len(wiring.Constructors)
		wiring.Constructors = append(wiring.Constructors, path.Base(ctx.OutputNamespace)+".NewOldAddresses()")
		wiring.OuterMiddlewares = append(wiring.OuterMiddlewares, gen.MiddlewareSpec{ConstructorIndex: index, WrapExpr: "%s(%s)"})
	}

	// Generate discovery endpoint handler (OpenAPI spec, UI, metadata).
	// These are always generated — no service.yaml configuration needed.
	current := gen.APIView(ctx, 0)
	_, currentMap := collectionEntities(current)
	discoveryFile, err := generateDiscovery(ctx.OutputNamespace, ctx.ServiceName, ctx.BasePath, current.Collections, currentMap)
	if err != nil {
		return nil, nil, fmt.Errorf("generating discovery endpoints: %w", err)
	}
	files = append(files, discoveryFile)
	if numbers := ctx.EarlierVersionNumbers(); len(numbers) > 0 {
		earlierDiscovery, err := generateEarlierDiscovery(ctx, numbers)
		if err != nil {
			return nil, nil, fmt.Errorf("generating the discovery endpoints of the earlier versions: %w", err)
		}
		helpers, err := versionHelpers(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("generating the helpers of the API versions: %w", err)
		}
		files = append(files, earlierDiscovery, helpers)
	}

	// Add discovery handler constructor and routes.
	discoveryIdx := len(wiring.Constructors)
	wiring.Constructors = append(wiring.Constructors,
		fmt.Sprintf("%s.NewDiscoveryHandler()", path.Base(ctx.OutputNamespace)))

	// Discovery routes are unauthenticated — registered outside the auth
	// middleware chain via DiscoveryRoutes (not Routes).
	discoveryVar := "discoveryHandler"
	for _, route := range discoveryHTTPRoutes(ctx.BasePath) {
		wiring.DiscoveryRoutes = append(wiring.DiscoveryRoutes,
			fmt.Sprintf("topMux.HandleFunc(%q, %s.%s)", route.pattern(), discoveryVar, route.handler))
	}
	for _, version := range ctx.EarlierVersionNumbers() {
		for _, route := range discoveryHTTPRoutes(types.VersionBase(ctx.BasePath, version)) {
			handler := route.handler
			if handler != "ServeOpenAPIUI" {
				handler = fmt.Sprintf("%sV%d", handler, version)
			}
			wiring.DiscoveryRoutes = append(wiring.DiscoveryRoutes,
				fmt.Sprintf("topMux.HandleFunc(%q, %s.%s)", route.pattern(), discoveryVar, handler))
		}
	}
	// Track the constructor index so the assembler knows which constructor
	// the discovery routes reference.
	if wiring.ConstructorDeps == nil {
		wiring.ConstructorDeps = make(map[int][]string)
	}
	wiring.ConstructorDeps[discoveryIdx] = nil // no dependencies

	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}

	return files, wiring, nil
}

// collectionBasePath returns the URL path prefix for a collection.
// If PathPrefix is set and contains path parameters matching or exceeding the
// ancestor count, it is used directly (full-path override). If PathPrefix is
// set but contains fewer parameters than ancestors, it replaces only the
// entity-derived segment while preserving the auto-derived parent chain
// (segment replacement). If PathPrefix is not set, a default is derived from
// the entity name (lowercased, pluralized), prepended with the parent's path
// if nested.
// Returns an error if a circular parent reference is detected.
func collectionBasePath(eb types.Collection, collectionMap map[string]types.Collection) (string, error) {
	return collectionBasePathWithVisited(eb, collectionMap, map[string]bool{eb.Entity: true})
}

func collectionBasePathWithVisited(eb types.Collection, collectionMap map[string]types.Collection, visited map[string]bool) (string, error) {
	if eb.PathPrefix != "" {
		// Determine if this is a full-path override or a segment replacement.
		// If the prefix contains path parameters matching or exceeding the
		// ancestor count, it is a full-path override (use as-is). Otherwise,
		// it is a segment replacement: prepend the auto-derived parent chain.
		ancestors, err := collectAncestors(eb, collectionMap)
		if err != nil {
			return "", err
		}
		prefixParams := extractPathParams(eb.PathPrefix)
		if len(prefixParams) >= len(ancestors) {
			return eb.PathPrefix, nil
		}
		// Segment replacement — use PathPrefix as the leaf instead of the
		// entity-derived segment, and fall through to parent chain logic.
	}
	base := eb.PathPrefix
	if base == "" {
		base = "/" + entityPathSegment(cmp.Or(eb.EntityLabel, eb.Entity))
	}
	if eb.ParentEntity() != "" {
		if visited[eb.ParentEntity()] {
			return "", fmt.Errorf("circular parent reference detected: %s is an ancestor of itself", eb.ParentEntity())
		}
		if parentEB, ok := collectionMap[eb.ParentEntity()]; ok {
			visited[eb.ParentEntity()] = true
			parentPath, err := collectionBasePathWithVisited(parentEB, collectionMap, visited)
			if err != nil {
				return "", err
			}
			parentParam := "{" + eb.ScopeField() + "}"
			return parentPath + "/" + parentParam + base, nil
		}
	}
	return base, nil
}

// entityPathSegment converts an entity name (PascalCase) to a URL path
// segment: lowercased, then pluralized.
// E.g. "NodePool" → "nodepools", "User" → "users", "AdapterStatus" → "adapterstatuses".
func entityPathSegment(entityName string) string {
	return pluralize(strings.ToLower(entityName))
}

// pluralize applies basic English pluralization rules to a snake_case word.
func pluralize(s string) string {
	if s == "" {
		return s
	}
	if strings.HasSuffix(s, "s") || strings.HasSuffix(s, "x") || strings.HasSuffix(s, "z") ||
		strings.HasSuffix(s, "sh") || strings.HasSuffix(s, "ch") {
		return s + "es"
	}
	if strings.HasSuffix(s, "y") && len(s) >= 2 {
		preceding := s[len(s)-2]
		if !strings.ContainsRune("aeiou", rune(preceding)) {
			return s[:len(s)-1] + "ies"
		}
	}
	return s + "s"
}

// generateRouter produces the router.go file with entity type definitions,
// the Storage interface, Go 1.22 method+pattern route registration, and
// helper functions.
func generateRouter(ns string, entities []types.Entity, collections []types.Collection, responseFormat string) (_ gen.File, retErr error) {
	var buf bytes.Buffer

	envelope := responseFormat == "envelope"

	// Build entity map and determine needed imports from entity field types.
	entityMap := make(map[string]types.Entity, len(entities))
	needTime := false
	needJSON := false
	needFiles := false
	for _, e := range entities {
		entityMap[e.Name] = e
	}
	for _, eb := range collections {
		if entity, ok := entityMap[eb.Entity]; ok {
			for _, f := range entity.Fields {
				if f.Type == types.FieldTypeTimestamp {
					needTime = true
				}
				if f.Type == types.FieldTypeJsonb {
					needJSON = true
				}
				needFiles = needFiles || f.IsFile()
			}
		}
	}

	// When envelope is enabled, the presentEntity helper uses encoding/json.
	if envelope {
		needJSON = true
	}

	fmt.Fprintf(&buf, "package %s\n\n", path.Base(ns))
	// The runtime data path holds no store, so the router declares no storage interface (ST-SUP-RC20-OC37).
	fmt.Fprintf(&buf, "import (\n")
	if needJSON {
		fmt.Fprintf(&buf, "\t\"encoding/json\"\n")
	}
	if needTime {
		fmt.Fprintf(&buf, "\t\"time\"\n")
	}
	if needFiles {
		fmt.Fprintf(&buf, "\n\t\"github.com/910-software-solutions/stego/registry/runtime/files\"\n")
	}
	fmt.Fprintf(&buf, ")\n\n")

	// Entity types with fields from the entity definitions.
	// Deduplicate across collections: multiple collections may reference
	// the same entity, but the struct is emitted only once.
	emittedEntities := make(map[string]bool)
	for _, eb := range collections {
		if emittedEntities[eb.Entity] {
			continue
		}
		emittedEntities[eb.Entity] = true
		entity := entityMap[eb.Entity]
		fmt.Fprintf(&buf, "// %s represents the %s entity.\n", eb.Entity, eb.Entity)
		fmt.Fprintf(&buf, "type %s struct {\n", eb.Entity)
		// ID field for entity identity. Used by envelope responses and
		// passed through to the storage layer on create.
		fmt.Fprintf(&buf, "\tID string `json:\"id,omitempty\"`\n")
		for _, f := range entity.Fields {
			goName := toPascalCase(f.Name)
			goType := fieldTypeToGo(f.Type)
			jsonTag := f.Name
			if f.Optional {
				// Optional fields use pointer types to distinguish absent
				// from zero-value in JSON deserialization. Reference types
				// (json.RawMessage, []byte) also get pointer wrapping per
				// spec to distinguish JSON null from absent.
				goType = "*" + goType
				jsonTag += ",omitempty"
			} else if f.Secret() {
				// Presented clears a secret to its zero value, which omitempty leaves out, so no response holds a
				// member of a required secret, also not an empty one (ST-SUP-RC20-OC48, walkthrough 13, W13-B7).
				jsonTag += ",omitempty"
			}
			fmt.Fprintf(&buf, "\t%s %s `json:%q`\n", goName, goType, jsonTag)
		}
		fmt.Fprintf(&buf, "}\n\n")
	}

	// When envelope format is enabled, emit a presentEntity helper that wraps
	// entity data with id, kind, and href metadata.
	if envelope {
		fmt.Fprintf(&buf, "// presentEntity wraps an entity with id, kind, and href metadata for\n")
		fmt.Fprintf(&buf, "// envelope-format responses. It keeps each member as its JSON text, so a number\n")
		fmt.Fprintf(&buf, "// is answered as it is stored: an int64 above 2^53 does not become a float64\n")
		fmt.Fprintf(&buf, "// (walkthrough 27, W-PREC).\n")
		fmt.Fprintf(&buf, "func presentEntity(entity any, kind, id, href string) map[string]any {\n")
		fmt.Fprintf(&buf, "\tdata, _ := json.Marshal(entity)\n")
		fmt.Fprintf(&buf, "\tmembers := map[string]json.RawMessage{}\n")
		fmt.Fprintf(&buf, "\tjson.Unmarshal(data, &members)\n")
		fmt.Fprintf(&buf, "\tresult := make(map[string]any, len(members)+3)\n")
		fmt.Fprintf(&buf, "\tfor name, value := range members {\n")
		fmt.Fprintf(&buf, "\t\tresult[name] = value\n")
		fmt.Fprintf(&buf, "\t}\n")
		fmt.Fprintf(&buf, "\tresult[\"id\"] = id\n")
		fmt.Fprintf(&buf, "\tresult[\"kind\"] = kind\n")
		fmt.Fprintf(&buf, "\tresult[\"href\"] = href\n")
		fmt.Fprintf(&buf, "\treturn result\n")
		fmt.Fprintf(&buf, "}\n\n")
	}

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting router: %w", err)
	}

	return gen.File{
		Path:    path.Join(ns, "router.go"),
		Content: formatted,
	}, nil
}

// deriveErrorPrefix converts a service name to an error code prefix by:
// (1) stripping common suffixes (-api, -service, -server),
// (2) removing remaining hyphens, (3) uppercasing.
// E.g., "hyperfleet-api" → "HYPERFLEET", "user-management" → "USERMANAGEMENT".
func deriveErrorPrefix(serviceName string) string {
	name := serviceName
	for _, suffix := range []string{"-api", "-service", "-server"} {
		if strings.HasSuffix(name, suffix) {
			name = strings.TrimSuffix(name, suffix)
			break
		}
	}
	return strings.ToUpper(strings.ReplaceAll(name, "-", ""))
}

// generateErrors produces the errors.go file with RFC 9457 Problem Details
// types, error constructors, and a handleError function for serialization.
// runtime.go declares MaxRequestBody.
func generateErrors(ns string, serviceName string, errorTypeBase string, versioned, marks bool) (gen.File, error) {
	var buf bytes.Buffer

	prefix := deriveErrorPrefix(serviceName)

	fmt.Fprintf(&buf, "package %s\n\n", path.Base(ns))
	fmt.Fprintf(&buf, "import (\n")
	fmt.Fprintf(&buf, "\t\"encoding/json\"\n")
	fmt.Fprintf(&buf, "\t\"net/http\"\n")
	fmt.Fprintf(&buf, "\t\"strings\"\n")
	fmt.Fprintf(&buf, "\t\"time\"\n")
	if versioned {
		fmt.Fprintf(&buf, "\n\t%s\n", apiVersionImport)
	}
	fmt.Fprintf(&buf, ")\n\n")

	// ServiceError struct.
	fmt.Fprintf(&buf, "// ServiceError represents an RFC 9457 Problem Details error response.\n")
	fmt.Fprintf(&buf, "type ServiceError struct {\n")
	fmt.Fprintf(&buf, "\tType             string            `json:\"type\"`\n")
	fmt.Fprintf(&buf, "\tTitle            string            `json:\"title\"`\n")
	fmt.Fprintf(&buf, "\tStatus           int               `json:\"status\"`\n")
	fmt.Fprintf(&buf, "\tDetail           string            `json:\"detail\"`\n")
	fmt.Fprintf(&buf, "\tCode             string            `json:\"code\"`\n")
	fmt.Fprintf(&buf, "\tInstance         string            `json:\"instance,omitempty\"`\n")
	fmt.Fprintf(&buf, "\tTraceID          string            `json:\"trace_id,omitempty\"`\n")
	fmt.Fprintf(&buf, "\tTimestamp        string            `json:\"timestamp,omitempty\"`\n")
	fmt.Fprintf(&buf, "\tValidationErrors []ValidationError `json:\"validation_errors,omitempty\"`\n")
	if marks {
		fmt.Fprintf(&buf, "\t// Rows are the rows of a refused restore whose values are taken, each with its ID and its fields.\n\tRows any `json:\"rows,omitempty\"`\n")
	}
	fmt.Fprintf(&buf, "}\n\n")

	// ValidationError struct.
	fmt.Fprintf(&buf, "// ValidationError represents a single field validation failure.\n")
	fmt.Fprintf(&buf, "type ValidationError struct {\n")
	fmt.Fprintf(&buf, "\tField   string `json:\"field\"`\n")
	fmt.Fprintf(&buf, "\tMessage string `json:\"message\"`\n")
	fmt.Fprintf(&buf, "}\n\n")

	// Error constructors.
	// NotFound
	fmt.Fprintf(&buf, "// NotFound returns a 404 ServiceError.\n")
	fmt.Fprintf(&buf, "func NotFound(entityKind, id string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "not-found")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Not Found\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusNotFound,\n")
	fmt.Fprintf(&buf, "\t\tDetail: notFoundDetail(entityKind, id),\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", prefix+"-NTF-001")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")
	// The detail quotes the ID only when it is a UUID, the form of each generated ID: another text in its place is a
	// value of the request that no row has, and the answer does not give it back (ST-SUP-RC20-OC58, ST-SUP-Q231).
	fmt.Fprintf(&buf, "// notFoundDetail gives the detail of a 404: it names the id only when id is a UUID, so a value that is not an ID\n")
	fmt.Fprintf(&buf, "// does not go back in the answer.\n")
	fmt.Fprintf(&buf, "func notFoundDetail(entityKind, id string) string {\n")
	fmt.Fprintf(&buf, "\tif len(id) != 36 {\n\t\treturn entityKind + \" not found: the id is not a UUID\"\n\t}\n")
	fmt.Fprintf(&buf, "\tfor i, c := range id {\n")
	fmt.Fprintf(&buf, "\t\tdash := i == 8 || i == 13 || i == 18 || i == 23\n")
	fmt.Fprintf(&buf, "\t\tif dash != (c == '-') || !dash && !strings.ContainsRune(\"0123456789abcdefABCDEF\", c) {\n")
	fmt.Fprintf(&buf, "\t\t\treturn entityKind + \" not found: the id is not a UUID\"\n\t\t}\n\t}\n")
	fmt.Fprintf(&buf, "\treturn entityKind + \" with id '\" + id + \"' not found\"\n")
	fmt.Fprintf(&buf, "}\n\n")

	// BadRequest
	fmt.Fprintf(&buf, "// BadRequest returns a 400 ServiceError.\n")
	fmt.Fprintf(&buf, "func BadRequest(detail string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "bad-request")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Bad Request\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusBadRequest,\n")
	fmt.Fprintf(&buf, "\t\tDetail: detail,\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", prefix+"-VAL-001")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// Conflict
	fmt.Fprintf(&buf, "// Conflict returns a 409 ServiceError.\n")
	fmt.Fprintf(&buf, "func Conflict(detail string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "conflict")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Conflict\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusConflict,\n")
	fmt.Fprintf(&buf, "\t\tDetail: detail,\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", prefix+"-CNF-001")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// InUse: a delete of a row that other rows refer to (ST-SUP-RC20-OC72). The code is the one of the command runtime,
	// so a client reads one code for a collection and for a command.
	fmt.Fprintf(&buf, "// InUse returns the 409 ServiceError of a delete of a row that other rows refer to. It names only the entity of\n")
	fmt.Fprintf(&buf, "// the row, since the caller may not see the other rows.\n")
	fmt.Fprintf(&buf, "func InUse(entityKind string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "reference-in-use")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Conflict\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusConflict,\n")
	fmt.Fprintf(&buf, "\t\tDetail: \"the \" + entityKind + \" was not deleted: something still refers to it\",\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", inUseCode)
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// Validation
	fmt.Fprintf(&buf, "// Validation returns a 400 ServiceError with per-field validation details.\n")
	fmt.Fprintf(&buf, "func Validation(errors []ValidationError) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "validation-error")
	fmt.Fprintf(&buf, "\t\tTitle:            \"Validation Error\",\n")
	fmt.Fprintf(&buf, "\t\tStatus:           http.StatusBadRequest,\n")
	fmt.Fprintf(&buf, "\t\tDetail:           \"One or more fields failed validation\",\n")
	fmt.Fprintf(&buf, "\t\tCode:             %q,\n", prefix+"-VAL-000")
	fmt.Fprintf(&buf, "\t\tValidationErrors: errors,\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// NullRequired: a patch is a JSON merge patch, and null cannot clear a required field (decision ST-SUP-Q243).
	fmt.Fprintf(&buf, "// NullRequired returns the 422 ServiceError of a patch whose member is null for a field that cannot be\n")
	fmt.Fprintf(&buf, "// cleared: a patch is a JSON merge patch (RFC 7396), and null clears only an optional field. member is the\n")
	fmt.Fprintf(&buf, "// name of a declared property, and the problem holds no value.\n")
	fmt.Fprintf(&buf, "func NullRequired(member string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "validation-error")
	fmt.Fprintf(&buf, "\t\tTitle:            \"Validation Error\",\n")
	fmt.Fprintf(&buf, "\t\tStatus:           http.StatusUnprocessableEntity,\n")
	fmt.Fprintf(&buf, "\t\tDetail:           \"A patch cannot clear a required field\",\n")
	fmt.Fprintf(&buf, "\t\tCode:             %q,\n", prefix+"-VAL-002")
	fmt.Fprintf(&buf, "\t\tValidationErrors: []ValidationError{{Field: member, Message: \"the field is required, so null cannot clear it\"}},\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// Unauthorized
	fmt.Fprintf(&buf, "// Unauthorized returns a 401 ServiceError.\n")
	fmt.Fprintf(&buf, "func Unauthorized(detail string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "unauthorized")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Unauthorized\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusUnauthorized,\n")
	fmt.Fprintf(&buf, "\t\tDetail: detail,\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", prefix+"-AUT-001")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// Forbidden
	fmt.Fprintf(&buf, "// Forbidden returns a 403 ServiceError.\n")
	fmt.Fprintf(&buf, "func Forbidden(detail string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "forbidden")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Forbidden\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusForbidden,\n")
	fmt.Fprintf(&buf, "\t\tDetail: detail,\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", prefix+"-AUZ-001")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// InternalError
	fmt.Fprintf(&buf, "// InternalError returns a 500 ServiceError.\n")
	fmt.Fprintf(&buf, "func InternalError(detail string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	emitErrorTypeField(&buf, errorTypeBase, "internal-error")
	fmt.Fprintf(&buf, "\t\tTitle:  \"Internal Server Error\",\n")
	fmt.Fprintf(&buf, "\t\tStatus: http.StatusInternalServerError,\n")
	fmt.Fprintf(&buf, "\t\tDetail: detail,\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q,\n", prefix+"-INT-001")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// handleError function.
	fmt.Fprintf(&buf, "// handleError serializes a ServiceError as an RFC 9457 Problem Details\n")
	fmt.Fprintf(&buf, "// JSON response with Content-Type application/problem+json, and with X-Content-Type-Options nosniff, so a\n")
	fmt.Fprintf(&buf, "// client does not read the answer as another type.\n")
	fmt.Fprintf(&buf, "func handleError(w http.ResponseWriter, r *http.Request, svcErr *ServiceError) {\n")
	fmt.Fprintf(&buf, "\tsvcErr.Instance = %s\n", requestPath(versioned))
	fmt.Fprintf(&buf, "\tsvcErr.Timestamp = time.Now().UTC().Format(time.RFC3339)\n")
	fmt.Fprintf(&buf, "\t// Extract trace ID from W3C Trace Context header (OpenTelemetry propagation).\n")
	fmt.Fprintf(&buf, "\tif tp := r.Header.Get(\"Traceparent\"); tp != \"\" {\n")
	fmt.Fprintf(&buf, "\t\tif parts := strings.Split(tp, \"-\"); len(parts) >= 2 {\n")
	fmt.Fprintf(&buf, "\t\t\tsvcErr.TraceID = parts[1]\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tw.Header().Set(\"Content-Type\", \"application/problem+json\")\n")
	fmt.Fprintf(&buf, "\tw.Header().Set(\"X-Content-Type-Options\", \"nosniff\")\n")
	fmt.Fprintf(&buf, "\tw.WriteHeader(svcErr.Status)\n")
	fmt.Fprintf(&buf, "\tjson.NewEncoder(w).Encode(svcErr)\n")
	fmt.Fprintf(&buf, "}\n\n")

	// errorForStatus maps an HTTP status code to a ServiceError with the correct
	// error code category. Used by slot rejection paths where the status code is
	// determined at runtime.
	typeExpr := "\"about:blank\""
	if errorTypeBase != "" {
		typeExpr = fmt.Sprintf("%q + statusToSlug(status)", errorTypeBase)
	}
	fmt.Fprintf(&buf, "// errorForStatus creates a ServiceError with the correct error code for the\n")
	fmt.Fprintf(&buf, "// given HTTP status code. Used when the status is determined at runtime.\n")
	fmt.Fprintf(&buf, "func errorForStatus(status int, detail string) *ServiceError {\n")
	fmt.Fprintf(&buf, "\tcategory := \"INT\"\n")
	fmt.Fprintf(&buf, "\tswitch status {\n")
	fmt.Fprintf(&buf, "\tcase http.StatusBadRequest:\n")
	fmt.Fprintf(&buf, "\t\tcategory = \"VAL\"\n")
	fmt.Fprintf(&buf, "\tcase http.StatusUnauthorized:\n")
	fmt.Fprintf(&buf, "\t\tcategory = \"AUT\"\n")
	fmt.Fprintf(&buf, "\tcase http.StatusForbidden:\n")
	fmt.Fprintf(&buf, "\t\tcategory = \"AUZ\"\n")
	fmt.Fprintf(&buf, "\tcase http.StatusNotFound:\n")
	fmt.Fprintf(&buf, "\t\tcategory = \"NTF\"\n")
	fmt.Fprintf(&buf, "\tcase http.StatusConflict, http.StatusPreconditionFailed:\n")
	fmt.Fprintf(&buf, "\t\tcategory = \"CNF\"\n")
	fmt.Fprintf(&buf, "\tcase http.StatusPreconditionRequired:\n")
	fmt.Fprintf(&buf, "\t\tcategory = \"VAL\"\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\treturn &ServiceError{\n")
	fmt.Fprintf(&buf, "\t\tType:   %s,\n", typeExpr)
	fmt.Fprintf(&buf, "\t\tTitle:  http.StatusText(status),\n")
	fmt.Fprintf(&buf, "\t\tStatus: status,\n")
	fmt.Fprintf(&buf, "\t\tDetail: detail,\n")
	fmt.Fprintf(&buf, "\t\tCode:   %q + \"-\" + category + \"-001\",\n", prefix)
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n")

	// If errorTypeBase is set, we need a statusToSlug helper for errorForStatus.
	if errorTypeBase != "" {
		fmt.Fprintf(&buf, "\n")
		fmt.Fprintf(&buf, "func statusToSlug(status int) string {\n")
		fmt.Fprintf(&buf, "\tswitch status {\n")
		fmt.Fprintf(&buf, "\tcase http.StatusBadRequest:\n")
		fmt.Fprintf(&buf, "\t\treturn \"bad-request\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusUnauthorized:\n")
		fmt.Fprintf(&buf, "\t\treturn \"unauthorized\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusForbidden:\n")
		fmt.Fprintf(&buf, "\t\treturn \"forbidden\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusNotFound:\n")
		fmt.Fprintf(&buf, "\t\treturn \"not-found\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusConflict:\n")
		fmt.Fprintf(&buf, "\t\treturn \"conflict\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusPreconditionFailed:\n")
		fmt.Fprintf(&buf, "\t\treturn \"precondition-failed\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusPreconditionRequired:\n")
		fmt.Fprintf(&buf, "\t\treturn \"precondition-required\"\n")
		// The names of the statuses that the problems with no code of the runtime use too (ST-SUP-RC32-OC19): a 503
		// of a database that cannot serve now is service-unavailable, not internal-error (walkthrough 25, P1-16).
		fmt.Fprintf(&buf, "\tcase http.StatusMethodNotAllowed:\n")
		fmt.Fprintf(&buf, "\t\treturn \"method-not-allowed\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusRequestEntityTooLarge:\n")
		fmt.Fprintf(&buf, "\t\treturn \"content-too-large\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusUnprocessableEntity:\n")
		fmt.Fprintf(&buf, "\t\treturn \"unprocessable-content\"\n")
		fmt.Fprintf(&buf, "\tcase http.StatusServiceUnavailable:\n")
		fmt.Fprintf(&buf, "\t\treturn \"service-unavailable\"\n")
		// 499: a read whose caller went away before it ended (ST-SUP-Q260).
		fmt.Fprintf(&buf, "\tcase 499:\n")
		fmt.Fprintf(&buf, "\t\treturn \"client-closed-request\"\n")
		fmt.Fprintf(&buf, "\tdefault:\n")
		fmt.Fprintf(&buf, "\t\treturn \"internal-error\"\n")
		fmt.Fprintf(&buf, "\t}\n")
		fmt.Fprintf(&buf, "}\n")
	}

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting errors: %w", err)
	}

	return gen.File{
		Path:    path.Join(ns, "errors.go"),
		Content: formatted,
	}, nil
}

// inUseCode is the problem code of a delete of a row that other rows refer to, which the command runtime gives
// (command.ErrorCodeInUse).
const inUseCode = "reference.in_use"

// inUseDescription is the part of the description of a 409 that tells of inUseCode.
const inUseDescription = "With the problem code " + inUseCode + ": something still refers to the row, so nothing was deleted; remove what refers to it first"

// referredEntities gives the entities that a reference of an entity names, whose rows a delete may find in use.
func referredEntities(entities []types.Entity) map[string]bool {
	out := map[string]bool{}
	for _, e := range entities {
		for _, f := range e.Fields {
			if f.Type == types.FieldTypeRef {
				out[f.To] = true
			}
		}
	}
	return out
}

// emitErrorTypeField writes the Type field for a ServiceError constructor.
// When errorTypeBase is set, the type is the base + slug. Otherwise, "about:blank".
func emitErrorTypeField(buf *bytes.Buffer, errorTypeBase, slug string) {
	if errorTypeBase != "" {
		fmt.Fprintf(buf, "\t\tType:   %q,\n", errorTypeBase+slug)
	} else {
		fmt.Fprintf(buf, "\t\tType:   \"about:blank\",\n")
	}
}

// generateCORS produces the cors.go file containing CORS middleware that reads
// the allowed origins, methods and headers from environment variables. With no
// CORS_ALLOWED_ORIGINS the middleware sets no CORS header and passes every
// request, OPTIONS too, to the handler. With origins set, it compares the
// request's Origin with each listed origin, echoes the one origin that matches
// with Vary: Origin, and answers an OPTIONS preflight with 204 No Content.
// pooled lets a request name its tenant with no setting. versioned lets a script read the end of an earlier version of the API.
func generateCORS(ns string, pooled, versioned bool) (gen.File, error) {
	var buf bytes.Buffer
	pkg := path.Base(ns)

	fmt.Fprintf(&buf, "package %s\n\n", pkg)
	fmt.Fprintf(&buf, "import (\n")
	fmt.Fprintf(&buf, "\t\"net/http\"\n")
	fmt.Fprintf(&buf, "\t\"os\"\n")
	fmt.Fprintf(&buf, "\t\"strings\"\n")
	fmt.Fprintf(&buf, ")\n\n")

	fmt.Fprintf(&buf, "// NewCORSMiddleware returns HTTP middleware for cross-origin requests.\n")
	fmt.Fprintf(&buf, "//\n")
	fmt.Fprintf(&buf, "// Environment variables:\n")
	fmt.Fprintf(&buf, "//   - CORS_ALLOWED_ORIGINS: comma-separated list of the allowed origins, such as\n")
	fmt.Fprintf(&buf, "//     https://app.example.com; with none, the middleware sets no CORS header\n")
	fmt.Fprintf(&buf, "//   - CORS_ALLOWED_METHODS: allowed HTTP methods (default: GET,POST,PATCH,PUT,DELETE,OPTIONS)\n")
	fmt.Fprintf(&buf, "//   - CORS_ALLOWED_HEADERS: allowed request headers (default: Content-Type,Authorization,If-Match,If-None-Match)\n")
	fmt.Fprintf(&buf, "//\n")
	fmt.Fprintf(&buf, "// A request whose Origin is one of the allowed origins gets that origin back in\n")
	fmt.Fprintf(&buf, "// Access-Control-Allow-Origin, and may read Retry-After; an origin that is not listed gets no CORS header.\n")
	fmt.Fprintf(&buf, "// Each answer carries Vary: Origin, and an OPTIONS preflight gets 204 No Content.\n")
	fmt.Fprintf(&buf, "func NewCORSMiddleware() func(http.Handler) http.Handler {\n")
	fmt.Fprintf(&buf, "\tallowed := map[string]bool{}\n")
	fmt.Fprintf(&buf, "\tfor _, origin := range strings.Split(os.Getenv(\"CORS_ALLOWED_ORIGINS\"), \",\") {\n")
	fmt.Fprintf(&buf, "\t\tif origin = strings.TrimSpace(origin); origin != \"\" {\n")
	fmt.Fprintf(&buf, "\t\t\tallowed[origin] = true\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tallowedMethods := os.Getenv(\"CORS_ALLOWED_METHODS\")\n")
	fmt.Fprintf(&buf, "\tif allowedMethods == \"\" {\n")
	fmt.Fprintf(&buf, "\t\tallowedMethods = \"GET,POST,PATCH,PUT,DELETE,OPTIONS\"\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tallowedHeaders := os.Getenv(\"CORS_ALLOWED_HEADERS\")\n")
	fmt.Fprintf(&buf, "\tif allowedHeaders == \"\" {\n")
	allowed := "Content-Type,Authorization,If-Match,If-None-Match"
	if pooled {
		// Each request of such a service names its tenant (ST-SUP-RC27-OC11).
		allowed += "," + tenantHeader
	}
	fmt.Fprintf(&buf, "\t\tallowedHeaders = %q\n", allowed)
	fmt.Fprintf(&buf, "\t}\n\n")

	fmt.Fprintf(&buf, "\treturn func(next http.Handler) http.Handler {\n")
	fmt.Fprintf(&buf, "\t\tif len(allowed) == 0 {\n")
	fmt.Fprintf(&buf, "\t\t\treturn next\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n")
	fmt.Fprintf(&buf, "\t\t\tw.Header().Add(\"Vary\", \"Origin\")\n")
	fmt.Fprintf(&buf, "\t\t\tif origin := r.Header.Get(\"Origin\"); allowed[origin] {\n")
	fmt.Fprintf(&buf, "\t\t\t\tw.Header().Set(\"Access-Control-Allow-Origin\", origin)\n")
	fmt.Fprintf(&buf, "\t\t\t\tw.Header().Set(\"Access-Control-Allow-Methods\", allowedMethods)\n")
	fmt.Fprintf(&buf, "\t\t\t\tw.Header().Set(\"Access-Control-Allow-Headers\", allowedHeaders)\n")
	fmt.Fprintf(&buf, "\t\t\t\t// A change names in If-Match the version that a read gave in ETag.\n")
	fmt.Fprintf(&buf, "\t\t\t\t// A script of the origin reads after how many seconds to send a refused request again.\n")
	exposed := "Retry-After,ETag"
	if versioned {
		fmt.Fprintf(&buf, "\t\t\t\t// It also reads the end of an earlier version of the API.\n")
		exposed += ",Deprecation,Sunset,Link"
	}
	fmt.Fprintf(&buf, "\t\t\t\tw.Header().Set(\"Access-Control-Expose-Headers\", %q)\n", exposed)
	fmt.Fprintf(&buf, "\t\t\t}\n\n")
	fmt.Fprintf(&buf, "\t\t\tif r.Method == http.MethodOptions {\n")
	fmt.Fprintf(&buf, "\t\t\t\tw.WriteHeader(http.StatusNoContent)\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")
	fmt.Fprintf(&buf, "\t\t\tnext.ServeHTTP(w, r)\n")
	fmt.Fprintf(&buf, "\t\t})\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n")

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting CORS middleware: %w", err)
	}

	return gen.File{
		Path:    path.Join(ns, "cors.go"),
		Content: formatted,
	}, nil
}

// generateValidation produces the validation.go file with OpenAPI request body
// validation middleware. The generated file embeds the openapi.json spec and
// uses kin-openapi to validate POST, PUT, and PATCH request bodies at runtime.
// It reads at most MaxRequestBody bytes of a body and answers a larger body
// with 413; runtime.go declares MaxRequestBody.
//
// withFiles tells that the service has an upload route, whose body, the bytes of a file, the check does not read.
func generateValidation(ns string, withFiles bool, earlier []int) (gen.File, error) {
	bypass := ""
	if withFiles {
		bypass = fmt.Sprintf(" || route.Operation.Extensions[%q] == true", uploadMarker)
	}
	var buf bytes.Buffer
	pkg := path.Base(ns)

	fmt.Fprintf(&buf, "package %s\n\n", pkg)
	fmt.Fprintf(&buf, "import (\n")
	fmt.Fprintf(&buf, "\t\"bytes\"\n")
	fmt.Fprintf(&buf, "\t\"context\"\n")
	fmt.Fprintf(&buf, "\t_ \"embed\"\n")
	fmt.Fprintf(&buf, "\t\"encoding/json\"\n")
	fmt.Fprintf(&buf, "\t\"errors\"\n")
	fmt.Fprintf(&buf, "\t\"fmt\"\n")
	fmt.Fprintf(&buf, "\t\"io\"\n")
	fmt.Fprintf(&buf, "\t\"net/http\"\n")
	fmt.Fprintf(&buf, "\t\"slices\"\n")
	fmt.Fprintf(&buf, "\t\"strconv\"\n")
	fmt.Fprintf(&buf, "\t\"strings\"\n")
	fmt.Fprintf(&buf, "\t\"unicode/utf8\"\n")
	fmt.Fprintf(&buf, "\n")
	fmt.Fprintf(&buf, "\t\"github.com/getkin/kin-openapi/openapi3\"\n")
	fmt.Fprintf(&buf, "\t\"github.com/getkin/kin-openapi/openapi3filter\"\n")
	fmt.Fprintf(&buf, "\t\"github.com/getkin/kin-openapi/routers\"\n")
	fmt.Fprintf(&buf, "\tlegacyrouter \"github.com/getkin/kin-openapi/routers/legacy\"\n")
	fmt.Fprintf(&buf, "\n")
	if len(earlier) > 0 {
		fmt.Fprintf(&buf, "\t%s\n", apiVersionImport)
	}
	fmt.Fprintf(&buf, "\t\"github.com/910-software-solutions/stego/registry/runtime/idempotency\"\n")
	fmt.Fprintf(&buf, ")\n\n")

	// The document of the middleware, validation.json: openapi.json with only what the middleware reads
	// (validationDocument).
	fmt.Fprintf(&buf, "//go:embed validation.json\n")
	fmt.Fprintf(&buf, "var openAPISpec []byte\n\n")
	specParameter, specArgument, sent := "", "", "r"
	if len(earlier) > 0 {
		specParameter, specArgument, sent = "openAPISpec []byte", "openAPISpec", "apiversion.InItsVersion(r)"
		writeEarlierValidation(&buf, earlier)
	}

	// The load of the document is work of the CPU only: NewValidationMiddleware starts it in a goroutine, so it runs
	// while the start of the service waits on the network. The middleware that it gives, which main calls when it
	// builds the handler before it listens, waits for the load and panics on a document that does not load, validate
	// or route, with the text of the panic of the load at the call before. So the process never listens with a
	// broken document.
	fmt.Fprintf(&buf, "// validationRouter is the router of the embedded document, or the text of the panic of a document that does not load.\n")
	fmt.Fprintf(&buf, "type validationRouter struct {\n\trouter  routers.Router\n\tfailure string\n}\n\n")
	fmt.Fprintf(&buf, "// loadValidationRouter loads, validates and routes the embedded document.\n")
	fmt.Fprintf(&buf, "func loadValidationRouter(%s) validationRouter {\n", specParameter)
	fmt.Fprintf(&buf, "\tloader := openapi3.NewLoader()\n")
	fmt.Fprintf(&buf, "\tdoc, err := loader.LoadFromData(openAPISpec)\n")
	fmt.Fprintf(&buf, "\tif err != nil {\n")
	fmt.Fprintf(&buf, "\t\treturn validationRouter{failure: fmt.Sprintf(\"openapi validation: failed to load spec: %%v\", err)}\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\t// Clear servers to avoid validation errors from missing server URLs.\n")
	fmt.Fprintf(&buf, "\tdoc.Servers = nil\n")
	fmt.Fprintf(&buf, "\tif err := doc.Validate(context.Background()); err != nil {\n")
	fmt.Fprintf(&buf, "\t\treturn validationRouter{failure: fmt.Sprintf(\"openapi validation: spec validation failed: %%v\", err)}\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\trouter, err := legacyrouter.NewRouter(doc)\n")
	fmt.Fprintf(&buf, "\tif err != nil {\n")
	fmt.Fprintf(&buf, "\t\treturn validationRouter{failure: fmt.Sprintf(\"openapi validation: failed to create router: %%v\", err)}\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\treturn validationRouter{router: router}\n")
	fmt.Fprintf(&buf, "}\n\n")
	middleware := "NewValidationMiddleware"
	if len(earlier) > 0 {
		middleware = "validationMiddleware"
	}
	fmt.Fprintf(&buf, "// %s creates HTTP middleware that validates request bodies\n", middleware)
	fmt.Fprintf(&buf, "// against the embedded OpenAPI specification using kin-openapi. It starts the load\n")
	fmt.Fprintf(&buf, "// of the document in a goroutine; the middleware that it gives waits for the load\n")
	fmt.Fprintf(&buf, "// when it wraps a handler, and panics when the document does not load.\n")
	fmt.Fprintf(&buf, "func %s(%s) func(http.Handler) http.Handler {\n", middleware, specParameter)
	fmt.Fprintf(&buf, "\tloaded := make(chan validationRouter, 1)\n")
	fmt.Fprintf(&buf, "\tgo func() { loaded <- loadValidationRouter(%s) }()\n", specArgument)
	fmt.Fprintf(&buf, "\treturn func(next http.Handler) http.Handler {\n")
	fmt.Fprintf(&buf, "\t\tresult := <-loaded\n")
	fmt.Fprintf(&buf, "\t\tloaded <- result\n")
	fmt.Fprintf(&buf, "\t\tif result.failure != \"\" {\n")
	fmt.Fprintf(&buf, "\t\t\tpanic(result.failure)\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\treturn validationHandler(result.router, next)\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")
	fmt.Fprintf(&buf, "// validationHandler validates the request bodies of next against the routes of router.\n")
	fmt.Fprintf(&buf, "func validationHandler(router routers.Router, next http.Handler) http.Handler {\n")
	fmt.Fprintf(&buf, "\t{\n")
	fmt.Fprintf(&buf, "\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n")
	fmt.Fprintf(&buf, "\t\t\t// Only validate methods that carry request bodies.\n")
	fmt.Fprintf(&buf, "\t\t\tif r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {\n")
	fmt.Fprintf(&buf, "\t\t\t\tnext.ServeHTTP(w, r)\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	fmt.Fprintf(&buf, "\t\t\troute, pathParams, err := router.FindRoute(%s)\n", sent)
	fmt.Fprintf(&buf, "\t\t\tif err != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\t// No matching route in the spec — pass through to handler.\n")
	fmt.Fprintf(&buf, "\t\t\t\tnext.ServeHTTP(w, r)\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	// The command runtime decodes the body of a command, so the document does not check it (ST-SUP-RC20-OC53). Only
	// the marker true skips the check: a marker false, or one of another type, leaves it on (security review of PR
	// #454, INFO).
	fmt.Fprintf(&buf, "\t\t\tif route.Operation == nil || route.Operation.RequestBody == nil || route.Operation.Extensions[%q] == true%s {\n", commandMarker, bypass)
	fmt.Fprintf(&buf, "\t\t\t\tnext.ServeHTTP(w, r)\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	// The key of a create or a patch is read before the body, as the command runtime reads it (Serve), so a malformed
	// key gets idempotency-key-invalid and an absent required key idempotency-key-missing also when the body is not
	// valid, and each answer from here on to a request with a key carries Idempotency-Kept: 1 (ST-SUP-RC30-OC02,
	// ST-SUP-RC20-OC56; walkthrough 19, W19-U3). The document states the header only on a create and a patch, required
	// when the declaration requires it; the handler reads it again.
	fmt.Fprintf(&buf, "\t\t\t// The Idempotency-Key header is read before the body, as a command reads it (ST-SUP-RC30-OC02).\n")
	fmt.Fprintf(&buf, "\t\t\tif header := route.Operation.Parameters.GetByInAndName(openapi3.ParameterInHeader, \"Idempotency-Key\"); header != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\tkey, err := idempotency.KeyFrom(r.Header, header.Required)\n")
	fmt.Fprintf(&buf, "\t\t\t\tif err != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\t\tkeyMissing(w, r, err)\n")
	fmt.Fprintf(&buf, "\t\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t\t}\n")
	fmt.Fprintf(&buf, "\t\t\t\tif key != \"\" {\n")
	fmt.Fprintf(&buf, "\t\t\t\t\tw.Header().Set(idempotency.KeptHeader, idempotency.KeptValue)\n")
	fmt.Fprintf(&buf, "\t\t\t\t}\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	// Buffer the body so it can be read for validation and restored for the handler.
	fmt.Fprintf(&buf, "\t\t\t// Buffer the body for validation; restore it for the handler.\n")
	fmt.Fprintf(&buf, "\t\t\t// Read at most MaxRequestBody bytes; a larger body gets 413.\n")
	fmt.Fprintf(&buf, "\t\t\tbodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBody))\n")
	fmt.Fprintf(&buf, "\t\t\tif err != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\tif tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {\n")
	fmt.Fprintf(&buf, "\t\t\t\t\thandleError(w, r, errorForStatus(http.StatusRequestEntityTooLarge, \"the request body is larger than the limit\"))\n")
	fmt.Fprintf(&buf, "\t\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t\t}\n")
	fmt.Fprintf(&buf, "\t\t\t\thandleError(w, r, BadRequest(\"failed to read request body\"))\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n")
	fmt.Fprintf(&buf, "\t\t\tr.Body.Close()\n")
	fmt.Fprintf(&buf, "\t\t\tr.Body = io.NopCloser(bytes.NewReader(bodyBytes))\n\n")

	// The schema check builds every failure before parseValidationErrors caps the list, so the count of tokens is
	// bounded first (ST-SUP-RC20-OC21, CWE-770).
	fmt.Fprintf(&buf, "\t\t\tif within, err := withinTokenLimit(bodyBytes); err != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\thandleError(w, r, BadRequest(\"the request body is not valid JSON\"))\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t} else if !within {\n")
	fmt.Fprintf(&buf, "\t\t\t\thandleError(w, r, Validation([]ValidationError{{Message: fmt.Sprintf(\"the request body holds more than %%d JSON values and member names\", MaxBodyTokens)}}))\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	// A patch is a JSON merge patch (RFC 7396): null clears an optional field, whose member the document marks
	// nullable, and a null of a field that the patch cannot clear answers 422 before the schema check, which would
	// answer 400 (decision ST-SUP-Q243).
	fmt.Fprintf(&buf, "\t\t\tif r.Method == http.MethodPatch {\n")
	fmt.Fprintf(&buf, "\t\t\t\tif member := nullRequired(bodyBytes, route.Operation.RequestBody.Value); member != \"\" {\n")
	fmt.Fprintf(&buf, "\t\t\t\t\thandleError(w, r, NullRequired(member))\n")
	fmt.Fprintf(&buf, "\t\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t\t}\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	// Validate request body.
	fmt.Fprintf(&buf, "\t\t\tinput := &openapi3filter.RequestValidationInput{\n")
	fmt.Fprintf(&buf, "\t\t\t\tRequest:    r,\n")
	fmt.Fprintf(&buf, "\t\t\t\tPathParams: pathParams,\n")
	fmt.Fprintf(&buf, "\t\t\t\tRoute:      route,\n")
	fmt.Fprintf(&buf, "\t\t\t\tOptions: &openapi3filter.Options{\n")
	fmt.Fprintf(&buf, "\t\t\t\t\tAuthenticationFunc: openapi3filter.NoopAuthenticationFunc,\n")
	// Every failed member gets its own entry, not only the first (ST-SUP-RC20-OC05).
	fmt.Fprintf(&buf, "\t\t\t\t\tMultiError:         true,\n")
	fmt.Fprintf(&buf, "\t\t\t\t},\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	fmt.Fprintf(&buf, "\t\t\tif err := openapi3filter.ValidateRequestBody(context.Background(), input, route.Operation.RequestBody.Value); err != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\tvalErrors := parseValidationErrors(err)\n")
	fmt.Fprintf(&buf, "\t\t\t\thandleError(w, r, Validation(valErrors))\n")
	fmt.Fprintf(&buf, "\t\t\t\treturn\n")
	fmt.Fprintf(&buf, "\t\t\t}\n\n")

	// Restore body for downstream handlers.
	fmt.Fprintf(&buf, "\t\t\t// Restore body for downstream handlers.\n")
	fmt.Fprintf(&buf, "\t\t\tr.Body = io.NopCloser(bytes.NewReader(bodyBytes))\n")
	fmt.Fprintf(&buf, "\t\t\tnext.ServeHTTP(w, r)\n")
	fmt.Fprintf(&buf, "\t\t})\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// parseValidationErrors extracts per-field validation details from kin-openapi errors. The list has at most
	// MaxValidationErrors entries for failed members, and one more entry that counts the failures it does not list,
	// so a large body cannot make a large problem (ST-SUP-RC20-OC05). An entry carries only the member path and the
	// rule that failed, never the value of the request: an error's own text can quote the value, so it is not used.
	fmt.Fprintf(&buf, "// MaxBodyTokens is the largest number of JSON values and member names that a\n")
	fmt.Fprintf(&buf, "// validated body may hold. The schema check makes one failure for each bad\n")
	fmt.Fprintf(&buf, "// value before the list is capped, so a body with more is refused first.\n")
	fmt.Fprintf(&buf, "const MaxBodyTokens = 10000\n\n")
	fmt.Fprintf(&buf, "// withinTokenLimit reports whether body holds at most MaxBodyTokens JSON values\n")
	fmt.Fprintf(&buf, "// and member names, and gives an error when body is not JSON, so no error passes\n")
	fmt.Fprintf(&buf, "// the limit. Numbers are read as text, so a number out of the range of float64,\n")
	fmt.Fprintf(&buf, "// such as 1e400, is a token and not an error. An empty body holds no token.\n")
	fmt.Fprintf(&buf, "func withinTokenLimit(body []byte) (bool, error) {\n")
	fmt.Fprintf(&buf, "\tdecoder := json.NewDecoder(bytes.NewReader(body))\n")
	fmt.Fprintf(&buf, "\tdecoder.UseNumber()\n")
	fmt.Fprintf(&buf, "\tcount, depth := 0, 0\n")
	fmt.Fprintf(&buf, "\tfor {\n")
	fmt.Fprintf(&buf, "\t\ttoken, err := decoder.Token()\n")
	fmt.Fprintf(&buf, "\t\tif errors.Is(err, io.EOF) && depth == 0 {\n")
	fmt.Fprintf(&buf, "\t\t\treturn true, nil\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\tif errors.Is(err, io.EOF) {\n")
	fmt.Fprintf(&buf, "\t\t\treturn false, io.ErrUnexpectedEOF\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\tif err != nil {\n")
	fmt.Fprintf(&buf, "\t\t\treturn false, err\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\tif delim, ok := token.(json.Delim); ok && (delim == ']' || delim == '}') {\n")
	fmt.Fprintf(&buf, "\t\t\tdepth--\n")
	fmt.Fprintf(&buf, "\t\t\tcontinue\n")
	fmt.Fprintf(&buf, "\t\t} else if ok {\n")
	fmt.Fprintf(&buf, "\t\t\tdepth++\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\tif count++; count > MaxBodyTokens {\n")
	fmt.Fprintf(&buf, "\t\t\treturn false, nil\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	fmt.Fprintf(&buf, "// MaxValidationErrors is the largest number of failed members that a validation problem lists.\n")
	fmt.Fprintf(&buf, "const MaxValidationErrors = 50\n\n")
	fmt.Fprintf(&buf, "// parseValidationErrors extracts per-field validation details from a\n")
	fmt.Fprintf(&buf, "// kin-openapi validation error. It lists at most MaxValidationErrors failures,\n")
	fmt.Fprintf(&buf, "// and then one entry that says how many more it does not list. No entry quotes\n")
	fmt.Fprintf(&buf, "// a value of the request.\n")
	fmt.Fprintf(&buf, "func parseValidationErrors(err error) []ValidationError {\n")
	fmt.Fprintf(&buf, "\tvar result []ValidationError\n")
	fmt.Fprintf(&buf, "\tmore := 0\n\n")
	fmt.Fprintf(&buf, "\t// Unwrap RequestError to get the schema validation error.\n")
	fmt.Fprintf(&buf, "\tvar reqErr *openapi3filter.RequestError\n")
	fmt.Fprintf(&buf, "\tif errors.As(err, &reqErr) && reqErr.Err != nil {\n")
	fmt.Fprintf(&buf, "\t\terr = reqErr.Err\n")
	fmt.Fprintf(&buf, "\t}\n\n")
	fmt.Fprintf(&buf, "\taddSchemaErrors(&result, &more, err)\n\n")
	fmt.Fprintf(&buf, "\tif len(result) == 0 {\n")
	fmt.Fprintf(&buf, "\t\tresult = append(result, ValidationError{Message: \"the request body is not valid\"})\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tif more > 0 {\n")
	fmt.Fprintf(&buf, "\t\tresult = append(result, ValidationError{Message: fmt.Sprintf(\"%%d more failures not listed\", more)})\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\treturn result\n")
	fmt.Fprintf(&buf, "}\n\n")

	// addSchemaErrors helper.
	fmt.Fprintf(&buf, "// addSchemaErrors adds one entry for each schema failure in err. A MultiError, also one nested in another,\n")
	fmt.Fprintf(&buf, "// gives an entry for each failure it holds, so each failed member is listed (ST-SUP-RC20-OC05). Past\n")
	fmt.Fprintf(&buf, "// MaxValidationErrors entries, it only counts the failures in more.\n")
	fmt.Fprintf(&buf, "func addSchemaErrors(result *[]ValidationError, more *int, err error) {\n")
	fmt.Fprintf(&buf, "\tvar multi openapi3.MultiError\n")
	fmt.Fprintf(&buf, "\tif errors.As(err, &multi) {\n")
	fmt.Fprintf(&buf, "\t\tfor _, e := range multi {\n")
	fmt.Fprintf(&buf, "\t\t\taddSchemaErrors(result, more, e)\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\treturn\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tif len(*result) >= MaxValidationErrors {\n")
	fmt.Fprintf(&buf, "\t\t*more++\n")
	fmt.Fprintf(&buf, "\t\treturn\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tvar schemaErr *openapi3.SchemaError\n")
	fmt.Fprintf(&buf, "\tif errors.As(err, &schemaErr) {\n")
	fmt.Fprintf(&buf, "\t\tpointer := schemaErr.JSONPointer()\n")
	// The check of a closed schema names an unknown member only in its reason, so the entry takes the member from
	// there, and names it as the decode of the handler does (ST-SUP-RC20-OC05, ST-SUP-RC20-OC55).
	fmt.Fprintf(&buf, "\t\tif member, ok := unsupportedMember(schemaErr); ok {\n")
	fmt.Fprintf(&buf, "\t\t\tpointer = append(slices.Clone(pointer), member)\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\tfield := strings.Join(pointer, \".\")\n")
	fmt.Fprintf(&buf, "\t\t// The reason names the rule; the error text would also quote the value.\n")
	fmt.Fprintf(&buf, "\t\tmsg := schemaErr.Reason\n")
	fmt.Fprintf(&buf, "\t\tif msg == \"\" {\n")
	fmt.Fprintf(&buf, "\t\t\tmsg = \"the value does not match the schema\"\n")
	fmt.Fprintf(&buf, "\t\t}\n")
	fmt.Fprintf(&buf, "\t\tmsg = integerBound(schemaErr, msg)\n")
	fmt.Fprintf(&buf, "\t\t*result = append(*result, ValidationError{\n")
	fmt.Fprintf(&buf, "\t\t\tField:   field,\n")
	fmt.Fprintf(&buf, "\t\t\tMessage: msg,\n")
	fmt.Fprintf(&buf, "\t\t})\n")
	fmt.Fprintf(&buf, "\t\treturn\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\t// A body that cannot be decoded: the parse error text quotes the value, so only its reason is used.\n")
	fmt.Fprintf(&buf, "\tvar parseErr *openapi3filter.ParseError\n")
	fmt.Fprintf(&buf, "\tif errors.As(err, &parseErr) && parseErr.Reason != \"\" {\n")
	fmt.Fprintf(&buf, "\t\t*result = append(*result, ValidationError{Message: parseErr.Reason})\n")
	fmt.Fprintf(&buf, "\t\treturn\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\t*result = append(*result, ValidationError{Message: \"the request body is not valid\"})\n")
	fmt.Fprintf(&buf, "}\n\n")
	fmt.Fprintf(&buf, "%s", nullRequiredHelper)
	fmt.Fprintf(&buf, "// unsupportedMember gives the member that a closed schema does not take, which the check names only in the\n")
	fmt.Fprintf(&buf, "// reason of its failure: property \"<member>\" is unsupported.\n")
	fmt.Fprintf(&buf, "func unsupportedMember(err *openapi3.SchemaError) (string, bool) {\n")
	fmt.Fprintf(&buf, "\tquoted, found := strings.CutPrefix(err.Reason, \"property \")\n")
	fmt.Fprintf(&buf, "\tquoted, unsupported := strings.CutSuffix(quoted, \" is unsupported\")\n")
	fmt.Fprintf(&buf, "\tif err.SchemaField != \"properties\" || !found || !unsupported {\n")
	fmt.Fprintf(&buf, "\t\treturn \"\", false\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tmember, unquoteErr := strconv.Unquote(quoted)\n")
	// The entry repeats at most 128 bytes of the name, cut on a character boundary (security review of PR #464).
	fmt.Fprintf(&buf, "\tif cut := 128; len(member) > cut {\n")
	fmt.Fprintf(&buf, "\t\tfor cut > 0 && !utf8.RuneStart(member[cut]) {\n\t\t\tcut--\n\t\t}\n")
	fmt.Fprintf(&buf, "\t\tmember = member[:cut]\n\t}\n")
	fmt.Fprintf(&buf, "\treturn member, unquoteErr == nil\n")
	fmt.Fprintf(&buf, "}\n")
	// The check gives a bound in the exponent form of %g, such as 2.147483647e+09; the reason of a bound of an
	// integer schema gives it as an integer (walkthrough 28, MSG-MAX).
	fmt.Fprintf(&buf, "\n// integerBound gives the reason of a minimum or a maximum of an integer schema with the bound as an integer, such\n")
	fmt.Fprintf(&buf, "// as number must be at most 2147483647, where the check gives it as 2.147483647e+09. It gives any other reason as\n")
	fmt.Fprintf(&buf, "// it is.\n")
	fmt.Fprintf(&buf, "func integerBound(err *openapi3.SchemaError, msg string) string {\n")
	fmt.Fprintf(&buf, "\ts := err.Schema\n")
	fmt.Fprintf(&buf, "\tif s == nil || s.Type == nil || !s.Type.Is(openapi3.TypeInteger) {\n")
	fmt.Fprintf(&buf, "\t\treturn msg\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tbound, word := s.Max, \"at most\"\n")
	fmt.Fprintf(&buf, "\tswitch err.SchemaField {\n")
	fmt.Fprintf(&buf, "\tcase \"maximum\":\n")
	fmt.Fprintf(&buf, "\tcase \"minimum\":\n")
	fmt.Fprintf(&buf, "\t\tbound, word = s.Min, \"at least\"\n")
	fmt.Fprintf(&buf, "\tdefault:\n")
	fmt.Fprintf(&buf, "\t\treturn msg\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\tif bound == nil || *bound != float64(int64(*bound)) {\n")
	fmt.Fprintf(&buf, "\t\treturn msg\n")
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "\treturn \"number must be \" + word + \" \" + strconv.FormatInt(int64(*bound), 10)\n")
	fmt.Fprintf(&buf, "}\n")

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting validation: %w", err)
	}

	return gen.File{
		Path:    path.Join(ns, "validation.go"),
		Content: formatted,
	}, nil
}

// generateOpenAPI produces an OpenAPI 3.0 spec as JSON.
func generateOpenAPI(ns string, entities []types.Entity, collections []types.Collection, collectionMap map[string]types.Collection, basePath string, responseFormat, errorTypeBase string, tenants *gen.Tenancy, keys *idempotencyHeader, prefixed func(entity, field string) bool, trees map[string]*query.TreeRead, limited func(pattern string) bool, relations command.Relations, routes ...map[string]map[string]openAPIOperation) (gen.File, error) {
	entityMap := make(map[string]types.Entity, len(entities))
	for _, e := range entities {
		entityMap[e.Name] = e
	}
	referred := referredEntities(entities)

	spec := openAPISpec{
		OpenAPI: "3.0.3",
		Info: openAPIInfo{
			Title:   "Generated API",
			Version: "1.0.0",
		},
		Paths:      make(map[string]openAPIPathItem),
		Components: openAPIComponents{Schemas: make(map[string]openAPISchema)},
	}
	if len(collections) > 0 {
		spec.Components.Schemas[versionSchemaName] = versionSchema()
	}

	// Collect scope fields per entity — these are URL-path-derived fields
	// that should NOT be required in request body schemas (per item 202).
	// Multiple collections may scope the same entity on different fields.
	entityScopeFields := make(map[string]map[string]bool)
	for _, eb := range collections {
		if eb.ScopeField() != "" {
			if entityScopeFields[eb.Entity] == nil {
				entityScopeFields[eb.Entity] = make(map[string]bool)
			}
			entityScopeFields[eb.Entity][eb.ScopeField()] = true
		}
	}

	// Collect implicit fields per entity — these are server-injected fields
	// whose values are determined by the collection, not the client.
	// Exclude from request schemas: if implicit in ANY collection, exclude
	// from the entity-wide CreateRequest schema (conservative).
	entityImplicitFields := make(map[string]map[string]bool)
	for _, eb := range collections {
		for fieldName := range eb.Implicit {
			if entityImplicitFields[eb.Entity] == nil {
				entityImplicitFields[eb.Entity] = make(map[string]bool)
			}
			entityImplicitFields[eb.Entity][fieldName] = true
		}
	}

	// Generate schemas only for entities that have collections. Deduplicate
	// across collections: multiple collections may reference the same entity.
	schemaEmitted := make(map[string]bool)
	for _, eb := range collections {
		if schemaEmitted[eb.Entity] {
			continue
		}
		schemaEmitted[eb.Entity] = true
		e := entityMap[eb.Entity]

		// Response schema: includes ALL fields (used by GET responses).
		schema := openAPISchema{
			Type:       "object",
			Properties: make(map[string]openAPISchema),
		}
		scopeFields := entityScopeFields[eb.Entity]
		var required []string
		for _, f := range e.Fields {
			schema.Properties[f.Name] = fieldToOpenAPISchema(f)
			if keptField(f) {
				// A field that a collection write cannot change is readOnly in the entity schema, which only the
				// responses use: the request check refuses a readOnly member with any value (ST-SUP-RC20-OC47).
				// A secret is writeOnly, which keeps it out of each response, and a schema is never both.
				property := schema.Properties[f.Name]
				property.ReadOnly = !f.Secret()
				property.Description = keptDescription(f, property.Description)
				schema.Properties[f.Name] = property
			}
			// Scope fields are derived from URL path parameters, not the
			// request body — exclude them from the required array.
			// A secret is in no response, and an update that leaves it out keeps it (ST-SUP-RC20-OC48), so the
			// schema of the entity does not require it; the create request does.
			if !f.Optional && !f.Computed && !scopeFields[f.Name] && !f.Secret() {
				required = append(required, f.Name)
			}
		}
		if len(required) > 0 {
			schema.Required = required
		}
		marks := markProperties(e, entities)
		for name, property := range marks {
			schema.Properties[name] = property
		}
		nameMembers(&schema, e, apiVersion(basePath), false)
		if e.WrittenName() == versionSchemaName {
			return gen.File{}, fmt.Errorf("rest-api: the name %s of an entity is that of the version of a row in the API document; give the entity another name", versionSchemaName)
		}
		spec.Components.Schemas[e.WrittenName()] = schema

		// CreateRequest schema: used by POST and PUT(upsert) request bodies. Server-managed fields, scope fields,
		// implicit fields and id are optional members that a client never writes (ST-SUP-RC20-OC20).
		createSchema := openAPISchema{
			Type:       "object",
			Properties: make(map[string]openAPISchema),
		}
		implicitFields := entityImplicitFields[e.Name]
		var createRequired []string
		// The UpdateRequest schema of an entity with a field that a collection write cannot change holds that field
		// as an optional member, not readOnly, which the body may leave out or give with its stored value, so a
		// client that sends back a read row passes the request check (ST-SUP-RC20-OC47).
		updateSchema := openAPISchema{
			Type:       "object",
			Properties: make(map[string]openAPISchema),
		}
		var updateRequired []string
		for _, f := range e.Fields {
			if isServerManaged(f) || scopeFields[f.Name] || implicitFields[f.Name] {
				// A member that the server sets, the path gives or the collection sets is an optional member that a
				// client never writes, so a body that sends back a read row passes the closed schema
				// (ST-SUP-RC20-OC20, ST-SUP-RC20-OC55).
				property := outputOnlyProperty()
				if !isServerManaged(f) {
					property = fieldToOpenAPISchema(f)
					property.Description = joinDescription(property.Description, setByPathDescription(scopeFields[f.Name]))
					property.Default, property.Kept = nil, true
				}
				createSchema.Properties[f.Name] = property
				updateSchema.Properties[f.Name] = property
				continue
			}
			updateSchema.Properties[f.Name] = fieldToOpenAPISchema(f)
			if keptField(f) {
				// The request check writes the default of a member that the body leaves out into the body, which
				// would then give a value other than the stored one: the member has no default here.
				property := updateSchema.Properties[f.Name]
				property.Description = keptUpdateDescription(f, property.Description)
				property.Default, property.Kept = nil, true
				updateSchema.Properties[f.Name] = property
			} else if f.Secret() {
				// No response gives a secret back, so an update that leaves it out, or gives it empty, keeps the stored
				// value (ST-SUP-RC20-OC48): the member is optional, and the request check holds no min_length and no
				// pattern of it, which an empty value would break; the check of the entity holds them on a value
				// that the body gives (walkthrough 14, W14-B4).
				property := updateSchema.Properties[f.Name]
				property.MinLength, property.Pattern = nil, ""
				updateSchema.Properties[f.Name] = property
			} else if !f.Optional {
				updateRequired = append(updateRequired, f.Name)
			}
			// A create stores the default of a field with writable never: the create-request schema holds it as an
			// optional x-kept member with no default, which the body may leave out or give with its default
			// (ST-SUP-RC20-OC45, ST-SUP-RC20-OC47).
			if f.Writable == types.WritableNever {
				property := fieldToOpenAPISchema(f)
				property.Description = keptCreateDescription(f, property.Description)
				property.Default, property.Kept = nil, true
				createSchema.Properties[f.Name] = property
				continue
			}
			createSchema.Properties[f.Name] = fieldToOpenAPISchema(f)
			// A create that leaves out a field with a declared default stores the default, which the decode writes
			// first (presetsDefault, ST-DECL-EN03), so the create-request schema does not require the field
			// (ST-SUP-RC20-OC47; walkthrough 18, step 38).
			if !f.Optional && !presetsDefault(f) {
				createRequired = append(createRequired, f.Name)
			}
		}
		// A create, an update and an upsert take only these members, kind, id and, in the envelope format, href, and
		// refuse each other member (ST-SUP-RC20-OC55).
		for _, request := range []*openAPISchema{&createSchema, &updateSchema} {
			if _, field := request.Properties["kind"]; !field {
				request.Properties["kind"] = openAPISchema{Type: "string", Enum: []string{presentKind(eb, collectionMap, entityMap, basePath)}, Description: "The name of the entity; a body may leave it out."}
			}
			request.Properties["id"] = outputOnlyProperty()
			request.Properties["version"] = outputOnlyProperty()
			for name := range marks {
				request.Properties[name] = outputOnlyProperty()
			}
			if responseFormat == "envelope" {
				if _, field := request.Properties["href"]; !field {
					request.Properties["href"] = outputOnlyProperty()
				}
			}
			request.Closed = true
		}
		if len(createRequired) > 0 {
			createSchema.Required = createRequired
		}
		nameMembers(&createSchema, e, apiVersion(basePath), true)
		spec.Components.Schemas[e.WrittenName()+"CreateRequest"] = createSchema
		if hasUpdateRequest(e) {
			if len(updateRequired) > 0 {
				updateSchema.Required = updateRequired
			}
			nameMembers(&updateSchema, e, apiVersion(basePath), true)
			spec.Components.Schemas[e.WrittenName()+"UpdateRequest"] = updateSchema
		}
	}

	// Generate paths from collections.
	for _, eb := range collections {
		collPath, err := collectionBasePath(eb, collectionMap)
		if err != nil {
			return gen.File{}, err
		}
		fullPath := basePath + collPath
		collectionPath := fullPath
		itemPath := fullPath + "/{id}"

		// Extract parent path parameters from the URL template.
		parentParams := pathParamsToOpenAPI(extractPathParams(collPath))

		collectionOps := make(map[string]openAPIOperation)
		itemOps := make(map[string]openAPIOperation)
		// below are the operations of the paths below a row, by the end of the path.
		below := map[string]map[string]openAPIOperation{}
		// beside are those of the paths below the collection that name no row, such as the top level of a tree.
		beside := map[string]map[string]openAPIOperation{}

		shown := entityMap[eb.Entity].WrittenName()
		collPascal := collectionToPascalCase(eb.Name)
		createRef := "#/components/schemas/" + shown + "CreateRequest"
		updateRef := createRef
		if hasUpdateRequest(entityMap[eb.Entity]) {
			updateRef = "#/components/schemas/" + shown + "UpdateRequest"
		}
		for _, op := range eb.Operations {
			tag := eb.Name
			ref := "#/components/schemas/" + shown

			switch op {
			case types.OpList:
				listParams := append(append([]openAPIParam{}, parentParams...), listQueryParams(entityMap[eb.Entity], eb.Implicit, prefixed, apiVersion(basePath))...)
				// When scope is set without a parent, the scope value is passed
				// as a query parameter — declare it in the OpenAPI spec.
				if len(eb.Scope) > 0 && eb.ParentEntity() == "" {
					listParams = append(listParams, openAPIParam{
						Name:     eb.ScopeField(),
						In:       "query",
						Required: false,
						Schema:   openAPISchema{Type: "string"},
					})
				}
				var listResponseSchema openAPISchema
				if responseFormat == "envelope" {
					itemSchema := envelopeResourceSchema(ref)
					listResponseSchema = openAPISchema{
						Type: "object",
						Properties: map[string]openAPISchema{
							"kind":  {Type: "string"},
							"size":  {Type: "integer"},
							"next":  {Type: "string"},
							"items": {Type: "array", Items: &itemSchema},
						},
					}
				} else {
					itemSchema := rowSchema(ref)
					listResponseSchema = openAPISchema{
						Type:  "array",
						Items: &itemSchema,
					}
				}
				listOp := openAPIOperation{
					Summary:     "List " + shown + " entities via " + eb.Name,
					OperationID: "list" + collPascal,
					Tags:        []string{tag},
					Parameters:  listParams,
					Responses: map[string]openAPIResponse{
						"200": {Description: "Successful response", Content: jsonContent(listResponseSchema)},
					},
				}
				if len(listOp.Parameters) == 0 {
					listOp.Parameters = nil
				}
				if tenants != nil && tenants.Guests != nil {
					listOp.Responses["422"] = openAPIResponse{Description: "Problem share.list_too_large: the caller is a guest of the tenant who may view more than 10,000 entities of the type, or too many of other tenants; read each entity by its ID"}
				}
				if slices.ContainsFunc(entities, func(e types.Entity) bool { return e.Name == eb.Entity && searched(tenants, e) }) {
					addSearchLimited(listOp.Responses)
				}
				collectionOps["get"] = listOp
			case types.OpCreate:
				responseSchema := rowSchema(ref)
				if responseFormat == "envelope" {
					responseSchema = envelopeResourceSchema(ref)
				}
				createOp := openAPIOperation{
					Summary:     "Create " + shown + " via " + eb.Name,
					OperationID: "create" + collPascal,
					Tags:        []string{tag},
					Parameters:  append([]openAPIParam{}, parentParams...),
					RequestBody: &openAPIRequestBody{
						Required: true,
						Content:  jsonContent(openAPISchema{Ref: createRef}),
					},
					Responses: map[string]openAPIResponse{
						"201": {Description: "Created", Content: jsonContent(responseSchema)},
					},
				}
				if len(createOp.Parameters) == 0 {
					createOp.Parameters = nil
				}
				collectionOps["post"] = createOp
			case types.OpRead:
				responseSchema := rowSchema(ref)
				if responseFormat == "envelope" {
					responseSchema = envelopeResourceSchema(ref)
				}
				itemOps["get"] = openAPIOperation{
					Summary:     "Read " + shown + " via " + eb.Name,
					OperationID: "read" + collPascal,
					Tags:        []string{tag},
					Parameters: append(append([]openAPIParam{}, parentParams...), openAPIParam{
						Name:     "id",
						In:       "path",
						Required: true,
						Schema:   openAPISchema{Type: "string"},
					}),
					Responses: map[string]openAPIResponse{
						"200": {Description: "Successful response", Content: jsonContent(responseSchema)},
						"404": {Description: "Not found"},
					},
				}
			case types.OpUpdate:
				responseSchema := rowSchema(ref)
				if responseFormat == "envelope" {
					responseSchema = envelopeResourceSchema(ref)
				}
				itemOps["put"] = openAPIOperation{
					Summary:     "Update " + shown + " via " + eb.Name,
					OperationID: "update" + collPascal,
					Tags:        []string{tag},
					Parameters: append(append([]openAPIParam{}, parentParams...), openAPIParam{
						Name:     "id",
						In:       "path",
						Required: true,
						Schema:   openAPISchema{Type: "string"},
					}),
					RequestBody: &openAPIRequestBody{
						Required: true,
						Content:  jsonContent(openAPISchema{Ref: updateRef}),
					},
					Responses: map[string]openAPIResponse{
						"200": {Description: "Updated", Content: jsonContent(responseSchema)},
					},
				}
			case types.OpDelete:
				itemOps["delete"] = openAPIOperation{
					Summary:     "Delete " + shown + " via " + eb.Name,
					OperationID: "delete" + collPascal,
					Tags:        []string{tag},
					Parameters: append(append([]openAPIParam{}, parentParams...), openAPIParam{
						Name:     "id",
						In:       "path",
						Required: true,
						Schema:   openAPISchema{Type: "string"},
					}),
					Responses: map[string]openAPIResponse{
						"204": {Description: "Deleted"},
					},
				}
				if referred[eb.Entity] {
					itemOps["delete"].Responses["409"] = openAPIResponse{Description: "Conflict. " + inUseDescription +
						". With another code, the row changed during the request"}
				}
			case types.OpUpsert:
				responseSchema := rowSchema(ref)
				if responseFormat == "envelope" {
					responseSchema = envelopeResourceSchema(ref)
				}
				upsertOp := openAPIOperation{
					Summary:     "Upsert " + shown + " via " + eb.Name,
					OperationID: "upsert" + collPascal,
					Tags:        []string{tag},
					Parameters:  append([]openAPIParam{}, parentParams...),
					RequestBody: &openAPIRequestBody{
						Required: true,
						Content:  jsonContent(openAPISchema{Ref: createRef}),
					},
					Responses: map[string]openAPIResponse{
						"200": {Description: "Updated", Content: jsonContent(responseSchema)},
						"201": {Description: "Created", Content: jsonContent(responseSchema)},
						"409": {Description: "Conflict — the row of the key changed during the request, or a row that the caller cannot see holds the key"},
						"503": {Description: upsertPendingDescription},
					},
				}
				if len(upsertOp.Parameters) == 0 {
					upsertOp.Parameters = nil
				}
				collectionOps["put"] = upsertOp
			case types.OpPatch:
				// Build patch request schema with only the patchable fields.
				patchSchema := openAPISchema{
					Type:       "object",
					Properties: make(map[string]openAPISchema),
				}
				entity := entityMap[eb.Entity]
				patchableSet := make(map[string]bool, len(eb.Patchable))
				for _, pf := range eb.Patchable {
					patchableSet[pf] = true
				}
				for _, f := range entity.Fields {
					if patchableSet[f.Name] {
						property := fieldToOpenAPISchema(f)
						// A patch is a JSON merge patch (RFC 7396): null clears an optional field, so its member is
						// nullable; a required field is not, and its null answers 422 (decision ST-SUP-Q243).
						if f.Optional {
							property.Nullable = true
						}
						patchSchema.Properties[f.Name] = property
					}
				}
				// A patch also takes each field that a collection write cannot change, with its stored value, so a
				// client can send back a row that it read (ST-SUP-RC20-OC46); x-kept marks it.
				for _, f := range entity.Fields {
					_, scoped := eb.Scope[f.Name]
					_, implicit := eb.Implicit[f.Name]
					if patchableSet[f.Name] || !keptField(f) || scoped || implicit {
						continue
					}
					property := fieldToOpenAPISchema(f)
					property.Description = keptPatchDescription(f, property.Description)
					property.Default, property.Kept = nil, true
					patchSchema.Properties[f.Name] = property
				}
				// A patch takes only these members and kind, the name of the entity, and refuses each other member
				// (ST-SUP-RC20-OC15, security review of PR #461, M1).
				if _, field := patchSchema.Properties["kind"]; !field {
					patchSchema.Properties["kind"] = openAPISchema{Type: "string", Enum: []string{presentKind(eb, collectionMap, entityMap, basePath)}, Description: "The name of the entity; a patch may leave it out."}
				}
				patchSchema.Closed = true
				nameMembers(&patchSchema, entity, apiVersion(basePath), true)
				patchSchemaName := collPascal + "PatchRequest"
				spec.Components.Schemas[patchSchemaName] = patchSchema

				responseSchema := rowSchema(ref)
				if responseFormat == "envelope" {
					responseSchema = envelopeResourceSchema(ref)
				}
				itemOps["patch"] = openAPIOperation{
					Summary:     "Patch " + shown + " via " + eb.Name,
					OperationID: "patch" + collPascal,
					Tags:        []string{tag},
					Parameters: append(append([]openAPIParam{}, parentParams...), openAPIParam{
						Name:     "id",
						In:       "path",
						Required: true,
						Schema:   openAPISchema{Type: "string"},
					}),
					RequestBody: &openAPIRequestBody{
						Required: true,
						Content:  jsonContent(openAPISchema{Ref: "#/components/schemas/" + patchSchemaName}),
					},
					Responses: map[string]openAPIResponse{
						"200": {Description: "Patched", Content: jsonContent(responseSchema)},
						"404": {Description: "Not found"},
					},
				}
			case types.OpActivity, types.OpViewers:
				feed := revocationHeaders("get", feedOperation(eb, entityMap[eb.Entity], op, tag, collPascal, parentParams))
				below["/"+string(op)] = map[string]openAPIOperation{"get": feed}
			}
		}

		limitReferences(collectionOps, entityMap[eb.Entity], "post", "put")
		limitReferences(itemOps, entityMap[eb.Entity], "put", "patch")
		for method, op := range collectionOps {
			collectionOps[method] = revocationHeaders(method, versionHeaders(method, false, op))
		}
		for method, op := range itemOps {
			itemOps[method] = revocationHeaders(method, versionHeaders(method, true, op))
		}
		if op, ok := collectionOps["post"]; ok {
			collectionOps["post"] = erasable(keys.apply(op, types.OpCreate), entities, []string{eb.Entity}, errorTypeBase)
		}
		if op, ok := itemOps["patch"]; ok {
			itemOps["patch"] = erasable(keys.apply(op, types.OpPatch), entities, []string{eb.Entity}, errorTypeBase)
		}
		if e := entityMap[eb.Entity]; e.Tree != nil {
			for method, operation := range map[string]types.Operation{"post": types.OpCreate, "put": types.OpUpsert} {
				if op, ok := collectionOps[method]; ok {
					collectionOps[method] = treeConflictResponse(e, operation, op)
				}
			}
			for method, operation := range map[string]types.Operation{"patch": types.OpPatch, "put": types.OpUpdate, "delete": types.OpDelete} {
				if op, ok := itemOps[method]; ok {
					itemOps[method] = treeConflictResponse(e, operation, op)
				}
			}
			operations, item := treeOperations(eb, e, fullPath, responseFormat, parentParams, listQueryParams(e, eb.Implicit, prefixed, apiVersion(basePath)), trees[e.Name].Counts)
			if name := treeItemSchema(eb); len(item.AllOf) > 0 {
				if _, taken := spec.Components.Schemas[name]; taken {
					return gen.File{}, fmt.Errorf("the schema %s of the items of the tree of the collection %s is also the schema of an entity or a request; give one of them another name", name, eb.Name)
				}
				spec.Components.Schemas[name] = item
			}
			for path, op := range operations {
				served := map[string]openAPIOperation{"get": revocationHeaders("get", op)}
				if end, ok := strings.CutPrefix(path, itemPath); ok {
					below[end] = served
				} else {
					beside[strings.TrimPrefix(path, collectionPath)] = served
				}
			}
		}
		if e := entityMap[eb.Entity]; meetsArchive(e, entities) {
			for _, ops := range []map[string]openAPIOperation{collectionOps, itemOps} {
				for method, op := range ops {
					if method != "get" {
						ops[method] = archivedConflict(method, op)
					}
				}
			}
		}
		if e := entityMap[eb.Entity]; e.Marked() {
			restore := restoreSchema(e, relations, presentKind(eb, collectionMap, entityMap, basePath), apiVersion(basePath))
			if restore != nil && slices.Contains(eb.Operations, types.OpRestore) {
				spec.Components.Schemas[restoreSchemaName(eb)] = *restore
			}
			for path, ops := range markOperations(eb, e, fullPath, responseFormat, parentParams, listQueryParams(e, eb.Implicit, prefixed, apiVersion(basePath)), restore, keys, entities, errorTypeBase) {
				spec.Paths[path] = openAPIPathItem{Operations: ops}
			}
		}
		if len(collectionOps) > 0 {
			spec.Paths[collectionPath] = openAPIPathItem{Operations: collectionOps}
		}
		if len(itemOps) > 0 {
			spec.Paths[itemPath] = openAPIPathItem{Operations: itemOps}
		}
		for _, f := range entityMap[eb.Entity].FileFields() {
			if servesFiles(eb) {
				for path, operations := range filePaths(eb, entityMap[eb.Entity], f, parentParams, apiVersion(basePath), responseFormat == "envelope") {
					below[path] = operations
				}
			}
		}
		for end, operations := range below {
			spec.Paths[itemPath+end] = openAPIPathItem{Operations: operations}
		}
		for end, operations := range beside {
			spec.Paths[collectionPath+end] = openAPIPathItem{Operations: operations}
		}
		addresses, err := collectionAddresses(eb, collectionMap, entityMap, apiVersion(basePath))
		if err != nil {
			return gen.File{}, err
		}
		addOldAddresses(&spec, basePath, addresses, collectionOps, itemOps, beside, below, shown, collPascal+"PatchRequest", treeItemSchema(eb))
	}

	// The command and query routes of the service (ST-SUP-RC20-OC53).
	for _, r := range routes {
		if err := mergeRoutes(&spec, r); err != nil {
			return gen.File{}, err
		}
	}
	if len(spec.Paths) > 0 {
		spec.Paths[revocationRoute] = openAPIPathItem{Operations: map[string]openAPIOperation{"get": revocationStatusOperation()}}
	}
	if tenants != nil {
		// What the members do with each other in the tenant of the request, and the acceptance, which selects none.
		inTenant, accept := memberOperations(basePath, tenants.Members, tenancy.AdminRelation(tenants.Provisioning))
		shares, ownShares := shareOperations(basePath, tenants.Guests, entities)
		for _, operations := range []map[string]map[string]openAPIOperation{inTenant, shares} {
			if err := mergeRoutes(&spec, operations); err != nil {
				return gen.File{}, err
			}
		}
		requireTenant(&spec, tenants.Members != nil && tenants.Members.Joins())
		for _, operations := range []map[string]map[string]openAPIOperation{accept, ownShares} {
			if err := mergeRoutes(&spec, operations); err != nil {
				return gen.File{}, err
			}
		}
		own := ownTenantOperations(tenancy.SelfService(tenants.Provisioning) != nil, tenants.Members != nil && tenants.Members.Joins())
		if err := mergeRoutes(&spec, ownAccountOperations(strings.TrimSuffix(basePath, "/"), own)); err != nil {
			return gen.File{}, err
		}
	}
	for p, item := range spec.Paths {
		for method, op := range item.Operations {
			if limited != nil && limited(strings.ToUpper(method)+" "+p) {
				addRateLimited(op.Responses)
			}
		}
	}

	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return gen.File{}, fmt.Errorf("marshaling openapi spec: %w", err)
	}

	return gen.File{
		Path:    path.Join(ns, "openapi.json"),
		Content: data,
	}, nil
}

// listQueryParams gives the query parameters of a list of the entity of a collection with the implicit fields.
func listQueryParams(e types.Entity, implicit map[string]string, prefixed func(entity, field string) bool, version int) []openAPIParam {
	var listParams []openAPIParam
	// The list pages by pageSize and the sealed cursor of the query runtime, and orders by orderBy
	// (ST-SUP-RC20-OC38).
	listParams = append(listParams, openAPIParam{
		Name:     "pageSize",
		In:       "query",
		Required: false,
		Schema:   openAPISchema{Type: "integer", Default: 100},
	})
	listParams = append(listParams, openAPIParam{
		Name:        "cursor",
		In:          "query",
		Required:    false,
		Description: "The next value of the previous page",
		Schema:      openAPISchema{Type: "string"},
	})
	listParams = append(listParams, openAPIParam{
		Name:        "orderBy",
		In:          "query",
		Required:    false,
		Description: "Comma-separated list of field_name or field_name asc|desc",
		Schema:      openAPISchema{Type: "string"},
	})
	listParams = append(listParams, openAPIParam{
		Name:        "fields",
		In:          "query",
		Required:    false,
		Description: "Comma-separated field names for sparse fieldset selection",
		Schema:      openAPISchema{Type: "string"},
	})
	listParams = append(listParams, openAPIParam{
		Name:        "search",
		In:          "query",
		Required:    false,
		Description: searchDescription(e, implicit, prefixed, version),
		Schema:      openAPISchema{Type: "string"},
	})
	return listParams
}

// tenantHeader is the header with which a request selects one of the tenants of its person (ST-SUP-RC27-OC11).
const tenantHeader = "Stego-Tenant"

// requireTenant gives each operation of spec the required header Stego-Tenant and its two refusals: each route of the
// document is behind the tenant check of the service, the status of a revocation too (ST-SUP-RC20-OC53). joins tells that
// the people of a company join a tenant, whose tenant then opens with the sign-in of the company.
func requireTenant(spec *openAPISpec, joins bool) {
	forbidden := "problem code tenant.not_provisioned: the caller belongs to no active tenant with the ID of " + tenantHeader
	if joins {
		forbidden += "; or tenant.company_sign_in: the caller came by their company, and this sign-in is not the one of the company"
	}
	for _, item := range spec.Paths {
		for method, op := range item.Operations {
			op.Parameters = append(slices.Clone(op.Parameters), openAPIParam{Name: tenantHeader, In: "header", Required: true,
				Description: "The ID of the tenant of the request, one of those that GET /stego/my-tenants under the base path gives the caller", Schema: openAPISchema{Type: "string"}})
			responses, kept := maps.Clone(op.Responses), false
			for _, response := range op.Responses {
				_, described := response.Headers[keptHeader]
				kept = kept || described
			}
			for status, text := range map[string]string{
				"400": "problem code tenant.required: the header " + tenantHeader + " is absent, given more than once or not 1 to 255 visible ASCII characters",
				"403": forbidden,
			} {
				response := responses[status]
				if response.Description != "" {
					text = response.Description + "; " + text
				}
				response.Description = text
				responses[status] = response
			}
			if op.Responses = responses; kept {
				// The document describes the header on each response of the operation (ST-SUP-RC30-OC08).
				op = withKeptHeader(op)
			}
			item.Operations[method] = op
		}
	}
}

// ownTenantOperations gives the two operations with which a client finds the tenant of its other requests:
// the list of the caller's own tenants (ST-SUP-RC27-OC20) and, with opens, the
// opening of a new one (ST-SUP-RC27-OC19). joins is as for requireTenant. The tenant check exempts both, so they take no Stego-Tenant.
func ownTenantOperations(opens, joins bool) map[string]openAPIOperation {
	one := openAPISchema{Type: "object", Required: []string{"tenant_id"}, Properties: map[string]openAPISchema{"tenant_id": {Type: "string"}}}
	mine := openAPISchema{Type: "object", Required: one.Required, Properties: maps.Clone(one.Properties)}
	if joins {
		mine.Properties["open"] = openAPISchema{Type: "boolean", Description: "False when the tenant opens with the sign-in of the company of the caller only, and not with this one; else not there"}
	}
	operations := map[string]openAPIOperation{"get": {
		Summary:     "List the tenants that the caller belongs to",
		OperationID: "listMyTenants",
		Tags:        []string{"tenants"},
		Responses: map[string]openAPIResponse{
			"200": {Description: "The active tenants of the caller, at most 100, each one a value of the header " + tenantHeader,
				Content: jsonContent(openAPISchema{Type: "object", Required: []string{"account", "items"}, Properties: map[string]openAPISchema{
					"account": {Type: "string", Format: "uuid", Nullable: true, Description: "The account of the caller, or null for a person who has none yet"},
					"items":   {Type: "array", Items: &mine}}})},
			"401": {Description: "Unauthorized"},
			"500": {Description: "Internal error"},
		},
	}}
	if !opens {
		return operations
	}
	operations["post"] = openAPIOperation{
		Summary:     "Open a new tenant, whose first member and administrator the caller is",
		OperationID: "openMyTenant",
		Tags:        []string{"tenants"},
		Parameters: []openAPIParam{
			{Name: "Idempotency-Key", In: "header", Required: true, Description: "A structured string that holds a key, such as a quoted UUID; a second request with the same key gives the same tenant", Schema: openAPISchema{Type: "string"}},
			{Name: "Prefer", In: "header", Description: "wait=N: wait at most N seconds until the caller's grant in the new tenant is written (RFC 7240)", Schema: openAPISchema{Type: "string"}},
		},
		Responses: map[string]openAPIResponse{
			"201": {Description: "The new tenant, whose ID the service made", Content: jsonContent(one)},
			"400": {Description: "Bad request: the Idempotency-Key header is absent or not valid, or the body holds a member"},
			"401": {Description: "Unauthorized"},
			"404": {Description: "Not found: the caller may not open a tenant"},
			"409": {Description: "Conflict: problem code tenant.limit, the caller has opened as many tenants as one person may; tenant.retired, the tenant of this key is retired; or member.limit, the caller belongs to 100 tenants"},
			"500": {Description: "Internal error"},
			"503": {Description: "Service unavailable: problem code tenant.open_busy, the service has as many new tenants in this hour as it takes; send the request again after Retry-After",
				Headers: map[string]openAPIHeader{"Retry-After": {Description: "The seconds after which to send the request again", Schema: openAPISchema{Type: "integer"}}}},
		},
	}
	return operations
}

// ownAccountOperations gives the operations that are the caller's own: tenants, those of ownTenantOperations, and with
// them the read of the caller's account, the addition of a sign-in to it and the end of one (ST-SUP-RC27-OC34). The tenant
// check exempts each, so they take no Stego-Tenant.
func ownAccountOperations(base string, tenants map[string]openAPIOperation) map[string]map[string]openAPIOperation {
	signIn := openAPISchema{Type: "object", Required: []string{"id", "issuer", "attached_at", "works", "this_one"}, Properties: map[string]openAPISchema{
		"id":          {Type: "string", Format: "uuid"},
		"issuer":      {Type: "string", Description: "The issuer of the provider of the sign-in"},
		"name":        {Type: "string", Description: "The name of the provider in the list of the service, when the service has a list"},
		"attached_at": {Type: "string", Format: "date-time"},
		"works":       {Type: "boolean", Description: "False for a provider that the service does not trust now"},
		"this_one":    {Type: "boolean", Description: "True for the sign-in of the request"},
	}}
	account := jsonContent(openAPISchema{Type: "object", Required: []string{"account", "sign_ins", "change_until", "sign_in_max_age"}, Properties: map[string]openAPISchema{
		"account":         {Type: "string", Format: "uuid", Nullable: true, Description: "The account of the caller, or null for a person who has none yet"},
		"sign_ins":        {Type: "array", Items: &signIn},
		"change_until":    {Type: "string", Format: "date-time", Nullable: true, Description: "The time until which the sign-in of the request may change the account, or null when the person must sign in again first"},
		"sign_in_max_age": {Type: "integer", Description: "The most seconds since the sign-in of a request that changes the account, for the max_age of a request to the provider"},
		"open_recovery": {Type: "object", Required: []string{"tenant_id", "ready_at", "expires_at"}, Description: "The open recovery that an administrator made for this account, when there is one. Show it: a person who did not ask for it refuses it",
			Properties: map[string]openAPISchema{"tenant_id": {Type: "string"}, "ready_at": {Type: "string", Format: "date-time", Description: "The time from which the recovery is good"}, "expires_at": {Type: "string", Format: "date-time"}}},
		"recovery": {Type: "object", Required: []string{"at"}, Description: "The last recovery of the account by an administrator, when there was one. Show it: it ended each older sign-in",
			Properties: map[string]openAPISchema{"at": {Type: "string", Format: "date-time"}, "sign_in": {Type: "string", Format: "uuid", Description: "The sign-in that it added; absent when it ended the sign-in of the request, which then opens no account, or a new one"}}}}})
	const recent = "Unauthorized. With the problem code auth.sign_in_not_recent, the sign-in of the request is too old for the change: send the person to a new sign-in, as the challenge says"
	unavailable := openAPIResponse{Description: "Service unavailable: send the request again after Retry-After",
		Headers: map[string]openAPIHeader{"Retry-After": {Description: "The seconds after which to send the request again", Schema: openAPISchema{Type: "integer"}}}}
	return map[string]map[string]openAPIOperation{
		base + tenancy.OpenPath: tenants,
		base + tenancy.MyAccountPath: {"get": {
			Summary:     "Give the account of the caller and its sign-ins",
			OperationID: "getMyAccount",
			Tags:        []string{"account"},
			Responses: map[string]openAPIResponse{
				"200": {Description: "The account of the caller", Content: account},
				"401": {Description: "Unauthorized"},
				"500": {Description: "Internal error"},
				"503": unavailable,
			},
		}},
		base + tenancy.AddSignInPath: {"post": {
			Summary:     "Add one more sign-in to the account of the caller",
			OperationID: "addMySignIn",
			Tags:        []string{"account"},
			RequestBody: &openAPIRequestBody{Required: true, Content: jsonContent(openAPISchema{Type: "object", Required: []string{"token"},
				Properties: map[string]openAPISchema{"token": {Type: "string", WriteOnly: true, Description: "A token of the sign-in to add, from a sign-in that the person made just now"}}})},
			Responses: map[string]openAPIResponse{
				"200": {Description: "The account, which had the sign-in already", Content: account},
				"201": {Description: "The account with the new sign-in", Content: account},
				"400": {Description: "Bad request: problem code account.sign_in_refused, the token of the body is not one of a sign-in of the service; account.sign_in_not_recent, that sign-in is too old; or invalid, the body is not valid"},
				"401": {Description: recent},
				"409": {Description: "Conflict: problem code account.sign_in_taken, the sign-in opens another account that is in use; account.none, the caller has no account; or account.sign_in_limit, the account has as many sign-ins as an account may"},
				"429": {Description: "Too many requests: problem code account.sign_in_changes_limit, the account added as many sign-ins in a day as it may",
					Headers: map[string]openAPIHeader{"Retry-After": {Description: "The seconds after which to send the request again", Schema: openAPISchema{Type: "integer"}}}},
				"500": {Description: "Internal error"},
				"503": unavailable,
			},
		}},
		base + tenancy.DetachSignInPath: {"post": {
			Summary:     "Take a sign-in off the account of the caller",
			OperationID: "detachMySignIn",
			Tags:        []string{"account"},
			Parameters:  pathParamsToOpenAPI([]string{"signInId"}),
			Responses: map[string]openAPIResponse{
				"200": {Description: "The account without the sign-in", Content: account},
				"401": {Description: recent},
				"404": {Description: "Not found: the account has no such sign-in"},
				"409": {Description: "Conflict: problem code account.last_sign_in, no other sign-in of the account works; or account.none, the caller has no account"},
				"500": {Description: "Internal error"},
				"503": unavailable,
			},
		}},
	}
}

// extractPathParams returns the list of {param} placeholders in a URL template,
// excluding {id} which is handled separately by item-level operations.
func extractPathParams(path string) []string {
	var params []string
	for _, segment := range strings.Split(path, "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			name := segment[1 : len(segment)-1]
			if name != "id" {
				params = append(params, name)
			}
		}
	}
	return params
}

// pathParamsToOpenAPI converts path parameter names to OpenAPI parameter objects.
func pathParamsToOpenAPI(names []string) []openAPIParam {
	params := make([]openAPIParam, len(names))
	for i, name := range names {
		params[i] = openAPIParam{
			Name:     name,
			In:       "path",
			Required: true,
			Schema:   openAPISchema{Type: "string"},
		}
	}
	return params
}

// fieldToOpenAPISchema converts a types.Field to an OpenAPI schema.
func fieldToOpenAPISchema(f types.Field) openAPISchema {
	s := openAPISchema{}
	switch f.Type {
	case types.FieldTypeString:
		s.Type = "string"
	case types.FieldTypeInt32:
		s.Type = "integer"
		s.Format = "int32"
	case types.FieldTypeInt64:
		s.Type = "integer"
		s.Format = "int64"
	case types.FieldTypeFloat:
		s.Type = "number"
		s.Format = "float"
	case types.FieldTypeDouble:
		s.Type = "number"
		s.Format = "double"
	case types.FieldTypeBool:
		s.Type = "boolean"
	case types.FieldTypeBytes:
		s.Type = "string"
		s.Format = "byte"
	case types.FieldTypeTimestamp:
		s.Type = "string"
		s.Format = "date-time"
		if f.ClientSetTime() {
			s.Description = "An RFC 3339 time that the client sets, such as 2026-11-14T09:30:00Z; it is stored and answered in UTC."
		}
	case types.FieldTypeEnum:
		s.Type = "string"
		s.Enum = f.Values
	case types.FieldTypeRef:
		s.Type = "string"
	case types.FieldTypeJsonb:
		s.Description = "Arbitrary JSON value"
	case types.FieldTypeFile:
		s = fileSchema(f)
	}
	if f.Computed {
		s.ReadOnly = true
	}
	if f.Secret() {
		// A request sets a secret, and no response gives it back (ST-SUP-RC20-OC48).
		s.WriteOnly = true
		s.Description = "A secret: a request sets it, and no response gives it back. An update that leaves it out, or gives it empty, keeps the stored value."
	}
	// Propagate string constraint attributes.
	if f.MinLength != nil {
		s.MinLength = f.MinLength
	}
	if f.MaxLength != nil {
		s.MaxLength = f.MaxLength
	}
	if f.Pattern != "" {
		s.Pattern = f.Pattern
	}
	// Propagate numeric constraint attributes. A field that an open retype from int32 widens holds the int32 bounds
	// until the contract step (gen.HeldBounds, ST-DECL-Q48).
	if f.Min != nil {
		s.Minimum = f.Min
	}
	if f.Max != nil {
		s.Maximum = f.Max
	}
	if f.HeldMin != nil {
		s.Minimum = f.HeldMin
	}
	if f.HeldMax != nil {
		s.Maximum = f.HeldMax
	}
	if f.Default != nil {
		s.Default = f.Default
	}
	return s
}

// keptField tells whether a collection write keeps the stored value of a field that the client otherwise sets: its
// writable setting is create or never (ST-DECL-EN03). A server-managed field is never written by the client, so its
// setting changes nothing.
func keptField(f types.Field) bool { return f.Kept() && !isServerManaged(f) }

// envelopeMembers are the members that the handler of a collection sets itself beside the fields of an entity: kind,
// which a request body may give only as the name of the entity, and href. The postgres adapter refuses a field named
// id.
var envelopeMembers = []string{"kind", "href"}

// validateEnvelopeMembers refuses each field of an entity that a collection serves whose name is a member of
// envelopeMembers: each create, update, upsert and patch of such an entity would answer 400, and each answer would
// hold the member of the handler and not the field (ST-SUP-RC20-OC52; walkthrough 14, W14-B5). The fault names the
// path of the field, the member and the remedy.
func validateEnvelopeMembers(collections []types.Collection, entities []types.Entity) error {
	served := map[string]string{}
	for _, c := range collections {
		if _, ok := served[c.Entity]; !ok {
			served[c.Entity] = c.Name
		}
	}
	var faults []string
	for ei, e := range entities {
		collection, ok := served[e.Name]
		if !ok {
			continue
		}
		for fi, f := range e.Fields {
			if slices.Contains(envelopeMembers, f.Name) {
				faults = append(faults, fmt.Sprintf("entities[%d].fields[%d].name: the entity %s, which the collection %s serves, has the field %q, and the API sets the member %s of each answer itself%s; give the field another name, and when the base stores it, add a field of another name and drop this one, because a field that keeps its id keeps the API name",
					ei, fi, e.Name, collection, f.Name, f.Name, envelopeEffect(f.Name, e.Name)))
			}
		}
	}
	if len(faults) > 0 {
		return fmt.Errorf("field names that are members of the API (ST-SUP-RC20-OC52):\n  %s", strings.Join(faults, "\n  "))
	}
	return nil
}

// envelopeEffect tells what the member does to a field of its name: a body may give kind only as the entity name, so
// each write with the field fails, and an answer holds the href of the handler and never the field.
func envelopeEffect(member, entity string) string {
	if member == "kind" {
		return ", and refuses each create, update, upsert and patch whose kind is not " + entity
	}
	return ", so no answer holds the field"
}

// hasKeptField tells whether an entity has a field of keptField.
func hasKeptField(e types.Entity) bool { return slices.ContainsFunc(e.Fields, keptField) }

// hasUpdateRequest tells whether the update of an entity takes its own request schema, EntityUpdateRequest, and not
// the create-request schema: an entity with a field of keptField, or with a secret field, which an update may leave
// out (ST-SUP-RC20-OC47, ST-SUP-RC20-OC48).
func hasUpdateRequest(e types.Entity) bool {
	return hasKeptField(e) || slices.ContainsFunc(e.Fields, func(f types.Field) bool { return f.Secret() && !isServerManaged(f) })
}

// keptDescription gives the description of a field of keptField in the entity schema: when the field may be set,
// after the description of its type (ST-SUP-RC20-OC47).
func keptDescription(f types.Field, typeDescription string) string {
	when := "A create sets this field; after that only a command or a worker changes it, and a collection write cannot change it."
	if f.Writable == types.WritableNever {
		when = "Only a command or a worker sets this field; a create stores its default, and a collection write cannot change it."
	}
	if f.Secret() {
		// A kept secret is never compared, so an update must leave it out, also empty (ST-SUP-RC20-OC44).
		return joinDescription("A secret: no response gives it back.", when+" An update must leave it out.")
	}
	return joinDescription(typeDescription, when)
}

// joinDescription gives the description of a type and then the sentence when, each a sentence.
func joinDescription(typeDescription, when string) string {
	if typeDescription == "" {
		return when
	}
	return strings.TrimSuffix(typeDescription, ".") + ". " + when
}

// keptUpdateDescription gives the description of a field of keptField in the update-request schema (ST-SUP-RC20-OC47).
// A secret is never compared with the stored value, so the body must leave it out.
func keptUpdateDescription(f types.Field, typeDescription string) string {
	if f.Secret() {
		// The update of a kept secret refuses each member that names it, also an empty one (ST-SUP-RC20-OC44).
		return "A secret: a create sets it, and no response gives it back. An update cannot take this secret field: the body must leave it out."
	}
	return joinDescription(typeDescription, "An update cannot change this field: the body may leave it out or give its stored value.")
}

// keptCreateDescription gives the description of a field with writable never in the create-request schema
// (ST-SUP-RC20-OC45, ST-SUP-RC20-OC47).
func keptCreateDescription(f types.Field, typeDescription string) string {
	if f.Secret() {
		return "A secret: only a command or a worker sets it. A create cannot take this secret field: the body must leave it out."
	}
	return joinDescription(typeDescription, "Only a command or a worker sets this field, and a create stores its default: the body may leave it out or give its default.")
}

// setByPathDescription gives the sentence of a scope field, which the path gives, or of an implicit field, which the
// collection sets, in a request schema (ST-SUP-RC20-OC23, ST-SUP-RC20-OC55).
func setByPathDescription(scope bool) string {
	if scope {
		return "The path gives this field: the body may leave it out or give the value of the path."
	}
	return "The collection sets this field: the body may leave it out or give the value of the collection."
}

// outputOnlyProperty gives the request member of id, href or a server-managed field: the server sets it and clears
// the value of a body, so the member has no type and no constraint, is nullable, and takes each value that a read
// gives, null too (ST-SUP-RC20-OC17, ST-SUP-RC20-OC55).
func outputOnlyProperty() openAPISchema {
	return openAPISchema{Description: "The server sets this member: a body may give it, as a read gives it, and the server ignores the value.", OutputOnly: true, Nullable: true}
}

// keptPatchDescription gives the description of a field of keptField in a patch-request schema (ST-SUP-RC20-OC46).
func keptPatchDescription(f types.Field, typeDescription string) string {
	if f.Secret() {
		return "A secret: a create sets it, and no response gives it back. A patch cannot take this secret field: the body must leave it out."
	}
	return joinDescription(typeDescription, "A patch cannot change this field: the body may leave it out or give its stored value.")
}

// isServerManaged returns true when a field's value is assigned by the server,
// not the client. Server-managed fields are excluded from request schemas.
// A field is server-managed if any of:
//  1. computed: true — filled by a slot, never client-written
//  2. type: timestamp — server-assigned timestamps
//  3. named "created_by" or "updated_by" — populated from authenticated identity
//  4. named "generation" — server-managed version counter
//  5. type: file — set by its upload route or by a command
//  6. value_from — the subject ID of the caller of the create (ST-DECL-INV119)
func isServerManaged(f types.Field) bool {
	if f.Computed {
		return true
	}
	// A file is set by its upload route or by a command, never by a body (ST-DECL-INV116).
	if f.IsFile() {
		return true
	}
	// A timestamp is server-managed unless the declaration marks it client_set (ST-DECL-Q16).
	if f.Type == types.FieldTypeTimestamp && !f.ClientSetTime() {
		return true
	}
	if f.Name == "created_by" || f.Name == "updated_by" || f.FromCaller() {
		return true
	}
	if f.Name == "generation" {
		return true
	}
	return false
}

// emitClearServerManagedFields emits code that zeroes all server-managed fields
// so that client-supplied values for these fields are discarded. This covers
// computed fields, timestamps, created_by/updated_by, and generation.
func emitClearServerManagedFields(buf *bytes.Buffer, varName string, entity types.Entity) {
	for _, f := range entity.Fields {
		if !isServerManaged(f) {
			continue
		}
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		if f.IsFile() {
			fmt.Fprintf(buf, "\t%s.%s = files.File{}\n", varName, goName)
			continue
		}
		if f.Optional {
			fmt.Fprintf(buf, "\t%s.%s = nil\n", varName, goName)
			continue
		}
		switch goType {
		case "string":
			fmt.Fprintf(buf, "\t%s.%s = \"\"\n", varName, goName)
		case "bool":
			fmt.Fprintf(buf, "\t%s.%s = false\n", varName, goName)
		case "int32", "int64", "float32", "float64":
			fmt.Fprintf(buf, "\t%s.%s = 0\n", varName, goName)
		case "time.Time":
			fmt.Fprintf(buf, "\t%s.%s = time.Time{}\n", varName, goName)
		default:
			fmt.Fprintf(buf, "\t%s.%s = nil\n", varName, goName)
		}
	}
}

// collectAncestors walks the parent chain from the given collection and returns
// all ancestor entity names in top-down order (grandparent before parent).
// Returns an error if a circular parent reference is detected.
func collectAncestors(eb types.Collection, collectionMap map[string]types.Collection) ([]string, error) {
	var ancestors []string
	visited := map[string]bool{eb.Entity: true}
	current := eb
	for current.ParentEntity() != "" {
		if visited[current.ParentEntity()] {
			return nil, fmt.Errorf("circular parent reference detected: %s is an ancestor of itself", current.ParentEntity())
		}
		visited[current.ParentEntity()] = true
		ancestors = append(ancestors, current.ParentEntity())
		parentEB, ok := collectionMap[current.ParentEntity()]
		if !ok {
			break
		}
		current = parentEB
	}
	// Reverse to get top-down order (grandparent first, parent last).
	for i, j := 0, len(ancestors)-1; i < j; i, j = i+1, j-1 {
		ancestors[i], ancestors[j] = ancestors[j], ancestors[i]
	}
	return ancestors, nil
}

// goReservedWords is the set of Go keywords and predeclared identifiers that
// cannot be used as variable names in generated code.
var goReservedWords = map[string]bool{
	// Keywords
	"break": true, "case": true, "chan": true, "const": true, "continue": true,
	"default": true, "defer": true, "else": true, "fallthrough": true, "for": true,
	"func": true, "go": true, "goto": true, "if": true, "import": true,
	"interface": true, "map": true, "package": true, "range": true, "return": true,
	"select": true, "struct": true, "switch": true, "type": true, "var": true,
	// Predeclared identifiers
	"bool": true, "byte": true, "error": true, "int": true, "string": true,
	"true": true, "false": true, "nil": true, "len": true, "cap": true,
	"make": true, "new": true, "append": true, "copy": true, "delete": true,
	"print": true, "println": true, "complex": true, "real": true, "imag": true,
	"close": true, "panic": true, "recover": true,
}

// handlerScopeIdentifiers is the set of identifiers that are in scope inside
// generated handler method bodies and the fills of their commands: the method
// receiver and parameters, the import aliases of a handler file and the local
// variables that the handlers declare. A generated local variable whose name
// matches any of these would redeclare or shadow the identifier, causing a
// compile error.
var handlerScopeIdentifiers = map[string]bool{
	// Method receiver and parameters, and the parameters of a fill.
	"h": true, "w": true, "r": true, "ctx": true, "ch": true, "qh": true, "request": true,
	// Import aliases used in handler files.
	"context": true, "errors": true, "json": true, "fmt": true, "io": true, "http": true, "strconv": true,
	"strings": true, "time": true, "uuid": true, "command": true, "idempotency": true, "query": true,
	"data": true, "slots": true,
	// Local variables of the handlers and their fills.
	"id": true, "err": true, "b": true, "scope": true, "body": true, "key": true, "requestID": true,
	"fingerprint": true, "req": true, "persisted": true, "result": true, "repo": true, "created": true,
	"updated": true, "from": true, "stored": true, "found": true, "allowed": true, "parents": true,
	"refs": true, "parent": true, "patch": true, "limit": true, "order": true, "fields": true, "where": true,
	"after": true, "page": true, "items": true, "value": true, "loaded": true, "next": true,
	"response": true, "slotReq": true, "slotResult": true, "slotErr": true, "slotPayload": true,
	// The parent chain of a scoped collection (ST-SUP-RC20-OC24).
	"chain": true, "ancestor": true, "ancestors": true,
}

// safeVarName returns the given name with a trailing underscore appended if it
// collides with a Go reserved word, predeclared identifier, or function-scoped
// identifier in generated handler methods. This prevents generated code from
// using keywords or shadowing in-scope names as variable names.
func safeVarName(name string) string {
	if goReservedWords[name] || handlerScopeIdentifiers[name] {
		return name + "_"
	}
	return name
}

// reservedTypeNames is the set of identifiers the rest-api generator defines
// unconditionally in the generated package. An entity whose name matches any
// of these produces a redeclaration compile error. The check must happen at
// generation time with a clear diagnostic — downstream compilation would point
// at generated code, giving the user no indication that their entity name is
// the problem.
var reservedTypeNames = map[string]bool{
	"Runtime":               true, // type Runtime struct { ... } in runtime.go
	"AfterSlots":            true, // type AfterSlots struct { ... } in runtime.go
	"NewAfterSlots":         true, // func NewAfterSlots() in runtime.go
	"AfterSlotFailures":     true, // func AfterSlotFailures() in runtime.go
	"AfterSlotsDestination": true, // const AfterSlotsDestination in runtime.go
	"Entities":              true, // func Entities() in runtime.go
	"MaxRequestBody":        true, // const MaxRequestBody in runtime.go
	"ServiceError":          true, // type ServiceError struct { ... } in errors.go
	"ValidationError":       true, // type ValidationError struct { ... } in errors.go
	"NotFound":              true, // func NotFound() in errors.go
	"BadRequest":            true, // func BadRequest() in errors.go
	"Conflict":              true, // func Conflict() in errors.go
	"Validation":            true, // func Validation() in errors.go
	"Unauthorized":          true, // func Unauthorized() in errors.go
	"Forbidden":             true, // func Forbidden() in errors.go
	"InternalError":         true, // func InternalError() in errors.go
}

// checkCollectionNameCollisions verifies that no collection-derived handler type
// name collides with a generator-internal identifier, an entity struct name, or
// another collection's derived type names.
func checkCollectionNameCollisions(collections []types.Collection, entities []types.Entity) error {
	// Build set of entity struct names (emitted in the same package).
	entityNames := make(map[string]bool, len(entities))
	for _, e := range entities {
		entityNames[e.Name] = true
	}

	for _, c := range collections {
		cp := collectionToPascalCase(c.Name)
		handlerName := cp + "Handler"
		ctorName := "New" + cp + "Handler"

		// Check handler type against reserved names.
		if reservedTypeNames[handlerName] {
			return fmt.Errorf("collection %q produces handler type %q which collides with rest-api generator internal identifier; rename the collection", c.Name, handlerName)
		}

		// Check PascalCase collection name against reserved names.
		if reservedTypeNames[cp] {
			return fmt.Errorf("collection %q produces type name %q which collides with rest-api generator internal identifier; rename the collection", c.Name, cp)
		}

		// Check handler type against entity struct names.
		if entityNames[handlerName] {
			return fmt.Errorf("collection %q produces handler type %q which collides with entity struct name %q; rename the collection or entity", c.Name, handlerName, handlerName)
		}

		// Check constructor against entity struct names.
		if entityNames[ctorName] {
			return fmt.Errorf("collection %q produces constructor %q which collides with entity struct name %q; rename the collection or entity", c.Name, ctorName, ctorName)
		}
	}

	// Check cross-collection derived identifier collisions.
	derivedNames := make(map[string]string, len(collections)*2)
	for _, c := range collections {
		cp := collectionToPascalCase(c.Name)
		handlerName := cp + "Handler"
		ctorName := "New" + cp + "Handler"
		if source, ok := derivedNames[handlerName]; ok {
			return fmt.Errorf("collections %q and %q both produce handler type %q; rename one to avoid a redeclaration error", source, c.Name, handlerName)
		}
		derivedNames[handlerName] = c.Name
		derivedNames[ctorName] = c.Name
	}

	return nil
}

// validateCollectionNameUniqueness checks that no collection name appears more
// than once in the collections list.
func validateCollectionNameUniqueness(collections []types.Collection) error {
	seen := make(map[string]int, len(collections))
	var dupes []string
	for _, c := range collections {
		seen[c.Name]++
		if seen[c.Name] == 2 {
			dupes = append(dupes, c.Name)
		}
	}
	if len(dupes) > 0 {
		return fmt.Errorf("duplicate collection names: %s", strings.Join(dupes, ", "))
	}
	return nil
}

// validateFieldReferences checks that scope and upsert_key field-name references
// in collections resolve to actual fields on the referenced entity.
func validateFieldReferences(collections []types.Collection, entityMap map[string]types.Entity) error {
	var errs []string
	for _, eb := range collections {
		entity, ok := entityMap[eb.Entity]
		if !ok {
			continue // handled by the unknown entity check later
		}

		fieldSet := make(map[string]bool, len(entity.Fields))
		for _, f := range entity.Fields {
			fieldSet[f.Name] = true
		}

		if len(eb.Scope) > 0 && !fieldSet[eb.ScopeField()] {
			errs = append(errs, fmt.Sprintf(
				"collection %q references scope field %q, but entity %q has no field with that name",
				eb.Name, eb.ScopeField(), eb.Entity))
		}

		for _, key := range eb.UpsertKey {
			if !fieldSet[key] {
				errs = append(errs, fmt.Sprintf(
					"collection %q references upsert_key field %q, but entity %q has no field with that name",
					eb.Name, key, eb.Entity))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("unresolved field references:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// validateParentReferences verifies that every collection's parent field
// references an entity that has at least one collection in the collectionMap.
// A parent outside the collections means the generator cannot produce a correct
// route — the parent's path segment and path parameter will be missing.
func validateParentReferences(collections []types.Collection, collectionMap map[string]types.Collection) error {
	var errs []string
	for _, eb := range collections {
		if eb.ParentEntity() != "" {
			if _, ok := collectionMap[eb.ParentEntity()]; !ok {
				errs = append(errs, fmt.Sprintf(
					"collection %q references parent entity %q, but no collection exposes %q",
					eb.Name, eb.ParentEntity(), eb.ParentEntity()))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("unresolved parent references:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

func jsonContent(schema openAPISchema) map[string]openAPIMediaType {
	return map[string]openAPIMediaType{
		"application/json": {Schema: schema},
	}
}

// envelopeResourceSchema returns an OpenAPI schema that composes the entity
// reference with the envelope metadata fields (id, kind, href) added by
// presentEntity. Uses allOf to extend the entity schema.
func envelopeResourceSchema(entityRef string) openAPISchema {
	return openAPISchema{
		AllOf: []openAPISchema{
			{Ref: entityRef},
			{
				Type: "object",
				Properties: map[string]openAPISchema{
					"id":   {Type: "string"},
					"kind": {Type: "string"},
					"href": {Type: "string"},
				},
			},
			{Ref: "#/components/schemas/" + versionSchemaName},
		},
	}
}

// versionSchemaName is the name of versionSchema among the components of the document. Each answer with a row refers to
// it, so the document of a service with many collections stays small.
const versionSchemaName = "StegoRowVersion"

// versionSchema gives the schema of the member version of each row that an answer holds (ST-SUP-RC20-OC76).
func versionSchema() openAPISchema {
	return openAPISchema{Type: "object", Required: []string{"version"}, Properties: map[string]openAPISchema{
		"version": {Type: "integer", Format: "int64", Description: "The version of the row, which each change raises. The next change of the row names it in If-Match, in double quotes."},
	}}
}

// rowSchema gives the schema of one row of an answer in the bare format: the entity with its version.
func rowSchema(entityRef string) openAPISchema {
	return openAPISchema{AllOf: []openAPISchema{{Ref: entityRef}, {Ref: "#/components/schemas/" + versionSchemaName}}}
}

// The headers of the version of a row (ST-SUP-RP35).
const (
	ifMatchHeader     = "If-Match"
	ifNoneMatchHeader = "If-None-Match"
	etagHeader        = "ETag"
)

// versionHeaders gives the operation of a collection its part of the version of a row (ST-SUP-RC20-OC76): each answer
// with one row has its ETag, and each change of a stored row takes If-Match, with 428 for a missing and 412 for an old
// version. On an item, an update, a patch and a delete need it. An upsert, the put on the collection, needs it only
// when a row has its key, so the document cannot require it.
func versionHeaders(method string, item bool, op openAPIOperation) openAPIOperation {
	if !item && method == "get" {
		return op
	}
	tag := "The version of the row, such as \"7\": the next change of the row sends it in " + ifMatchHeader
	if method == "get" || method == "post" {
		return withTag(op, tag)
	}
	description := "The version of the row that the change was made on: the " + etagHeader + " of the last read or write of the row, such as \"7\"."
	if !item {
		description += " Leave it out for a row that is not there yet; a row that has the key needs it."
	}
	op = withVersion(op, item, description, tag)
	if !item {
		op.Parameters = append(op.Parameters, openAPIParam{Name: ifNoneMatchHeader, In: "header", Schema: openAPISchema{Type: "string"},
			Description: "The value * makes a new row only: when a row has the key, the answer is 412 with the problem code row.exists, and nothing changes. Send it with the first save of a row, so that a request that is sent again gets a clear answer."})
		op.Responses["412"] = openAPIResponse{Description: op.Responses["412"].Description + ". With the problem code row.exists: a row has the key, and " + ifNoneMatchHeader + " asks for a new one only; read the row"}
	}
	return op
}

// withTag states the ETag of each answer of op that holds a row.
func withTag(op openAPIOperation, description string) openAPIOperation {
	for code, response := range op.Responses {
		if code[0] == '2' && code != "204" {
			response.Headers = maps.Clone(response.Headers)
			if response.Headers == nil {
				response.Headers = map[string]openAPIHeader{}
			}
			response.Headers[etagHeader] = openAPIHeader{Description: description, Schema: openAPISchema{Type: "string"}}
			op.Responses[code] = response
		}
	}
	return op
}

// withVersion states the If-Match of a change of a stored row, its two refusals and the ETag of its answer.
func withVersion(op openAPIOperation, required bool, description, tag string) openAPIOperation {
	op = withTag(op, tag)
	op.Parameters = append(op.Parameters, openAPIParam{Name: ifMatchHeader, In: "header", Required: required, Description: description, Schema: openAPISchema{Type: "string"}, RowVersion: true})
	op.Responses["412"] = openAPIResponse{Description: "Precondition failed, with the problem code row.version_changed: the row has changed since the version that " + ifMatchHeader + " names, or does not exist. Nothing changed; read the row again and make the change on it"}
	op.Responses["428"] = openAPIResponse{Description: "Precondition required, with the problem code row.version_required: the request names no version of the stored row. Nothing changed; send the " + etagHeader + " of the last read in " + ifMatchHeader}
	return op
}

// toPascalCase converts a snake_case string to PascalCase, treating "id" as
// the acronym "ID" per Go conventions.
func toPascalCase(s string) string {
	parts := strings.Split(s, "_")
	for i, p := range parts {
		if strings.EqualFold(p, "id") {
			parts[i] = "ID"
		} else if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}

// fieldTypeToGo maps a types.FieldType to its Go type representation.
func fieldTypeToGo(ft types.FieldType) string {
	switch ft {
	case types.FieldTypeString, types.FieldTypeEnum, types.FieldTypeRef:
		return "string"
	case types.FieldTypeInt32:
		return "int32"
	case types.FieldTypeInt64:
		return "int64"
	case types.FieldTypeFloat:
		return "float32"
	case types.FieldTypeDouble:
		return "float64"
	case types.FieldTypeBool:
		return "bool"
	case types.FieldTypeBytes:
		return "[]byte"
	case types.FieldTypeTimestamp:
		return "time.Time"
	case types.FieldTypeJsonb:
		return "json.RawMessage"
	case types.FieldTypeFile:
		return "files.File"
	}
	return "any"
}

// OpenAPI types for JSON marshaling.

type openAPISpec struct {
	OpenAPI    string                     `json:"openapi"`
	Info       openAPIInfo                `json:"info"`
	Paths      map[string]openAPIPathItem `json:"paths"`
	Components openAPIComponents          `json:"components"`
}

type openAPIInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

type openAPIPathItem struct {
	Operations map[string]openAPIOperation `json:"-"`
}

// MarshalJSON flattens the Operations map into the path item object.
func (p openAPIPathItem) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.Operations)
}

type openAPIOperation struct {
	Summary     string                     `json:"summary"`
	OperationID string                     `json:"operationId"`
	Tags        []string                   `json:"tags,omitempty"`
	Parameters  []openAPIParam             `json:"parameters,omitempty"`
	RequestBody *openAPIRequestBody        `json:"requestBody,omitempty"`
	Responses   map[string]openAPIResponse `json:"responses"`
	// Command marks the operation of a command, whose body the request validation does not check (commandMarker).
	Command bool `json:"x-stego-command,omitempty"`
	// Upload marks an operation whose body is the bytes of a file (uploadMarker).
	Upload bool `json:"x-stego-upload,omitempty"`
	// OldAddress marks an operation at an old address of its collection (ST-SUP-RC20-OC77).
	OldAddress bool `json:"x-stego-old-address,omitempty"`
	// OldNameOf marks an operation of a file field at an old name of the field, and gives the present one
	// (ST-SUP-RC20-OC73).
	OldNameOf   string `json:"x-stego-old-name-of,omitempty"`
	Deprecated  bool   `json:"deprecated,omitempty"`
	Description string `json:"description,omitempty"`
}

type openAPIParam struct {
	Name        string        `json:"name"`
	In          string        `json:"in"`
	Required    bool          `json:"required"`
	Description string        `json:"description,omitempty"`
	Schema      openAPISchema `json:"schema"`
	// RowVersion marks the If-Match of a change of a stored row (openapicontract.RowVersionMark).
	RowVersion bool `json:"x-stego-row-version,omitempty"`
}

type openAPIRequestBody struct {
	Required bool                        `json:"required"`
	Content  map[string]openAPIMediaType `json:"content"`
}

type openAPIMediaType struct {
	Schema openAPISchema `json:"schema"`
}

type openAPIResponse struct {
	Description string                      `json:"description"`
	Headers     map[string]openAPIHeader    `json:"headers,omitempty"`
	Content     map[string]openAPIMediaType `json:"content,omitempty"`
}

// openAPIHeader is a response header of an operation.
type openAPIHeader struct {
	Description string        `json:"description,omitempty"`
	Schema      openAPISchema `json:"schema"`
}

type openAPIComponents struct {
	Schemas map[string]openAPISchema `json:"schemas"`
}

type openAPISchema struct {
	Type        string                   `json:"type,omitempty"`
	Format      string                   `json:"format,omitempty"`
	Description string                   `json:"description,omitempty"`
	Properties  map[string]openAPISchema `json:"properties,omitempty"`
	Required    []string                 `json:"required,omitempty"`
	Items       *openAPISchema           `json:"items,omitempty"`
	Ref         string                   `json:"$ref,omitempty"`
	Enum        []string                 `json:"enum,omitempty"`
	ReadOnly    bool                     `json:"readOnly,omitempty"`
	WriteOnly   bool                     `json:"writeOnly,omitempty"`
	MinLength   *int                     `json:"minLength,omitempty"`
	MaxLength   *int                     `json:"maxLength,omitempty"`
	Pattern     string                   `json:"pattern,omitempty"`
	Minimum     *float64                 `json:"minimum,omitempty"`
	Maximum     *float64                 `json:"maximum,omitempty"`
	Default     any                      `json:"default,omitempty"`
	AllOf       []openAPISchema          `json:"allOf,omitempty"`
	AnyOf       []openAPISchema          `json:"anyOf,omitempty"`
	// AdditionalProperties is the schema of each member of a map, as the protobuf JSON form of a map field writes it.
	AdditionalProperties *openAPISchema `json:"additionalProperties,omitempty"`
	// Sensitive marks a secret member of a command message (ST-SUP-RC20-OC54).
	Sensitive bool `json:"x-sensitive,omitempty"`
	// Opaque marks the root of a command response that holds a google.protobuf.Any, Struct, Value or ListValue member
	// at any depth, whose content the document cannot describe (ST-SUP-RC20-OC54, decision ST-SUP-Q194 (a)).
	Opaque bool `json:"x-stego-opaque,omitempty"`
	// Kept marks a member of a patch request that a collection write cannot change: the body may leave it out or give
	// its stored value, and a client has no reason to send it (ST-SUP-RC20-OC46).
	Kept bool `json:"x-kept,omitempty"`
	// OutputOnly marks a member of a create, update or upsert request that the server sets: the body may give it, as
	// a read gives it, and the server ignores the value (ST-SUP-RC20-OC55).
	OutputOnly bool `json:"x-output-only,omitempty"`
	// Deprecated marks a member that a client no longer uses.
	Deprecated bool `json:"deprecated,omitempty"`
	// OldNameOf marks an old name of the member that it gives, which holds the same value: a request gives one of the
	// two (ST-SUP-RC20-OC73).
	OldNameOf string `json:"x-stego-old-name-of,omitempty"`
	// OldAddress marks a schema that only an operation at an old address uses.
	OldAddress bool `json:"x-stego-old-address,omitempty"`
	// OtherDefault is the default of a member with two names, which has no default of its own (nameMembers).
	OtherDefault any `json:"x-stego-default,omitempty"`
	// Nullable takes null as a value, as an x-output-only member of a request does: a read gives null for an optional
	// field (OpenAPI 3.0).
	Nullable bool `json:"nullable,omitempty"`
	// Closed writes additionalProperties: false, so the object takes no member that Properties does not name (the
	// patch request, ST-SUP-RC20-OC15). It is not written with AdditionalProperties.
	Closed bool `json:"-"`
}

// MarshalJSON writes the schema, with additionalProperties: false when it is Closed and gives no AdditionalProperties.
func (s openAPISchema) MarshalJSON() ([]byte, error) {
	type plain openAPISchema
	data, err := json.Marshal(plain(s))
	if err != nil || !s.Closed || s.AdditionalProperties != nil || len(data) < 2 || data[len(data)-1] != '}' {
		return data, err
	}
	closed := []byte(`"additionalProperties":false}`)
	if len(data) > 2 {
		closed = append([]byte(","), closed...)
	}
	return append(data[:len(data)-1:len(data)-1], closed...), nil
}

// validateCollectionOperations checks that every collection has at least one
// operation. An empty operations list produces an unused handler variable and
// an unused net/http import — both Go compile errors.
func validateCollectionOperations(collections []types.Collection) error {
	var empty []string
	for _, eb := range collections {
		if len(eb.Operations) == 0 {
			empty = append(empty, eb.Name)
		}
	}
	if len(empty) > 0 {
		return fmt.Errorf("collections with no operations: %s; each collection must have at least one operation",
			strings.Join(empty, ", "))
	}
	return nil
}

// validateRouteCollisions detects duplicate effective route paths between
// collections. Collisions cause Go 1.22 ServeMux runtime panics (duplicate
// pattern registrations) and OpenAPI path map overwrites.
func validateRouteCollisions(collections []types.Collection, collectionMap map[string]types.Collection) error {
	type pathOwner struct {
		collection string
		path       string
	}
	// Track collection and item paths separately.
	seen := make(map[string]pathOwner)
	var errs []string

	for _, eb := range collections {
		basePath, err := collectionBasePath(eb, collectionMap)
		if err != nil {
			return err
		}
		collectionPath := basePath
		itemPath := basePath + "/{id}"

		for _, p := range []string{collectionPath, itemPath} {
			// Keep the case-insensitive policy and compare parameter positions.
			// OpenAPI does not permit duplicate paths with different parameter names.
			segments := strings.Split(strings.ToLower(p), "/")
			for i, segment := range segments {
				if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
					segments[i] = "{}"
				}
			}
			key := strings.Join(segments, "/")
			if existing, ok := seen[key]; ok && existing.collection != eb.Name {
				errs = append(errs, fmt.Sprintf(
					"collections %q and %q both resolve to route path %q",
					existing.collection, eb.Name, p))
			} else if !ok {
				seen[key] = pathOwner{collection: eb.Name, path: p}
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("route path collisions:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// validateScopeParentConsistency checks that when both scope and parent are set
// on a collection, the scope field exists on the entity and — when a ref field
// to the parent exists — the scope field matches it.
//
// When the entity has a ref field pointing to the parent, the scope field must
// be that ref field (otherwise the generated list handler filters on the wrong
// field). When no ref field exists (polymorphic ID pattern — the scope field is
// type: string), the scope field still serves as the linking field and its
// existence on the entity is sufficient.
func validateScopeParentConsistency(collections []types.Collection, entityMap map[string]types.Entity) error {
	var errs []string
	for _, eb := range collections {
		if len(eb.Scope) == 0 || eb.ParentEntity() == "" {
			continue
		}
		entity, ok := entityMap[eb.Entity]
		if !ok {
			continue
		}
		// Verify the scope field exists on the entity.
		scopeFieldExists := false
		for _, f := range entity.Fields {
			if f.Name == eb.ScopeField() {
				scopeFieldExists = true
				break
			}
		}
		if !scopeFieldExists {
			errs = append(errs, fmt.Sprintf(
				"collection %q sets scope: %q with parent: %q, but entity %q has no field named %q",
				eb.Name, eb.ScopeField(), eb.ParentEntity(), eb.Entity, eb.ScopeField()))
			continue
		}
		// If a ref field to the parent exists, the scope must match it.
		refFieldName := ""
		for _, f := range entity.Fields {
			if f.Type == types.FieldTypeRef && f.To == eb.ParentEntity() {
				refFieldName = f.Name
				break
			}
		}
		if refFieldName != "" && eb.ScopeField() != refFieldName {
			errs = append(errs, fmt.Sprintf(
				"collection %q sets scope: %q with parent: %q, but %q is not the ref field to %q (which is %q); when both scope and parent are set and a ref field exists, scope must name the entity's ref field to the parent",
				eb.Name, eb.ScopeField(), eb.ParentEntity(), eb.ScopeField(), eb.ParentEntity(), refFieldName))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("scope/parent consistency errors:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// validateCollectionDerivedUniqueness checks that no two collections produce
// the same PascalCase identifier. Two collections like "org-users" and
// "org_users" both produce "OrgUsers", causing colliding handler types, file
// paths, and variable declarations.
func validateCollectionDerivedUniqueness(collections []types.Collection) error {
	seen := make(map[string]string, len(collections)) // PascalCase → original name
	var errs []string
	for _, c := range collections {
		pascal := collectionToPascalCase(c.Name)
		if existing, ok := seen[pascal]; ok {
			errs = append(errs, fmt.Sprintf(
				"collections %q and %q both produce identifier %q; rename one to avoid colliding handler types and file paths in generated code",
				existing, c.Name, pascal))
		} else {
			seen[pascal] = c.Name
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("collection identifier collisions:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// validateOperationUniqueness checks that no collection contains duplicate
// operations. Duplicate operations produce duplicate method declarations (Go
// compile error), duplicate route registrations (Go 1.22 ServeMux runtime
// panic), and duplicate OpenAPI operation entries (silent overwrite).
func validateOperationUniqueness(collections []types.Collection) error {
	var errs []string
	for _, eb := range collections {
		seen := make(map[types.Operation]bool, len(eb.Operations))
		var dupes []string
		for _, op := range eb.Operations {
			if seen[op] {
				// Only report each duplicate once.
				already := false
				for _, d := range dupes {
					if d == string(op) {
						already = true
						break
					}
				}
				if !already {
					dupes = append(dupes, string(op))
				}
			}
			seen[op] = true
		}
		if len(dupes) > 0 {
			errs = append(errs, fmt.Sprintf(
				"collection %q has duplicate operations: %s",
				eb.Name, strings.Join(dupes, ", ")))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("duplicate operations in collections:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// collectionSlotParam describes a single slot operator parameter for a collection handler.
type collectionSlotParam struct {
	FieldName     string // handler struct field name (e.g., "beforeCreateGate")
	InterfaceType string // slot interface type without package qualifier (e.g., "BeforeCreateSlot")
	RequestType   string // slot request type without package qualifier (e.g., "BeforeCreateRequest")
	SlotName      string // raw slot name (e.g., "before_create")
	OperatorKind  string // "Gate", "Chain", or "FanOut"
	HasCaller     bool   // true when the request type has a Caller *Identity field (e.g., BeforeCreateRequest)
	HasEntityStr  bool   // true when the request type has an entity string field (e.g., ValidateRequest)
}

// slotRequestMeta describes which fields a slot's request type contains,
// derived from the slot proto definition. Each before-slot proto defines a
// distinct request message with different fields; emitBeforeSlot uses this
// metadata to populate only the fields that exist on the concrete type.
type slotRequestMeta struct {
	HasCaller    bool // request has Caller *Identity (e.g., before_create)
	HasEntityStr bool // request has entity string (e.g., validate)
}

// knownSlotRequestMeta maps slot names to their request type field metadata,
// derived from the proto definitions in registry/components/rest-api/slots/.
var knownSlotRequestMeta = map[string]slotRequestMeta{
	"before_create":     {HasCaller: true},
	"before_patch":      {HasCaller: true},
	"before_delete":     {HasCaller: true},
	"validate":          {HasEntityStr: true},
	"on_entity_changed": {}, // after-slot: Entity + Action, handled by emitAfterSlot
	"after_create":      {HasCaller: true},
	"after_patch":       {HasCaller: true},
	"after_delete":      {HasCaller: true},
}

// slotPascal converts a snake_case slot name to PascalCase. Must match the
// assembler's snakeToPascal and the slot generator's service naming convention.
// Unlike toPascalCase, it does NOT treat "id" specially — slot names follow
// proto service naming, not Go field naming.
func slotPascal(s string) string {
	parts := strings.Split(s, "_")
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]) + p[1:])
	}
	return b.String()
}

// slotCamel converts a snake_case slot name to camelCase.
func slotCamel(s string) string {
	pascal := slotPascal(s)
	if len(pascal) == 0 {
		return ""
	}
	return strings.ToLower(pascal[:1]) + pascal[1:]
}

// collectCollectionSlotParams collects slot binding parameters for a specific collection.
// The iteration order (bindings in order, gate before chain before fan-out per
// binding) must match buildSlotVarsByCollection in the assembler so that constructor
// parameter positions align with injected arguments.
func collectCollectionSlotParams(collectionName string, bindings []types.SlotDeclaration) []collectionSlotParam {
	var params []collectionSlotParam
	for _, sb := range bindings {
		if sb.Collection != collectionName {
			continue
		}
		sp := slotPascal(sb.Slot)
		sc := slotCamel(sb.Slot)
		ifaceType := sp + "Slot"
		reqType := sp + "Request"
		meta := knownSlotRequestMeta[sb.Slot]

		if len(sb.Gate) > 0 {
			params = append(params, collectionSlotParam{
				FieldName:     sc + "Gate",
				InterfaceType: ifaceType,
				RequestType:   reqType,
				SlotName:      sb.Slot,
				OperatorKind:  "Gate",
				HasCaller:     meta.HasCaller,
				HasEntityStr:  meta.HasEntityStr,
			})
		}
		if len(sb.Chain) > 0 {
			params = append(params, collectionSlotParam{
				FieldName:     sc + "Chain",
				InterfaceType: ifaceType,
				RequestType:   reqType,
				SlotName:      sb.Slot,
				OperatorKind:  "Chain",
				HasCaller:     meta.HasCaller,
				HasEntityStr:  meta.HasEntityStr,
			})
		}
		if len(sb.FanOut) > 0 {
			params = append(params, collectionSlotParam{
				FieldName:     sc + "FanOut",
				InterfaceType: ifaceType,
				RequestType:   reqType,
				SlotName:      sb.Slot,
				OperatorKind:  "FanOut",
				HasCaller:     meta.HasCaller,
				HasEntityStr:  meta.HasEntityStr,
			})
		}
	}
	return params
}

// slotBeforeOps maps slot name to operations where the slot fires BEFORE the
// write, in the fill of the generated command.
var slotBeforeOps = map[string]map[types.Operation]bool{
	"before_create": {types.OpCreate: true},
	"before_patch":  {types.OpPatch: true},
	"before_delete": {types.OpDelete: true},
	"validate":      {types.OpCreate: true, types.OpUpdate: true, types.OpUpsert: true},
}

// slotAfterOps maps slot name to operations where the slot fires AFTER the
// write: the command stages it in its transaction, and the outbox worker runs it
// (ST-SUP-RC20-OC34).
var slotAfterOps = map[string]map[types.Operation]bool{
	"on_entity_changed": {
		types.OpCreate: true,
		types.OpUpdate: true,
		types.OpDelete: true,
		types.OpUpsert: true,
		types.OpPatch:  true,
	},
	"after_create": {types.OpCreate: true},
	"after_patch":  {types.OpPatch: true},
	"after_delete": {types.OpDelete: true},
}

// slotsForOp returns the slot params that fire before and after a given operation.
func slotsForOp(op types.Operation, params []collectionSlotParam) (before, after []collectionSlotParam) {
	for _, p := range params {
		if ops, ok := slotBeforeOps[p.SlotName]; ok && ops[op] {
			before = append(before, p)
		}
		if ops, ok := slotAfterOps[p.SlotName]; ok && ops[op] {
			after = append(after, p)
		}
	}
	return
}

// emitBeforeSlot emits code that calls a slot operator before the main operation.
// On error or non-Ok result, the handler returns an error response. The request
// is populated with the decoded entity variable so that fills can inspect the
// entity being processed. A nil guard wraps the invocation so that when no fills
// are wired, the handler degrades to passthrough semantics.
func emitBeforeSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityVarName string, entity types.Entity, check slotCheck) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)
	// Pre-compute string values for optional (pointer) fields so the map
	// literal uses meaningful values rather than Go debug output from %v.
	for _, f := range entity.Fields {
		if !f.Optional {
			continue
		}
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		localVar := f.Name + "Val"
		switch goType {
		case "string":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = *%s.%s\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		case "json.RawMessage":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = string(*%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		case "[]byte":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = string(*%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		default:
			// For numeric, bool, time.Time: dereference pointer before Sprintf.
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = fmt.Sprintf(\"%%v\", *%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		}
	}
	// Build populated request with entity data for the fill.
	// Fields are conditional on the slot's proto-defined request type
	// (checklist item 46: polymorphic struct literal emission).
	fmt.Fprintf(buf, "\t\tslotReq := &%s.%s{\n", slotsAlias, param.RequestType)
	fmt.Fprintf(buf, "\t\t\tInput: &%s.CreateRequest{\n", slotsAlias)
	fmt.Fprintf(buf, "\t\t\t\tEntity: %q,\n", entity.Name)
	fmt.Fprintf(buf, "\t\t\t\tFields: map[string]string{\n")
	for _, f := range entity.Fields {
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		if f.Optional {
			fmt.Fprintf(buf, "\t\t\t\t\t%q: %s,\n", f.Name, f.Name+"Val")
		} else {
			fmt.Fprintf(buf, "\t\t\t\t\t%q: %s,\n", f.Name, fieldToStringExpr(entityVarName, goName, goType))
		}
	}
	fmt.Fprintf(buf, "\t\t\t\t},\n")
	fmt.Fprintf(buf, "\t\t\t},\n")
	if param.HasCaller {
		emitCallerField(buf)
	}
	if param.HasEntityStr {
		// Populate Entity string field for slots that need the entity name
		// (e.g., ValidateRequest has an entity string identifying which
		// entity is being validated).
		fmt.Fprintf(buf, "\t\t\tEntity: %q,\n", entity.Name)
	}
	fmt.Fprintf(buf, "\t\t}\n")
	check(buf, param.FieldName)
}

// slotCheck writes the handling of the result of a before slot: the generated command's fill returns it
// (ST-SUP-RC20-OC37).
type slotCheck func(buf *bytes.Buffer, fieldName string)

// emitBeforeDeleteSlot emits code that calls a before_delete slot operator.
// The before_delete proto has a different structure from before_create: it has
// entity (string), entity_id (string), and caller (*Identity) — no Input field.
// The delete handler has the entity ID from the path but no decoded entity struct.
func emitBeforeDeleteSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityName string, check slotCheck) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)
	fmt.Fprintf(buf, "\t\tslotReq := &%s.%s{\n", slotsAlias, param.RequestType)
	fmt.Fprintf(buf, "\t\t\tEntity: %q,\n", entityName)
	fmt.Fprintf(buf, "\t\t\tEntityID: id,\n")
	if param.HasCaller {
		emitCallerField(buf)
	}
	fmt.Fprintf(buf, "\t\t}\n")
	check(buf, param.FieldName)
}

// emitBeforePatchSlot emits code that calls a before_patch slot operator.
// The before_patch proto has: entity (string), patch_fields (map<string,string>),
// existing_entity (map<string,string>), caller (*Identity) and cleared_fields
// (map<string,bool>). A member that the body gives as null clears its optional
// field (decision ST-SUP-Q243): patch_fields holds it with the value "" and
// cleared_fields holds it with true, so a gate sees a clear and can refuse it
// (ST-SUP-RC20-OC15-T09). The patch handler
// has both the decoded patch request (pointer fields indicating which fields are
// being modified) and the stored entity, which the fill locked.
// IMPORTANT: This must be called BEFORE patch fields are applied to the entity
// variable, so that existing_entity reflects the pre-patch state from storage.
func emitBeforePatchSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityVarName string, entity types.Entity, patchFields []types.Field, check slotCheck) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)

	// Build patch_fields map from the members the client sent: each non-nil
	// patch pointer field, and each optional field that a null clears.
	// Patch fields are always pointer-typed in the PatchRequest struct, so we
	// dereference the pointer before converting to string.
	fmt.Fprintf(buf, "\t\tpatchFieldsMap := map[string]string{}\n")
	fmt.Fprintf(buf, "\t\tclearedFieldsMap := map[string]bool{}\n")
	for _, f := range patchFields {
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		fmt.Fprintf(buf, "\t\tif patch.%s != nil {\n", goName)
		fmt.Fprintf(buf, "\t\t\tpatchFieldsMap[%q] = %s\n", f.Name, patchFieldToStringExpr(goName, goType))
		emitClearedSlotField(buf, f, "patchFieldsMap")
		fmt.Fprintf(buf, "\t\t}\n")
	}

	// Pre-compute string values for optional (pointer) fields on the existing
	// entity so the map literal uses meaningful values, not Go debug output.
	for _, f := range entity.Fields {
		if !f.Optional {
			continue
		}
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		localVar := f.Name + "ExVal"
		switch goType {
		case "string":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = *%s.%s\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		case "json.RawMessage", "[]byte":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = string(*%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		default:
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = fmt.Sprintf(\"%%v\", *%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		}
	}

	// Build existing_entity map from the fetched entity variable (all fields).
	fmt.Fprintf(buf, "\t\texistingEntityMap := map[string]string{\n")
	for _, f := range entity.Fields {
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		if f.Optional {
			fmt.Fprintf(buf, "\t\t\t%q: %s,\n", f.Name, f.Name+"ExVal")
		} else {
			fmt.Fprintf(buf, "\t\t\t%q: %s,\n", f.Name, fieldToStringExpr(entityVarName, goName, goType))
		}
	}
	fmt.Fprintf(buf, "\t\t}\n")

	fmt.Fprintf(buf, "\t\tslotReq := &%s.%s{\n", slotsAlias, param.RequestType)
	fmt.Fprintf(buf, "\t\t\tEntity: %q,\n", entity.Name)
	fmt.Fprintf(buf, "\t\t\tPatchFields: patchFieldsMap,\n")
	fmt.Fprintf(buf, "\t\t\tExistingEntity: existingEntityMap,\n")
	fmt.Fprintf(buf, "\t\t\tClearedFields: clearedFieldsMap,\n")
	if param.HasCaller {
		emitCallerField(buf)
	}
	fmt.Fprintf(buf, "\t\t}\n")
	check(buf, param.FieldName)
}

// emitClearedSlotField continues the if of a non-nil patch pointer of an optional field with the branch of a
// member that the body gives as null: the field goes in fields with the value "" and in clearedFieldsMap with true,
// so a before_patch or an after_patch slot sees each field that the patch clears (decision ST-SUP-Q243). A required
// field cannot be cleared, so it gets no branch.
func emitClearedSlotField(buf *bytes.Buffer, f types.Field, fields string) {
	if !f.Optional {
		return
	}
	fmt.Fprintf(buf, "\t\t} else if patch.cleared[%q] {\n", f.Name)
	fmt.Fprintf(buf, "\t\t\t%s[%q] = \"\"\n", fields, f.Name)
	fmt.Fprintf(buf, "\t\t\tclearedFieldsMap[%q] = true\n", f.Name)
}

// emitCallerField emits the Caller field of a slot request struct literal: the
// verified identity of the request (ST-SUP-RP13).
func emitCallerField(buf *bytes.Buffer) {
	fmt.Fprintf(buf, "\t\t\tCaller: callerIdentity(r.Context()),\n")
}

// afterFailure writes the answer of an after slot whose call failed, inside the if of slotErr.
type afterFailure func(buf *bytes.Buffer, param collectionSlotParam)

// dispatchAfterSlot routes after-slot emission to the correct emitter based on
// slot name. Lifecycle after-slots (after_create, after_patch, after_delete)
// receive rich request data; the legacy on_entity_changed slot
// receives only {Entity, Action}.
func dispatchAfterSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityVarName string, entity types.Entity, op types.Operation, patchFields []types.Field, fail afterFailure) {
	switch param.SlotName {
	case "after_create":
		emitAfterCreateSlot(buf, slotsAlias, param, entityVarName, entity, fail)
	case "after_patch":
		emitAfterPatchSlot(buf, slotsAlias, param, entityVarName, entity, patchFields, fail)
	case "after_delete":
		emitAfterDeleteSlot(buf, slotsAlias, param, entity.Name, fail)
	default:
		// Legacy after-slot (on_entity_changed): minimal {Entity, Action} request.
		emitAfterSlot(buf, slotsAlias, param, entity.Name, op, fail)
	}
}

// emitAfterSlot emits code that calls a slot operator after the main operation,
// before the HTTP response is written. The request is populated with the entity
// name and the operation that triggered the slot. A nil guard wraps the invocation
// so that when no fills are wired, the handler degrades to passthrough semantics.
func emitAfterSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityName string, op types.Operation, fail afterFailure) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)
	fmt.Fprintf(buf, "\t\tif _, slotErr := h.%s.Evaluate(r.Context(), &%s.%s{Entity: %q, Action: %q}); slotErr != nil {\n",
		param.FieldName, slotsAlias, param.RequestType, entityName, string(op))
	fail(buf, param)
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t}\n")
}

// emitAfterCreateSlot emits code that calls an after_create slot operator
// after the write. The proto request
// has: entity (string), persisted_fields (map<string,string>), caller (*Identity).
// The persisted entity variable is in scope after the write.
func emitAfterCreateSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityVarName string, entity types.Entity, fail afterFailure) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)
	// Pre-compute string values for optional (pointer) fields.
	for _, f := range entity.Fields {
		if !f.Optional {
			continue
		}
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		localVar := f.Name + "AfterVal"
		switch goType {
		case "string":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = *%s.%s\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		case "json.RawMessage", "[]byte":
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = string(*%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		default:
			fmt.Fprintf(buf, "\t\t%s := \"\"\n", localVar)
			fmt.Fprintf(buf, "\t\tif %s.%s != nil {\n", entityVarName, goName)
			fmt.Fprintf(buf, "\t\t\t%s = fmt.Sprintf(\"%%v\", *%s.%s)\n", localVar, entityVarName, goName)
			fmt.Fprintf(buf, "\t\t}\n")
		}
	}
	fmt.Fprintf(buf, "\t\tafterReq := &%s.%s{\n", slotsAlias, param.RequestType)
	fmt.Fprintf(buf, "\t\t\tEntity: %q,\n", entity.Name)
	fmt.Fprintf(buf, "\t\t\tPersistedFields: map[string]string{\n")
	for _, f := range entity.Fields {
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		if f.Optional {
			fmt.Fprintf(buf, "\t\t\t\t%q: %s,\n", f.Name, f.Name+"AfterVal")
		} else {
			fmt.Fprintf(buf, "\t\t\t\t%q: %s,\n", f.Name, fieldToStringExpr(entityVarName, goName, goType))
		}
	}
	fmt.Fprintf(buf, "\t\t\t},\n")
	if param.HasCaller {
		emitCallerField(buf)
	}
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t\tif _, slotErr := h.%s.Evaluate(r.Context(), afterReq); slotErr != nil {\n", param.FieldName)
	fail(buf, param)
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t}\n")
}

// emitAfterPatchSlot emits code that calls an after_patch slot operator after
// a successful patch. The proto request has: entity (string),
// updated_fields (map<string,string>), caller (*Identity) and cleared_fields
// (map<string,bool>). The updated_fields map contains only the fields that were
// actually modified by the patch (the non-nil pointer fields from the patch
// request, captured after applying them to the entity so values reflect
// post-merge state), and each optional field that a null cleared, with the value
// "" and true in cleared_fields (decision ST-SUP-Q243, ST-SUP-RC20-OC15-T10).
func emitAfterPatchSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityVarName string, entity types.Entity, patchFields []types.Field, fail afterFailure) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)
	// Build updated_fields map from non-nil patch pointer fields.
	// At this point, patch fields have already been applied to the entity
	// variable, so we read from the entity to get post-merge values.
	fmt.Fprintf(buf, "\t\tupdatedFieldsMap := map[string]string{}\n")
	fmt.Fprintf(buf, "\t\tclearedFieldsMap := map[string]bool{}\n")
	for _, f := range patchFields {
		goName := toPascalCase(f.Name)
		goType := fieldTypeToGo(f.Type)
		fmt.Fprintf(buf, "\t\tif patch.%s != nil {\n", goName)
		// Read from the entity variable (post-merge state) rather than from
		// the patch pointer, since the entity reflects the final persisted value.
		if f.Optional {
			// Optional fields on the entity are pointers; the patch set them
			// non-nil, so the entity's field should also be non-nil after merge.
			switch goType {
			case "string":
				fmt.Fprintf(buf, "\t\t\tupdatedFieldsMap[%q] = *%s.%s\n", f.Name, entityVarName, goName)
			case "json.RawMessage", "[]byte":
				fmt.Fprintf(buf, "\t\t\tupdatedFieldsMap[%q] = string(*%s.%s)\n", f.Name, entityVarName, goName)
			default:
				fmt.Fprintf(buf, "\t\t\tupdatedFieldsMap[%q] = fmt.Sprintf(\"%%v\", *%s.%s)\n", f.Name, entityVarName, goName)
			}
		} else {
			fmt.Fprintf(buf, "\t\t\tupdatedFieldsMap[%q] = %s\n", f.Name, fieldToStringExpr(entityVarName, goName, goType))
		}
		emitClearedSlotField(buf, f, "updatedFieldsMap")
		fmt.Fprintf(buf, "\t\t}\n")
	}
	fmt.Fprintf(buf, "\t\tafterReq := &%s.%s{\n", slotsAlias, param.RequestType)
	fmt.Fprintf(buf, "\t\t\tEntity: %q,\n", entity.Name)
	fmt.Fprintf(buf, "\t\t\tUpdatedFields: updatedFieldsMap,\n")
	fmt.Fprintf(buf, "\t\t\tClearedFields: clearedFieldsMap,\n")
	if param.HasCaller {
		emitCallerField(buf)
	}
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t\tif _, slotErr := h.%s.Evaluate(r.Context(), afterReq); slotErr != nil {\n", param.FieldName)
	fail(buf, param)
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t}\n")
}

// emitAfterDeleteSlot emits code that calls an after_delete slot operator after
// a successful deletion. The proto request has: entity (string),
// deleted_entity_id (string), caller (*Identity). Only the entity ID is
// available; the full entity data no longer exists.
func emitAfterDeleteSlot(buf *bytes.Buffer, slotsAlias string, param collectionSlotParam, entityName string, fail afterFailure) {
	fmt.Fprintf(buf, "\tif h.%s != nil {\n", param.FieldName)
	fmt.Fprintf(buf, "\t\tafterReq := &%s.%s{\n", slotsAlias, param.RequestType)
	fmt.Fprintf(buf, "\t\t\tEntity: %q,\n", entityName)
	fmt.Fprintf(buf, "\t\t\tDeletedEntityID: id,\n")
	if param.HasCaller {
		emitCallerField(buf)
	}
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t\tif _, slotErr := h.%s.Evaluate(r.Context(), afterReq); slotErr != nil {\n", param.FieldName)
	fail(buf, param)
	fmt.Fprintf(buf, "\t\t}\n")
	fmt.Fprintf(buf, "\t}\n")
}

// fieldToStringExpr returns a Go expression that converts the given entity field
// to a string value for inclusion in a slot request's Fields map.
func fieldToStringExpr(varName, goFieldName, goType string) string {
	switch goType {
	case "string":
		return varName + "." + goFieldName
	case "[]byte", "json.RawMessage":
		return "string(" + varName + "." + goFieldName + ")"
	case "files.File":
		// A slot gets the state of a file, and nothing else of it.
		return varName + "." + goFieldName + ".State()"
	default:
		// For numeric, bool, time.Time, and other types, use fmt.Sprintf.
		return "fmt.Sprintf(\"%v\", " + varName + "." + goFieldName + ")"
	}
}

// patchFieldToStringExpr returns a Go expression that converts a dereferenced
// patch field pointer to a string value. Patch fields are always pointer-typed
// in the PatchRequest struct; this function assumes the caller has already
// checked that the pointer is non-nil.
func patchFieldToStringExpr(goFieldName, goType string) string {
	switch goType {
	case "string":
		return "*patch." + goFieldName
	case "[]byte", "json.RawMessage":
		return "string(*patch." + goFieldName + ")"
	default:
		// For numeric, bool, time.Time, and other types, use fmt.Sprintf.
		return "fmt.Sprintf(\"%v\", *patch." + goFieldName + ")"
	}
}

// collectionToPascalCase converts a kebab-case or snake_case collection name
// to PascalCase for Go type names. E.g., "org-users" → "OrgUsers".
func collectionToPascalCase(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool {
		return r == '-' || r == '_'
	})
	var b strings.Builder
	for _, p := range parts {
		if len(p) > 0 {
			b.WriteString(strings.ToUpper(p[:1]) + p[1:])
		}
	}
	return b.String()
}

// collectionToSnakeCase converts a kebab-case collection name to snake_case
// for file names. E.g., "org-users" → "org_users".
func collectionToSnakeCase(name string) string {
	return strings.ReplaceAll(name, "-", "_")
}

// collectionToCamelCase converts a kebab-case collection name to camelCase
// for variable names. E.g., "org-users" → "orgUsers".
func collectionToCamelCase(name string) string {
	pascal := collectionToPascalCase(name)
	if len(pascal) == 0 {
		return ""
	}
	return strings.ToLower(pascal[:1]) + pascal[1:]
}

// needsFmtForSlotFields returns true if any entity field requires fmt.Sprintf
// for string conversion in slot request population.
func needsFmtForSlotFields(entity types.Entity) bool {
	for _, f := range entity.Fields {
		goType := fieldTypeToGo(f.Type)
		if f.Optional {
			// Optional pointer fields: only numeric/bool/time types need fmt.Sprintf
			// for dereferenced conversion. string and json.RawMessage/[]byte use
			// direct dereference or string() conversion.
			switch goType {
			case "string", "[]byte", "json.RawMessage":
				// These don't need fmt.
			default:
				return true
			}
			continue
		}
		switch goType {
		case "string", "[]byte", "json.RawMessage", "files.File":
			// These don't need fmt.
		default:
			return true
		}
	}
	return false
}

// validateParentRefFields checks that every collection with a parent
// declaration has a linking field to the parent entity. When the collection
// declares a scope, the scope field IS the linking field (validated separately
// by validateScopeParentConsistency). When no scope is declared, the entity
// must have exactly one ref field pointing to the parent — the parent-only
// code path uses parentRefFieldName to discover it.
//
// This distinction supports polymorphic ID patterns: a field like resource_id
// can be type: string (referencing multiple parent entity types) while the
// collection's scope declaration names which parent entity a given collection
// targets. The ref-field requirement only applies to the parent-without-scope
// case where the generator must discover the linking field by type.
func validateParentRefFields(collections []types.Collection, entityMap map[string]types.Entity) error {
	var errs []string
	for _, eb := range collections {
		if eb.ParentEntity() == "" {
			continue
		}
		// When scope is set, the scope field is the parent-linking field.
		// validateScopeParentConsistency checks it exists on the entity.
		if len(eb.Scope) > 0 {
			continue
		}
		entity, ok := entityMap[eb.Entity]
		if !ok {
			continue // handled by the unknown entity check later
		}
		var matches []string
		for _, f := range entity.Fields {
			if f.Type == types.FieldTypeRef && f.To == eb.ParentEntity() {
				matches = append(matches, f.Name)
			}
		}
		if len(matches) == 0 {
			errs = append(errs, fmt.Sprintf(
				"entity %q declares parent %q but has no field of type ref with to: %q",
				eb.Entity, eb.ParentEntity(), eb.ParentEntity()))
		} else if len(matches) > 1 {
			errs = append(errs, fmt.Sprintf(
				"entity %q has multiple ref fields pointing to parent %q: %s; the parent relationship is ambiguous — use a single ref field per parent entity",
				eb.Entity, eb.ParentEntity(), strings.Join(matches, ", ")))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("parent ref field errors:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// generateDiscovery produces a Go source file with an HTTP handler for
// discovery endpoints: OpenAPI spec, OpenAPI UI, and service metadata.
// The handler embeds the generated openapi.json and serves it alongside
// a Swagger UI HTML page and a metadata JSON endpoint listing top-level
// (unscoped) collections.
func generateDiscovery(ns string, serviceName string, basePath string, collections []types.Collection, collectionMap map[string]types.Collection) (gen.File, error) {
	var buf bytes.Buffer
	pkg := path.Base(ns)
	metaBytes, err := discoveryMetadata(serviceName, basePath, collections, collectionMap)
	if err != nil {
		return gen.File{}, err
	}

	fmt.Fprintf(&buf, "package %s\n\n", pkg)
	fmt.Fprintf(&buf, "import (\n")
	fmt.Fprintf(&buf, "\t_ \"embed\"\n")
	fmt.Fprintf(&buf, "\t\"net/http\"\n")
	fmt.Fprintf(&buf, ")\n\n")

	// Embed the OpenAPI spec for the discovery endpoint.
	fmt.Fprintf(&buf, "//go:embed openapi.json\n")
	fmt.Fprintf(&buf, "var discoveryOpenAPISpec []byte\n\n")

	// Swagger UI HTML template.
	fmt.Fprintf(&buf, "const swaggerUIHTML = `<!DOCTYPE html>\n")
	fmt.Fprintf(&buf, "<html>\n")
	fmt.Fprintf(&buf, "<head>\n")
	fmt.Fprintf(&buf, "  <title>API Documentation</title>\n")
	fmt.Fprintf(&buf, "  <meta charset=\"utf-8\"/>\n")
	fmt.Fprintf(&buf, "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&buf, "  <link rel=\"stylesheet\" href=\"https://unpkg.com/swagger-ui-dist@5/swagger-ui.css\">\n")
	fmt.Fprintf(&buf, "</head>\n")
	fmt.Fprintf(&buf, "<body>\n")
	fmt.Fprintf(&buf, "  <div id=\"swagger-ui\"></div>\n")
	fmt.Fprintf(&buf, "  <script src=\"https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js\"></script>\n")
	fmt.Fprintf(&buf, "  <script>\n")
	fmt.Fprintf(&buf, "    SwaggerUIBundle({\n")
	fmt.Fprintf(&buf, "      url: window.location.pathname.replace(/\\/openapi\\.html$/, '/openapi'),\n")
	fmt.Fprintf(&buf, "      dom_id: '#swagger-ui',\n")
	fmt.Fprintf(&buf, "    });\n")
	fmt.Fprintf(&buf, "  </script>\n")
	fmt.Fprintf(&buf, "</body>\n")
	fmt.Fprintf(&buf, "</html>`\n\n")

	// DiscoveryHandler struct.
	fmt.Fprintf(&buf, "// DiscoveryHandler serves unauthenticated discovery endpoints:\n")
	fmt.Fprintf(&buf, "// OpenAPI spec, Swagger UI, and service metadata.\n")
	fmt.Fprintf(&buf, "type DiscoveryHandler struct {\n")
	fmt.Fprintf(&buf, "\tmetadata []byte\n")
	fmt.Fprintf(&buf, "}\n\n")

	// NewDiscoveryHandler constructor.
	fmt.Fprintf(&buf, "// NewDiscoveryHandler creates a handler for the discovery endpoints.\n")
	fmt.Fprintf(&buf, "// The metadata is computed at generation time and embedded in the binary.\n")
	fmt.Fprintf(&buf, "func NewDiscoveryHandler() *DiscoveryHandler {\n")
	fmt.Fprintf(&buf, "\treturn &DiscoveryHandler{\n")
	fmt.Fprintf(&buf, "\t\tmetadata: []byte(`%s`),\n", string(metaBytes))
	fmt.Fprintf(&buf, "\t}\n")
	fmt.Fprintf(&buf, "}\n\n")

	// ServeOpenAPI handler.
	fmt.Fprintf(&buf, "// ServeOpenAPI serves the generated OpenAPI 3.0 JSON spec.\n")
	fmt.Fprintf(&buf, "func (h *DiscoveryHandler) ServeOpenAPI(w http.ResponseWriter, r *http.Request) {\n")
	fmt.Fprintf(&buf, "\tw.Header().Set(\"Content-Type\", \"application/json\")\n")
	fmt.Fprintf(&buf, "\tw.Write(discoveryOpenAPISpec)\n")
	fmt.Fprintf(&buf, "}\n\n")

	// ServeOpenAPIUI handler.
	fmt.Fprintf(&buf, "// ServeOpenAPIUI serves a Swagger UI HTML page that renders the OpenAPI spec.\n")
	fmt.Fprintf(&buf, "func (h *DiscoveryHandler) ServeOpenAPIUI(w http.ResponseWriter, r *http.Request) {\n")
	fmt.Fprintf(&buf, "\tw.Header().Set(\"Content-Type\", \"text/html\")\n")
	fmt.Fprintf(&buf, "\tw.Write([]byte(swaggerUIHTML))\n")
	fmt.Fprintf(&buf, "}\n\n")

	// ServeMetadata handler.
	fmt.Fprintf(&buf, "// ServeMetadata serves the service metadata JSON with collection discovery.\n")
	fmt.Fprintf(&buf, "func (h *DiscoveryHandler) ServeMetadata(w http.ResponseWriter, r *http.Request) {\n")
	fmt.Fprintf(&buf, "\tw.Header().Set(\"Content-Type\", \"application/json\")\n")
	fmt.Fprintf(&buf, "\tw.Write(h.metadata)\n")
	fmt.Fprintf(&buf, "}\n")

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting discovery: %w", err)
	}

	return gen.File{
		Path:    path.Join(ns, "discovery.go"),
		Content: formatted,
	}, nil
}

// idempotencyHeader is what the OpenAPI document states of the Idempotency-Key header (ST-SUP-RC30-OC01): the
// operations that require it, and the problem type URIs of its 400, 409 and 422 responses. Nil states nothing.
type idempotencyHeader struct {
	required                      map[types.Operation]bool
	missing, invalid, busy, reuse string
}

// idempotencyKeys reads the declaration's idempotency setting when the idempotency component is in the service,
// and gives nil otherwise. The problem types join the slugs of github.com/910-software-solutions/stego/registry/runtime/idempotency to the problem base.
func idempotencyKeys(ctx gen.Context) *idempotencyHeader {
	if ctx.Idempotency == nil || ctx.PeerNamespaces["idempotency"] == "" {
		return nil
	}
	keys := &idempotencyHeader{required: map[types.Operation]bool{},
		missing: ctx.ErrorTypeBase + "idempotency-key-missing",
		invalid: ctx.ErrorTypeBase + "idempotency-key-invalid",
		busy:    ctx.ErrorTypeBase + "idempotency-key-in-progress",
		reuse:   ctx.ErrorTypeBase + "idempotency-key-reused"}
	for _, op := range ctx.Idempotency.RequiredOn {
		keys.required[op] = true
	}
	return keys
}

// apply adds the Idempotency-Key header parameter to a create or patch operation, required when Required on names
// the operation and accepted otherwise, with its 400, 409 and 422 problem responses. A GET, PUT or DELETE
// operation never gets it, because the service ignores the key there. With no idempotency component (k nil), the
// handler still keeps the key that a request gives, so the parameter is there, not required (ST-SUP-RC20-OC56).
func (k *idempotencyHeader) apply(op openAPIOperation, operation types.Operation) openAPIOperation {
	if k == nil {
		return optionalKey(op)
	}
	op.Parameters = append(append([]openAPIParam{}, op.Parameters...), openAPIParam{
		Name:        "Idempotency-Key",
		In:          "header",
		Required:    k.required[operation],
		Description: "A structured string of 1 to 255 characters. A retry with the same key and body gets the stored response with Idempotent-Replayed: true.",
		Schema:      openAPISchema{Type: "string"},
	})
	responses := make(map[string]openAPIResponse, len(op.Responses)+3)
	for code, response := range op.Responses {
		responses[code] = response
	}
	responses["400"] = openAPIResponse{Description: "Problem " + k.missing + ": the Idempotency-Key header is absent; problem " + k.invalid +
		": the header is not one structured string of 1 to 255 characters"}
	busy := openAPIResponse{Description: "Problem " + k.busy + ": a request with this key is not complete"}
	if other, ok := responses["409"]; ok && strings.Contains(other.Description, referenceFullCode) {
		busy.Description += ". " + other.Description
	}
	responses["409"] = busy
	responses["422"] = openAPIResponse{Description: "Problem " + k.reuse + ": the key was used with another request"}
	op.Responses = responses
	return withKeptHeader(op)
}

// keptHeader is the response header that tells that the service keeps the Idempotency-Key of the request
// (ST-SUP-RC30-OC08, ST-SUP-RC32-OC27).
const keptHeader = "Idempotency-Kept"

// withKeptHeader describes the header Idempotency-Kept on each response of an operation that keeps the key of its
// request: a create and a patch with the idempotency component, and a command. The service writes it on each answer
// to a request with a key, a problem and a 5xx answer too, so a client of another release than the service knows
// from the answer that a second request with the same key is safe (ST-SUP-RC04-OC34).
func withKeptHeader(op openAPIOperation) openAPIOperation {
	responses := make(map[string]openAPIResponse, len(op.Responses))
	for code, response := range op.Responses {
		headers := make(map[string]openAPIHeader, len(response.Headers)+1)
		for name, header := range response.Headers {
			headers[name] = header
		}
		headers[keptHeader] = openAPIHeader{Description: "1 when the request carries an Idempotency-Key that the service keeps, so a second request with the same key and body is safe; absent when the request has no key",
			Schema: openAPISchema{Type: "string", Enum: []string{"1"}}}
		response.Headers = headers
		responses[code] = response
	}
	op.Responses = responses
	return op
}

// optionalKey adds the Idempotency-Key header parameter, not required, to a create or a patch operation of a service
// with no idempotency component, with the 400 and 422 responses of the key and the header Idempotency-Kept on each
// response: the handler keeps the key that the request gives, gives the stored answer to a second request with the
// key and the same body, and refuses another body with the key (ST-SUP-RC20-OC56). A generated client then takes the key as a parameter of the operation
// (ST-SUP-RC06-OC10).
func optionalKey(op openAPIOperation) openAPIOperation {
	op.Parameters = append(append([]openAPIParam{}, op.Parameters...), openAPIParam{
		Name:        "Idempotency-Key",
		In:          "header",
		Description: "A structured string of 1 to 255 characters, such as a quoted UUID. A second request with the same key and body gets the stored response with Idempotent-Replayed: true; with no key, the request runs once.",
		Schema:      openAPISchema{Type: "string"},
	})
	responses := make(map[string]openAPIResponse, len(op.Responses)+2)
	for code, response := range op.Responses {
		responses[code] = response
	}
	if _, set := responses["400"]; !set {
		responses["400"] = openAPIResponse{Description: "Bad request: the body or the Idempotency-Key header is not valid"}
	}
	responses["422"] = openAPIResponse{Description: "The Idempotency-Key was used with another request"}
	op.Responses = responses
	return withKeptHeader(op)
}

// erasedType is the problem type URI of a stored answer that a delete closed, under the problem base of the service.
func erasedType(base string) string {
	if base == "" {
		return "about:blank"
	}
	return base + "idempotency-answer-erased"
}

// erasable adds the 410 of a closed answer to an operation that keeps the Idempotency-Key, when its answer can hold a
// row of an entity with a pii field: a delete of the row, or an update that empties such a field, closes the stored
// answer (ST-SUP-RP07-LC14, ST-SUP-RC30-OC02).
func erasable(op openAPIOperation, entities []types.Entity, names []string, base string) openAPIOperation {
	if !command.ReadsPII(entities, names) {
		return op
	}
	gone := op.Responses["410"]
	text := "Problem " + erasedType(base) + ": the first request with this key ran, and its answer is no longer kept, because the row was deleted or changed since; the request does not run again"
	if gone.Description != "" {
		text = gone.Description + "; " + text
	}
	gone.Description = text
	responses := make(map[string]openAPIResponse, len(op.Responses)+1)
	for code, response := range op.Responses {
		responses[code] = response
	}
	responses["410"] = gone
	op.Responses = responses
	return withKeptHeader(op)
}

// revocationRoute is the path of the revocation status route that the runtime wiring registers beside the collection
// routes, outside the base path (ST-SUP-RC29-OC18).
const revocationRoute = "/authz/revocations/{id}"

// The revocation headers of the runtime data path (ST-SUP-Q119): a write that enqueued a tuple answers
// Authz-Revocation and Authz-Revocation-Location, and a read or a list takes Authz-Revocation-After and answers the
// state it read in Authz-Revocation.
const (
	revocationHeader         = "Authz-Revocation"
	revocationLocationHeader = "Authz-Revocation-Location"
	revocationAfterHeader    = "Authz-Revocation-After"
)

// revocationStates are the states of a revocation that Authz-Revocation and the status route give.
var revocationStates = []string{"pending", "complete", "parked", "failed", "expired"}

// revocationHeaders adds the revocation headers to an operation of a collection, as ST-SUP-RC20-OC43 states them: a
// get, a read or a list, takes the optional request headers Authz-Revocation-After and Prefer, answers 400 to a value
// that is no revocation, and answers the state in Authz-Revocation; each write takes the same request headers and
// 400 (ST-SUP-RC20-OC49), and answers Authz-Revocation and Authz-Revocation-Location on each success when it
// enqueued a tuple.
func revocationHeaders(method string, op openAPIOperation) openAPIOperation {
	responses := make(map[string]openAPIResponse, len(op.Responses)+1)
	for code, response := range op.Responses {
		if code[0] == '2' {
			headers := make(map[string]openAPIHeader, len(response.Headers)+2)
			for name, header := range response.Headers {
				headers[name] = header
			}
			if method == "get" {
				headers[revocationHeader] = openAPIHeader{Description: "The state of the revocation that " + revocationAfterHeader + " names, or unknown when it is not one of the caller's own; absent with no " + revocationAfterHeader,
					Schema: openAPISchema{Type: "string", Enum: append(slices.Clone(revocationStates), "unknown")}}
			} else {
				headers[revocationHeader] = openAPIHeader{Description: "pending when the write enqueued a relationship tuple; absent when it enqueued none",
					Schema: openAPISchema{Type: "string", Enum: []string{"pending"}}}
				headers[revocationLocationHeader] = openAPIHeader{Description: "The path of the status of the write's revocation under " + revocationRoute + "; absent when the write enqueued no tuple",
					Schema: openAPISchema{Type: "string"}}
			}
			response.Headers = headers
		}
		responses[code] = response
	}
	op.Responses = responses
	// A read or a list waits for the caller's revocation before it shows the write (ST-SUP-RC20-OC43), and a write
	// before it decides, such as the create of a child after the create of its parent (ST-SUP-RC20-OC49).
	description := "The identity of the caller's own revocation, or its " + revocationLocationHeader + " path: the request waits until the revocation is no longer pending, within Prefer: wait=N and the wait cap, and then shows the write"
	if method != "get" {
		description = "The identity of the caller's own revocation, or its " + revocationLocationHeader + " path, such as of the create of the parent: the write waits until the revocation is no longer pending, within Prefer: wait=N and the wait cap, and then decides on its tuples"
	}
	op.Parameters = append(op.Parameters,
		openAPIParam{Name: revocationAfterHeader, In: "header", Required: false,
			Description: description,
			Schema:      openAPISchema{Type: "string"}},
		openAPIParam{Name: "Prefer", In: "header", Required: false, Description: "wait=N: wait at most N seconds for the revocation (RFC 7240)", Schema: openAPISchema{Type: "string"}})
	if _, ok := op.Responses["400"]; !ok {
		op.Responses["400"] = openAPIResponse{Description: "Bad request: the " + revocationAfterHeader + " header is not the identity of a revocation, or the request is not valid"}
	}
	addRevocationPending(op.Responses)
	return op
}

// The waiter limits of the runtime (ST-SUP-RP06-LC24, ST-SUP-RP06-LC26) that the answer of a call over a limit
// names: the defaults of authz.DefaultWaiters, authz.DefaultTenantWaiters and authz.DefaultPrincipalWaiters, and
// authz.SharedWaitCallers. A test reads them in the source of the runtime.
const (
	defaultWaiters          = 100
	defaultTenantWaiters    = 10
	defaultPrincipalWaiters = 4
	sharedWaitCallers       = 16
)

// revocationPendingDescription is the description of the answer 503 revocation_pending of a request that names a
// revocation in Authz-Revocation-After (decision ST-SUP-Q238 (b), (d)).
var revocationPendingDescription = "Service unavailable. With the problem code revocation_pending: the revocation that " +
	revocationAfterHeader + " names was still pending, and the request did not wait for it because the service " +
	"already waits for as many revocations as its waiter limits let it (by default " + fmt.Sprint(defaultWaiters) +
	" waits in all, " + fmt.Sprint(defaultTenantWaiters) + " of one tenant and " + fmt.Sprint(defaultPrincipalWaiters) +
	" of one caller; the requests of one caller for one revocation share one wait, at most " +
	fmt.Sprint(sharedWaitCallers) + " of them). The request did not run, so the " +
	"answer is not final: send it again after Retry-After (1 second). " + revocationHeader + " is pending, or unknown " +
	"for a revocation that the caller did not make. Without this code, the database or the authorization provider " +
	"could not serve the request now; send it again after Retry-After."

// upsertPendingDescription is the description of the answer 503 revocation_pending of an upsert that names no
// revocation (ST-SUP-RC20-OC13, decision ST-SUP-Q307 (a)). addRevocationPending adds the description of one that does.
const upsertPendingDescription = "Service unavailable. With the problem code revocation_pending: a row that the caller " +
	"cannot see holds the key, a write of the caller was still pending, and the upsert did not wait for it because the " +
	"service already waits for as many revocations as its waiter limits let it. Nothing was written, so the answer is " +
	"not final: send the upsert again after Retry-After"

// addRevocationPending adds the answer 503 revocation_pending, with its headers Retry-After and Authz-Revocation, to
// the responses of an operation that takes Authz-Revocation-After (decision ST-SUP-Q238 (b), (d)).
func addRevocationPending(responses map[string]openAPIResponse) {
	response := responses["503"]
	if response.Description == "" {
		response.Description = revocationPendingDescription
	} else {
		response.Description += "; or " + revocationPendingDescription
	}
	headers := make(map[string]openAPIHeader, len(response.Headers)+2)
	for name, header := range response.Headers {
		headers[name] = header
	}
	headers["Retry-After"] = openAPIHeader{Description: "The seconds after which to send the request again: 1 for revocation_pending",
		Schema: openAPISchema{Type: "integer"}}
	headers[revocationHeader] = openAPIHeader{Description: "pending for revocation_pending, or unknown for a revocation that the caller did not make",
		Schema: openAPISchema{Type: "string", Enum: []string{"pending", "unknown"}}}
	response.Headers = headers
	responses["503"] = response
}

// revocationStatusOperation is the operation of the revocation status route (ST-SUP-RC29-OC17, ST-SUP-RC29-OC19).
func revocationStatusOperation() openAPIOperation {
	state := openAPIHeader{Description: "The state of the revocation", Schema: openAPISchema{Type: "string", Enum: revocationStates}}
	return openAPIOperation{
		Summary:     "Read the state of the caller's own revocation",
		OperationID: "readRevocation",
		Tags:        []string{"authz"},
		Parameters: []openAPIParam{
			{Name: "id", In: "path", Required: true, Description: "The identity of the revocation", Schema: openAPISchema{Type: "string", Format: "uuid"}},
			{Name: "Prefer", In: "header", Required: false, Description: "wait=N: wait at most N seconds, and at most the wait cap, while the revocation is pending (RFC 7240)", Schema: openAPISchema{Type: "string"}},
		},
		Responses: map[string]openAPIResponse{
			"200": {Description: "The state of the revocation",
				Headers: map[string]openAPIHeader{revocationHeader: state,
					"Preference-Applied": {Description: "wait=N with the seconds that the route allowed", Schema: openAPISchema{Type: "string"}}},
				Content: jsonContent(openAPISchema{Type: "object", Required: []string{"id", "state"}, Properties: map[string]openAPISchema{
					"id": {Type: "string", Format: "uuid"}, "state": {Type: "string", Enum: revocationStates}}})},
			"401": {Description: "Unauthorized"},
			"404": {Description: "Not found: no revocation of the caller has the identity"},
		},
	}
}

// nullRequiredHelper finds, in the body of a patch, the first member in byte order whose value is null and whose
// property in the request schema is not nullable: a required field, which a JSON merge patch cannot clear (decision
// ST-SUP-Q243). kind and a kept member (x-kept) are left to the schema check, as they are not fields that the patch
// changes.
const nullRequiredHelper = `// nullRequired gives the first member in byte order of a patch body whose value is null and whose property in
// the request schema is not nullable, or "" when there is none or the body is not a JSON object. A patch is a JSON
// merge patch (RFC 7396): null clears an optional field, and a required field cannot be cleared (decision
// ST-SUP-Q243). kind and a kept member (x-kept) are not fields that the patch changes, so the schema check answers
// them.
func nullRequired(body []byte, request *openapi3.RequestBody) string {
	if request == nil {
		return ""
	}
	media := request.Content.Get("application/json")
	if media == nil || media.Schema == nil || media.Schema.Value == nil {
		return ""
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return ""
	}
	found := ""
	for member, value := range members {
		if member == "kind" || strings.TrimSpace(string(value)) != "null" {
			continue
		}
		property := media.Schema.Value.Properties[member]
		if property == nil || property.Value == nil || property.Value.Nullable || property.Value.Extensions["x-kept"] == true {
			continue
		}
		if found == "" || member < found {
			found = member
		}
	}
	return found
}

`

// searchDescription is the description of the search parameter of a list of the entity: conditions field = value
// joined by and, and field ^= 'text', which matches the start of a string field in any case, on each public string
// field in the search that is not implicit and has a prefix index (prefixed, ST-SUP-RC20-OC60, decision ST-SUP-Q244).
func searchDescription(e types.Entity, implicit map[string]string, prefixed func(entity, field string) bool, version int) string {
	description := "Conditions field = value joined by and: a text value in single quotes, with two quotes for one, a number, or true or false"
	var prefix []string
	for _, f := range e.Fields {
		if _, ok := implicit[f.Name]; !ok && searchKind(f, prefixed != nil && prefixed(e.Name, f.Name)) == "KindString" {
			prefix = append(prefix, apiNames(f, version)...)
		}
	}
	if len(prefix) > 0 {
		description += ". field ^= 'text' matches each value that starts with the text in any case, where a % or _ of the text matches only itself, on the fields " + strings.Join(prefix, ", ")
	}
	return description
}
