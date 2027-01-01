package command

import (
	"fmt"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	authzschema "github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/follows"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// ContractRuntimeImports gives the packages of the runtime library that the command slot contract out/commands
// imports for the declared entities and commands: the audit package when an entity that a command writes has a pii
// or secret field, or one that a command only reads has a pii field (model.usesAudit), the authz package when a command writes relations (model.hasRelations), the file
// runtime when one of these entities has a file field (model.usesFiles), and the command runtime. A fill of the command slot may import them (ST-EXT-INV05, ST-EXT-UC01-R03), so the fill check
// admits them also before out/commands is generated, and admits no package that the contract does not import.
func ContractRuntimeImports(entities []types.Entity, commands []types.Command) []string {
	var writes, reads []string
	relations := false
	for _, c := range commands {
		writes = append(writes, c.Writes...)
		reads = append(reads, c.Reads...)
		relations = relations || len(c.RelationshipsWritten) > 0
	}
	var out []string
	// The view of an entity that a command only reads holds its pii fields and no secret field (ST-SUP-RC32-OC31).
	if WritesSensitive(entities, writes) || ReadsPII(entities, reads) {
		out = append(out, "github.com/910-software-solutions/stego/registry/runtime/audit")
	}
	if relations {
		out = append(out, "github.com/910-software-solutions/stego/registry/runtime/authz")
	}
	out = append(out, "github.com/910-software-solutions/stego/registry/runtime/command")
	if HoldsFiles(entities, append(slices.Clone(writes), reads...)) {
		out = append(out, "github.com/910-software-solutions/stego/registry/runtime/files")
	}
	if WritesSecret(entities, writes) {
		out = append(out, "github.com/910-software-solutions/stego/registry/runtime/sealed")
	}
	return out
}

// HoldsFiles tells whether one of the entities named in names has a file field, so that its generated value imports the
// file runtime (ST-SUP-RC20-OC63).
func HoldsFiles(entities []types.Entity, names []string) bool {
	return slices.ContainsFunc(entities, func(e types.Entity) bool {
		return slices.Contains(names, e.Name) && types.HasFiles([]types.Entity{e})
	})
}

// WritesSecret tells whether one of the entities named in names has a secret field, so that its generated entity type
// imports the sealing runtime (ST-SUP-RC32-OC20).
func WritesSecret(entities []types.Entity, names []string) bool {
	for _, e := range entities {
		if !slices.Contains(names, e.Name) {
			continue
		}
		for _, f := range e.Fields {
			if f.Secret() {
				return true
			}
		}
	}
	return false
}

// WritesSensitive tells whether one of the entities named in names has a pii or secret field, so that its generated
// repository declaration imports the audit package (model.usesAudit).
func WritesSensitive(entities []types.Entity, names []string) bool {
	for _, e := range entities {
		if !slices.Contains(names, e.Name) {
			continue
		}
		for _, f := range e.Fields {
			if f.Sensitivity == "pii" || f.Sensitivity == "secret" {
				return true
			}
		}
	}
	return false
}

// ReadsPII tells whether one of the entities named in names has a pii field, which the view of a worker or a command
// that reads it holds, so that its read-only declaration imports the audit package (ST-SUP-RC35-OC19,
// ST-SUP-RC32-OC31).
func ReadsPII(entities []types.Entity, names []string) bool {
	for _, e := range entities {
		if !slices.Contains(names, e.Name) {
			continue
		}
		for _, f := range e.Fields {
			if f.Sensitivity == "pii" {
				return true
			}
		}
	}
	return false
}

// entity is one entity that a command writes, with its repository declaration (ST-SUP-RP10-LC02).
type entity struct {
	decl types.Entity
	// invariants are the declared invariants of the service, whose index or trigger on the entity's table a refusal
	// names (ST-SUP-RC01-OC17, ST-SUP-RC01-OC19).
	invariants []types.DeclaredInvariant
	// entities are the entities of the service, among which a sum_limit finds its parent (ST-SUP-RC01-OC19).
	entities []types.Entity
	// follows gives the conditions that hide a removed row and the rows that follow it (ST-SUP-RP10-LC79).
	follows *follows.Rows
	// dropped is Relations.dropped.
	dropped []types.Entity
	// deleted is Relations.deleted.
	deleted      func(entity string) string
	goName       string
	table        string
	fields       []*entityField
	resourceType string
	read, list   string
	pii          bool
	deep         bool // a field is a pointer or a slice, so Clone copies it
	// readOnly is true for the plan of a view (view).
	readOnly bool
	// sealed is true when a field is a readable secret: the runtime needs the key ring (ST-SUP-RP10-LC44).
	sealed bool
	// references are the references of the entity to entities with a resource type, in field order, which the
	// generated Parent list declares (ST-SUP-RP10-LC05, ST-DECL-EN02).
	references []reference
	keys       []*entityField // the fields of a unique key besides the ID (ST-SUP-RP10-LC24)
	// within are the fields that a reference of this entity, or of another entity to this one, is held within, which
	// the generated Within map reads (ST-SUP-RP10-LC37, ST-DECL-Q42).
	within []*entityField
	// referrers are the composite keys of the references of other entities to this one that are held within a field
	// (ST-SUP-RP10-LC37): a write of this entity that a row of theirs refuses is invalid, never internal.
	referrers []referrer
	// relationships are the declared relationships of the entity, which the generated Relationships list declares
	// and the runtime writes (ST-DECL-UC06-R04, ST-SUP-Q118).
	relationships []relationship
	// schemaRelations are the relations that the schema declares on the entity's resource type, which the generated
	// Relations list holds; a delete of a row clears each of them (ST-SUP-Q118).
	schemaRelations []string
	// tenant is true when the schema gives the entity's resource type the relation tenant of the subject type
	// tenant, which the runtime writes on each create (ST-SUP-RP10-LC05, ST-SUP-Q132).
	tenant bool
	// removable is true for an entity with a tree whose schema proves that a delete of a row may delete the rows below
	// it (ST-DECL-INV118).
	removable bool
	// leavesTrash is true when the delete of a row in the trash deletes the rows below it and removable is false: only
	// child entities refer to the entity, and their rows go with it (ST-SUP-RP10-LC76).
	leavesTrash bool
	// leaves holds the names of the entities whose rows go with a row of this one that leaves the trash for good.
	leaves map[string]bool
	// cleanup is true when the removed rows of the entity leave no permission behind (EntitySpec.Cleanup).
	cleanup bool
	// witnessFields is true in a service that declares creates_with_children: each reference gives its field and
	// whether it is required, which the runtime checks the witnesses of a bind against (ST-SUP-RP10-LC59).
	witnessFields bool
	// marks is what the marks of the entity need, or nil for one whose rows have none (ST-SUP-RP10-LC71).
	marks *marking
}

// relationship is one declared relationship: the relation, the subject type, the field that holds the subject or
// nil for the caller, and whether the subject type is a resource type of this service.
type relationship struct {
	relation, subjectType string
	field                 *entityField
	resource              bool
	guest                 bool // the relation admits a guest who creates the row
}

// referrer is the composite key of a reference of another entity to this one: the key name, the reference as
// Entity.field, and the within field.
type referrer struct{ key, field, within string }

// reference is one reference of an entity to an entity with a resource type: the field, the referenced entity and
// its resource type, and the relation and the permission that the declaration names for it.
type reference struct {
	field                *entityField
	entity, resourceType string
	relation, permission string
	// within is the field that the row and the referenced row must have equal, or empty (ST-DECL-INV93).
	within string
	// atMost is the most rows that name one referenced row, or 0 for no limit (ST-DECL-INV127).
	atMost int
	// required is true for a reference that the declaration requires (ST-DECL-INV108).
	required bool
	// read is the read permission of the referenced entity for a reference of a child entity (no resource type of
	// its own), which a command decides on the referenced row when it reads a child row (ST-SUP-RP10-LC13; security
	// review sec-104, I1), or empty: a reference of an entity with a resource type, or a referenced entity whose read
	// is public (readPublic) or not declared. A command refuses a child of an entity with a resource type and no
	// declared read (childReads); the runtime refuses a reference with neither (security review sec-105, L1).
	read       string
	readPublic bool
	// of is the statement that reads the marks of the referenced row, or empty (command.Reference.Marks), and rows the one
	// that reads the rows of a child entity that name it, or empty (command.Reference.Rows).
	of, rows string
}

// entityField is one declared field of an entity.
type entityField struct {
	decl        types.Field
	goName      string
	goType      string
	pointer     bool
	slice       bool
	sensitivity string
	// sealed is a readable secret, of the Go type sealed.Secret, and compared a compare-only secret, of the Go type
	// sealed.Compared (ST-SUP-RC32-OC20).
	sealed, compared bool
	// limit is the limit of wrong attempts of this compare-only field, or 0 for none (ST-SUP-RC32-OC24), and
	// unlockAfter the window of the decay of its count in seconds, or 0 for none (decisions ST-SUP-Q205 (c) and
	// ST-SUP-Q207 (a)).
	limit, unlockAfter int
	// reset is set when a command declares the reset of the attempts of this field: its counter declares Reset, so
	// the runtime lets a check of it run only on a row on which the command decided its own permission (decision
	// ST-SUP-Q209 (d)).
	reset bool
}

// goTypes are the Go types of the declared field types, as the PostgreSQL columns of ST-SUP-RC01-OC41 scan.
var goTypes = map[types.FieldType]string{
	types.FieldTypeString: "string", types.FieldTypeEnum: "string", types.FieldTypeRef: "string",
	types.FieldTypeInt32: "int32", types.FieldTypeInt64: "int64", types.FieldTypeFloat: "float32",
	types.FieldTypeDouble: "float64", types.FieldTypeBool: "bool", types.FieldTypeTimestamp: "time.Time",
	types.FieldTypeBytes: "[]byte", types.FieldTypeJsonb: "[]byte", types.FieldTypeFile: "files.File",
}

// Relations are what the service's schema declares on the resource type of each entity: the names of its relations
// (ST-SUP-Q118), and whether it has the relation tenant of the subject type tenant (ST-SUP-Q132). The zero value is
// a service with no authorization.
type Relations struct {
	names  map[string][]string
	tenant map[string]bool
	// guests are the relations, such as note#author, that admit the plain type guest in a service with guests
	// (ST-DECL-EN32): a guest who creates a row gets the relation of the caller only there.
	guests map[string]bool
	// children is true when a command or a worker of the service declares creates_with_children: each reference
	// then gives the runtime its declared field and whether it is required (ST-SUP-RP10-LC59).
	children bool
	// invariants are the declared invariants of the service, which the Constraints and the Unique of each entity
	// name (ST-SUP-RC01-OC17, ST-SUP-RC01-OC19).
	invariants []types.DeclaredInvariant
	// entities are the entities of the service, among which a sum_limit finds its parent.
	entities []types.Entity
	// removable holds the names of the entities with a tree in which a delete of a row deletes the rows below it.
	removable map[string]bool
	// leavesTrash holds the others of them in which the delete of a row in the trash deletes the rows below it.
	leavesTrash map[string]bool
	// leaves holds, by the name of an entity with a trash, the names of the entities whose rows go with a row of it that
	// leaves the trash for good (types.ServiceDeclaration.LeavesWithTrash).
	leaves map[string]map[string]bool
	// marks holds each entity whose rows can go to the trash or the archive.
	marks map[string]*marking
	// deleted gives the name of the change event of a deleted row of an entity, for a service with change events.
	deleted func(entity string) string
	// dropped are the entities that the service drops and whose tables are still there (gen.Context.DroppedTables).
	dropped []types.Entity
	// ending are the references by which a delete takes no more rows with it (types.EndingFollows).
	ending map[types.FieldKey]bool
	// cleanup holds the names of the entities whose removed rows leave no permission behind (EntitySpec.Cleanup).
	cleanup map[string]bool
}

// Of gives the names of the relations that the schema declares on the resource type.
func (r Relations) Of(resourceType string) []string { return r.names[resourceType] }

// Tenant tells whether the schema gives the resource type the relation tenant of the subject type tenant.
func (r Relations) Tenant(resourceType string) bool { return r.tenant[resourceType] }

// tenantRelation is the relation of a resource type to the tenant of its rows, and tenantSubject its subject type
// (ST-SUP-Q132).
const (
	tenantRelation = "tenant"
	tenantSubject  = "tenant"
)

// SchemaRelations gives, for each resource type of an entity of the service, the relations that the schema declares
// on it (ST-SUP-Q118): the runtime clears each of them on the resource of a deleted row, and it writes the relation
// tenant on each create when the schema gives it the subject type tenant (ST-SUP-Q132). It reads the schema that the
// authorization setting names among the generator's inputs, and gives none for a service with no authorization.
func SchemaRelations(ctx gen.Context) (Relations, error) {
	setting := ctx.Authorization
	if setting == nil || setting.SchemaPath == "" {
		marks, err := markings(ctx, nil)
		return Relations{marks: marks, invariants: ctx.Invariants, entities: ctx.Entities, deleted: deletedEvent(ctx), dropped: ctx.DroppedTables(), ending: types.EndingFollows(ctx.SchemaChanges, ctx.SchemaHistory)}, err
	}
	source, ok := ctx.Inputs[setting.SchemaPath]
	if !ok {
		return Relations{}, fmt.Errorf("command: the schema %q that the authorization setting names is not among the inputs of the generator", setting.SchemaPath)
	}
	schema, err := authzschema.CompileAuthzSchema(setting.SchemaPath, source)
	if err != nil {
		return Relations{}, fmt.Errorf("command: the schema %q does not compile: %w", setting.SchemaPath, err)
	}
	service := &types.ServiceDeclaration{Entities: ctx.Entities, DroppedEntities: ctx.DroppedEntities, Collections: ctx.Collections, Slots: ctx.SlotBindings}
	for _, c := range ctx.Commands {
		service.Commands = append(service.Commands, c.Command)
	}
	for _, w := range ctx.Workers {
		service.Workers = append(service.Workers, w.Worker)
	}
	marks, err := markings(ctx, schema)
	if err != nil {
		return Relations{}, err
	}
	relations := Relations{marks: marks, names: map[string][]string{}, tenant: map[string]bool{}, guests: map[string]bool{}, children: optsIn(ctx), invariants: ctx.Invariants, entities: ctx.Entities, deleted: deletedEvent(ctx), dropped: ctx.DroppedTables(), ending: types.EndingFollows(ctx.SchemaChanges, ctx.SchemaHistory)}
	for _, e := range ctx.Entities {
		if authzschema.NothingBehind(service, schema, e) {
			if relations.cleanup == nil {
				relations.cleanup = map[string]bool{}
			}
			relations.cleanup[e.Name] = true
		}
		// The rows of an ending reference do not go with a row above them any more, so they keep it.
		plain := *service
		plain.Entities = types.WithoutFollows(service.Entities, relations.ending)
		if e.Trash != nil {
			if relations.leaves == nil {
				relations.leaves = map[string]map[string]bool{}
			}
			leaves := map[string]bool{}
			for _, from := range plain.AllEntities() {
				leaves[from.Name] = plain.LeavesWithTrash(from, e)
			}
			relations.leaves[e.Name] = leaves
		}
		if e.Tree != nil {
			if relations.removable == nil {
				relations.removable, relations.leavesTrash = map[string]bool{}, map[string]bool{}
			}
			relations.removable[e.Name], _ = authzschema.TreeRemovable(&plain, schema, e)
			relations.leavesTrash[e.Name] = !relations.removable[e.Name] && authzschema.TreeLeavesTrash(&plain, schema, e)
		}
		if e.ResourceType != "" {
			relations.names[e.ResourceType] = schema.Relations(e.ResourceType)
			relations.tenant[e.ResourceType] = schema.RelationAdmits(e.ResourceType, tenantRelation, tenantSubject)
			for _, relation := range relations.names[e.ResourceType] {
				if ctx.Tenancy != nil && ctx.Tenancy.Guests != nil && schema.AdmitsPlainGuest(e.ResourceType, relation) {
					relations.guests[e.ResourceType+"#"+relation] = true
				}
			}
		}
	}
	return relations, nil
}

// deletedEvent gives Relations.deleted, or nil for a service with no change events.
func deletedEvent(ctx gen.Context) func(string) string {
	if !ChangeEvents(ctx) {
		return nil
	}
	return func(entity string) string { return ChangeEventType(ctx.ServiceName, entity, EventDeleted) }
}

// withinHeld tells whether the field name of the entity e is the within of a reference: held when a reference of e
// or of another entity to e is held within it, and referenced when a reference of another entity to e is, so that
// the field is in the unique key that the composite key of that reference refers to (ST-SUP-RC01-OC46).
func withinHeld(e types.Entity, byName map[string]types.Entity, name string) (held, referenced bool) {
	for _, ref := range e.References {
		if ref.WithinField() == name {
			held = true
		}
	}
	for _, other := range byName {
		for _, f := range other.Fields {
			if f.Type == types.FieldTypeRef && f.To == e.Name && other.References[f.Name].WithinField() == name {
				held, referenced = true, true
			}
		}
	}
	return held, referenced
}

// childReads checks, for a command that writes or reads the entity e, that the runtime can decide the read of each
// of its rows (ST-SUP-RP10-LC13): an entity with no resource type that refers to another entity with no resource type
// and to none with one is a child of a child, whose parent with a resource type the runtime cannot reach, so a read
// would decide only the tenant (security review sec-105, M1); and a child of an entity with a resource type needs the
// read of that entity declared, or public (security review sec-105, L1).
func childReads(e types.Entity, byName map[string]types.Entity) error {
	if e.ResourceType != "" {
		return nil
	}
	var typed, untyped []string
	for _, f := range e.Fields {
		if f.Type != types.FieldTypeRef {
			continue
		}
		to, ok := byName[f.To]
		if !ok {
			continue
		}
		if to.ResourceType == "" {
			untyped = append(untyped, f.Name+" to "+to.Name)
			continue
		}
		typed = append(typed, to.Name)
		if to.Permissions[types.OpRead] == "" {
			return fmt.Errorf("the entity has no resource type and refers to %s (field %s), which has the resource type %s and no permissions.read; "+
				"a command decides the read of %s on each row of the child that it reads (ST-SUP-RP10-LC13), so declare permissions.read of %s, "+
				"or public", to.Name, f.Name, to.ResourceType, to.Name, to.Name)
		}
	}
	if len(typed) == 0 && len(untyped) > 0 {
		return fmt.Errorf("the entity has no resource type and refers only to entities with none (%s): a command cannot reach the entity with a "+
			"resource type above it to decide the read of its rows (ST-SUP-RP10-LC13), so give it a reference to that entity, or a resource type "+
			"of its own", strings.Join(untyped, ", "))
	}
	return nil
}

// planEntity checks one entity that a command writes and builds its repository declaration; relations are the
// schema relations of each resource type (SchemaRelations).
func planEntity(e types.Entity, byName map[string]types.Entity, tenantKey string, relations Relations) (*entity, error) {
	if e.Tenant != "" && e.Tenant != "owned" {
		return nil, fmt.Errorf("the entity is %s; a command writes only entities that a tenant owns", e.Tenant)
	}
	if e.Kind != "" && e.Kind != "data" {
		return nil, fmt.Errorf("the entity is of kind %s; a command writes only data entities", e.Kind)
	}
	p := &entity{decl: e, goName: e.Name, table: tableName(e.Name), resourceType: e.ResourceType,
		schemaRelations: relations.Of(e.ResourceType), tenant: e.ResourceType != "" && relations.Tenant(e.ResourceType),
		witnessFields: relations.children, removable: relations.removable[e.Name], leavesTrash: relations.leavesTrash[e.Name], leaves: relations.leaves[e.Name], marks: relations.marks[e.Name], cleanup: relations.cleanup[e.Name], invariants: relations.invariants, entities: relations.entities, deleted: relations.deleted, dropped: relations.dropped}
	// Each caller gives every entity of the service in byName, also one with no relations at hand, such as a list, so no
	// statement misses a condition.
	service := slices.Collect(maps.Values(byName))
	p.follows = follows.New(service, tenantKey).Ending(relations.ending)
	if !sqlName.MatchString(p.table) || !token.IsIdentifier(e.Name) || !token.IsExported(e.Name) {
		return nil, fmt.Errorf("the entity name %s does not give a plain table name and an exported Go name", e.Name)
	}
	if e.ResourceType != "" {
		p.read, p.list = e.Permissions[types.OpRead], e.Permissions[types.OpList]
		if p.read == "" || p.read == types.PermissionPublic {
			// The message names the declared read exactly: none, or public (security review of PR #383, L4).
			read := "no read permission"
			if p.read == types.PermissionPublic {
				read = "the read permission public"
			}
			return nil, fmt.Errorf("the entity has the resource type %s and %s; the command runtime decides the read permission of each row that it loads (ST-SUP-RP10-LC13), so declare permissions.read as a permission of %s", e.ResourceType, read, e.ResourceType)
		}
		if p.list == "public" {
			p.list = ""
		}
	}
	var refs []*entityField
	for _, f := range e.Fields {
		if c := f.ColumnName(); !sqlName.MatchString(c) || !sqlName.MatchString(f.Name) || c == "id" || c == tenantKey || c == "version" || c == "authz_token" || c == "created_time" || c == "updated_time" || c == types.RemovedColumnOf(service, e) {
			return nil, fmt.Errorf("the field name %s is not a plain column name of its own", f.Name)
		}
		goType, ok := goTypes[f.Type]
		if !ok {
			return nil, fmt.Errorf("the field %s has the type %s, which a command cannot write", f.Name, f.Type)
		}
		if f.Computed {
			return nil, fmt.Errorf("the field %s is computed, which a command cannot write", f.Name)
		}
		// The generated Check compiles the declared pattern once, with the RE2 syntax of Go (walkthrough 10, B4).
		if _, err := regexp.Compile(f.Pattern); f.Pattern != "" && err != nil {
			return nil, fmt.Errorf("the field %s has a pattern that is not an RE2 expression", f.Name)
		}
		ef := &entityField{decl: f, goName: mixedCase(f.Name), goType: goType, sensitivity: f.Sensitivity}
		ef.slice = strings.HasPrefix(goType, "[]")
		if f.Secret() {
			// A secret field is a string (ST-DECL-INV101), sealed at rest or hashed (ST-SUP-RC32-OC20). Its value type
			// tells a value that is not set, so an optional one is no pointer.
			// A readable secret jsonb holds the JSON text of its value (ST-DECL-INV101).
			if f.Type != types.FieldTypeString && (f.Type != types.FieldTypeJsonb || f.CompareOnly) {
				return nil, fmt.Errorf("the secret field %s has the type %s; a secret field is a string, or a jsonb that is not compare-only", f.Name, f.Type)
			}
			ef.slice = false
			ef.sealed, ef.compared = !f.CompareOnly, f.CompareOnly
			ef.goType = "sealed.Secret"
			if f.CompareOnly {
				ef.goType = "sealed.Compared"
			}
			p.sealed = p.sealed || ef.sealed
		} else if f.Optional && !ef.slice && !f.IsFile() {
			ef.pointer = true
			ef.goType = "*" + goType
		}
		if ef.pointer || ef.slice {
			p.deep = true
		}
		switch f.Sensitivity {
		// A field written public is a field with no sensitivity (decision ST-DECL-Q46 (a)).
		case "", "none", "public":
		case "pii":
			// A file field alone does not make a read of its row a read of personal data (ST-SUP-RP11-LC08).
			p.pii = p.pii || !f.IsFile()
		case "secret":
		default:
			return nil, fmt.Errorf("the field %s has the sensitivity %s, which is not pii or secret", f.Name, f.Sensitivity)
		}
		// A within field of another entity's reference to this one is in the unique key that the composite key of
		// that reference refers to (ST-SUP-RC01-OC46), and a within field of this entity's own reference is read too.
		held, referenced := withinHeld(e, byName, f.Name)
		if f.Unique || len(f.UniqueComposite) > 0 || referenced {
			p.keys = append(p.keys, ef)
		}
		if held {
			p.within = append(p.within, ef)
		}
		if f.Type == types.FieldTypeRef && byName[f.To].ResourceType != "" {
			refs = append(refs, ef)
		}
		p.fields = append(p.fields, ef)
	}
	// A compare-only field with a limit of wrong attempts gets a counter (ST-DECL-INV104, ST-SUP-RC32-OC24).
	for _, f := range p.fields {
		if a := f.decl.Attempts; a != nil {
			if !f.compared || a.Limit < 1 || a.Limit > 100 {
				return nil, fmt.Errorf("the field %s has a limit of wrong attempts and is not a compare-only secret with a limit from 1 to 100 (ST-DECL-INV104)", f.decl.Name)
			}
			u, err := a.UnlockAfterDuration()
			if err != nil || (u != 0 && (u < time.Minute || u > 24*time.Hour || u%time.Second != 0)) {
				return nil, fmt.Errorf("the field %s has the attempts unlock_after %q, which is not whole seconds from 1m to 24h (ST-DECL-INV104)", f.decl.Name, a.UnlockAfter)
			}
			f.limit, f.unlockAfter = a.Limit, int(u/time.Second)
		}
	}
	if ev := e.Events; ev != nil {
		for _, name := range ev.Fields {
			var field *entityField
			for _, f := range p.fields {
				if f.decl.Name == name {
					field = f
				}
			}
			if field == nil || field.sealed || field.compared {
				return nil, fmt.Errorf("the event fields name %q, which is not a field of the entity that is not secret (ST-DECL-INV105)", name)
			}
		}
	}
	// Each reference to an entity with a resource type is a reference of the generated Parent list: a create and a
	// move decide the permission that the declaration names for it on the referenced row, and the runtime writes its
	// relation (ST-SUP-RP10-LC05, ST-DECL-EN02). The check of ST-DECL-INV85 holds every one to its References; a
	// reference with none decides the command's own permission and writes no relation.
	for _, f := range refs {
		to := byName[f.decl.To]
		declared := e.References[f.decl.Name]
		relation := declared.Relation
		if p.resourceType == "" {
			relation = ""
		}
		read, public := "", false
		if p.resourceType == "" && to.ResourceType != "" {
			read = to.Permissions[types.OpRead]
			if read == types.PermissionPublic {
				read, public = "", true
			}
		}
		p.references = append(p.references, reference{field: f, entity: to.Name, resourceType: to.ResourceType,
			relation: relation, permission: declared.Permission, within: declared.WithinField(), atMost: declared.Most(), required: !f.decl.Optional, read: read,
			readPublic: public, of: relations.marksOf(to, byName, tenantKey), rows: relations.rowsIn(e, f.decl, to, tenantKey)})
	}
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		other := byName[name]
		for _, f := range other.Fields {
			if within := other.References[f.Name].WithinField(); f.Type == types.FieldTypeRef && f.To == e.Name && within != "" {
				p.referrers = append(p.referrers, referrer{key: postgresadapter.WithinKeyName(other.Name, f.ColumnName()), field: other.Name + "." + f.Name, within: within})
			}
		}
	}
	resourceTypes := map[string]bool{}
	for _, other := range byName {
		if other.ResourceType != "" {
			resourceTypes[other.ResourceType] = true
		}
	}
	for _, r := range e.Relationships {
		if p.resourceType == "" {
			return nil, fmt.Errorf("the relationship %s needs a resource type on the entity", r.Relation)
		}
		rel := relationship{relation: r.Relation, subjectType: r.SubjectType, resource: resourceTypes[r.SubjectType]}
		if r.SubjectSource == types.SubjectSourceField {
			for _, f := range p.fields {
				if f.decl.Name == r.SubjectField {
					rel.field = f
				}
			}
			if rel.field == nil || (rel.field.decl.Type != types.FieldTypeString && rel.field.decl.Type != types.FieldTypeRef) {
				return nil, fmt.Errorf("the relationship %s takes its subject from the field %q, which is not a string or ref field of the entity", r.Relation, r.SubjectField)
			}
		} else {
			rel.resource = false
			rel.guest = relations.guests[e.ResourceType+"#"+r.Relation]
		}
		p.relationships = append(p.relationships, rel)
	}
	return p, nil
}

// columns is the column list that each statement of the entity returns, in the order that Scan reads: the ID as
// text, the fields, the resource version, the authorization token, which an entity with no resource type does not have,
// and the time of each mark that the entity declares.
func (e *entity) columns() string {
	cols := []string{`"id"::text`}
	for _, f := range e.fields {
		cols = append(cols, f.columns()...)
	}
	cols = append(cols, `"version"`)
	if e.resourceType != "" {
		cols = append(cols, `"authz_token"`)
	} else {
		cols = append(cols, `''::text`)
	}
	cols = append(cols, e.marks.times("")...)
	return strings.Join(cols, ", ")
}

// statements gives the statements of the entity's repository (ST-SUP-RP10-LC23, ST-SUP-RP10-LC24): each takes the
// tenant as $1.
func (e *entity) statements(tenantKey string) (selectRow, forUpdate, forDelete, insert, update, remove string) {
	table := "public." + quote(e.table)
	where := fmt.Sprintf("%s = $1 AND \"id\" = $2::uuid", quote(tenantKey))
	selectRow = fmt.Sprintf("SELECT %s FROM %s WHERE %s%s", e.columns(), table, where, e.live())
	forUpdate = selectRow + " FOR NO KEY UPDATE"
	forDelete = selectRow + " FOR UPDATE"
	names := []string{quote(tenantKey), `"id"`}
	params := []string{"$1", "$2::uuid"}
	sets := make([]string, 0, len(e.fields)+2)
	i := 0
	for _, f := range e.fields {
		for _, column := range f.columns() {
			names = append(names, column)
			params = append(params, fmt.Sprintf("$%d", i+3))
			sets = append(sets, fmt.Sprintf("%s = $%d", column, i+5))
			i++
		}
	}
	sets = append(sets, `"version" = "version" + 1`, `"updated_time" = now()`)
	insert = fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) RETURNING %s", table, strings.Join(names, ", "), strings.Join(params, ", "), e.columns())
	// $4 is the ID of the values, which an update does not change.
	update = fmt.Sprintf("UPDATE %s SET %s WHERE %s AND \"version\" = $3 AND \"id\" = $4::uuid RETURNING %s", table, strings.Join(sets, ", "), where, e.columns())
	remove = fmt.Sprintf("DELETE FROM %s WHERE %s AND \"version\" = $3", table, where)
	return
}

// live is the condition of each statement that reads rows of an entity with a tree, after the condition of the tenant:
// the row is not one whose tree is being deleted (ST-SUP-RP10-LC67). It is empty for every other entity.
//
// For an entity that follows rows of others, or that rows of others follow, it is also that the row is not removed and
// that no row above it is (ST-SUP-RP10-LC79).
func (e *entity) live() string {
	tree := ""
	if e.decl.Tree != nil {
		tree = " AND " + quote(types.TreeRemovedColumn) + " IS NULL"
	}
	return tree + e.follows.Live(e.decl.Name, "")
}

// LiveSpec gives the member Live of the command.Resource of the entity with its comma, or nothing for an entity that
// follows no row and that no row follows (ST-SUP-RP10-LC79).
func LiveSpec(entities []types.Entity, entity, tenantKey string) string {
	live := follows.New(entities, tenantKey).Live(entity, "r")
	if live == "" {
		return ""
	}
	return fmt.Sprintf("Live: %q, ", fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM public.%s AS r WHERE r.%s = $1 AND r."id" = $2::uuid%s)`, quote(tableName(entity)), quote(tenantKey), live))
}

// renderFollows writes Follows of the entity: each reference by which its rows follow another one (ST-SUP-RP10-LC79).
func renderFollows(w *writer, e *entity) {
	open := false
	for _, f := range e.fields {
		held, ok := e.follows.Held(e.decl.Name, f.decl.Name)
		if !ok {
			continue
		}
		if !open {
			w.f("\tFollows: []command.Follow[%s]{\n", e.goName)
			open = true
		}
		w.f("\t\t{Entity: %q, ID: %s, Held: %q},\n", f.decl.To, idReader(e, f), held)
	}
	if open {
		w.f("\t},\n")
	}
}

// idReader gives the function that reads the ID in the reference f from a value of the entity.
func idReader(e *entity, f *entityField) string {
	if f.pointer {
		return fmt.Sprintf("func(v %s) string {\n\t\tif v.%s == nil {\n\t\t\treturn \"\"\n\t\t}\n\t\treturn *v.%s\n\t}", e.goName, f.goName, f.goName)
	}
	return fmt.Sprintf("func(v %s) string { return v.%s }", e.goName, f.goName)
}

// selectRemoved is the select of a row with no condition on a mark, which a removal reads each row with.
func (e *entity) selectRemoved(tenantKey string) string {
	return fmt.Sprintf(`SELECT %s FROM public.%s WHERE %s = $1 AND "id" = $2::uuid`, e.columns(), quote(e.table), quote(tenantKey))
}

// renderTrashAbove writes TrashAbove of an entity whose rows follow a row that can be in the trash (command.TrashAbove).
func renderTrashAbove(w *writer, e *entity) {
	if above := e.follows.TrashAbove(e.decl.Name); above != "" {
		w.f("\t// A row in the trash takes the rows that follow it away, but for a view of the trash (ST-SUP-RP10-LC76).\n\tTrashAbove: &command.TrashAbove{\n\t\tOf: %q,\n\t\tLive: %q,\n\t\tInTrash: %q,\n\t},\n",
			above, e.follows.Live(e.decl.Name, ""), e.follows.InTrash().Live(e.decl.Name, ""))
	}
}

// renderRemoval writes Removal of an entity whose rows follow other ones or that rows of others follow
// (ST-SUP-RP10-LC79).
func renderRemoval(w *writer, e *entity, tenantKey string) {
	removal, ok := e.follows.Removal(e.decl.Name, e.dropped)
	if !ok {
		return
	}
	w.f("\t// A delete takes the rows below a row with it, by the references with follows (ST-SUP-RP10-LC79).\n\tRemoval: &command.Removal{\n\t\tSelectRemoved: %q,\n", e.selectRemoved(tenantKey))
	if e.deleted != nil {
		w.f("\t\tEvent: %q,\n", e.deleted(e.decl.Name))
	}
	if len(removal.Below) > 0 {
		w.f("\t\tBelow: []command.Follower{\n")
		for _, f := range removal.Below {
			if w.f("\t\t\t{Entity: %q, Has: %q, IDs: %q", f.Entity, f.Has, f.IDs); f.Ending {
				w.f(", Ending: true")
			}
			w.f("},\n")
		}
		w.f("\t\t},\n")
	}
	if removal.Mark != "" {
		w.f("\t\tMark: %q,\n\t\tSelectMarked: %q,\n", removal.Mark, removal.SelectMarked)
	}
	if len(removal.InUse) > 0 {
		w.f("\t\tInUse: []command.Use{\n")
		for _, use := range removal.InUse {
			if w.f("\t\t\t{Has: %q", use.Has); use.Table != "" {
				w.f(", Table: %q", use.Table)
			}
			if e.leaves[use.Entity] {
				w.f(", LeavesTrash: true")
			}
			w.f("},\n")
		}
		w.f("\t\t},\n")
	}
	w.f("\t},\n")
}

// parentReference is the reference of a tree to the parent row.
func (e *entity) parentReference() *entityField {
	for _, f := range e.fields {
		if e.decl.Tree != nil && f.decl.Name == e.decl.Tree.Parent {
			return f
		}
	}
	return nil
}

// renderTree writes Tree of the declaration of an entity with a tree (ST-SUP-RP10-LC66, ST-SUP-RP10-LC67): the walks
// up for each read and, for an entity that a command writes, the statements of a move, of a delete and of the worker
// that deletes the rows below a deleted row. Each one takes the tenant as $1, and gives an ID as text.
func renderTree(w *writer, e *entity, tenantKey string) {
	parent := e.parentReference()
	if parent == nil {
		return
	}
	table, tenant, column, removed := "public."+quote(e.table), quote(tenantKey), quote(parent.decl.ColumnName()), quote(types.TreeRemovedColumn)
	of := func(columns string) string {
		return fmt.Sprintf("SELECT %s FROM %s AS n WHERE n.%s = $1", columns, table, tenant)
	}
	node := fmt.Sprintf(`n."id", n.%s, n.%s`, column, removed)
	// The time of each mark comes after the three columns (ST-SUP-RP10-LC71).
	marks := ""
	for _, at := range e.marks.times("") {
		node, marks = node+", n."+at, marks+", "+at
	}
	w.f("\t// The rows form a tree by %s (ST-SUP-RP10-LC66, ST-SUP-RP10-LC67).\n\tTree: &command.Tree{\n\t\tField: %q,\n", parent.decl.Name, parent.decl.Name)
	w.f("\t\tAbove: %q,\n", fmt.Sprintf(`WITH RECURSIVE up (id, parent, removed%s, level) AS (%s AND n."id" = $2::uuid UNION ALL SELECT %s, up.level + 1 FROM up JOIN %s AS n ON n.%s = $1 AND n."id" = up.parent WHERE up.level < $3) `+
		`SELECT id::text, parent::text, removed IS NOT NULL%s FROM up ORDER BY level`, marks, of(node+", 1"), node, table, tenant, marks))
	// UNION takes each row once, and OFFSET 0 keeps the read of one row by its key.
	w.f("\t\tAboveAll: %q,\n", fmt.Sprintf(`WITH RECURSIVE up (id, parent, removed%s) AS (%s AND n."id" = ANY($2::text[]::uuid[]) UNION SELECT u.* FROM up CROSS JOIN LATERAL (%s AND n."id" = up.parent OFFSET 0) AS u WHERE up.removed IS NULL) `+
		`SELECT id::text, parent::text, removed IS NOT NULL%s FROM up`, marks, of(node), of(node), marks))
	if e.readOnly {
		w.f("\t},\n")
		return
	}
	w.f("\t\tMaxDepth: %d,\n\t\tRemovable: %t,\n", e.decl.Tree.Depth(), e.removable)
	if e.leavesTrash {
		w.f("\t\tLeavesTrash: true,\n")
	}
	w.f("\t\tHeight: %q,\n", fmt.Sprintf(`WITH RECURSIVE down (id, level) AS (%s AND n.%s = $2::uuid UNION ALL SELECT n."id", down.level + 1 FROM down JOIN %s AS n ON n.%s = $1 AND n.%s = down.id WHERE down.level < $3) `+
		`SELECT coalesce(max(level), 0) FROM down`, of(`n."id", 1`), column, table, tenant, column))
	w.f("\t\tHasBelow: %q,\n", fmt.Sprintf(`SELECT EXISTS (%s AND n.%s = $2::uuid)`, of("1"), column))
	w.f("\t\tMark: %q,\n", fmt.Sprintf(`UPDATE %s SET %s = NULL, %s = now(), "version" = "version" + 1, "updated_time" = now() WHERE %s = $1 AND "id" = $2::uuid AND "version" = $3%s`, table, column, removed, tenant, e.live()))
	w.f("\t\tBelow: %q,\n", fmt.Sprintf(`SELECT n."id"::text, EXISTS (SELECT 1 FROM %s AS c WHERE c.%s = $1 AND c.%s = n."id") FROM %s AS n WHERE n.%s = $1 AND n.%s = $2::uuid ORDER BY n."id" LIMIT $3`, table, tenant, column, table, tenant, column))
	w.f("\t\tSelectMarked: %q,\n\t},\n", fmt.Sprintf(`SELECT "version" FROM %s WHERE %s = $1 AND "id" = $2::uuid AND %s IS NOT NULL`, table, tenant, removed))
}

// unchanged gives the statement that counts the rows of the IDs $2 that still have the versions $3 in the tenant $1
// (ST-SUP-RP07-LC14).
func (e *entity) unchanged(tenantKey string) string {
	return fmt.Sprintf("SELECT pg_catalog.count(*) FROM public.%s AS t JOIN ROWS FROM (pg_catalog.unnest($2::text[]), pg_catalog.unnest($3::bigint[])) AS r(id, version) "+
		"ON t.\"id\" = r.id::uuid AND t.\"version\" = r.version WHERE t.%s = $1", quote(e.table), quote(tenantKey))
}

// count gives the statement that counts the rows whose reference f names one row, up to a bound (ST-SUP-RP10-LC61): $1
// is the tenant, $2 the ID of the referenced row and $3 the bound.
func (e *entity) count(tenantKey string, f *entityField) string {
	return fmt.Sprintf("SELECT pg_catalog.count(*) FROM (SELECT 1 FROM public.%s WHERE %s = $1 AND %s = $2::uuid LIMIT $3) AS t",
		quote(e.table), quote(tenantKey), quote(f.decl.ColumnName()))
}

func quote(name string) string { return `"` + name + `"` }

// columns gives the quoted columns of the field in the order that the statements write and Scan reads them: the
// clear column and then the sealed column of a readable secret whose seal step is open (ST-SUP-RC32-OC23), else its
// one column.
func (f *entityField) columns() []string {
	if f.sealing() {
		return []string{quote(f.decl.SealedFrom), quote(f.decl.ColumnName())}
	}
	return []string{quote(f.decl.ColumnName())}
}

// sealing tells whether the field is a readable secret whose seal step is open: a write sets its clear and its
// sealed column, and a read resolves the two (ST-SUP-RP10-LC49).
func (f *entityField) sealing() bool { return f.sealed && f.decl.SealedFrom != "" }

// afterSeal gives the entity as the contract step of each of its open seals leaves it: each readable secret whose
// seal step is open has its sealed column alone. It gives nil for an entity with no open seal. The runtime takes its
// statements, its scan and its values when the contract has dropped the clear columns (ST-SUP-RP10-LC49,
// ST-SUP-RC01-OC49).
func (e *entity) afterSeal() *entity {
	if !slices.ContainsFunc(e.fields, (*entityField).sealing) {
		return nil
	}
	out := *e
	out.fields = make([]*entityField, len(e.fields))
	for i, f := range e.fields {
		copied := *f
		copied.decl.SealedFrom = ""
		out.fields[i] = &copied
	}
	return &out
}

// clearColumns gives the clear column of each readable secret of the entity whose seal step is open, in field order.
func (e *entity) clearColumns() []string {
	var out []string
	for _, f := range e.fields {
		if f.sealing() {
			out = append(out, f.decl.SealedFrom)
		}
	}
	return out
}

// renderScanValues writes Scan, which reads the columns of the statements of e, and Values, which gives the values
// of an insert and an update of e, each indented by indent.
func renderScanValues(w *writer, e *entity, indent string) {
	w.f("%sScan: func(row command.Scanner) (%s, command.Meta, error) {\n%s\tvar v %s\n%s\tvar m command.Meta\n", indent, e.goName, indent, e.goName, indent)
	targets := []string{"&v.ID"}
	for _, f := range e.fields {
		switch {
		case f.sealing():
			// The runtime reads the clear value of an open seal when the two columns differ (ST-SUP-RP10-LC49).
			w.f("%s\tsealing%s := command.SealingAt(%q, %q, &v.ID, &v.%s)\n", indent, f.goName, e.table, f.decl.ColumnName(), f.goName)
			targets = append(targets, "sealing"+f.goName+".Clear()", "sealing"+f.goName+".Sealed()")
		case f.sealed:
			// The runtime opens a readable secret after the scan, at the place of its row (ST-SUP-RP10-LC44).
			targets = append(targets, fmt.Sprintf("command.OpenAt(%q, %q, &v.ID, &v.%s)", e.table, f.decl.ColumnName(), f.goName))
		case f.compared && f.limit > 0:
			// A counted compare-only value is bound to the counter of its row after the scan (ST-SUP-RP10-LC54).
			targets = append(targets, fmt.Sprintf("command.CountedAt(%s, &v.ID, &v.%s)", counterVar(e, f), f.goName))
		case f.compared:
			targets = append(targets, fmt.Sprintf("command.ComparedAt(&v.%s)", f.goName))
		case f.decl.IsFile():
			targets = append(targets, fileTarget(f))
		default:
			targets = append(targets, "&v."+f.goName)
		}
	}
	targets = append(append(targets, "&m.Version", "&m.Token"), e.marks.targets()...)
	w.f("%s\terr := row.Scan(%s)\n%s\tm.ID = v.ID\n%s\treturn v, m, err\n%s},\n", indent, strings.Join(targets, ", "), indent, indent, indent)
	// Values gives the ID and the field values; a new row with no ID gets a new one.
	values := []string{"id"}
	for _, f := range e.fields {
		switch {
		case f.sealing():
			// An open seal writes the clear column too, which a release before reads (ST-SUP-RP10-LC49).
			values = append(values, fmt.Sprintf("command.ClearOf(v.%s)", f.goName), fmt.Sprintf("command.SealAt(%q, %q, id, v.%s)", e.table, f.decl.ColumnName(), f.goName))
		case f.sealed:
			// The runtime seals a readable secret just before the statement, at the place of its row, and stores a
			// compare-only secret as its hash (ST-SUP-RP10-LC44).
			values = append(values, fmt.Sprintf("command.SealAt(%q, %q, id, v.%s)", e.table, f.decl.ColumnName(), f.goName))
		case f.compared && f.limit > 0:
			// A new value of a counted field resets the count of its row (ST-SUP-RP10-LC54).
			values = append(values, fmt.Sprintf("command.HashCountedOf(%s, id, v.%s)", counterVar(e, f), f.goName))
		case f.compared:
			values = append(values, fmt.Sprintf("command.HashOf(v.%s)", f.goName))
		case f.decl.IsFile():
			values = append(values, fmt.Sprintf("files.Column(v.%s)", f.goName))
		default:
			values = append(values, "v."+f.goName)
		}
	}
	w.f("%sValues: func(v %s) []any {\n%s\tid := v.ID\n%s\tif id == \"\" {\n%s\t\tid = command.NewID()\n%s\t}\n%s\treturn []any{%s}\n%s},\n", indent, e.goName, indent, indent, indent, indent, indent, strings.Join(values, ", "), indent)
}

// renderAfterSeal writes AfterSeal of an entity with an open seal: the clear columns, the statements, the scan and the
// values of the entity after the contract step of each open seal, which the runtime takes once the contract has
// dropped the clear columns (ST-SUP-RP10-LC49, ST-SUP-RC01-OC49).
func renderAfterSeal(w *writer, e *entity, tenantKey string) {
	after := e.afterSeal()
	if after == nil {
		return
	}
	selectRow, forUpdate, forDelete, insert, update, _ := after.statements(tenantKey)
	clearColumns := make([]string, 0, len(e.fields))
	for _, column := range e.clearColumns() {
		clearColumns = append(clearColumns, fmt.Sprintf("%q", column))
	}
	// The seal change of each clear column, in the same order: the runtime takes a clear column again only while the
	// checkpoint row of its change is there (ST-SUP-RP10-LC49; security review of PR #459, L1).
	var changes []string
	for _, f := range e.fields {
		if f.sealing() {
			changes = append(changes, fmt.Sprintf("%q", f.decl.SealChange))
		}
	}
	w.f("\t// The statements after the contract step of each open seal, which the runtime takes once the contract has\n\t// dropped the clear columns (ST-SUP-RP10-LC49).\n")
	w.f("\tAfterSeal: &command.AfterSeal[%s]{\n\t\tTable: %q,\n\t\tClear: []string{%s},\n\t\tChanges: []string{%s},\n", e.goName, "public."+quote(e.table), strings.Join(clearColumns, ", "), strings.Join(changes, ", "))
	w.f("\t\tSelect: %q,\n\t\tSelectForUpdate: %q,\n\t\tSelectForDelete: %q,\n\t\tInsert: %q,\n\t\tUpdate: %q,\n", selectRow, forUpdate, forDelete, insert, update)
	if _, ok := e.follows.Removal(e.decl.Name, e.dropped); ok {
		w.f("\t\tSelectRemoved: %q,\n", after.selectRemoved(tenantKey))
	}
	renderScanValues(w, after, "\t\t")
	w.f("\t},\n")
}

// patternVar is the name of the package-level variable of the compiled pattern of field f of entity e.
func patternVar(e *entity, f *entityField) string {
	return "pattern" + e.goName + f.goName
}

// renderCheck writes the Check of an entity, the declared constraints of its fields in field order: min_length,
// max_length and pattern of a string, min and max of a number and the values of an enum, each of an optional field
// only when it is set; and Constraints, the declared field of each CHECK and foreign key of the table by name and of
// each column, so a value that the table refuses names its field (ST-SUP-RP10-LC02; walkthrough 10, B4). The reason
// names the constraint and its declared bound, never the value.
func renderCheck(w *writer, e *entity) {
	type rule struct{ test, reason string }
	var fields []string
	rules := map[string][]rule{}
	for _, f := range e.fields {
		d := f.decl
		value := "v." + f.goName
		if f.pointer {
			value = "*v." + f.goName
		}
		base := strings.TrimPrefix(f.goType, "*")
		var rs []rule
		if f.sealed || f.compared {
			// The check of a secret reads its value before the seal or the hash; a required secret is set
			// (ST-SUP-RC32-OC20). A compare-only value gives its text only to the check of a new value.
			if !d.Optional {
				rs = append(rs, rule{fmt.Sprintf("!v.%s.IsSet()", f.goName), "is required"})
			}
			text := "s"
			var tests []string
			if d.MinLength != nil {
				tests = append(tests, fmt.Sprintf("command.MinLength(%s, %d)", text, *d.MinLength))
			}
			if d.MaxLength != nil {
				tests = append(tests, fmt.Sprintf("command.MaxLength(%s, %d)", text, *d.MaxLength))
			}
			if d.Pattern != "" {
				tests = append(tests, fmt.Sprintf("%s.MatchString(%s)", patternVar(e, f), text))
			}
			if len(tests) > 0 {
				check := fmt.Sprintf("func(s string) bool { return %s }", strings.Join(tests, " && "))
				if f.sealed {
					rs = append(rs, rule{fmt.Sprintf("v.%s.IsSet() && !(%s)(v.%s.Reveal())", f.goName, check, f.goName), "does not meet the declared length or pattern"})
				} else {
					rs = append(rs, rule{fmt.Sprintf("!v.%s.Check(%s)", f.goName, check), "does not meet the declared length or pattern"})
				}
			}
			if len(rs) > 0 {
				fields = append(fields, f.goName)
				rules[f.goName] = rs
			}
			continue
		}
		if base == "string" {
			if d.MinLength != nil {
				rs = append(rs, rule{fmt.Sprintf("!command.MinLength(%s, %d)", value, *d.MinLength), fmt.Sprintf("shorter than min_length %d", *d.MinLength)})
			}
			if d.MaxLength != nil {
				rs = append(rs, rule{fmt.Sprintf("!command.MaxLength(%s, %d)", value, *d.MaxLength), fmt.Sprintf("longer than max_length %d", *d.MaxLength)})
			}
			if d.Pattern != "" {
				rs = append(rs, rule{fmt.Sprintf("!%s.MatchString(%s)", patternVar(e, f), value), "does not match the declared pattern"})
			}
			if d.Format == types.FormatFileName {
				rs = append(rs, rule{fmt.Sprintf("!command.FileName(%s)", value), "is not a safe file name"})
			}
			if d.Type == types.FieldTypeEnum && len(d.Values) > 0 {
				quoted := make([]string, len(d.Values))
				for i, v := range d.Values {
					quoted[i] = fmt.Sprintf("%q", v)
				}
				rs = append(rs, rule{fmt.Sprintf("!command.OneOf(%s, %s)", value, strings.Join(quoted, ", ")), "is not one of the declared values"})
			}
		}
		switch base {
		case "int32", "int64", "float32", "float64":
			if (base == "float32" || base == "float64") && (d.Min != nil || d.Max != nil) {
				// A bounded float is finite, as the table CHECK holds (security review of PR #434, I3).
				rs = append(rs, rule{fmt.Sprintf("!command.Finite(float64(%s))", value), "is not a finite number"})
			}
			// A field that an open retype from int32 widens holds the int32 bounds until the contract step, as the
			// column of the release before holds no wider value (gen.HeldBounds, ST-DECL-Q48).
			minimum, maximum := d.Min, d.Max
			if d.HeldMin != nil {
				minimum = d.HeldMin
			}
			if d.HeldMax != nil {
				maximum = d.HeldMax
			}
			// The reason gives the bound of an integer field as an integer, such as 2147483647, and not in the
			// exponent form 2.147483647e+09 (walkthrough 28, MSG-MAX).
			bound := func(v float64) string {
				if base == "int32" || base == "int64" {
					return strconv.FormatFloat(v, 'f', -1, 64)
				}
				return strconv.FormatFloat(v, 'g', -1, 64)
			}
			if minimum != nil {
				rs = append(rs, rule{fmt.Sprintf("float64(%s) < %s", value, strconv.FormatFloat(*minimum, 'g', -1, 64)), "less than min " + bound(*minimum)})
			}
			if maximum != nil {
				rs = append(rs, rule{fmt.Sprintf("float64(%s) > %s", value, strconv.FormatFloat(*maximum, 'g', -1, 64)), "more than max " + bound(*maximum)})
			}
		}
		if len(rs) > 0 {
			fields = append(fields, f.goName)
			rules[f.goName] = rs
		}
	}
	if len(fields) > 0 {
		w.f("\tCheck: func(v %s) (string, string, bool) {\n", e.goName)
		for _, f := range e.fields {
			rs := rules[f.goName]
			if len(rs) == 0 {
				continue
			}
			indent := "\t\t"
			if f.pointer {
				w.f("\t\tif v.%s != nil {\n", f.goName)
				indent = "\t\t\t"
			}
			for _, r := range rs {
				w.f("%sif %s {\n%s\treturn %q, %q, false\n%s}\n", indent, r.test, indent, f.decl.Name, r.reason, indent)
			}
			if f.pointer {
				w.f("\t\t}\n")
			}
		}
		w.f("\t\treturn \"\", \"\", true\n\t},\n")
	}
	w.f("\tConstraints: map[string]string{\n")
	seen := map[string]bool{}
	put := func(name, field string) {
		if !seen[name] {
			seen[name] = true
			w.f("\t\t%q: %q,\n", name, field)
		}
	}
	for _, f := range e.fields {
		column := f.decl.ColumnName()
		if len(rules[f.goName]) > 0 && !f.sealed && !f.compared {
			put(postgresadapter.CheckName(e.decl.Name, column), f.decl.Name)
		}
		if f.decl.Type == types.FieldTypeRef && f.decl.To != "" {
			put(postgresadapter.ForeignKeyName(e.decl.Name, column), f.decl.Name)
		}
	}
	// The trigger of a sum_limit on the entity names the invariant as its constraint (ST-SUP-RC01-OC19): a write
	// that passes the limit is invalid, naming the summed field, and a change of the parent that lowers the limit
	// under the sum is invalid, naming the limit.
	limits := postgresadapter.InvariantConstraints(e.invariants, e.entities, e.decl)
	for _, name := range slices.Sorted(maps.Keys(limits)) {
		put(name, limits[name])
	}
	for _, f := range e.fields {
		put(f.decl.ColumnName(), f.decl.Name)
		if f.sealing() {
			// The clear column of an open seal keeps its CHECK and its NOT NULL (ST-SUP-RC01-OC49).
			put(postgresadapter.CheckName(e.decl.Name, f.decl.SealedFrom), f.decl.Name)
			put(f.decl.SealedFrom, f.decl.Name)
		}
	}
	w.f("\t},\n")
	renderUnique(w, e)
}

// renderUnique writes Unique of the entity declaration: the declared fields of the key of each unique index of its
// table, by the name that the postgres adapter gives the index, so a unique violation names its key and never a value
// (ST-SUP-RC32-OC22, ST-SUP-RP10-LC48). An index whose columns are not all declared fields is not given.
func renderUnique(w *writer, e *entity) {
	fields := map[string]string{}
	for _, f := range e.fields {
		fields[f.decl.ColumnName()] = f.decl.Name
	}
	indexes := postgresadapter.UniqueIndexes(e.decl)
	// The partial unique index of each unique invariant on the entity (ST-SUP-RC01-OC17).
	maps.Copy(indexes, postgresadapter.InvariantIndexes(e.invariants, e.decl))
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(indexes)) {
		var key []string
		for _, column := range indexes[name] {
			if fields[column] == "" {
				key = nil
				break
			}
			key = append(key, fields[column])
		}
		if len(key) > 0 {
			lines = append(lines, fmt.Sprintf("\t\t%q: %q,\n", name, strings.Join(key, ", ")))
		}
	}
	if len(lines) == 0 {
		return
	}
	w.f("\tUnique: map[string]string{\n%s\t},\n", strings.Join(lines, ""))
}

// view gives the plan of the read-only declaration of e that a worker or a command that reads it gets
// (ST-SUP-RC35-OC19, ST-SUP-RC32-OC31): the
// fields of e except the secret ones, under the Go name <Entity>View, and no write part.
func (e *entity) view() *entity {
	v := &entity{decl: e.decl, readOnly: true, goName: e.goName + "View", table: e.table, resourceType: e.resourceType, read: e.read,
		list: e.list, references: e.references, follows: e.follows, marks: e.marks}
	for _, f := range e.fields {
		if f.sealed || f.compared {
			continue
		}
		v.fields = append(v.fields, f)
		if f.sensitivity == "pii" && !f.decl.IsFile() {
			v.pii = true
		}
		if f.pointer || f.slice {
			v.deep = true
		}
	}
	return v
}

// ViewColumns gives the columns of the table of the entity e that its read-only view reads, which the migration job
// grants a consuming worker SELECT on and nothing more (ST-SUP-RC35-OC19, security review of PR #451, L4): the tenant
// column, the ID, each field that is not secret, the version, for an entity with a resource type the token,
// and for one with a tree, or whose rows other rows follow, the time of its removal, which each read tests, and the times of
// the marks.
func (r Relations) ViewColumns(e types.Entity, tenantKey string) []string {
	columns := []string{tenantKey, "id"}
	for _, f := range e.Fields {
		if !f.Secret() {
			columns = append(columns, f.ColumnName())
		}
	}
	columns = append(columns, "version")
	if e.ResourceType != "" {
		columns = append(columns, "authz_token")
	}
	if removed := types.RemovedColumnOf(r.entities, e); removed != "" {
		columns = append(columns, removed)
	}
	m := r.marks[e.Name]
	for _, column := range m.times("") {
		columns = append(columns, strings.Trim(column, `"`))
	}
	if m != nil && m.under {
		columns = append(columns, types.TrashedUnderColumn)
	}
	return columns
}

// renderView writes the read-only value, its loaded type, its read-only declaration and its Reader accessor of an
// entity that a worker or a command reads (ST-SUP-RC35-OC19, ST-SUP-RC32-OC31, ST-SUP-RP10-LC53): its Select reads no
// secret column. owner is worker or command, which the comments name; the code is the same for both.
func renderView(w *writer, e *entity, tenantKey, owner string) {
	outcome := "ST-SUP-RC35-OC19"
	if owner != "worker" {
		outcome = "ST-SUP-RC32-OC31"
	}
	w.f("// %s is a row of the entity %s as a %s that reads it gets it: it holds no secret field (%s).\ntype %s struct {\n\tID string\n", e.goName, e.decl.Name, owner, outcome, e.goName)
	for _, f := range e.fields {
		w.f("\t%s %s\n", f.goName, f.goType)
	}
	w.f("}\n\n")
	w.f("// Loaded%s is a loaded value of %s: only a read through a %s handle makes one.\ntype Loaded%s = command.Loaded[%s]\n\n", e.goName, e.goName, owner, e.goName, e.goName)
	selectRow, _, _, _, _, _ := e.statements(tenantKey)
	w.f("// %sEntity is the read-only declaration of %s for a %s that reads it (ST-SUP-RP10-LC53).\n", e.goName, e.decl.Name, owner)
	w.f("var %sEntity = command.Must(command.NewEntity(command.EntitySpec[%s]{\n\tName: %q,\n\tReadOnly: true,\n", e.goName, e.goName, e.decl.Name)
	if e.resourceType != "" {
		w.f("\tResourceType: %q,\n\tReadPermission: %q,\n", e.resourceType, e.read)
		if e.list != "" {
			w.f("\tListPermission: %q,\n", e.list)
		}
	}
	var sensitive []string
	for _, f := range e.fields {
		if f.sensitivity == "pii" {
			sensitive = append(sensitive, fmt.Sprintf("%q: audit.PII", f.decl.ColumnName()))
		}
	}
	if len(sensitive) > 0 {
		w.f("\tFields: audit.Fields{%s},\n", strings.Join(sensitive, ", "))
	}
	if e.pii {
		w.f("\tPII: true,\n")
	}
	w.f("\tSelect: %q,\n", selectRow)
	if e.pii || e.hasFiles() {
		w.f("\tUnchanged: %q,\n", e.unchanged(tenantKey))
	}
	renderFiles(w, e)
	w.f("\tScan: func(row command.Scanner) (%s, command.Meta, error) {\n\t\tvar v %s\n\t\tvar m command.Meta\n", e.goName, e.goName)
	targets := []string{"&v.ID"}
	for _, f := range e.fields {
		if f.decl.IsFile() {
			targets = append(targets, fileTarget(f))
			continue
		}
		targets = append(targets, "&v."+f.goName)
	}
	targets = append(append(targets, "&m.Version", "&m.Token"), e.marks.targets()...)
	w.f("\t\terr := row.Scan(%s)\n\t\tm.ID = v.ID\n\t\treturn v, m, err\n\t},\n", strings.Join(targets, ", "))
	if !e.deep {
		w.f("\tClone: func(v %s) %s { return v },\n", e.goName, e.goName)
	} else {
		w.f("\tClone: func(v %s) %s {\n", e.goName, e.goName)
		for _, f := range e.fields {
			switch {
			case f.slice:
				w.f("\t\tv.%s = bytes.Clone(v.%s)\n", f.goName, f.goName)
			case f.pointer:
				w.f("\t\tv.%s = command.ClonePointer(v.%s)\n", f.goName, f.goName)
			}
		}
		w.f("\t\treturn v\n\t},\n")
	}
	w.f("\tValidID: command.ValidUUID,\n")
	if len(e.references) > 0 {
		w.f("\tParent: []command.Reference[%s]{\n", e.goName)
		for _, r := range e.references {
			id := idReader(e, r.field)
			w.f("\t\t{Entity: %q, ResourceType: %q, ID: %s", r.entity, r.resourceType, id)
			if e.decl.Tree != nil && r.field == e.parentReference() {
				w.f(", Field: %q", r.field.decl.Name)
			}
			if r.read != "" {
				w.f(", ReadPermission: %q", r.read)
			}
			if r.readPublic {
				w.f(", ReadPublic: true")
			}
			if r.of != "" && !(e.decl.Tree != nil && r.field == e.parentReference()) {
				// A row in the trash or the archive takes no new row and no move below it (ST-SUP-RP10-LC71).
				w.f(", Marks: %q", r.of)
			}
			w.f("},\n")
		}
		w.f("\t},\n")
	}
	renderTree(w, e, tenantKey)
	renderMarks(w, e, tenantKey)
	renderTrashAbove(w, e)
	w.f("}))\n\n")
	w.f("// %sReader gives the read-only repository of %s of a %s handle; the handle refuses an entity that its %s\n// does not declare it reads (ST-SUP-RP10-LC53).\n", e.decl.Name, e.decl.Name, owner, owner)
	w.f("func %sReader[P any](h *command.Handle[P]) (*command.Reader[%s], error) {\n\treturn command.ReadRepo(h, %sEntity)\n}\n\n", e.decl.Name, e.goName, e.goName)
}

// lowerFirst gives name with its first letter in lower case.
func lowerFirst(name string) string { return strings.ToLower(name[:1]) + name[1:] }

// counterVar is the name of the package-level counter of the compare-only field f of entity e.
func counterVar(e *entity, f *entityField) string {
	return lowerFirst(e.goName) + f.goName + "Counter"
}

// renderCounter writes the counter of the wrong attempts of the compare-only field f (ST-SUP-RC32-OC24): its entity,
// its field and its limit; the runtime charges each check in its own table (ST-SUP-RP10-LC54).
func renderCounter(w *writer, e *entity, f *entityField) {
	reset := ""
	if f.reset {
		// A command resets the count: a check runs only on a row on which the command decided its own permission
		// (decision ST-SUP-Q209 (d)).
		reset = ", Reset: true"
	}
	if f.unlockAfter == 0 {
		w.f("// %s is the limit of wrong attempts of %s.%s: %d checks (ST-SUP-RP10-LC54).\n", counterVar(e, f), e.decl.Name, f.decl.Name, f.limit)
		w.f("var %s = command.Must(command.NewCounter(command.CounterSpec{Entity: %q, Field: %q, Limit: %d%s}))\n\n", counterVar(e, f), e.decl.Name, f.decl.Name, f.limit, reset)
		return
	}
	w.f("// %s is the limit of wrong attempts of %s.%s: %d checks, and a count decays %d s after its last charge\n", counterVar(e, f), e.decl.Name, f.decl.Name, f.limit, f.unlockAfter)
	w.f("// (ST-SUP-RP10-LC54, decisions ST-SUP-Q205 (c) and ST-SUP-Q207 (a)).\n")
	w.f("var %s = command.Must(command.NewCounter(command.CounterSpec{Entity: %q, Field: %q, Limit: %d, UnlockAfter: %d * time.Second%s}))\n\n", counterVar(e, f), e.decl.Name, f.decl.Name, f.limit, f.unlockAfter, reset)
}

// renderEventData writes EventData and EventVersion of an entity that declares event fields (ST-SUP-RC32-OC25): each
// declared field by its declared name, in the order of the list, as the change event holds it (ST-SUP-RP10-LC55). It
// writes EventPII too when one of them is pii: their declared names, which the event of a delete holds as null.
func renderEventData(w *writer, e *entity) {
	ev := e.decl.Events
	if ev == nil {
		return
	}
	byName := map[string]*entityField{}
	for _, f := range e.fields {
		byName[f.decl.Name] = f
	}
	members := make([]string, 0, len(ev.Fields))
	var pii []string
	for _, name := range ev.Fields {
		f := byName[name]
		if f.sensitivity == "pii" {
			pii = append(pii, strconv.Quote(name))
		}
		value := "v." + f.goName
		switch {
		case f.pointer:
			value = fmt.Sprintf("command.EventValue(command.StateOf(v.%s))", f.goName)
		case f.decl.Type == types.FieldTypeJsonb:
			value = fmt.Sprintf("command.JSONValue(v.%s)", f.goName)
		case f.decl.Type == types.FieldTypeTimestamp:
			value = fmt.Sprintf("command.EventValue(v.%s)", f.goName)
		}
		members = append(members, fmt.Sprintf("%q: %s", name, value))
	}
	w.f("\t// The change event of each write holds these fields of the row (ST-SUP-RP10-LC55, decision ST-SUP-Q184 (c)).\n")
	w.f("\tEventData: func(v %s) map[string]any {\n\t\treturn map[string]any{%s}\n\t},\n\tEventVersion: %d,\n", e.goName, strings.Join(members, ", "), ev.EventVersion())
	if len(pii) > 0 {
		w.f("\tEventPII: []string{%s},\n", strings.Join(pii, ", "))
	}
}

// fileTarget is the scan target of the column of a file field. A field with a scan shows the mark of it, and one that
// keeps its versions the number of the version.
func fileTarget(f *entityField) string {
	into := "files.Into"
	if f.decl.Scan != nil {
		into += "Scanned"
	}
	if f.decl.KeepsVersions() {
		into += "Kept"
	}
	return fmt.Sprintf("%s(&v.%s)", into, f.goName)
}

// hasFiles tells whether the entity has a file field.
func (e *entity) hasFiles() bool {
	return slices.ContainsFunc(e.fields, func(f *entityField) bool { return f.decl.IsFile() })
}

// renderFiles writes Files, the declaration of each file field of the entity (ST-SUP-RC20-OC63): its media types, its
// most bytes, and the reader and the writer of its value.
func renderFiles(w *writer, e *entity) {
	if !e.hasFiles() {
		return
	}
	w.f("\tFiles: []command.FileField[%s]{\n", e.goName)
	for _, f := range e.fields {
		if f.decl.IsFile() {
			scan := ""
			if f.decl.Scan != nil {
				scan = " Scan: true,"
			}
			if f.decl.LargeVideo() {
				scan += " LargeVideo: true,"
			}
			keep := ""
			if f.decl.KeepsVersions() {
				keep = " Keep: true,"
			}
			w.f("\t\t{EntityID: %q, ID: %q, Name: %q, MediaTypes: %#v, MaxBytes: %d,%s%s Get: func(v %s) files.File { return v.%s }, Set: func(v *%s, f files.File) { v.%s = f }},\n",
				e.decl.Name, f.decl.Name, f.decl.Name, []string(f.decl.MediaTypes), f.decl.FileBytes(), keep, scan, e.goName, f.goName, e.goName, f.goName)
		}
	}
	w.f("\t},\n")
}

// renderEntity writes the Go type, the repository declaration and the repository accessor of one entity.
func renderEntity(w *writer, e *entity, tenantKey string) {
	w.f("// %s is a row of the entity %s, as its command handle reads and writes it.\ntype %s struct {\n\tID string\n", e.goName, e.decl.Name, e.goName)
	for _, f := range e.fields {
		w.f("\t%s %s\n", f.goName, f.goType)
	}
	w.f("}\n\n")
	w.f("// Loaded%s is a loaded value of %s: only a read or a write through a command handle makes one.\ntype Loaded%s = command.Loaded[%s]\n\n", e.goName, e.decl.Name, e.goName, e.goName)
	selectRow, forUpdate, forDelete, insert, update, remove := e.statements(tenantKey)
	for _, f := range e.fields {
		if f.decl.Pattern != "" && f.goType != "" && strings.TrimPrefix(f.goType, "*") == "string" {
			w.f("// %s is the declared pattern of %s.%s.\nvar %s = command.MustPattern(%q)\n\n", patternVar(e, f), e.decl.Name, f.decl.Name, patternVar(e, f), f.decl.Pattern)
		}
	}
	for _, f := range e.fields {
		if f.limit > 0 {
			renderCounter(w, e, f)
		}
	}
	w.f("// %sEntity is the repository declaration of %s (ST-SUP-RP10-LC02).\n", e.goName, e.decl.Name)
	w.f("var %sEntity = command.Must(command.NewEntity(command.EntitySpec[%s]{\n", e.goName, e.goName)
	w.f("\tName: %q,\n", e.decl.Name)
	if e.resourceType != "" {
		w.f("\tResourceType: %q,\n\tReadPermission: %q,\n", e.resourceType, e.read)
		if e.list != "" {
			w.f("\tListPermission: %q,\n", e.list)
		}
	}
	var sensitive []string
	for _, f := range e.fields {
		switch f.sensitivity {
		case "pii":
			sensitive = append(sensitive, fmt.Sprintf("%q: audit.PII", f.decl.ColumnName()))
		case "secret":
			sensitive = append(sensitive, fmt.Sprintf("%q: audit.Secret", f.decl.ColumnName()))
		}
	}
	if len(sensitive) > 0 {
		w.f("\tFields: audit.Fields{%s},\n", strings.Join(sensitive, ", "))
	}
	if e.pii {
		w.f("\tPII: true,\n")
	}
	if bound, ok := authzschema.LockAtMost(e.decl); ok {
		// The most rows that one locked list of the entity locks (ST-DECL-EN02, ST-SUP-RP10-LC27), and the statement
		// that deletes the rows of such a list together (ST-SUP-RP10-LC64).
		w.f("\tLockAtMost: %d,\n", bound)
		w.f("\tDeleteRows: %q,\n", fmt.Sprintf("DELETE FROM public.%s WHERE %s = $1 AND \"id\" = ANY($2::uuid[])", quote(e.table), quote(tenantKey)))
	}
	if len(e.decl.Shares) > 0 {
		// Each delete of a row ends its shares and its open invitations (ST-SUP-RP04-LC23).
		w.f("\tEndShares: %q,\n", fmt.Sprintf("SELECT * FROM \"public\".stego_end_shares_of($1, '%s', $2)", e.decl.Name))
	}
	renderFiles(w, e)
	w.f("\tSelect: %q,\n\tSelectForUpdate: %q,\n\tSelectForDelete: %q,\n", selectRow, forUpdate, forDelete)
	w.f("\tInsert: %q,\n\tUpdate: %q,\n\tDelete: %q,\n", insert, update, remove)
	if e.pii || e.hasFiles() {
		w.f("\tUnchanged: %q,\n", e.unchanged(tenantKey))
	}
	// Scan reads the columns of the statements, and Values gives the values of an insert and an update.
	renderScanValues(w, e, "\t")
	state := []string{`"id": v.ID`}
	for _, f := range e.fields {
		// No audit row holds a secret field (ST-SUP-RP10-LC44).
		if f.sealed || f.compared {
			continue
		}
		// The audit runtime encodes plain values only, so an optional field gives its value, or nil when it is not set.
		if f.pointer {
			state = append(state, fmt.Sprintf("%q: command.StateOf(v.%s)", f.decl.ColumnName(), f.goName))
			continue
		}
		if f.decl.IsFile() {
			state = append(state, fmt.Sprintf("%q: v.%s.Audited()", f.decl.ColumnName(), f.goName))
			continue
		}
		// A jsonb column holds JSON text: its state is that JSON value, which the audit runtime decodes and redacts
		// at any depth (ST-SUP-RP05-LC03). A NULL column is nil.
		if f.decl.Type == types.FieldTypeJsonb {
			state = append(state, fmt.Sprintf("%q: json.RawMessage(v.%s)", f.decl.ColumnName(), f.goName))
			continue
		}
		state = append(state, fmt.Sprintf("%q: v.%s", f.decl.ColumnName(), f.goName))
	}
	w.f("\tState: func(v %s) map[string]any {\n\t\treturn map[string]any{%s}\n\t},\n", e.goName, strings.Join(state, ", "))
	renderEventData(w, e)
	changed := []string{"before.ID != after.ID"}
	for _, f := range e.keys {
		if f.slice {
			changed = append(changed, fmt.Sprintf("!bytes.Equal(before.%s, after.%s)", f.goName, f.goName))
			continue
		}
		if f.pointer {
			changed = append(changed, fmt.Sprintf("!command.EqualPointer(before.%s, after.%s)", f.goName, f.goName))
			continue
		}
		changed = append(changed, fmt.Sprintf("before.%s != after.%s", f.goName, f.goName))
	}
	w.f("\tKeyChanged: func(before, after %s) bool {\n\t\treturn %s\n\t},\n", e.goName, strings.Join(changed, " || "))
	if !e.deep {
		w.f("\tClone: func(v %s) %s { return v },\n", e.goName, e.goName)
	} else {
		w.f("\tClone: func(v %s) %s {\n", e.goName, e.goName)
		for _, f := range e.fields {
			switch {
			case f.slice:
				w.f("\t\tv.%s = bytes.Clone(v.%s)\n", f.goName, f.goName)
			case f.pointer:
				w.f("\t\tv.%s = command.ClonePointer(v.%s)\n", f.goName, f.goName)
			}
		}
		w.f("\t\treturn v\n\t},\n")
	}
	w.f("\tValidID: command.ValidUUID,\n")
	if e.sealed {
		w.f("\tSealed: true,\n")
	}
	renderAfterSeal(w, e, tenantKey)
	renderCheck(w, e)
	renderFollows(w, e)
	if len(e.references) > 0 {
		w.f("\tParent: []command.Reference[%s]{\n", e.goName)
		for _, r := range e.references {
			id := fmt.Sprintf("func(v %s) string { return v.%s }", e.goName, r.field.goName)
			if r.field.pointer {
				id = fmt.Sprintf("func(v %s) string {\n\t\tif v.%s == nil {\n\t\t\treturn \"\"\n\t\t}\n\t\treturn *v.%s\n\t}", e.goName, r.field.goName, r.field.goName)
			}
			w.f("\t\t{Entity: %q, ResourceType: %q, ID: %s", r.entity, r.resourceType, id)
			if r.permission != "" {
				w.f(", Permission: %q", r.permission)
			}
			if r.read != "" {
				// A command decides it when it reads a row of the child with no lock (ST-SUP-RP10-LC13).
				w.f(", ReadPermission: %q", r.read)
			}
			if r.readPublic {
				w.f(", ReadPublic: true")
			}
			if r.of != "" && !(e.decl.Tree != nil && r.field == e.parentReference()) {
				// A row in the trash or the archive takes no new row and no move below it (ST-SUP-RP10-LC71).
				w.f(", Marks: %q", r.of)
			}
			if r.rows != "" {
				// The delete of a row in the trash takes the rows in it with it (ST-SUP-RP10-LC76).
				w.f(", Rows: %q", r.rows)
			}
			if r.relation != "" {
				w.f(", Relation: %q", r.relation)
			}
			if r.within != "" {
				// The runtime compares the within field of the row and of the referenced row (ST-SUP-RP10-LC37).
				// A CHECK of an optional within field refuses a set reference with no within field; its
				// violation answers 400 as the key's does (ST-SUP-RC01-OC46).
				w.f(", Field: %q, Within: %q, Key: %q, Check: %q", r.field.decl.Name, r.within, postgresadapter.WithinKeyName(e.decl.Name, r.field.decl.ColumnName()),
					postgresadapter.WithinCheckName(e.decl.Name, r.field.decl.ColumnName()))
			}
			parent := e.decl.Tree != nil && r.field == e.parentReference()
			if r.within == "" && !e.witnessFields && (parent || r.atMost > 0) {
				// The tree names its parent by this field (ST-SUP-RP10-LC66), and a limit counts by it.
				w.f(", Field: %q", r.field.decl.Name)
			}
			if r.atMost > 0 {
				// The runtime counts the rows of the referenced row before the write (ST-SUP-RP10-LC61).
				w.f(", AtMost: %d, Count: %q", r.atMost, e.count(tenantKey, r.field))
			}
			if e.witnessFields {
				// The field and whether it is required, which the witnesses of creates_with_children name
				// (ST-SUP-RP10-LC59).
				if r.within == "" {
					w.f(", Field: %q", r.field.decl.Name)
				}
				if r.required {
					w.f(", Required: true")
				}
			}
			w.f("},\n")
		}
		w.f("\t},\n")
	}
	if len(e.within) > 0 {
		w.f("\tWithin: map[string]func(v %s) string{\n", e.goName)
		for _, f := range e.within {
			read := fmt.Sprintf("func(v %s) string { return v.%s }", e.goName, f.goName)
			if f.pointer {
				read = fmt.Sprintf("func(v %s) string {\n\t\tif v.%s == nil {\n\t\t\treturn \"\"\n\t\t}\n\t\treturn *v.%s\n\t}", e.goName, f.goName, f.goName)
			}
			w.f("\t\t%q: %s,\n", f.decl.Name, read)
		}
		w.f("\t},\n")
	}
	if len(e.referrers) > 0 {
		w.f("\tReferrers: []command.Referrer{\n")
		for _, k := range e.referrers {
			w.f("\t\t{Key: %q, Field: %q, Within: %q},\n", k.key, k.field, k.within)
		}
		w.f("\t},\n")
	}
	if len(e.schemaRelations) > 0 {
		quoted := make([]string, len(e.schemaRelations))
		for i, name := range e.schemaRelations {
			quoted[i] = fmt.Sprintf("%q", name)
		}
		w.f("\tRelations: []string{%s},\n", strings.Join(quoted, ", "))
		if e.cleanup {
			w.f("\tCleanup: true,\n")
		}
	}
	if e.tenant {
		// The runtime relates each new row to its tenant (ST-SUP-RP10-LC05, ST-SUP-Q132).
		w.f("\tTenant: true,\n")
	}
	if len(e.relationships) > 0 {
		w.f("\tRelationships: []command.Relationship[%s]{\n", e.goName)
		for _, r := range e.relationships {
			w.f("\t\t{Relation: %q, SubjectType: %q", r.relation, r.subjectType)
			if f := r.field; f != nil {
				read := fmt.Sprintf("func(v %s) string { return v.%s }", e.goName, f.goName)
				if f.pointer {
					read = fmt.Sprintf("func(v %s) string {\n\t\tif v.%s == nil {\n\t\t\treturn \"\"\n\t\t}\n\t\treturn *v.%s\n\t}", e.goName, f.goName, f.goName)
				}
				w.f(", Field: %s, FieldName: %q", read, f.decl.Name)
				if r.resource {
					w.f(", Resource: true")
				}
			}
			if r.guest {
				w.f(", Guest: true")
			}
			w.f("},\n")
		}
		w.f("\t},\n")
	}
	var callers []string
	for _, f := range e.fields {
		if !f.decl.FromCaller() {
			continue
		}
		last, place := "", "Of: func(v *%s) *string"
		if f.decl.FromLastCaller() {
			last = "Last: true, "
		}
		if f.pointer {
			place = "OfOptional: func(v *%s) **string"
		}
		callers = append(callers, fmt.Sprintf("\t\t{Field: %q, %s"+place+" { return &v.%s }},\n", f.decl.Name, last, e.goName, f.goName))
	}
	if len(callers) > 0 {
		w.f("\t// The runtime sets these fields to the caller of the create, or with Last to that of each write (ST-SUP-RP10-LC70).\n\tCaller: []command.CallerField[%s]{\n%s\t},\n", e.goName, strings.Join(callers, ""))
	}
	renderTree(w, e, tenantKey)
	renderMarks(w, e, tenantKey)
	renderRemoval(w, e, tenantKey)
	renderTrashAbove(w, e)
	w.f("}))\n\n")
	w.f("// %sRepository gives the repository of %s of a command handle; the handle refuses an entity that its command does\n// not declare it writes.\n", e.goName, e.decl.Name)
	if e.resourceType == "" {
		// A child entity has no resource type of its own: each locked read, update and delete takes the loaded value
		// of its parent, so it keeps the repository of the runtime (ST-SUP-RC32-OC26).
		w.f("func %sRepository[P any](h *command.Handle[P]) (*command.Repository[%s], error) {\n\treturn command.Repo(h, %sEntity)\n}\n\n", e.goName, e.goName, e.goName)
		return
	}
	renderTypedRepository(w, e)
}

// renderTypedRepository writes the repository of an entity with a resource type of its own, which is not a child
// entity (ST-SUP-RC32-OC26): the type <Entity>Repo embeds the repository of the runtime, and its GetForUpdate,
// GetForDelete, Update and Delete take no parent, as the runtime refuses each parent of them, so a wrong parent does
// not compile. An entity with a reference to an entity with a resource type also gets Move, the update that changes a
// reference, takes the loaded value of each new referenced row and is decided on the old and on the new row
// (ST-SUP-RP10-LC05, ST-SUP-RP10-LC17).
func renderTypedRepository(w *writer, e *entity) {
	name, loaded := e.goName+"Repo", "command.Loaded["+e.goName+"]"
	w.f("// %s is the repository of %s, an entity with the resource type %s of its own, which is no child entity: its\n", name, e.decl.Name, e.resourceType)
	w.f("// locked reads, its update and its delete take no parent (ST-SUP-RC32-OC26). The methods of the runtime that it\n// does not hold are those of Repository.\n")
	w.f("type %s struct{ *command.Repository[%s] }\n\n", name, e.goName)
	w.f("func %sRepository[P any](h *command.Handle[P]) (*%s, error) {\n\trepo, err := command.Repo(h, %sEntity)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn &%s{repo}, nil\n}\n\n", e.goName, name, e.goName, name)
	w.f("// GetForUpdate reads the row id and locks it until the transaction ends. It takes no parent.\n")
	w.f("func (r *%s) GetForUpdate(ctx context.Context, id string) (%s, error) {\n\treturn r.Repository.GetForUpdate(ctx, id)\n}\n\n", name, loaded)
	w.f("// GetForDelete reads the row id and locks it for a delete or a change of a key. It takes no parent.\n")
	w.f("func (r *%s) GetForDelete(ctx context.Context, id string) (%s, error) {\n\treturn r.Repository.GetForDelete(ctx, id)\n}\n\n", name, loaded)
	if len(e.references) > 0 {
		w.f("// Update writes value over the loaded row from and keeps each reference of the row. It takes no parent: an update\n// that changes a reference is Move.\n")
	} else {
		w.f("// Update writes value over the loaded row from. It takes no parent.\n")
	}
	w.f("func (r *%s) Update(ctx context.Context, from %s, value %s) (%s, error) {\n\treturn r.Repository.Update(ctx, from, value)\n}\n\n", name, loaded, e.goName, loaded)
	w.f("// Delete deletes the loaded row from. It takes no parent.\n")
	w.f("func (r *%s) Delete(ctx context.Context, from %s) error {\n\treturn r.Repository.Delete(ctx, from)\n}\n\n", name, loaded)
	if len(e.references) > 0 {
		w.f("// Move writes value over the loaded row from, where value changes a reference: parents are the loaded values of\n// the rows that the changed references name. The permission of each changed reference is decided on the row that it\n// leaves and on the new one, and a deny on either is not found.\n")
		w.f("func (r *%s) Move(ctx context.Context, from %s, value %s, parents ...command.Ref) (%s, error) {\n\treturn r.Repository.Update(ctx, from, value, parents...)\n}\n\n", name, loaded, e.goName, loaded)
	}
}
