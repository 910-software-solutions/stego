// Package spicedbauthz generates the per-service authorization wiring of a service that binds authorization to
// SpiceDB (ST-SUP-RC29) on top of the runtime library github.com/910-software-solutions/stego/registry/runtime/authz (ST-SUP-RP06). It emits only what
// varies with the declaration (ST-STD-RUNTIME-R05): the service's schema with the mark of the service and the floor
// marker definition, the permission of each operation, the tenant-qualified resource of each protected entity, the
// tuples and the tuple writes of each entity's relationships, the migration call with the protected tables and their
// grants, and the relay with the owning table of each protected resource type, its start-up check, its registration on the outbox
// worker and its late-revocation watch at the declared settings. The ports, the SpiceDB provider, the consistency
// floor, the relay, the revocation records and the handle are in the runtime library.
package spicedbauthz

import (
	"bytes"
	"errors"
	"fmt"
	"go/format"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
	"testing/fstest"
	"time"
	"unicode"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/types"
)

// RuntimePackage is the import path of the runtime package that the generated code calls.
const RuntimePackage = "github.com/910-software-solutions/stego/registry/runtime/authz"

// MarkerDefinition is the floor marker definition that the generator adds to the schema it emits, so the author
// never writes it (ST-DECL-INV22): the relay TOUCHes stego_floor:floor#marker@stego_floor:floor to raise the
// revocation floor (ST-SUP-RP06-LC13).
const MarkerDefinition = "definition " + types.FloorMarkerType + " {\n\trelation marker: " + types.FloorMarkerType + "\n}\n"

// MarkDefinition gives the definition that names the service in the schema that the generator emits, with no relation
// and no permission: by it the migration job refuses the SpiceDB of another service (ST-SUP-RC29-OC23,
// ST-SUP-RP14-LC21). types.ServiceMark gives its name from the ID of the service. The schema that SpiceDB stores holds no
// name of the service beside the ID, so a new name leaves the schema as it is.
func MarkDefinition(mark string) string { return "definition " + mark + " {}\n" }

// TenantColumn is the tenant column on which the relay stores a token on its owning row (ST-SUP-RP06-LC22).
const TenantColumn = "tenant_id"

// TokenColumn is the column of a protected table that holds the token of its row's last tuple write
// (ST-SUP-RC29-OC06).
const TokenColumn = "authz_token"

// RevocationRoute is the route of the revocation status, which the operation-to-permission table holds with its own
// decision and from which alone the router registers it (ST-SUP-RC29-OC18). Its path is the RevocationPath of the
// authorization runtime with the identity, as the Authz-Revocation-Location of a write gives it (ST-SUP-RP10-LC35).
const RevocationRoute = "GET /authz/revocations/{id}"

// RevocationOperation is the name of the revocation status operation in the operation-to-permission table.
const RevocationOperation = "revocation-status"

// databaseSchema is the SQL schema of the authorization tables, the schema of the runtime, and entitySchema that of the
// protected tables.
const (
	databaseSchema = "stego"
	entitySchema   = "public"
)

// Generator is the generator of the spicedb-authz component.
type Generator struct{}

// MinimumGoVersion is the Go version of the runtime module that the generated code imports.
func (*Generator) MinimumGoVersion() string { return "1.26.12" }

// plan is what the emitted code holds, read from the context.
type plan struct {
	Package    string
	SchemaPath string
	Schema     string
	// ServiceMark is the definition of Schema that names the service (types.ServiceMark).
	ServiceMark string
	// Definitions are the resource and subject types of Schema, with the floor marker definition, sorted: each
	// definition but ServiceMark, which is no type that a tuple, a relay or a Retire names.
	Definitions []string
	// Relations are the relations of the schema but the floor marker's, each as type#relation: the allow list of the
	// relay (security review of PR #421, I3).
	Relations     []relationPlan
	RelayName     string
	AlertBound    time.Duration
	WatchInterval time.Duration
	// WaitCap, Waiters and TenantWaiters are the bounds of a wait for a revocation (ST-SUP-RC29-OC19).
	WaitCap       time.Duration
	Waiters       int
	TenantWaiters int
	Operations    []operationPlan
	// Tenants are the operations of the declared tenant provisioning, Provision and then Retire, or none.
	Tenants  []tenantPlan
	Entities []entityPlan
	Bindings []bindingPlan
}

// operationPlan is the decision of one operation of one collection.
type operationPlan struct {
	Collection, Operation, ResourceType, Permission, Reason string
	Public                                                  bool
}

// tenantPlan is the decision of Provision or Retire: the permission of the service-level resource type, the route
// and the action of the tenant runtime, provision or retire.
type tenantPlan struct {
	Operation, ResourceType, Permission, Route, Tenant string
}

// entityPlan is one protected entity: its resource type and its table.
type entityPlan struct {
	Name, ResourceType, Table string
	// Column and Grant are the statements of the migration for the table (tokenStatements).
	Column, Grant string
}

// bindingPlan is one slot binding that names the relations its fills may write.
type bindingPlan struct {
	Collection, Slot, GoName string
	Relations                []relationPlan
}

type relationPlan struct{ ResourceType, Name string }

// ValidateContext refuses a context that the authorization wiring cannot serve, before any file is written: no
// authorization setting, no pooled tenancy with the tenant column tenant_id, a schema that the compiler did not
// capture, a declaration that the authorization checks refuse (ST-SUP-RC29-OC01, ST-SUP-RC29-OC11,
// ST-SUP-RC29-OC13), two protected entities of one resource type, a setting that is not a positive duration, and
// a name that gives no Go name.
func (*Generator) ValidateContext(ctx gen.Context) error {
	_, err := read(ctx)
	return err
}

// Generate emits the authorization wiring package and the schema with the floor marker definition.
func (*Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	p, err := read(ctx)
	if err != nil {
		return nil, nil, err
	}
	source, err := format.Source(render(p))
	if err != nil {
		return nil, nil, fmt.Errorf("spicedb-authz: formatting the authorization wiring: %w", err)
	}
	files := []gen.File{
		{Path: path.Join(ctx.OutputNamespace, "authz.go"), Content: source},
		{Path: path.Join(ctx.OutputNamespace, "schema.zed"), Content: []byte(p.Schema)},
	}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	return files, &gen.Wiring{}, nil
}

// ListsTenants tells whether the operation-to-permission table that Generate emits for ctx holds the entry of the
// tenant list of the operator, which it holds when the schema declares list_tenants on the resource type of the
// tenant provisioning (ST-SUP-RC27-OC16). The emitted router registers GET <base path>/stego/tenants only then
// (ST-SUP-RC29-OC15, decision ST-SUP-Q234 (a)).
func ListsTenants(ctx gen.Context) (bool, error) {
	p, err := read(ctx)
	if err != nil {
		return false, err
	}
	for _, t := range p.Tenants {
		if t.Tenant == "list" {
			return true, nil
		}
	}
	return false, nil
}

// EveryoneMayOpen tells whether the schema admits everyone, the wildcard of the persons such as user:*, on the opener
// relation of the tenant provisioning, so the deployment may name everyone in place of persons (ST-SUP-RP14-LC15). It
// is false for a provisioning with no opener relation.
func EveryoneMayOpen(ctx gen.Context) (bool, error) {
	p, err := read(ctx)
	if err != nil {
		return false, err
	}
	provisioning := ctx.Tenancy.Provisioning
	if provisioning == nil || provisioning.Opener == "" {
		return false, nil
	}
	schema, err := declaration.CompileAuthzSchema(ctx.Authorization.SchemaPath, []byte(p.Schema))
	if err != nil {
		return false, fmt.Errorf("spicedb-authz: %w", err)
	}
	return schema.AdmitsEveryone(provisioning.ResourceType, provisioning.Opener, ctx.Authorization.SubjectFromIdentity), nil
}

// read reads the context into the plan of the emitted code.
func read(ctx gen.Context) (plan, error) {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return plan{}, err
	}
	setting := ctx.Authorization
	if setting == nil {
		return plan{}, errors.New("spicedb-authz: the declaration binds no authorization, so the service must not use the spicedb-authz component")
	}
	if ctx.Tenancy == nil {
		return plan{}, errors.New("spicedb-authz: the service has no pooled tenancy; every resource ID at the provider is tenant-qualified and the relay stores each token on its owning row by tenant_id (ST-SUP-RP06-LC22), so declare tenancy with kind pooled")
	}
	if ctx.Tenancy.Key != TenantColumn {
		return plan{}, fmt.Errorf("spicedb-authz: the tenant column is %q; the relay stores each token on its owning row by the tenant column %s, so declare tenancy with the key %s", ctx.Tenancy.Key, TenantColumn, TenantColumn)
	}
	source, ok := ctx.Inputs[setting.SchemaPath]
	// The schema path is written into a Go comment, so it must be a clean path with no control character.
	if err := gen.ValidatePath(setting.SchemaPath); setting.SchemaPath == "" || !ok || err != nil {
		return plan{}, fmt.Errorf("spicedb-authz: the schema %q that the authorization setting names is not among the inputs of the generator", setting.SchemaPath)
	}
	if err := checkDeclaration(ctx, source); err != nil {
		return plan{}, err
	}
	p := plan{Package: path.Base(ctx.OutputNamespace), SchemaPath: setting.SchemaPath, Schema: withDefinitions(string(source), MarkerDefinition),
		RelayName: ctx.ServiceName + "-authz-relay"}
	// The mark goes into the emitted text only, after this compile, so no reader below takes it for a type.
	compiled, err := declaration.CompileAuthzSchema(setting.SchemaPath, []byte(p.Schema))
	if err != nil {
		return plan{}, fmt.Errorf("spicedb-authz: the schema with the floor marker definition does not compile: %w", err)
	}
	if p.ServiceMark, err = types.ServiceMark(ctx.ServiceName); err != nil {
		return plan{}, fmt.Errorf("spicedb-authz: %w", err)
	}
	p.Schema = withDefinitions(string(source), MarkDefinition(p.ServiceMark), MarkerDefinition)
	p.Definitions = compiled.TypeNames()
	for _, definition := range p.Definitions {
		if definition == types.FloorMarkerType {
			continue
		}
		for _, relation := range compiled.Relations(definition) {
			p.Relations = append(p.Relations, relationPlan{ResourceType: definition, Name: relation})
		}
	}
	if p.AlertBound, err = duration(ctx.ComponentConfig, "alert_bound"); err != nil {
		return plan{}, err
	}
	if p.WatchInterval, err = duration(ctx.ComponentConfig, "watch_interval"); err != nil {
		return plan{}, err
	}
	if p.AlertBound > MaxAlertBound {
		return plan{}, fmt.Errorf("spicedb-authz: the component setting alert_bound %s is more than %s; a revocation that is not at the provider within it must raise an alert while it still matters", p.AlertBound, MaxAlertBound)
	}
	if p.WatchInterval < MinWatchInterval || p.WatchInterval > p.AlertBound {
		return plan{}, fmt.Errorf("spicedb-authz: the component setting watch_interval %s is not from %s to the alert_bound %s; each read of the watch is a query of the database, and a watch that reads less often than the alert bound alerts late", p.WatchInterval, MinWatchInterval, p.AlertBound)
	}
	if p.WaitCap, err = duration(ctx.ComponentConfig, "wait_cap"); err != nil {
		return plan{}, err
	}
	if p.WaitCap > MaxWaitCap {
		return plan{}, fmt.Errorf("spicedb-authz: the component setting wait_cap %s is more than %s; a wait must end in time to answer before the server's write timeout of 30s ends the response, or it holds a waiter place for an answer that cannot be written", p.WaitCap, MaxWaitCap)
	}
	if p.Waiters, err = count(ctx.ComponentConfig, "waiter_limit"); err != nil {
		return plan{}, err
	}
	if p.TenantWaiters, err = count(ctx.ComponentConfig, "tenant_waiter_limit"); err != nil {
		return plan{}, err
	}
	if p.TenantWaiters > p.Waiters {
		return plan{}, fmt.Errorf("spicedb-authz: the component setting tenant_waiter_limit %d is more than waiter_limit %d; the limit of a tenant is inside the limit of all", p.TenantWaiters, p.Waiters)
	}
	entities := map[string]types.Entity{}
	owners := map[string]string{}
	for _, entity := range ctx.Entities {
		entities[entity.Name] = entity
		if entity.ResourceType == "" {
			continue
		}
		if !token.IsIdentifier(entity.Name) || !token.IsExported(entity.Name) {
			return plan{}, fmt.Errorf("spicedb-authz: the entity name %q is not an exported Go name", entity.Name)
		}
		if other, taken := owners[entity.ResourceType]; taken {
			return plan{}, fmt.Errorf("spicedb-authz: the entities %s and %s both have the resource type %s; the relay stores the token of a resource type on one table, so give each entity a resource type of its own", other, entity.Name, entity.ResourceType)
		}
		owners[entity.ResourceType] = entity.Name
		e := entityPlan{Name: entity.Name, ResourceType: entity.ResourceType, Table: postgresadapter.TableName(entity.Name)}
		column, grant, err := tokenStatements(e.Table)
		if err != nil {
			return plan{}, err
		}
		e.Column, e.Grant = column, grant
		p.Entities = append(p.Entities, e)
	}
	for _, collection := range ctx.Collections {
		entity := entities[collection.Entity]
		if entity.ResourceType == "" {
			continue
		}
		for _, op := range collection.Operations {
			// The permission of read decides each operation of a tree (ST-DECL-INV118).
			permission := entity.Permissions[op.DecidedBy()]
			o := operationPlan{Collection: collection.Name, Operation: string(op), ResourceType: entity.ResourceType, Permission: permission}
			switch {
			case permission == types.PermissionPublic:
				o.Public, o.Permission, o.Reason = true, "", entity.PublicReasons[op.DecidedBy()]
			case op == types.OpCreate && len(collection.Scope) == 0 && ctx.Tenancy.Provisioning != nil:
				// A create of an entity with no parent is decided on the service-level resource of the tenant
				// provisioning (ST-SUP-RC29-OC01); checking refuses it when the declaration has no provisioning.
				o.ResourceType = ctx.Tenancy.Provisioning.ResourceType
			}
			p.Operations = append(p.Operations, o)
		}
	}
	if provisioning := ctx.Tenancy.Provisioning; provisioning != nil {
		// The routes and the operations of Provision and Retire are the tenancy component's (ST-SUP-RC27-OC09).
		provisionRoute, retireRoute := tenancy.ProvisioningRoutes(ctx.BasePath)
		for _, t := range []struct{ operation, permission, route, action string }{
			{tenancy.ProvisionOperation, provisioning.Provision, provisionRoute, "provision"},
			{tenancy.RetireOperation, provisioning.Retire, retireRoute, "retire"},
		} {
			// Provision and Retire are never public (ST-SUP-RC27-OC09, ST-DECL-INV78).
			if provisioning.ResourceType == "" || t.permission == "" || t.permission == types.PermissionPublic {
				return plan{}, fmt.Errorf("spicedb-authz: the tenant provisioning needs a resource type and a permission of %s that is not public", t.operation)
			}
			p.Tenants = append(p.Tenants, tenantPlan{Operation: t.operation, ResourceType: provisioning.ResourceType,
				Permission: t.permission, Route: t.route, Tenant: t.action})
		}
		// The tenant list of the operator, when the schema declares list_tenants on the service-level resource type
		// (ST-SUP-RC27-OC16).
		if _, declared := compiled.PermissionRewrite(provisioning.ResourceType, tenancy.ListPermission); declared {
			p.Tenants = append(p.Tenants, tenantPlan{Operation: tenancy.ListOperation, ResourceType: provisioning.ResourceType,
				Permission: tenancy.ListPermission, Route: tenancy.ListRoute(ctx.BasePath), Tenant: "list"})
		}
		// The opening of a tenant by its own person, when the declaration gives self-service: decided on a permission
		// of its own, never on the Provision permission (ST-SUP-RC27-OC19, ST-DECL-INV113).
		if self := tenancy.SelfService(provisioning); self != nil {
			if self.Permission == "" || self.Permission == types.PermissionPublic || self.Permission == provisioning.Provision ||
				self.Permission == provisioning.Retire || self.Permission == tenancy.ListPermission {
				return plan{}, fmt.Errorf("spicedb-authz: the self-service of the tenant provisioning needs a permission of its own that is not public, not %q", self.Permission)
			}
			p.Tenants = append(p.Tenants, tenantPlan{Operation: tenancy.OpenOperation, ResourceType: provisioning.ResourceType,
				Permission: self.Permission, Route: tenancy.OpenRoute(ctx.BasePath), Tenant: "open"})
		}
		// The change of the administrators, decided as
		// Provision, and the caller's own tenants, which each signed-in person reads with no decision, because the answer
		// holds the own memberships only (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21).
		p.Tenants = append(p.Tenants, tenantPlan{Operation: tenancy.AdminsOperation, ResourceType: provisioning.ResourceType,
			Permission: provisioning.Provision, Route: tenancy.AdminsRoute(ctx.BasePath), Tenant: "admins"},
			tenantPlan{Operation: tenancy.MyTenantsOperation, Route: tenancy.MyTenantsRoute(ctx.BasePath), Tenant: "mine"},
			// The failed messages of a job that retires, all at once, which the operator resolves (ST-SUP-RP14-LC23).
			tenantPlan{Operation: tenancy.RetiringOperation, ResourceType: provisioning.ResourceType,
				Permission: provisioning.Retire, Route: tenancy.RetiringRoute(ctx.BasePath), Tenant: "retiring"})
		// What the members of a tenant do with each other (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25).
		for _, o := range tenancy.MemberOperations(ctx.Tenancy.Members) {
			plan := tenantPlan{Operation: o.Name, Permission: o.Permission, Route: o.Route(ctx.BasePath), Tenant: "members"}
			if o.Permission != "" {
				plan.ResourceType = provisioning.ResourceType
			}
			p.Tenants = append(p.Tenants, plan)
		}
		// The shares of a service with guests. Each is decided by the runtime: on the row, on the permission of the guests, or
		// on nothing where it gives only what is the caller's own.
		for _, o := range tenancy.ShareOperations(ctx.Tenancy.Guests, types.TenantAdministrator(provisioning, ctx.Tenancy.Members)) {
			plan := tenantPlan{Operation: o.Name, Permission: o.Permission, Route: o.Route(ctx.BasePath), Tenant: "shares"}
			if o.Permission != "" {
				plan.ResourceType = provisioning.ResourceType
			}
			p.Tenants = append(p.Tenants, plan)
		}
		// The caller's own account, which needs no decision either: each route gives and changes only what is the caller's
		// own (ST-SUP-RC27-OC34).
		readAccount, addSignIn, detachSignIn := tenancy.AccountRoutes(ctx.BasePath)
		p.Tenants = append(p.Tenants, tenantPlan{Operation: tenancy.MyAccountOperation, Route: readAccount, Tenant: "account"},
			tenantPlan{Operation: tenancy.AddSignInOperation, Route: addSignIn, Tenant: "add-sign-in"},
			tenantPlan{Operation: tenancy.DetachSignInOperation, Route: detachSignIn, Tenant: "detach-sign-in"})
	}
	names := map[string]string{}
	for _, e := range p.Entities {
		for _, name := range []string{e.Name + "Resource"} {
			names[name] = "the entity " + e.Name
		}
	}
	for _, binding := range ctx.SlotBindings {
		if len(binding.RelationshipsWritten) == 0 {
			continue
		}
		b := bindingPlan{Collection: binding.Collection, Slot: binding.Slot, GoName: pascal(binding.Collection) + pascal(binding.Slot) + "Relations"}
		if other, taken := names[b.GoName]; taken || !token.IsIdentifier(b.GoName) {
			return plan{}, fmt.Errorf("spicedb-authz: the slot binding %s.%s gives the Go name %s, which %s also gives", binding.Collection, binding.Slot, b.GoName, other)
		}
		names[b.GoName] = "the slot binding " + binding.Collection + "." + binding.Slot
		for _, written := range binding.RelationshipsWritten {
			resourceType, relation, _ := strings.Cut(written, "#")
			b.Relations = append(b.Relations, relationPlan{ResourceType: resourceType, Name: relation})
		}
		p.Bindings = append(p.Bindings, b)
	}
	return p, nil
}

// checkDeclaration runs the authorization checks of Declaring on the declaration that the context holds, with the
// captured schema: the schema must compile and hold every resource type, permission, relation and caveat parameter
// that an entity, collection or slot binding names, and must not define the floor marker (ST-DECL-INV22,
// ST-SUP-RC29-OC13). The generator refuses what checking refuses, naming each fault, before any file is written.
func checkDeclaration(ctx gen.Context, source []byte) error {
	service := &types.ServiceDeclaration{Name: ctx.ServiceName, Authorization: ctx.Authorization, Entities: ctx.Entities,
		Collections: ctx.Collections, Slots: ctx.SlotBindings, Tenancy: &types.Tenancy{Kind: "pooled", Key: ctx.Tenancy.Key,
			Provisioning: ctx.Tenancy.Provisioning}}
	faults := declaration.CheckAuthorization(service, fstest.MapFS{ctx.Authorization.SchemaPath: &fstest.MapFile{Data: source}})
	if len(faults) == 0 {
		return nil
	}
	var parts []string
	for _, fault := range faults {
		parts = append(parts, fault.Path+": "+fault.Message)
	}
	sort.Strings(parts)
	return fmt.Errorf("spicedb-authz: generation refused: %s", strings.Join(parts, "; "))
}

// withDefinitions gives the schema with the definitions added at its end, each after an empty line.
func withDefinitions(schema string, definitions ...string) string {
	if !strings.HasSuffix(schema, "\n") {
		schema += "\n"
	}
	for _, definition := range definitions {
		schema += "\n" + definition
	}
	return schema
}

// MaxAlertBound is the largest alert_bound, 10 minutes: the relay raises the late-revocation alert when the oldest
// authz outbox message is older than the bound, so a longer bound leaves a revoked access unseen too long
// (ST-SUP-RC29-OC24).
const MaxAlertBound = 10 * time.Minute

// MinWatchInterval is the smallest watch_interval, 100 ms: each read of the watch is a query of the database. The
// largest is the alert_bound, so the watch reads at least once within the bound (ST-SUP-RC29-OC24).
const MinWatchInterval = 100 * time.Millisecond

// MaxWaitCap is the largest wait_cap, 25 s: below the write timeout of the generated HTTP server, 30 s, so a full
// wait leaves time to write its answer (ST-SUP-RC29-OC19).
const MaxWaitCap = 25 * time.Second

// duration reads a component setting that is a positive Go duration, such as 5s.
func duration(config map[string]any, name string) (time.Duration, error) {
	text, _ := config[name].(string)
	d, err := time.ParseDuration(text)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("spicedb-authz: the component setting %s %q is not a positive duration such as 5s", name, text)
	}
	return d, nil
}

// maxCount is the largest count setting: a waiter limit above it holds more waits than a process serves.
const maxCount = 100000

// count reads a component setting that is a whole number of 1 to maxCount.
func count(config map[string]any, name string) (int, error) {
	n := 0
	switch v := config[name].(type) {
	case int:
		n = v
	case int64:
		n = int(v)
	case float64:
		if v == float64(int(v)) {
			n = int(v)
		}
	}
	if n < 1 || n > maxCount {
		return 0, fmt.Errorf("spicedb-authz: the component setting %s %v is not a whole number of 1 to %d", name, config[name], maxCount)
	}
	return n, nil
}

// pascal turns a declared name such as org-users, before_update or owner into a Go name part such as OrgUsers,
// BeforeUpdate or Owner.
func pascal(name string) string {
	var b strings.Builder
	upper := true
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			upper = true
			continue
		}
		if upper {
			r = unicode.ToUpper(r)
			upper = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// goText gives a Go string literal of text: a raw literal when text holds no backquote and no carriage return,
// so the emitted schema reads as the author wrote it.
func goText(text string) string {
	if !strings.ContainsAny(text, "`\r") {
		return "`" + text + "`"
	}
	return strconv.Quote(text)
}

// render writes the source of the authorization wiring package.
// tokenStatements gives the statements of the migration for the protected table table in entitySchema: the one
// that adds authz_token when the catalog does not hold it, and the start of the grant of the worker role, which the
// emitted code ends with the quoted role. The table name is a quoted identifier (sqlIdentifier), and in the regclass
// literal a string literal of it (sqlString), so no name can end either (review of PR #292, L1). The column is added
// only when the catalog does not hold it: ADD COLUMN IF NOT EXISTS takes ACCESS EXCLUSIVE on the table even when the
// column is there, so a run again of the job would wait behind each long transaction of the running release, and
// each read and write of the table would queue behind it. The catalog read and the regclass name take no lock on the
// table. The table name is the snake case of an exported Go name, so it holds no $ that could end the dollar quote;
// tokenStatements still refuses a name with a $, so the body of the dollar quote $authz$ cannot end in the name
// (review of PR #306, info, defense in depth).
func tokenStatements(table string) (column, grant string, err error) {
	if strings.Contains(table, "$") {
		return "", "", fmt.Errorf("spicedb-authz: the table name %q holds a $, which could end the dollar quote $authz$ of the migration", table)
	}
	name := entitySchema + "." + sqlIdentifier(table)
	column = "DO $authz$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = " + sqlString(name) +
		"::regclass AND attname = " + sqlString(TokenColumn) + " AND NOT attisdropped) THEN ALTER TABLE " + name +
		" ADD COLUMN IF NOT EXISTS " + TokenColumn + " text NOT NULL DEFAULT '' CHECK (octet_length(" + TokenColumn + ") <= 4096); END IF; END $authz$;\n"
	grant = "GRANT SELECT (" + TenantColumn + ", id), UPDATE (" + TokenColumn + ") ON " + name + " TO "
	return column, grant, nil
}

// sqlIdentifier quotes a name as a PostgreSQL identifier.
func sqlIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// sqlString quotes a value as a PostgreSQL string literal.
func sqlString(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func render(p plan) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Package %s is the authorization wiring of the service on the authorization runtime\n// github.com/910-software-solutions/stego/registry/runtime/authz (ST-SUP-RC29).\n", p.Package)
	fmt.Fprintf(&b, "package %s\n\n", p.Package)
	// strings quotes the worker role in the grants of the protected tables; a service with none has no grant.
	if len(p.Entities) > 0 {
		b.WriteString("import (\n\t\"context\"\n\t\"database/sql\"\n\t\"fmt\"\n\t\"strings\"\n\t\"time\"\n\n")
	} else {
		b.WriteString("import (\n\t\"context\"\n\t\"database/sql\"\n\t\"fmt\"\n\t\"time\"\n\n")
	}
	b.WriteString("\tv1 \"github.com/authzed/authzed-go/proto/authzed/api/v1\"\n\totellog \"go.opentelemetry.io/otel/log\"\n\t\"go.opentelemetry.io/otel/metric\"\n\t\"google.golang.org/grpc\"\n\n")
	fmt.Fprintf(&b, "\tstegoauthz %q\n\t\"github.com/910-software-solutions/stego/registry/runtime/outbox\"\n", RuntimePackage)
	if len(p.Entities) > 0 {
		b.WriteString("\t\"github.com/910-software-solutions/stego/registry/runtime/tenant\"\n")
	}
	b.WriteString(")\n\n")

	fmt.Fprintf(&b, "// Schema is the service's schema %s with two definitions added: ServiceMark, and the floor\n// marker %s, which the relay touches to raise the revocation floor (ST-SUP-RP06-LC13);\n", p.SchemaPath, types.FloorMarkerType)
	b.WriteString("// schema.zed holds the same text. The migration job writes it to the provider with WriteSchema\n// (ST-SUP-RC29-OC23); generation never does (ST-SUP-RC29-OC13).\n")
	fmt.Fprintf(&b, "const Schema = %s\n\n", goText(p.Schema))
	b.WriteString("// ServiceMark is the definition of Schema that names the service by its permanent ID. The migration job reads it in\n// the schema that SpiceDB serves before each write, and refuses the SpiceDB of another service (ST-SUP-RP14-LC21).\n")
	fmt.Fprintf(&b, "const ServiceMark = %q\n\n", p.ServiceMark)
	b.WriteString("// Definitions are the definitions of Schema but ServiceMark, which is no resource type. After the migration\n// job writes Schema, it waits until SpiceDB serves each of them, so the release does not start while a read of a\n// new resource type fails (ST-SUP-Q140).\n")
	b.WriteString("var Definitions = []string{")
	for i, definition := range p.Definitions {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", definition)
	}
	b.WriteString("}\n\n")
	b.WriteString("// Relations are the relations of Schema but that of the floor marker: the allow list of the relay, which refuses\n// a delivered tuple of any other relation (ST-SUP-RP06-LC06).\n")
	b.WriteString("var Relations = []stegoauthz.Relation{")
	for i, r := range p.Relations {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "{ResourceType: %q, Name: %q}", r.ResourceType, r.Name)
	}
	b.WriteString("}\n\n")
	b.WriteString("// DatabaseSchema is the SQL schema of the authorization tables.\n")
	fmt.Fprintf(&b, "const DatabaseSchema = %q\n\n", databaseSchema)
	b.WriteString("// EntitySchema is the SQL schema of the protected tables.\n")
	fmt.Fprintf(&b, "const EntitySchema = %q\n\n", entitySchema)
	b.WriteString("// RelayName is the name of the relay's service account, service_account:<RelayName> (ST-SUP-RP06-LC07).\n")
	fmt.Fprintf(&b, "const RelayName = %q\n\n", p.RelayName)
	fmt.Fprintf(&b, "// AlertBound is the delivery alert bound of a revocation, the component setting alert_bound: %s\n// (ST-SUP-RP06-LC16).\n", p.AlertBound)
	fmt.Fprintf(&b, "const AlertBound = time.Duration(%d)\n\n", int64(p.AlertBound))
	fmt.Fprintf(&b, "// WatchInterval is the time between two reads of the oldest age of the authz outbox messages, the component\n// setting watch_interval: %s (ST-SUP-RP06-LC14).\n", p.WatchInterval)
	fmt.Fprintf(&b, "const WatchInterval = time.Duration(%d)\n\n", int64(p.WatchInterval))
	fmt.Fprintf(&b, "// WaitCap is the longest wait for a revocation, the component setting wait_cap: %s (ST-SUP-RC29-OC19).\n", p.WaitCap)
	fmt.Fprintf(&b, "const WaitCap = time.Duration(%d)\n\n", int64(p.WaitCap))
	fmt.Fprintf(&b, "// Waiters is the most waits for a revocation at one time, the component setting waiter_limit: %d; TenantWaiters\n// is the most of one tenant, inside it, the component setting tenant_waiter_limit: %d (ST-SUP-RC29-OC19).\n", p.Waiters, p.TenantWaiters)
	fmt.Fprintf(&b, "const (\n\tWaiters       = %d\n\tTenantWaiters = %d\n)\n\n", p.Waiters, p.TenantWaiters)

	b.WriteString("// Operation is the decision of one operation: of an operation of a collection, the permission of the resource type\n// that it checks, or, for a public operation, the reason that the declaration gives (ST-SUP-RC29-OC01); of the\n// revocation status route, its route and the decision Writer, which allows only the principal and tenant that made\n// the write and calls no provider (ST-SUP-RC29-OC18); of Provision and Retire, the permission of the service-level\n// resource type, the route and Tenant, the action of the tenant runtime, provision or retire (ST-SUP-RC27-OC09).\n")
	b.WriteString("type Operation struct {\n\tCollection   string\n\tOperation    string\n\tResourceType string\n\tPermission   string\n\tPublic       bool\n\tReason       string\n\tRoute        string\n\tWriter       bool\n\tTenant       string\n}\n\n")
	b.WriteString("// Operations are the decisions of the operations of the collections, in declaration order, then of Provision and\n// Retire, and then of the revocation status route, from which alone the router registers those routes.\n")
	b.WriteString("var Operations = []Operation{\n")
	for _, o := range p.Operations {
		if o.Public {
			fmt.Fprintf(&b, "\t{Collection: %q, Operation: %q, ResourceType: %q, Public: true, Reason: %q},\n", o.Collection, o.Operation, o.ResourceType, o.Reason)
			continue
		}
		fmt.Fprintf(&b, "\t{Collection: %q, Operation: %q, ResourceType: %q, Permission: %q},\n", o.Collection, o.Operation, o.ResourceType, o.Permission)
	}
	for _, t := range p.Tenants {
		fmt.Fprintf(&b, "\t{Operation: %q, ResourceType: %q, Permission: %q, Route: %q, Tenant: %q},\n", t.Operation, t.ResourceType, t.Permission, t.Route, t.Tenant)
	}
	fmt.Fprintf(&b, "\t{Operation: %q, Route: %q, Writer: true},\n", RevocationOperation, RevocationRoute)
	b.WriteString("}\n\n")

	b.WriteString("// Owners maps each protected resource type to the table of its rows, whose authz_token holds the token of the\n// row's last tuple write; the relay stores it there (ST-SUP-RC29-OC06).\n")
	b.WriteString("var Owners = map[string]stegoauthz.Owner{\n")
	for _, e := range p.Entities {
		fmt.Fprintf(&b, "\t%q: {Schema: EntitySchema, Table: %q, Key: \"id\"},\n", e.ResourceType, e.Table)
	}
	b.WriteString("}\n\n")

	for _, e := range p.Entities {
		renderEntity(&b, e)
	}
	for _, binding := range p.Bindings {
		fmt.Fprintf(&b, "// %s are the relations that the fills of the slot binding %s.%s may write (ST-SUP-RC29-OC11).\n", binding.GoName, binding.Collection, binding.Slot)
		fmt.Fprintf(&b, "var %s = []stegoauthz.Relation{", binding.GoName)
		for i, r := range binding.Relations {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "{ResourceType: %q, Name: %q}", r.ResourceType, r.Name)
		}
		b.WriteString("}\n\n")
	}

	b.WriteString(`// Migration returns the statements of the authorization tables of the service, for the migration job to run as
// the owner role after the migration of the outbox runtime and after the protected tables. It adds authz_token to
// each protected table, creates the revocation floor authz_floor and the revocation records with the runtime's
// Migration (ST-SUP-RP06-LC21), and grants workerRole, which stores each token on its owning row, UPDATE on
// authz_token only. runtimeRole is the role the service runs as; relayRole is the login role of the relay, which may
// update the floor and nothing else; outboxRelayRole is the outbox relay role of this service alone, which owns the
// state hook functions.
func Migration(runtimeRole, relayRole, outboxRelayRole, workerRole string) (string, error) {
	text, err := stegoauthz.Migration(DatabaseSchema, runtimeRole, relayRole, outboxRelayRole, workerRole)
	if err != nil {
		return "", err
	}
`)
	// A service with no protected table has no token column to grant: the text is the runtime's alone, and the
	// emitted code declares no variable that it does not use.
	if len(p.Entities) == 0 {
		b.WriteString("\treturn text, nil\n}\n")
	} else {
		b.WriteString(`	worker := "\"" + strings.ReplaceAll(workerRole, "\"", "\"\"") + "\""
	var statements strings.Builder
`)
		for _, e := range p.Entities {
			fmt.Fprintf(&b, "\tstatements.WriteString(%s)\n", strconv.Quote(e.Column))
			fmt.Fprintf(&b, "\tstatements.WriteString(%s + worker + \";\\n\")\n", strconv.Quote(e.Grant))
		}
		b.WriteString("\treturn text + statements.String(), nil\n}\n")
	}
	b.WriteString(`

// WriteSchema writes Schema to SpiceDB through WriteSchema, for the migration job to run before the service starts,
// so the schema is versioned with the release (ST-SUP-RC29-OC23). SpiceDB refuses, and writes nothing, when the
// schema it holds has a definition or a relation that Schema removes and that still has relationships; WriteSchema
// then gives that refusal, and the release does not start. conn is a connection to SpiceDB with a key that may
// write the schema.
func WriteSchema(ctx context.Context, conn grpc.ClientConnInterface) error {
	if _, err := v1.NewSchemaServiceClient(conn).WriteSchema(ctx, &v1.WriteSchemaRequest{Schema: Schema}); err != nil {
		return fmt.Errorf("authz: SpiceDB refuses the schema of the release, which would remove a definition or a relation that has relationships, or cannot take it: %w", err)
	}
	return nil
}

// NewRuntime returns the authorization runtime of the service, which binds the handles of its transactions and
// reads the revocation statuses. db is the runtime role's pool, provider the decision provider, and queue the
// outbox queue in which a handle enqueues the relay's tuple writes. A wait for a revocation is bounded by WaitCap,
// Waiters and TenantWaiters (ST-SUP-RC29-OC19).
func NewRuntime(db *sql.DB, provider stegoauthz.Decision, queue *outbox.Queue, meter metric.MeterProvider) (*stegoauthz.Runtime, error) {
	return stegoauthz.New(stegoauthz.Config{Provider: provider, DB: db, Schema: DatabaseSchema, Outbox: queue, Meter: meter,
		WaitCap: WaitCap, Waiters: Waiters, TenantWaiters: TenantWaiters})
}

// NewRelay builds the relay of the service, the outbox destination authz, with the owning table of each protected
// resource type, the definitions of Schema, so the relay leaves a message of a type or a relation of a newer release
// for the relay of that release (ST-SUP-RP01-LC40), and the delivery alert bound. It runs the relay's start-up check, a TOUCH of the floor marker, so
// the service does not start when the provider's schema lacks stego_floor (ST-SUP-RP06-LC13), and then registers
// the destination on the outbox worker: idempotent, must land, with the relay's state hook (ST-SUP-RP06-LC06,
// ST-SUP-RP01-LC25). db is the relay role's pool, and relationships the provider's relationships port, which only
// the relay holds (ST-SUP-RC29-OC08).
func NewRelay(ctx context.Context, db *sql.DB, relationships stegoauthz.Relationships, worker *outbox.Worker, meter metric.MeterProvider, logger otellog.LoggerProvider) (*stegoauthz.Relay, error) {
	relay, err := stegoauthz.NewRelay(stegoauthz.RelayConfig{Name: RelayName, Relations: Relations, Types: Definitions,
		Relationships: relationships, DB: db, Schema: DatabaseSchema, Owners: Owners, Meter: meter, Logger: logger},
		stegoauthz.WithAlertBound(AlertBound))
	if err != nil {
		return nil, err
	}
	if err := relay.Check(ctx); err != nil {
		return nil, err
	}
	if err := worker.Register(relay.Destination()); err != nil {
		return nil, err
	}
	return relay, nil
}

// Watch runs the late-revocation alert of relay until ctx ends: every WatchInterval it reads the oldest age of the
// authz outbox messages through oldest, and raises one alert on each upward crossing of AlertBound; a read that
// fails alerts too (ST-SUP-RP06-LC14).
func Watch(ctx context.Context, relay *stegoauthz.Relay, oldest stegoauthz.OldestAge) error {
	return relay.Watch(ctx, WatchInterval, oldest)
}
`)
	return b.Bytes()
}

// renderEntity writes the resource function of a protected entity. The runtime writes the declared relationships
// of a row as it writes its references (ST-SUP-RP10-LC05, ST-SUP-Q118), from the Relationships list that the command
// generator gives the entity, so no relationship mapper is emitted here.
func renderEntity(b *bytes.Buffer, e entityPlan) {
	fmt.Fprintf(b, "// %sResource gives the resource %s of the %s row of key in tenant t, with the tenant-qualified ID of the\n", e.Name, e.ResourceType, e.Name)
	b.WriteString("// runtime (ST-SUP-RC29-OC22, ST-SUP-RP06-LC22).\n")
	fmt.Fprintf(b, "func %sResource(t tenant.Tenant, key string) (stegoauthz.Resource, error) {\n\treturn stegoauthz.NewResource(t, %q, key)\n}\n\n", e.Name, e.ResourceType)
}
