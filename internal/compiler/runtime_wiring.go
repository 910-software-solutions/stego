package compiler

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/format"
	"go/token"
	"maps"
	"path"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/generator/jwtauth"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/generator/spicedbauthz"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed runtime_wiring.go.tmpl
var runtimeWiringSource string

// runtimeWiringComponent is the name of the compiler's runtime wiring among the component wirings of main.go.
const runtimeWiringComponent = "stego-runtime"

// RuntimeWiringNamespace is the output namespace of the runtime wiring package that the compiler writes for a
// service on the runtime data path.
const RuntimeWiringNamespace = "internal/stegoruntime"

// The components whose packages the runtime wiring calls: each must be in the service on the runtime data path,
// because command.New needs the authorization runtime, the audit writer and the outbox queue (ST-SUP-RP10-LC30), and
// the tables and the tenant wall come from the PostgreSQL adapter and the tenancy component.
var runtimeWiringComponents = []string{adapterComponent, gen.TenancyComponent, authorizationComponent, auditComponent, "outbox"}

// tracingComponent is the component of the HTTP telemetry of the service (ST-SUP-RC17), and tracingRuntime the
// variable of main.go that holds its runtime.
const (
	tracingComponent = "otel-tracing"
	tracingRuntime   = "tracingRuntime"
)

// restAPIComponent is the component of the collection handlers (ST-SUP-RC20).
const restAPIComponent = "rest-api"

// kafkaProducerComponent is the component whose change events go to Kafka through the outbox worker.
const kafkaProducerComponent = "kafka-producer"

// ShutdownBounds are the bounds of the shutdown of the worker and controller modes: the drain bound of the worker
// mode and the release of the controller lease.
type ShutdownBounds struct {
	DrainBound   time.Duration
	LeaseRelease time.Duration
}

// WorkerShutdownBounds are the bounds that the start configuration of the runtime wiring gives the worker and
// controller modes (DrainBound and LeaseRelease of the emitted package, whose sum is its ShutdownBound), and from
// which the Kubernetes base writes the grace period of the Deployment of those modes (DeploymentInput.Shutdown,
// ST-SUP-RC15-OC41, decision on ST-SUP-Q250 (a)): one value, so the two cannot drift apart. They are the defaults of
// the runtime (service.DefaultDrainBound, the renew interval lease.DefaultRenew), which the wiring now states.
var WorkerShutdownBounds = ShutdownBounds{DrainBound: 20 * time.Second, LeaseRelease: 10 * time.Second}

// durationExpression gives a duration as a Go expression of the emitted code, in whole seconds when it is one.
func durationExpression(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%d * time.Second", d/time.Second)
	}
	return fmt.Sprintf("%d * time.Millisecond", d/time.Millisecond)
}

// runtimeWiringInput is what the compiler reads to write the runtime wiring of a service.
type runtimeWiringInput struct {
	ModuleName, OutDirName string
	Service                *types.ServiceDeclaration
	ServiceData            []byte
	Components             map[string]*registry.Component
	Names                  []string
	// Wirings are the wirings of the component generators, whose database objects the runtime role is granted.
	Wirings []ComponentWiring
	// QueryStreams are the queries that a server stream serves over gRPC only, which get no HTTP route
	// (ST-SUP-RC33-OC08).
	QueryStreams map[string]bool
	// Generators and Contexts are the generators of the components and their resolved contexts: an auth provider
	// whose generator is a gen.RuntimeAuthProvider gives the verifier its settings (ST-SUP-RC37).
	Generators map[string]gen.Generator
	Contexts   map[string]gen.Context
}

// runtimeWiringData is the data of the template of the runtime wiring package.
type runtimeWiringData struct {
	// Versions are the API versions of a service that serves an earlier one, else nil (ST-SUP-RP34).
	Versions                                                                    *apiVersionsData
	Audit, Authz, Outbox, Storage, Tenancy, Idempotency, API, Commands, Queries string
	// Workers is the runners package of the worker component for a service that declares workers (ST-SUP-RC35), and
	// Tickers and Consumers tell whether a worker has an every trigger or a consumes trigger.
	Workers            string
	Tickers, Consumers bool
	// Jobs are the destinations that the workers consume, and Effects those of the components that a command or a
	// worker has an effect for, each with its senders. ChangeEvents tells that an entity feeds the change
	// events: the runtime itself then sends to their destination, as it always sends to that of the audit trail.
	Jobs, Effects []sentDestination
	ChangeEvents  bool
	// Inbox is the package of the kafka-consumer component for a service that declares subscriptions, whose Kafka
	// inboxes the worker mode runs (ST-SUP-RC38).
	Inbox string
	// Members are the declared roles of the members and the limits of the invitations, or nil (ST-DECL-EN29).
	Members *wiredMembers
	// Guests are the shares of a service with guests, or nil (ST-DECL-EN32).
	Guests                                                             *wiredGuests
	Service, DeclarationVersion, SubjectType, ProblemType, ProblemCode string
	// Telemetry is true when the service has the component otel-tracing: NewService then takes its runtime, whose
	// instance identity the runtime of the service takes, so each line of one process names one instance (core49
	// follow-up).
	Telemetry                                    bool
	Issuer, Audience, Header, KeyFile, RoleClaim string
	// KeyID is the key ID that jwt-auth states for the key of its public_key_file (key_id), or empty
	// (ST-SUP-RP13-LC19).
	KeyID string
	// Discovery, CAFile, SubjectClaim and Algorithms are the settings of an auth provider that the verifier serves
	// through the discovery document of its issuer, such as oidc-auth (ST-SUP-RC37). Algorithms is also the setting
	// algorithms of jwt-auth when it is not RS256 alone; empty, the wiring states none (ST-SUP-RC11-OC34).
	Discovery            bool
	CAFile, SubjectClaim string
	Algorithms           []string
	// AcceptIDToken is the declared opt-in of the auth provider to an ID token as the bearer (ST-SUP-Q218).
	AcceptIDToken bool
	// ProviderList is the declared list of sign-in providers that the deployment gives (ST-SUP-RP14-LC24).
	ProviderList bool
	// CreatesWithChildren is true when a command or a worker declares creates_with_children: the parts give the
	// runtime the schema text of the release, whose digest each pod computes at start, and the migration job reads
	// the schema back (ST-SUP-RP10-LC59). A service with no opt-in keeps its generated wiring.
	CreatesWithChildren bool
	// Activity is true when a collection serves the activity of its rows: the parts then tell the runtime and the
	// migration job, which gives the audit table its index (ST-SUP-RC28-OC10). A service with no such collection keeps
	// its generated wiring.
	Activity bool
	// ViewersKeptDays are the days for which the entry of a person who viewed a row is kept, when a collection serves
	// the viewers of its rows, and else zero (ST-SUP-RP11-LC28).
	ViewersKeptDays int
	// AuthComponent is the auth provider of the declaration, such as jwt-auth or oidc-auth, which the start stage of
	// a refused verifier setting names (ST-SUP-RP14-LC05).
	AuthComponent string
	Grants        []string
	// AdminRelation is the declared relation that Provision gives each first administrator of a new tenant, or ""
	// (ST-SUP-RC27-OC13).
	AdminRelation string
	// SelfService is the declared self-service of the tenant provisioning, or nil: the service then serves the opening
	// of a tenant by a signed-in person (ST-SUP-RC27-OC19).
	SelfService *types.SelfService
	// OperatorRelation and OpenerRelation are the declared relations that the migration job gives the operators and the
	// people who may open a tenant, that the deployment names, or "" (ST-SUP-RP14-LC15); EveryoneMayOpen is true when
	// the schema admits the wildcard of the persons on OpenerRelation.
	OperatorRelation, OpenerRelation string
	EveryoneMayOpen                  bool
	// Modes are the modes that the declaration states, in the order api, worker, controller; all three when it
	// states none (ST-GEN-INV26, ST-DECL-EN01).
	Modes []string
	// BasePath is the base path of the service, under which the runtime serves the parked-message routes of the api
	// mode (ST-SUP-RP14-LC09, ST-SUP-RP14-LC10).
	BasePath string
	// KafkaTopic is true when the kafka-producer component is active: the worker mode then needs the one topic of
	// the topic need, and the start refuses a worker mode with no STEGO_KAFKA_TOPIC and no STEGO_KAFKA_TOPIC_FILE at
	// the stage service.start.setting.kafka-producer.STEGO_KAFKA_TOPIC (walkthrough 7, B7).
	KafkaTopic bool
	// Sealed is true when an entity has a readable secret field: the api, worker and controller modes read the key
	// ring, and the controller runs the re-seal job of the columns of the PostgreSQL adapter (ST-SUP-RP14-LC12).
	Sealed bool
	// Secret is true when an entity has any secret field: the serving modes read the key ring, which also keys the
	// fingerprints of the idempotency keys, since a request body can hold a secret (ST-SUP-RP16-LC05).
	Secret bool
	// Ring is true when an entity has a secret, a pii or a file field: the serving modes read the key ring, which also seals
	// the stored answers of the idempotency keys, since an answer can hold such a field (ST-SUP-RP14-LC12,
	// ST-SUP-RP07-LC13, decision on ST-SUP-Q182 (b)).
	Ring bool
	// Files are the parts of a service with a file field, or nil for a service with none, whose wiring names nothing of
	// the files (ST-SUP-RP31-LC02).
	Files *fileWiring
	// Seals are the IDs of the seal changes whose step is open: the controller seals their rows under the backfill
	// lease of each, which the migration job makes (ST-SUP-RP10-LC50).
	Seals []string
	// Relates are the IDs of the relate steps in the schema history: the relate job of the controller gives each row
	// the tuple of the relation under the backfill lease of the change (decision ST-SUP-Q212 (a)).
	Relates []string
	// Duplicates are the IDs of the unique changes of a declared invariant whose last step is expand: the migration
	// job runs the backfill of each, which counts the duplicate groups of its key (ST-SUP-RC01-OC35).
	Duplicates []string
	// Trees are the entities with a tree that a collection, a command or a worker writes, in the order of the
	// declaration, whose rows below a deleted row the outbox worker deletes (ST-SUP-RP10-LC67); TreeImports are the
	// packages of their values, by the name that the wiring gives each; TreeAttempts tells that a field of one of them
	// counts wrong checks, TreeValues that one is personal or a file, and TreeShares that a row of one of them can be
	// shared.
	Trees                                []wiredTree
	TreeImports                          []wiredImport
	TreeAttempts, TreeValues, TreeShares bool
	// Trash are the entities with a keep_for that one of them writes, whose rows the controller deletes when their time in
	// the trash has ended (ST-SUP-RP10-LC76).
	Trash []wiredTrash
	// Children are the child entities of the entities with a trash that one of them writes, one that refers to another one
	// before it, and ChildTables the tables of those of an entity whose rows are removed in steps (ST-SUP-RP10-LC76).
	Children    []wiredTrash
	ChildTables []string
	// Limits are the rate limits of the declaration (ST-SUP-RP14-LC19), and SingleTenant tells that the tenancy kind is
	// single, so the tenants share no connections (ST-SUP-RP10-LC68).
	Limits       rateLimitData
	SingleTenant bool
	// DrainBound and LeaseRelease are the Go expressions of WorkerShutdownBounds, which the start configuration of
	// the worker and controller modes gives; renderRuntimeWiring sets them.
	DrainBound, LeaseRelease string
}

// wiredTree is one tree entity in the runtime wiring: its name, the Go expression of its generated declaration, a
// *command.Entity, and its table.
type wiredTree struct{ Entity, Value, Table string }

// wiredTrash is one entity of the job trash-purge in the runtime wiring: the Go expression of its generated declaration,
// and the name of the change event of a delete, or empty for a service with no change events.
type wiredTrash struct{ Value, Deleted string }

// wiredImport is one package that the runtime wiring imports under a name of its own.
type wiredImport struct{ Name, Path string }

// entitySource is a generated package that declares the entities that it writes.
type entitySource struct {
	wiredImport
	writes func(entity string) bool
}

// wired gives the declaration of the entity that the package writes, with the name of the change event of a delete.
func (s entitySource) wired(svc *types.ServiceDeclaration, entity string, events bool) wiredTrash {
	wired := wiredTrash{Value: s.Name + "." + entity + "Entity"}
	if events {
		wired.Deleted = command.ChangeEventType(svc.Name, entity, command.EventDeleted)
	}
	return wired
}

// children sets the data of the child entities of the entities with a trash, whose rows go with the row that they are in.
func (d *runtimeWiringData) children(svc *types.ServiceDeclaration, sources []entitySource, events bool) {
	byName := map[string]types.Entity{}
	for _, e := range svc.Entities {
		byName[e.Name] = e
	}
	placed := map[string]bool{}
	var place func(e types.Entity)
	place = func(e types.Entity) {
		// The worker that removes a row in steps reads the child rows of each one, also when the service has none there.
		inTrash, inSteps := false, false
		for _, f := range e.Fields {
			if to := byName[f.To]; f.Type == types.FieldTypeRef && to.Trash != nil && svc.LeavesWithTrash(e, types.Entity{}) {
				inTrash, inSteps = true, inSteps || types.RemovedInSteps(svc.Entities, to)
			}
		}
		if placed[e.Name] || !inTrash {
			return
		}
		placed[e.Name] = true
		// The rows that refer to rows of this one go first, or the foreign key would hold these.
		for _, other := range svc.Entities {
			if slices.ContainsFunc(other.Fields, func(f types.Field) bool { return f.Type == types.FieldTypeRef && f.To == e.Name }) {
				place(other)
			}
		}
		for _, source := range sources {
			if source.Path == "" || !source.writes(e.Name) {
				continue
			}
			if !slices.Contains(d.TreeImports, source.wiredImport) {
				d.TreeImports = append(d.TreeImports, source.wiredImport)
			}
			d.Children = append(d.Children, source.wired(svc, e.Name, events))
			if inSteps {
				d.ChildTables = append(d.ChildTables, postgresadapter.TableName(e.Name))
				d.holds(e)
			}
			return
		}
	}
	for _, e := range svc.Entities {
		place(e)
	}
}

// holds keeps what a row of the entity, which the worker role deletes, can have besides its columns.
func (d *runtimeWiringData) holds(e types.Entity) {
	d.TreeAttempts = d.TreeAttempts || slices.ContainsFunc(e.Fields, func(f types.Field) bool { return f.Attempts != nil })
	d.TreeValues = d.TreeValues || slices.ContainsFunc(e.Fields, func(f types.Field) bool { return f.Sensitivity == "pii" || f.IsFile() })
	d.TreeShares = d.TreeShares || len(e.Shares) > 0
}

// trees sets the data of the tree entities of the declaration and of those with a time in the trash. The value of an entity comes from the first package that
// declares it to be written: the data package of the collections, else the package of the commands, else that of the
// workers. An entity that none of them writes has no value, and no row of it can be deleted.
func (d *runtimeWiringData) trees(svc *types.ServiceDeclaration, pkg func(component string, sub ...string) string) {
	sources := []entitySource{
		{wiredImport{"collectionentities", pkg(restAPIComponent, "data")}, func(entity string) bool {
			return d.API != "" && slices.ContainsFunc(svc.Collections, func(c types.Collection) bool { return c.Entity == entity })
		}},
		{wiredImport{"commandentities", pkg(commandComponent)}, func(entity string) bool {
			return slices.ContainsFunc(svc.Commands, func(c types.Command) bool { return slices.Contains(c.Writes, entity) })
		}},
		{wiredImport{"workerentities", pkg(workerComponent)}, func(entity string) bool {
			return slices.ContainsFunc(svc.Workers, func(w types.Worker) bool { return slices.Contains(w.Writes, entity) })
		}},
	}
	d.children(svc, sources, pkg(command.KafkaComponent) != "")
	for _, e := range svc.Entities {
		keeps := e.Trash != nil && e.Trash.KeepFor != ""
		if !types.RemovedInSteps(svc.Entities, e) && !keeps {
			continue
		}
		for _, source := range sources {
			if source.Path == "" || !source.writes(e.Name) {
				continue
			}
			if !slices.Contains(d.TreeImports, source.wiredImport) {
				d.TreeImports = append(d.TreeImports, source.wiredImport)
			}
			if keeps {
				d.Trash = append(d.Trash, source.wired(svc, e.Name, pkg(command.KafkaComponent) != ""))
			}
			if !types.RemovedInSteps(svc.Entities, e) {
				break
			}
			d.Trees = append(d.Trees, wiredTree{Entity: e.Name, Value: source.Name + "." + e.Name + "Entity", Table: postgresadapter.TableName(e.Name)})
			d.holds(e)
			break
		}
	}
}

// runtimeWiring gives the runtime wiring package of a service on the runtime data path and its wiring of main.go
// (ST-SUP-RC01-OC41, ST-SUP-RC20-OC37): one constructor, NewService, whose value is the variable service of main.go;
// the verifier as the auth middleware; one literal route for each declared command and query, each served by the
// routes of the command and the query handlers, but none of a stream query, which gRPC alone serves
// (ST-SUP-RC33-OC08); and the migration job. The collection handlers take service.CollectionRuntime() through the
// rest-api wiring, and the gRPC application takes the service itself (ST-SUP-RC07-OC19). It refuses a service that
// lacks a component the wiring calls.
func runtimeWiring(in runtimeWiringInput) ([]gen.File, ComponentWiring, error) {
	svc := in.Service
	for _, name := range runtimeWiringComponents {
		if !slices.Contains(in.Names, name) {
			return nil, ComponentWiring{}, fmt.Errorf("the runtime data path needs the component %s, which the runtime wiring calls; add it to the archetype or select it by its setting", name)
		}
	}
	if svc.Authorization == nil || svc.Authorization.SubjectFromIdentity == "" {
		return nil, ComponentWiring{}, fmt.Errorf("the runtime data path needs authorization with subject_from_identity, which maps a verified identity to its subject")
	}
	if tenantProvisioning(svc) == nil {
		return nil, ComponentWiring{}, fmt.Errorf("the runtime data path needs pooled tenancy with its tenant provisioning, or nobody could have a tenant in the service")
	}
	pkg := func(component string, sub ...string) string {
		c := in.Components[component]
		if c == nil || c.OutputNamespace == "" {
			return ""
		}
		return generatedImportPath(in.ModuleName, in.OutDirName, path.Join(append([]string{c.OutputNamespace}, sub...)...))
	}
	digest := sha256.Sum256(in.ServiceData)
	data := runtimeWiringData{
		Audit: pkg(auditComponent), Authz: pkg(authorizationComponent), Outbox: pkg("outbox"), Storage: pkg(adapterComponent),
		Tenancy: pkg(gen.TenancyComponent), Service: svc.Name, DeclarationVersion: hex.EncodeToString(digest[:]),
		SubjectType: svc.Authorization.SubjectFromIdentity, ProblemType: svc.ErrorTypeBase,
		ProblemCode: problemCode(svc.Name),
	}
	data.KafkaTopic = slices.Contains(in.Names, kafkaProducerComponent)
	data.senders(svc)
	data.Telemetry = slices.Contains(in.Names, tracingComponent)
	for _, e := range svc.Entities {
		for _, f := range e.Fields {
			data.Sealed = data.Sealed || f.Sealed()
			data.Secret = data.Secret || f.Secret()
		}
	}
	data.schemaSteps(svc)
	var err error
	if data.Files, err = fileParts(in.Contexts[restAPIComponent], svc); err != nil {
		return nil, ComponentWiring{}, err
	}
	if !data.Ring && len(svc.Commands) > 0 {
		if data.Ring, err = commandSecrets(in.Contexts[commandComponent]); err != nil {
			return nil, ComponentWiring{}, err
		}
	}
	if slices.Contains(in.Names, idempotencyComponent) && svc.Idempotency != nil {
		data.Idempotency = pkg(idempotencyComponent)
	}
	if slices.Contains(in.Names, restAPIComponent) && len(svc.Collections) > 0 {
		data.API = pkg(restAPIComponent)
		data.Activity = svc.Serves(types.OpActivity)
		if svc.Serves(types.OpViewers) {
			data.ViewersKeptDays, _ = svc.Audit.ViewersKeptDays()
		}
	}
	for _, c := range svc.Commands {
		data.CreatesWithChildren = data.CreatesWithChildren || c.CreatesWithChildren
	}
	for _, w := range svc.Workers {
		data.CreatesWithChildren = data.CreatesWithChildren || w.CreatesWithChildren
	}
	if len(svc.Commands) > 0 {
		data.Commands = pkg(commandComponent, "handlers")
	}
	if len(svc.Queries) > 0 {
		data.Queries = pkg(queryComponent, "serve")
	}
	if len(svc.Workers) > 0 {
		if data.Workers = pkg(workerComponent, "runners"); data.Workers == "" {
			return nil, ComponentWiring{}, fmt.Errorf("the declared workers need the component %s, which generates their runners", workerComponent)
		}
		for _, w := range svc.Workers {
			consumes := strings.HasPrefix(w.Trigger, "consumes ")
			data.Consumers = data.Consumers || consumes
			data.Tickers = data.Tickers || !consumes
		}
	}
	if len(svc.Subscriptions) > 0 {
		if data.Inbox = pkg(kafkaConsumerComponent); data.Inbox == "" || data.Workers == "" {
			return nil, ComponentWiring{}, fmt.Errorf("the declared subscriptions need the components %s and %s, which generate their inboxes and their consuming workers", kafkaConsumerComponent, workerComponent)
		}
	}
	data.trees(svc, pkg)
	if data.ProblemCode == "" {
		return nil, ComponentWiring{}, fmt.Errorf("the service name %q gives no problem code prefix", svc.Name)
	}
	if err := declaredAuthentication(in, &data); err != nil {
		return nil, ComponentWiring{}, err
	}
	data.Grants = runtimeGrants(in.Wirings)
	data.AdminRelation = tenancy.AdminRelation(svc.Tenancy.Provisioning)
	data.SelfService = tenancy.SelfService(svc.Tenancy.Provisioning)
	if data.OperatorRelation, data.OpenerRelation = tenancy.GrantRelations(svc.Tenancy.Provisioning); data.OpenerRelation != "" {
		everyone, err := spicedbauthz.EveryoneMayOpen(in.Contexts[authorizationComponent])
		if err != nil {
			return nil, ComponentWiring{}, err
		}
		data.EveryoneMayOpen = everyone
	}
	if svc.Tenancy.Members != nil {
		members, err := wireMembers(svc, in.Contexts[authorizationComponent])
		if err != nil {
			return nil, ComponentWiring{}, err
		}
		if data.KafkaTopic && svc.Tenancy.Members.Joins() {
			members.Events = strings.TrimSuffix(command.ChangeEventType(svc.Name, "Tenant", ""), ".")
		}
		data.Members = members
	}
	if svc.Tenancy.Guests != nil {
		if data.Guests, err = wireGuests(svc); err != nil {
			return nil, ComponentWiring{}, err
		}
	}
	data.Modes = declaredModes(svc.Modes)
	data.BasePath = strings.TrimSuffix(svc.BasePath, "/")
	versions, err := apiVersions(svc, in.Wirings)
	if err != nil {
		return nil, ComponentWiring{}, err
	}
	data.Versions = versions
	data.SingleTenant = svc.SingleTenant()
	operations := map[string][]string{}
	for _, w := range in.Wirings {
		if w.Wiring != nil {
			maps.Copy(operations, w.Wiring.OperationPatterns)
		}
	}
	if data.Limits, err = rateLimits(svc, operations, in.QueryStreams); err != nil {
		return nil, ComponentWiring{}, err
	}
	source, err := renderRuntimeWiring(data)
	if err != nil {
		return nil, ComponentWiring{}, err
	}
	constructor, deps := path.Base(RuntimeWiringNamespace)+".NewService()", map[int][]string(nil)
	if data.Telemetry {
		// The runtime of the service takes the instance identity of the HTTP telemetry of the process (core49
		// follow-up); the assembler adds ctx after it.
		constructor, deps = path.Base(RuntimeWiringNamespace)+".NewService("+tracingRuntime+")", map[int][]string{0: {tracingRuntime}}
	}
	wiring := &gen.Wiring{
		Imports:                 []string{RuntimeWiringNamespace},
		Constructors:            []string{constructor},
		ConstructorDeps:         deps,
		ConstructorResources:    map[int][]gen.Resource{0: {gen.ServiceContext}},
		ConstructorReturnsError: map[int]bool{0: true},
		ConstructorDeferCalls:   map[int]string{0: "Close()"},
		// A start that the key source refused names its stage, with no error text (ST-SUP-RP14-LC05).
		ConstructorStages: map[int]string{0: path.Base(RuntimeWiringNamespace) + ".StartStage(err)"},
		// Run starts the workers of the selected modes and stops them when the process stops (ST-SUP-RP14-LC04).
		BackgroundTasks: []int{0},
		// The readiness of the modes, outside the request wrappers (ST-SUP-RP09-LC05).
		// The public document that names the sign-in provider: its path holds the path of the public URL of the
		// deployment, so the runtime answers each path under the name, and 404 at all but one (ST-SUP-RP14-LC16).
		DiscoveryRoutes: []string{`topMux.Handle("GET /readyz/modes", service.Readiness())`,
			`topMux.Handle("GET /.well-known/oauth-protected-resource", service.SignIn())`,
			`topMux.Handle("GET /.well-known/oauth-protected-resource/", service.SignIn())`},
		MiddlewareConstructor: new(int),
		// The tenant check reads the pattern that the main router, mux, matches (ST-SUP-RC27-OC11).
		MiddlewareWrapExpr: "%s.Middleware(mux, %s)",
		MigrationJob:       &gen.MigrationJobSpec{Namespace: RuntimeWiringNamespace, Function: "Migrate", Stage: "MigrationStage"},
		// The process with the one argument check makes the parts of the start on stand-ins and ends.
		StartCheck: &gen.StartCheckSpec{Namespace: RuntimeWiringNamespace, Begin: "BeginCheck", Database: "CheckDatabase"},
		// The modes of the process are read first, so a refused mode has its own stage (ST-GEN-INV26).
		ModeSelection: &gen.ModeSelectionSpec{Namespace: RuntimeWiringNamespace, Function: "Modes"},
		GoModRequires: map[string]string{
			"google.golang.org/grpc": "v1.83.2",
		},
	}
	base := strings.TrimSuffix(svc.BasePath, "/")
	if data.Members != nil && len(data.Members.DirectoryRoles) > 0 {
		// The address of the directories of the companies, which hold a secret of their own and no token for the verifier.
		wiring.DiscoveryRoutes = append(wiring.DiscoveryRoutes, fmt.Sprintf("topMux.Handle(%q, service.Directory())", base+tenancy.SCIMPath+"/"))
	}
	if data.Versions != nil {
		wiring.HandlerConstructor, wiring.HandlerWrapExpr = new(int), "%s.Versioned(%s)"
	}
	type operationRoute struct {
		pattern string
		last    int
	}
	var routes []operationRoute
	for _, c := range svc.Commands {
		routes = append(routes, operationRoute{c.Route, c.LastVersion})
	}
	for _, q := range svc.Queries {
		if !in.QueryStreams[q.Name] {
			routes = append(routes, operationRoute{q.Route, q.LastVersion})
		}
	}
	for _, route := range routes {
		method, target, ok := strings.Cut(route.pattern, " ")
		if !ok {
			return nil, ComponentWiring{}, fmt.Errorf("the route %q has no method and path", route.pattern)
		}
		// The paths under /stego/ are the service's own, such as the provisioning routes (ST-SUP-RC27-OC09).
		if err := tenancy.CheckOwnRoute(route.pattern); err != nil {
			return nil, ComponentWiring{}, err
		}
		wiring.Routes = append(wiring.Routes, fmt.Sprintf("mux.Handle(%q, service.Routes())", method+" "+strings.TrimSuffix(types.VersionBase(svc.BasePath, route.last), "/")+target))
	}
	// Provision and Retire: main.go forwards their patterns, the routes of their entries of the
	// operation-to-permission table, to Routes, which registers their handlers from those entries.
	provisionRoute, retireRoute := tenancy.ProvisioningRoutes(svc.BasePath)
	tenantRoutes := []string{provisionRoute, retireRoute, tenancy.RetiringRoute(svc.BasePath)}
	// The tenant list of the operator: main.go forwards its pattern only when the table holds its entry, which it
	// holds when the schema declares list_tenants; else the router holds no such route and answers 404
	// (ST-SUP-RC27-OC16, ST-SUP-RC29-OC15, decision ST-SUP-Q234 (a)).
	listed, err := spicedbauthz.ListsTenants(in.Contexts[authorizationComponent])
	if err != nil {
		return nil, ComponentWiring{}, err
	}
	if listed {
		tenantRoutes = append(tenantRoutes, tenancy.ListRoute(svc.BasePath))
	}
	// The opening of a tenant by its own person, only when the declaration gives self-service (ST-SUP-RC27-OC19).
	if data.SelfService != nil {
		tenantRoutes = append(tenantRoutes, tenancy.OpenRoute(svc.BasePath))
	}
	// The caller's own tenants and the change of the administrators (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21).
	tenantRoutes = append(tenantRoutes, tenancy.AdminsRoute(svc.BasePath), tenancy.MyTenantsRoute(svc.BasePath))
	// What the members of a tenant do with each other (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25).
	for _, o := range tenancy.MemberOperations(svc.Tenancy.Members) {
		tenantRoutes = append(tenantRoutes, o.Route(svc.BasePath))
	}
	// The shares of a service with guests.
	for _, o := range tenancy.ShareOperations(svc.Tenancy.Guests, types.TenantAdministrator(svc.Tenancy.Provisioning, svc.Tenancy.Members)) {
		tenantRoutes = append(tenantRoutes, o.Route(svc.BasePath))
	}
	// The caller's own account and the changes of its sign-ins (ST-SUP-RC27-OC34).
	readAccount, addSignIn, detachSignIn := tenancy.AccountRoutes(svc.BasePath)
	tenantRoutes = append(tenantRoutes, readAccount, addSignIn, detachSignIn)
	for _, route := range tenantRoutes {
		wiring.Routes = append(wiring.Routes, fmt.Sprintf("mux.Handle(%q, service.Routes())", route))
	}
	// The parked-message list and resolve of an operator: main.go forwards their patterns to Routes, where the
	// service runtime registers them in the api mode only (ST-SUP-RP14-LC09, ST-SUP-RP14-LC10).
	for _, route := range parkedRoutes(svc.BasePath) {
		wiring.Routes = append(wiring.Routes, fmt.Sprintf("mux.Handle(%q, service.Routes())", route))
	}
	if data.API != "" || data.Commands != "" {
		// The revocation status route of the writes: main.go forwards its pattern, the route of its entry of the
		// operation-to-permission table, to Routes, which registers its handler from that entry (ST-SUP-RC29-OC18).
		wiring.Routes = append(wiring.Routes, fmt.Sprintf("mux.Handle(%q, service.Routes())", spicedbauthz.RevocationRoute))
	}
	files := []gen.File{{Path: path.Join(RuntimeWiringNamespace, "runtime.go"), Content: source}}
	return files, ComponentWiring{Name: runtimeWiringComponent, Wiring: wiring}, nil
}

// The paths of the parked-message routes after the base path, as the service runtime registers them
// (service.ParkedPath and service.ResolvePath of the runtime library): the last segment of the resolve route is
// <id>:resolve, which the router matches as one path value.
const (
	parkedPath  = "/stego/outbox/{destination}/parked"
	resolvePath = parkedPath + "/{action}"
)

// parkedRoutes gives the patterns of the parked-message list and resolve of a service whose base path is basePath.
func parkedRoutes(basePath string) []string {
	base := strings.TrimSuffix(basePath, "/")
	return []string{"GET " + base + parkedPath, "POST " + base + resolvePath}
}

// sealing tells whether the serving modes of the service read the key ring: an entity has a secret or a pii field,
// which an answer that the idempotency store keeps can hold (ST-SUP-RP14-LC12, ST-SUP-RP07-LC13); and gives the IDs
// of the seal changes whose step is open, whose rows the controller seals (ST-SUP-RP10-LC50).
func sealing(svc *types.ServiceDeclaration) (ring bool, seals []string) {
	for _, e := range svc.Entities {
		for _, f := range e.Fields {
			ring = ring || f.Secret() || f.Sensitivity == "pii" || f.IsFile()
		}
	}
	contracted := map[string]bool{}
	for _, step := range svc.SchemaHistory {
		if step.Phase == "contract" {
			contracted[step.Change] = true
		}
	}
	for _, change := range svc.SchemaChanges {
		if change.Kind == "seal" && !contracted[change.ID] {
			seals = append(seals, change.ID)
		}
	}
	return ring, seals
}

// fileWiring is what the runtime wiring gives the service runtime for the files: the declared most bytes of a tenant,
// or zero, the entities with a file field, and whether the files are in object storage. Scans are the
// fields with a scan as Go text, and ScanEvents the change events of their entities.
type fileWiring struct {
	TenantBytes int64
	Entities    []fileEntity
	// OneTenant tells that the tenancy kind of the service is single.
	OneTenant bool
	// Large tells that a field takes files of more than 100 MiB, which have places of their own.
	Large         bool
	ObjectStorage bool
	Scans         []string
	ScanEvents    string
}

// fileEntity is an entity with a file field: its permanent ID and its table.
type fileEntity struct{ ID, Table string }

// fileParts gives the parts of the files of a service, or nil for a service with no file field.
func fileParts(ctx gen.Context, svc *types.ServiceDeclaration) (*fileWiring, error) {
	var entities []fileEntity
	var scans, scanned []string
	for _, e := range svc.Entities {
		for _, f := range e.FileFields() {
			if f.Scan == nil {
				continue
			}
			keep, err := f.Scan.Keep()
			if err != nil {
				return nil, fmt.Errorf("the scan of %s.%s: %w", e.Name, f.Name, err)
			}
			text := fmt.Sprintf("{Entity: %q, Field: %q, Provider: %q", e.Name, f.Name, f.Scan.Provider)
			if keep > 0 {
				text += fmt.Sprintf(", KeepRefused: %d * time.Second", int64(keep.Seconds()))
			}
			scans = append(scans, text+"}")
			if !slices.Contains(scanned, e.Name) {
				scanned = append(scanned, e.Name)
			}
		}
		if slices.ContainsFunc(e.Fields, func(f types.Field) bool { return f.IsFile() }) {
			entities = append(entities, fileEntity{e.Name, command.TableName(e.Name)})
		}
	}
	if entities == nil {
		return nil, nil
	}
	w := &fileWiring{Entities: entities, Large: types.LargeFiles(svc.Entities), OneTenant: svc.Tenancy != nil && svc.Tenancy.Kind == "single", Scans: scans, ScanEvents: command.ChangeEventsSpec(ctx, scanned)}
	if svc.Files != nil {
		w.ObjectStorage = svc.Files.ObjectStorage
	}
	if svc.Files != nil && svc.Files.TenantBytes != nil {
		w.TenantBytes = svc.Files.TenantBytes.Bytes
	}
	return w, nil
}

// Leases gives the IDs of the open seals and of the relate steps, whose backfill lease the migration job makes.
func (d runtimeWiringData) Leases() []string {
	return append(append([]string(nil), d.Seals...), d.Relates...)
}

// schemaSteps sets the data of the schema steps of the declaration: the seals and the key ring they read, the relate
// steps, and the open unique changes of a declared invariant whose backfill the migration job runs (ST-SUP-RC01-OC35).
func (d *runtimeWiringData) schemaSteps(svc *types.ServiceDeclaration) {
	d.Ring, d.Seals = sealing(svc)
	d.Relates = relating(svc)
	d.Duplicates = duplicateCounts(svc)
}

// duplicateCounts gives the IDs of the unique changes of a declared invariant whose last step is expand, whose
// backfill counts the duplicate groups of the key of the invariant (ST-SUP-RC01-OC35).
func duplicateCounts(svc *types.ServiceDeclaration) []string {
	contracted := map[string]bool{}
	for _, step := range svc.SchemaHistory {
		if step.Phase == "contract" {
			contracted[step.Change] = true
		}
	}
	var open []string
	for _, change := range svc.SchemaChanges {
		if change.UniqueOfInvariant(svc.Entities, svc.Invariants) && !contracted[change.ID] {
			open = append(open, change.ID)
		}
	}
	return open
}

// relating gives the IDs of the relate steps in the schema history (decision ST-SUP-Q212 (a)).
func relating(svc *types.ServiceDeclaration) []string {
	stepped := map[string]bool{}
	for _, step := range svc.SchemaHistory {
		stepped[step.Change] = true
	}
	var relates []string
	for _, change := range svc.SchemaChanges {
		if change.Kind == "relate" && stepped[change.ID] {
			relates = append(relates, change.ID)
		}
	}
	return relates
}

// commandSecrets tells whether a message of the proto files of the command component holds a member that the proto
// marks debug_redact: the service then reads the key ring, which keys the fingerprints of its idempotency keys and
// seals its stored answers, as for a secret field (ST-SUP-RC32-OC21, ST-SUP-RP14-LC12, decision ST-SUP-Q192 (a)).
func commandSecrets(ctx gen.Context) (bool, error) {
	if ctx.ComponentConfig == nil {
		return false, nil
	}
	descriptors, err := command.MessageDescriptors(ctx)
	if err != nil {
		return false, err
	}
	for _, m := range descriptors {
		if command.HoldsSecret(m) {
			return true, nil
		}
	}
	return false, nil
}

// renderRuntimeWiring renders the runtime wiring package.
func renderRuntimeWiring(data runtimeWiringData) ([]byte, error) {
	data.DrainBound = durationExpression(WorkerShutdownBounds.DrainBound)
	data.LeaseRelease = durationExpression(WorkerShutdownBounds.LeaseRelease)
	tmpl, err := template.New("runtime-wiring").Parse(runtimeWiringSource)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, data); err != nil {
		return nil, err
	}
	source, err := format.Source(output.Bytes())
	if err != nil {
		return nil, fmt.Errorf("formatting the runtime wiring: %w", err)
	}
	return source, nil
}

// runtimeGrants gives the GRANT statements of the runtime role, each without its grantee: USAGE on each schema but
// public of the database objects that the component wirings declare, and their privileges on those objects, in the
// order of the objects; then the key table of the idempotency runtime, which every command runs in
// (ST-SUP-RP07-LC01), with no DELETE: the idempotency migration gives it EXECUTE on the purge function, the only way
// to delete the keys whose retention ended across tenants (ST-SUP-RP07-LC11).
func runtimeGrants(wirings []ComponentWiring) []string {
	var grants []string
	schemas := map[string]bool{"public": true}
	for _, component := range wirings {
		if component.Wiring == nil {
			continue
		}
		for _, object := range component.Wiring.DatabaseAccess {
			if !schemas[object.Schema] {
				schemas[object.Schema] = true
				grants = append(grants, "GRANT USAGE ON SCHEMA "+quoteName(object.Schema))
			}
			if len(object.Privileges) == 0 {
				continue
			}
			grants = append(grants, "GRANT "+strings.Join(object.Privileges, ", ")+" ON "+strings.ToUpper(object.Kind)+" "+
				quoteName(object.Schema)+"."+quoteName(object.Name))
		}
	}
	return append(grants, "GRANT SELECT, INSERT, UPDATE ON TABLE \"public\".\"idempotency_keys\"")
}

// quoteName quotes one SQL name.
func quoteName(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// problemCode gives the problem code prefix of a refused credential: the service name in upper case, without the
// suffix -api, -service or -server and without any character but a letter or a digit, at most 32 characters, as the
// rest-api component derives its error prefix.
func problemCode(service string) string {
	for _, suffix := range []string{"-api", "-service", "-server"} {
		if strings.HasSuffix(service, suffix) {
			service = strings.TrimSuffix(service, suffix)
			break
		}
	}
	var code strings.Builder
	for _, r := range strings.ToUpper(service) {
		if (r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') && code.Len() < 32 {
			code.WriteRune(r)
		}
	}
	return code.String()
}

// migrationJobExpression gives the call of the migration job that a consumed wiring selects and the expression of
// the stage of its failure, with the import alias that main.go gives its package, or "" when no wiring selects
// one. It refuses two migration jobs and one whose package the wiring does not import.
func migrationJobExpression(input AssemblerInput, imports importResult, consumed map[int]bool) (string, string, error) {
	call, stage := "", ""
	for i, component := range input.Wirings {
		if component.Wiring == nil || component.Wiring.MigrationJob == nil {
			continue
		}
		job := component.Wiring.MigrationJob
		if call != "" {
			return "", "", fmt.Errorf("multiple components declare a migration job")
		}
		valid := func(name string) bool { return token.IsIdentifier(name) && ast.IsExported(name) }
		if !consumed[i] || !slices.Contains(component.Wiring.Imports, job.Namespace) || !valid(job.Function) || (job.Stage != "" && !valid(job.Stage)) {
			return "", "", fmt.Errorf("component %q has an invalid migration job", component.Name)
		}
		name := path.Base(job.Namespace)
		if renamed := imports.Renames[i][name]; renamed != "" {
			name = renamed
		}
		call = name + "." + job.Function + "(context.Background())"
		stage = `"migrate"`
		if job.Stage != "" {
			stage = name + "." + job.Stage + "(err)"
		}
	}
	return call, stage, nil
}

// writeMigrationJob writes the start of main that runs the migration job, and not the service, when the process has
// the one argument migrate (tenant.MigrationJob). A failure is reported with its stage and with no error text, as
// every failure of the service is.
func writeMigrationJob(buf *bytes.Buffer, call, stage string) {
	if call == "" {
		return
	}
	fmt.Fprintf(buf, "\tif len(os.Args) == 2 && os.Args[1] == %q {\n\t\tif err := stegoGuard(func() error { return %s }); err != nil {\n\t\t\tstegoReportFailure(os.Stderr, &stegoServiceFailure{stage: %s, cause: err})\n\t\t\tos.Exit(1)\n\t\t}\n\t\treturn\n\t}\n", "migrate", call, stage)
}

// jwtAuthComponent is the auth provider whose settings the verifier of the runtime data path takes.
const jwtAuthComponent = "jwt-auth"

// authProviders gives the components of the service that provide auth-provider.
func authProviders(names []string, components map[string]*registry.Component) []string {
	var providers []string
	for _, name := range names {
		if c := components[name]; c != nil {
			for _, p := range c.Provides {
				if p.Name == "auth-provider" {
					providers = append(providers, name)
				}
			}
		}
	}
	return providers
}

// settingFault gives a fault of the setting key of a component, so that checking names the setting by its path under
// overrides. The text and the fault never hold the value.
func settingFault(component, key, format string, args ...any) error {
	return &gen.InputFault{Component: component, Setting: key, Message: fmt.Sprintf(format, args...)}
}

// declaredAuthentication gives the verifier of the runtime data path the settings that the declaration states for
// its auth provider, which win over the settings of the deployment: issuer, audience, header, public_key_file,
// key_id, roles_claim and algorithms of jwt-auth; or the settings that an auth provider such as oidc-auth or rh-sso-auth gives as a
// gen.RuntimeAuthProvider, whose key set the verifier finds through the discovery document of the issuer
// (ST-SUP-RC37, ST-SUP-RC21-OC15). On the runtime data path the verifier of the runtime library authenticates each
// request and binds the identity that the command and query runtimes read (ST-SUP-RP13), so the compiler does not
// generate the auth provider's own package; it refuses another auth provider, whose settings the verifier cannot
// take.
func declaredAuthentication(in runtimeWiringInput, data *runtimeWiringData) error {
	for _, name := range authProviders(in.Names, in.Components) {
		data.AuthComponent = name
		if provider, ok := in.Generators[name].(gen.RuntimeAuthProvider); ok {
			auth, err := provider.RuntimeAuth(in.Contexts[name])
			if err != nil {
				return fmt.Errorf("component %q: %w", name, err)
			}
			data.Issuer, data.Audience, data.Header, data.RoleClaim = auth.Issuer, auth.Audience, auth.Header, auth.RoleClaim
			data.Discovery, data.CAFile, data.SubjectClaim, data.Algorithms = true, auth.CAFile, auth.SubjectClaim, auth.Algorithms
			data.AcceptIDToken, data.ProviderList = auth.AcceptIDToken, auth.ProviderList
			continue
		}
		if name != jwtAuthComponent {
			return fmt.Errorf("the runtime data path authenticates with the verifier of the runtime library, which takes the settings of %s, %s and rh-sso-auth only; the auth provider %s is not served on it", jwtAuthComponent, "oidc-auth", name)
		}
		config := resolveComponentConfig(in.Components[name], in.Service)
		text := func(key string) (string, error) {
			value, present := config[key]
			if !present || value == nil {
				return "", nil
			}
			s, ok := value.(string)
			if !ok {
				return "", settingFault(name, key, "the setting %s of %s must be text", key, name)
			}
			return s, nil
		}
		for key, target := range map[string]*string{"issuer": &data.Issuer, "audience": &data.Audience, "header": &data.Header,
			"public_key_file": &data.KeyFile, "roles_claim": &data.RoleClaim, "key_id": &data.KeyID} {
			value, err := text(key)
			if err != nil {
				return err
			}
			*target = value
		}
		// The key ID names the one key of the public key file; a key document names its keys itself
		// (ST-SUP-RP13-LC19).
		if data.KeyID != "" && data.KeyFile == "" {
			return settingFault(name, "key_id", "the setting key_id of %s is only for a public_key_file: state the public key file, or drop key_id", name)
		}
		// The accepted algorithms: the runtime verifier accepts a token only when its alg is in the list and is the one
		// algorithm of the key that its kid selects (ST-SUP-RP13-LC03). RS256 alone, the default of the verifier too, is
		// not stated, so a service that states no algorithms generates as before (ST-SUP-RC11-OC34).
		algorithms, isDefault, err := jwtauth.DeclaredAlgorithms(config)
		if err != nil {
			return err
		}
		// A public key file holds one RSA key (ST-SUP-RP13-LC19), whose one algorithm is RS256.
		if data.KeyFile != "" && !slices.Contains(algorithms, "RS256") {
			return settingFault(name, "algorithms", "the setting algorithms of %s must hold RS256 with a public_key_file, which holds one RSA key", name)
		}
		if !isDefault {
			data.Algorithms = algorithms
		}
	}
	return nil
}
