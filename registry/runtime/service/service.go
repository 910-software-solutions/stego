package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/audit/auditsink"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/health"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// ReachTimeout bounds the check that SpiceDB answers, which New makes before it gives the service, and the open of each
// database pool, so a part that takes the connection and answers nothing is an outage with a line in the log soon.
const ReachTimeout = 10 * time.Second

// Parts are what varies with the declaration of one service, which the generated code gives New
// (ST-SUP-RP14-LC02): names and the constructors of the service's own component packages.
type Parts struct {
	// Service is the name of the service, and DeclarationVersion the SHA-256 of its declaration, which each audit row
	// carries.
	Service, DeclarationVersion string
	// Instance is the instance identity of the process that the generated HTTP telemetry of the service holds, a UUID
	// v4 in lower case. New starts the telemetry runtime with it (otel.NewWithInstance), so the lines of the HTTP layer
	// and of the runtime of one process name one instance. Empty gives the telemetry runtime an identity of its own.
	Instance string
	// SchemaSteps are the IDs of the schema changes of this release whose last step is expand and that have a sync
	// trigger; the command runtime sets the writer marker to them in each transaction that writes
	// (ST-SUP-RC01-OC23).
	SchemaSteps []string
	// Release is the name of the last migration that the adapter of this release registers. New reports each process
	// of the release under it in the database until Close, so that the contract step of a schema change refuses
	// while a release that does not know the change runs (lease.StartBeat, ST-SUP-RP09-LC14). Empty reports nothing.
	Release string
	// Migrations are the ledger digests of the migrations of this release by name, the SHA-256 of each body, which
	// the generated code gives (MigrationDigests of the adapter). New refuses a database whose ledger row of one of
	// these names holds another digest (ST-SUP-RP14-LC13); nil checks no digest.
	Migrations map[string]string
	// EarlierMigrations are the earlier digests of a migration of Migrations by name, which New accepts as well: the
	// digests of the bodies that earlier versions of the adapter wrote for the migration, before a part of the body
	// moved out of it and out of its digest (EarlierMigrationDigests of the adapter, ST-SUP-RC01-OC51).
	EarlierMigrations map[string][]string
	// SubjectType is the subject type of the schema that a verified identity maps to.
	SubjectType string
	// SingleTenant tells that the tenancy kind of the service is single: one tenant holds the whole service, so there is
	// no connection to share and no limit of a tenant (ST-SUP-RP10-LC68).
	SingleTenant bool
	// Limits are the declared rate limits (ST-DECL-EN30). The zero value limits nothing.
	Limits Limits
	// ProblemType and ProblemCode are the problem base and the problem code prefix of a refused credential.
	ProblemType, ProblemCode string
	// TenantConfig gives the connection configuration of the PostgreSQL adapter for a connection string, with its
	// verified TLS policy (ST-SUP-RP04-LC09).
	TenantConfig func(dsn string) (pgconn.Config, error)
	// NewQueue gives the outbox queue of the runtime role's pool, with the payload limits of the destinations.
	NewQueue func(db *sql.DB) (*outbox.Queue, error)
	// AuditQueue gives the audit enqueuer on the outbox queue, which the audit writer takes.
	AuditQueue func(queue *outbox.Queue) (audit.Enqueuer, error)
	// NewAuthz gives the authorization runtime of the service over the decision provider.
	NewAuthz func(db *sql.DB, provider authz.Decision, queue *outbox.Queue) (*authz.Runtime, error)
	// AuditSettings are the audit settings of the service.
	AuditSettings audit.Settings
	// Commands are the entities of the declared commands, and Collections those of the generated collection
	// commands: each set that is not empty gets a command runtime of its own, since an entity registers with one
	// runtime only.
	Commands, Collections []command.Declared
	// WorkerEntities are the entities that the declared workers write, which get a command runtime of their own,
	// and WorkerNames the names of the declared workers, the values of the field worker of the built-in worker
	// observations (ST-SUP-RP12-LC21).
	WorkerEntities []command.Declared
	WorkerNames    []string
	// Definitions are the definitions of the authorization schema of the service. Only a schema that declares the
	// definition tenant has worker relations: without it, no reconcile of the worker tuples runs and a Retire reads
	// no undeclared worker relation (ST-SUP-RC35-OC13, security re-review of PR #379, H1).
	Definitions []string
	// Relations are the relations of the authorization schema of the service. The relation service of the type tenant
	// makes Provision relate the tenant resource to the service-level resource of the tenant, and Retire delete it
	// (ST-SUP-RC27-OC18, ST-SUP-RP10-LC52).
	Relations []authz.Relation
	// Workers are the parts of the worker and controller modes, which Start runs (ST-SUP-RP14-LC04).
	Workers WorkerParts
	// OwnerRole is the owner role of the service, which the migration job runs as and which must own each table of
	// the schema manifest and each trigger function (ST-SUP-RP14-LC06).
	OwnerRole string
	// WorkerRole and OutboxRelayRole are the roles of the outbox worker and of the outbox relay functions, which the
	// manifest of the outbox names with the runtime role, the role that New connects as (ST-SUP-RP14-LC06).
	WorkerRole, OutboxRelayRole string
	// RelayRole is the login role of the authorization relay, and AuthzSchema the schema of the revocation tables,
	// which the manifest of the authorization runtime names (ST-SUP-RP14-LC06).
	RelayRole, AuthzSchema string
	// PurgeRole is the role that owns the purge function of the key table, which the manifest of the key table names
	// (ST-SUP-RP14-LC06).
	PurgeRole string
	// Grants are the GRANT statements of the runtime role, each without its grantee, which the migration job grants
	// (Migration.Grants): the manifest checks that the table of each declared entity grants the runtime role exactly
	// these privileges (ST-SUP-RP14-LC06).
	Grants []string
	// Schema is the schema manifest of the tables of the declaration, which the PostgreSQL adapter emits
	// (ST-SUP-RC01-OC12). New adds the manifest of the audit record to it, for the anchor period of Workers
	// (ST-SUP-RP14-LC06).
	Schema manifest.Manifest
	// Destinations are the declared rules of each outbox destination of the service that its components and workers
	// register on the outbox worker, but authz and the removal of the rows of a tree, whose rules New adds itself. The resolver of the api mode applies the
	// stricter of these rules and the rules of the row of a parked message, and refuses a message of a destination
	// that they do not name (ST-SUP-RP14-LC10, security review of PR #421, L3).
	Destinations []outbox.Rules
	// Senders are the destinations of the release but authz, each with its worker and with the commands, the workers
	// and the subscriptions that send to it. The migration job writes them as the record of the environment, and
	// refuses a release that takes out a destination while the last release still sends to it or while a message of it
	// is open. Nil, the generated code is of an earlier runtime: the job checks and records nothing.
	Senders []outbox.Declared
	// Reseal are the readable secret fields of the entities of the service, which the controller mode moves to the
	// first key of the key ring of Settings (ST-SUP-RP10-LC46, ST-SUP-RP14-LC12). A service with one needs the key ring.
	Reseal []command.ResealColumn
	// Seal are the readable secret fields whose seal step is open, which the seal job of the controller mode seals
	// under the backfill lease of each change (ST-SUP-RP10-LC50, ST-SUP-RP14-LC12). A service with one needs the key
	// ring.
	Seal []command.SealColumn
	// Relate are the relate steps at expand: the relate job of the controller mode stages the tuple of the new
	// relation of each row of the entity through the authz outbox under the backfill lease of each change, in passes
	// that complete only after the releases before the step stopped (decision ST-SUP-Q212 (a)).
	Relate []command.RelateChange
	// KeyRing tells that an entity of the service has a secret field, readable or compare-only, or a pii field: the
	// key ring keys the idempotency fingerprints, which a request body with a secret or pii field needs, and seals
	// the stored answers, so New refuses to start without it (ST-SUP-RP14-LC12; security review of PR #444, M1).
	KeyRing bool
	// Files are the parts of a service with a file field, or nil for a service with none, which gets no table, no job and
	// no setting of the files (ST-SUP-RP31-LC02).
	Files *FileParts
	// Provisioning is the declared tenant provisioning, which each service needs: nobody could have a tenant without it
	// (ST-DECL-EN27). New serves Provision and Retire (TenantRoutes), and Middleware and Authenticate refuse a request that
	// does not name a tenant to which the verified person belongs, by the list of members in Workers.TenantSchema
	// (ST-SUP-RC27-OC09, ST-SUP-RC27-OC11).
	Provisioning *Provisioning
	// Members is given for a service that declares tenancy.members (ST-DECL-EN29): its members then invite, give and take
	// roles and remove each other, on the routes of MemberRoute. With none, no route of theirs exists and the database gets
	// no table of roles.
	Members *MemberRoles
	// Guests is given for a service with an entity whose rows can be shared with a person who is no member: the tenant
	// check then also admits a person with a live share, as a guest (ST-SUP-RP04-LC23). With none, no person is a guest and
	// the database gets no table of shares.
	Guests *Guests
	// SchemaText is the authorization schema text of the release, the text that its migration job writes
	// (Migration.Schema). New computes its canonical digest once, and the command runtimes decide a reference to a row
	// that a Create of the same attempt wrote by the record of that create only while SpiceDB serves a schema of that
	// digest (authz.SchemaGate, ST-SUP-RP10-LC59). Empty never proves, so every reference is decided at the provider.
	SchemaText string
	// Activity tells that a collection of the service serves the activity of its rows: the migration job then builds
	// the index of the audit table that it reads, the schema manifest names that index, and each process says in its
	// release report that it serves it (ST-SUP-RC28-OC10).
	Activity bool
	// ViewersKept is how long the entry of a person who viewed a row is kept after the latest view, for a service with
	// a collection that serves the viewers of its rows, and zero for one with none (ST-SUP-RP11-LC28). With it, the
	// migration job makes the table of the viewers, the schema manifest names it, a delete of a row removes its
	// entries, the controller mode removes the entries that are older, and each process says in its release report
	// that it serves viewers.
	ViewersKept time.Duration
}

// serves gives the features that a process of the parts names in its release report (lease.ServingLabel).
func (p Parts) serves() []string {
	var features []string
	if p.Activity {
		features = append(features, servesActivity)
	}
	if p.ViewersKept > 0 {
		features = append(features, servesViewers)
	}
	return features
}

func (p Parts) check() error {
	switch {
	case p.Service == "" || p.DeclarationVersion == "":
		return errors.New("service: the parts need the service name and the declaration version")
	case p.SubjectType == "" || p.ProblemCode == "":
		return errors.New("service: the parts need the subject type and the problem code")
	case p.OwnerRole == "":
		return errors.New("service: the parts need the owner role, which owns the tables of the schema manifest")
	case p.WorkerRole == "" || p.OutboxRelayRole == "" || p.RelayRole == "" || p.AuthzSchema == "" || p.PurgeRole == "":
		return errors.New("service: the parts need the worker, outbox relay, relay and purge roles and the authorization schema, which the manifests of the outbox, the authorization runtime and the key table name")
	case p.Provisioning == nil:
		return errors.New("service: the parts need the tenant provisioning, or nobody could have a tenant")
	case len(p.Grants) == 0:
		return errors.New("service: the parts give no GRANT statement of the runtime role (Parts.Grants), so the schema manifest cannot check the grants of the entity tables; generate the service again, which gives the statements that its migration job grants")
	case len(p.Workers.Trees) != len(p.Workers.TreeTables):
		return errors.New("service: the parts name the entities with a tree (WorkerParts.Trees) and not the table of each (WorkerParts.TreeTables), so the worker role would have no grant to delete the rows below a deleted row; generate the service again")
	case p.TenantConfig == nil || p.NewQueue == nil || p.AuditQueue == nil || p.NewAuthz == nil:
		return errors.New("service: the parts need the adapter's connection configuration, the outbox queue, the audit queue and the authorization runtime")
	case len(p.SchemaSteps) > 0 && p.Release == "":
		// A release with schema steps has migrations, so the start check of the ledger must run: parts that name
		// no last migration fail closed, and never skip it (#373 security review L3, ST-SUP-RP14-LC07).
		return fmt.Errorf("service: the parts name the schema steps %s but no release, the last migration of the release (Parts.Release), "+
			"so the start check of the migration ledger %s cannot run; generate the service again with its PostgreSQL adapter", strings.Join(p.SchemaSteps, ", "), LedgerTable)
	}
	if err := p.Provisioning.check(); err != nil || p.Members == nil {
		return err
	}
	return p.Members.check(p.Provisioning)
}

// declaresTenant tells whether the authorization schema of the parts declares the definition tenant.
func (p Parts) declaresTenant() bool { return slices.Contains(p.Definitions, authz.TenantType) }

// Identity is the release identity of the parts: the release and the workers digest of the declared workers, which
// the migration job writes in the release identity row and the reconcile of the worker tuples checks
// (ST-SUP-RC35-OC13).
func (p Parts) Identity() tenant.ReleaseIdentity {
	return tenant.ReleaseIdentity{Release: p.Release, Workers: tenant.WorkersDigest(p.WorkerNames)}
}

// Service holds the runtime library objects of one running service, which New gives.
type Service struct {
	parts Parts
	// ring is the key ring of the secret fields, or nil (ST-SUP-RP14-LC12).
	ring *sealed.Ring
	// files is the file store of a service with a file field, fileStores the settings of its object storage, and
	// scanners its scan providers, or nil.
	files      *files.Store
	fileStores *FileStoreSettings
	// fileRowGone is how long a file stays whose row is gone.
	fileRowGone time.Duration
	// fileRemoveShare is the largest share of the files that one run of a cleaning removes.
	fileRemoveShare int
	scanners        []files.Scanner
	provider        *authz.SpiceDB
	pool, auditDB   *sql.DB
	// chargeDB is the small pool of the charges of checks of counted values (ST-SUP-RP10-LC54).
	chargeDB *sql.DB
	keys     *keySets
	verifier *authn.Verifier
	accounts *account.Accounts
	// issuer is the issuer whose tokens the verifier accepts, the one trusted issuer of an admin of Provision
	// (ST-SUP-RC27-OC13).
	// signIn is the public document that names the sign-in providers (ST-SUP-RP14-LC16).
	signIn signInDocument
	// issuers are the issuers of the sign-in providers that the service trusts.
	issuers     []string
	spice       *grpc.ClientConn
	telemetry   *otel.Runtime
	probes      *probe.Runtime
	queue       *outbox.Queue
	authz       *authz.Runtime
	writer      *audit.Writer
	commands    *command.Runtime
	collections *command.Runtime
	workers     *command.Runtime
	queries     *query.Runtime
	parked      *parked
	version     string
	beat        *lease.Beat
	tenants     *tenantProvisioning
	// domainTimes are the times of the records of the domains, and publicURL the URL of the service as others see it, which
	// the deployment may set.
	domainTimes tenant.DomainTimes
	publicURL   string
	// door counts each request against the rate limits (ST-SUP-RP14-LC19).
	door *door
	// single tells that the tenancy kind of the service is single, as Parts.SingleTenant.
	single bool
	// blocked is the reason that makes each mode not ready from the start: the start check found a table or a
	// column of the manifest missing (ST-SUP-RP14-LC06), or empty.
	blocked string
}

// verifierSettings are the settings of the verifier of the service: the list of the providers, or the issuer, the audience, the algorithms, the
// subject claim, the header, the role claim and the opt-in to an ID token of the settings, the
// problem type and code of the parts, and the key set of each provider (ST-SUP-RP14-LC02, ST-SUP-RP14-LC24, ST-SUP-Q218).
func verifierSettings(s Settings, p Parts, keys []*authn.KeySet) authn.Settings {
	if len(s.Providers) > 0 {
		trusted := authn.Settings{Header: s.Header, ProblemType: p.ProblemType, ProblemCode: p.ProblemCode}
		for i, provider := range s.Providers {
			trusted.Providers = append(trusted.Providers, provider.Provider(keys[i]))
		}
		return trusted
	}
	return authn.Settings{Issuer: s.Issuer, Audience: s.Audience, Algorithms: s.Algorithms, SubjectClaim: s.SubjectClaim,
		Header: s.Header, RoleClaim: s.RoleClaim, AcceptIDToken: s.AcceptIDToken, CompanyDomain: s.CompanyDomain, Company: s.Company,
		ProblemType: p.ProblemType, ProblemCode: p.ProblemCode, Keys: keys[0]}
}

// New wires the runtimes of one service from its settings and its declared parts (ST-SUP-RP14-LC02): it opens the
// main pool of the runtime role through pgconn.Open with the adapter's connection configuration, reports the
// process under its release (Parts.Release) until Close, refuses a database whose migration ledger does not hold
// that release (ST-SUP-RP14-LC07), alerts a database that does not hold the schema manifest (ST-SUP-RP14-LC06),
// opens the audit pool and the small pool of the charges of counted checks,
// connects to SpiceDB with the preshared key and checks that it answers, starts the telemetry and the probes, and
// gives the verifier, the authorization runtime, the audit writer, the outbox queue and the command and query
// runtimes. It refuses settings or parts that lack a part, and closes what it opened when a step fails.
//
// The steps that wait on the network run at the same time where they do not depend on each other: the key set loads
// from the start, beside the steps of the database, and after the check of the schema manifest the audit pool, the
// pool of the charges and the connection to SpiceDB with its check open together. New takes the result of each at
// its place in the order above, so a refused start gives the error of the first step in that order that failed, as
// when the steps ran one after the other; a step that New does not take is stopped through its context, and what it
// opened is closed. New logs the duration of each stage on a line service.start.stage (StartStageEvent): a stage
// that New runs when it ends, a step that runs beside others when New takes its result, and each load of the key set
// when it ends; and the duration of New on a line service.start.runtime (StartTotalEvent).
func New(ctx context.Context, s Settings, p Parts) (_ *Service, err error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	declaredLimits, err := newLimits(p.Limits, p.SingleTenant, nil)
	if err != nil {
		return nil, err
	}
	limits, err := newLimits(p.Limits, p.SingleTenant, s.RateLimits)
	if err != nil {
		return nil, err
	}
	if err := limits.nameCallers(p.SubjectType, s.issuers()); err != nil {
		return nil, err
	}
	svc := &Service{parts: p}
	if svc.signIn, err = newSignInDocument(s.PublicURL, s.issuers(), s.Header); err != nil {
		return nil, err
	}
	identifyLog(p.Service, "")
	stages := newStartStages()
	var running []abandoner
	defer func() {
		// What a failed step left open is closed: first what the steps that run at the same time opened and New did
		// not take, then what New holds.
		if err != nil {
			for _, r := range running {
				r.abandon()
			}
			_ = svc.Close()
		}
	}()
	pools, err := p.TenantConfig(s.DatabaseURL)
	if err != nil {
		return nil, &databaseError{err: err, settings: true}
	}
	// The key set loads at the same time as the steps of the database, as a key URL or a discovery document is a
	// fetch over the network that does not depend on them; New takes it at its place below.
	keysLoad := runStep(ctx, stages, StageKeySet, func(ctx context.Context) (*keySets, error) { return loadKeys(ctx, s, stages.timed(ctx), false) }, (*keySets).stop)
	running = append(running, keysLoad)
	stage := stages.begin(StageMainPool)
	if svc.pool, err = openDatabase(ctx, pools); err != nil {
		return nil, &databaseError{err: err}
	}
	stages.end(ctx, stage)
	// A database whose migration ledger does not hold the last migration of this release has not had the migration
	// Job of the release: New refuses it, and NewWaiting asks the ledger again until the Job is done
	// (ST-SUP-RP14-LC07). The check runs before the release report, so a refused start never reports its release.
	if p.Workers.TenantSchema == "" {
		return nil, errors.New("service: the tenant provisioning needs the schema of the tenant list")
	}
	stage = stages.begin(StageMigrationLedger)
	if err := checkMigrations(ctx, svc.pool, p); err != nil {
		logRefusedMigration(ctx, err)
		return nil, err
	}
	stages.end(ctx, stage)
	// The process reports its release before the schema check, so a contract step sees it even while the check
	// alerts (decision on finding F8, owner, 2026-11-13).
	if p.Release != "" {
		stage := stages.begin(StageReleaseReport)
		if svc.beat, err = lease.StartBeat(ctx, svc.pool, p.Release, lease.ServingLabel(s.ServiceVersion, p.serves()...)); err != nil {
			return nil, &databaseError{err: err}
		}
		stages.end(ctx, stage)
	}
	stage = stages.begin(StageSchemaManifest)
	classes, blocking, err := checkSchema(ctx, svc.pool, p)
	if err != nil {
		return nil, databaseFault(err)
	}
	stages.end(ctx, stage)
	svc.blocked = blockedReason(blocking)
	// The check of the schema manifest passed: the steps that wait on the network now run at the same time
	// (ST-SUP-RP14-LC06 keeps them after the check). Each result is taken below at the place of its step.
	// The charges of checks of counted values take a small pool of their own, so a full main pool never makes a
	// check wait for a second main connection (security review of PR #451, L2).
	charges := pools
	charges.Pool = pgconn.PoolBounds{MaxOpen: chargeConnections, MaxIdle: 1, MaxLifetime: pools.Pool.MaxLifetime, MaxIdleTime: pools.Pool.MaxIdleTime}
	closePool := func(db *sql.DB) { _ = db.Close() }
	auditOpen := runStep(ctx, stages, StageAuditPool, func(ctx context.Context) (*sql.DB, error) { return openDatabase(ctx, pools) }, closePool)
	chargesOpen := runStep(ctx, stages, StageChargesPool, func(ctx context.Context) (*sql.DB, error) { return openDatabase(ctx, charges) }, closePool)
	spiceReach := runStep(ctx, stages, StageSpiceDB, func(ctx context.Context) (*grpc.ClientConn, error) {
		// The connection is given with the error of the check too, so Close closes it.
		return dialAndReach(ctx, s.SpiceDB)
	}, func(conn *grpc.ClientConn) { _ = conn.Close() })
	running = append(running, auditOpen, chargesOpen, spiceReach)
	if svc.auditDB, err = auditOpen.take(ctx); err != nil {
		return nil, &databaseError{err: err}
	}
	if svc.chargeDB, err = chargesOpen.take(ctx); err != nil {
		return nil, &databaseError{err: err}
	}
	if svc.queue, err = p.NewQueue(svc.pool); err != nil {
		return nil, err
	}
	auditQueue, err := p.AuditQueue(svc.queue)
	if err != nil {
		return nil, err
	}
	if svc.writer, err = audit.NewWriter(auditQueue, nil); err != nil {
		return nil, err
	}
	if svc.spice, err = spiceReach.take(ctx); err != nil {
		return nil, err
	}
	if svc.provider, err = authz.NewSpiceDB(svc.spice); err != nil {
		return nil, err
	}
	if svc.authz, err = p.NewAuthz(svc.pool, svc.provider, svc.queue); err != nil {
		return nil, err
	}
	// The telemetry runtime takes the instance identity of the HTTP telemetry of the process, when the generated code
	// gives it, so each line of one process names one instance (core49 follow-up).
	if p.Instance != "" {
		svc.telemetry, err = otel.NewWithInstance(p.Service, p.Instance, probe.SpanNames()...)
	} else {
		svc.telemetry, err = otel.New(p.Service, probe.SpanNames()...)
	}
	if err != nil {
		return nil, err
	}
	identifyLog(svc.telemetry.Service(), svc.telemetry.Instance())
	workerNames := p.WorkerNames
	if len(p.Workers.Trees) > 0 {
		// The runs of the removal of a tree have the observations of a declared worker (ST-SUP-RP10-LC67).
		workerNames = append(slices.Clone(workerNames), command.TreeRemovalWorker)
	}
	builtins, err := probe.NewBuiltins(workerNames, nil)
	if err != nil {
		return nil, err
	}
	if svc.probes, err = probe.Start(svc.telemetry, builtins); err != nil {
		return nil, err
	}
	// A database that does not satisfy the schema manifest is an alert, not a refusal (F10, owner, 2026-11-13).
	for _, class := range classes {
		svc.probes.SchemaMismatch(ctx, class)
	}
	if svc.keys, err = keysLoad.take(ctx); err != nil {
		return nil, err
	}
	svc.issuers = s.issuers()
	svc.domainTimes, svc.publicURL = s.DomainTimes, s.PublicURL
	limits.log(ctx, declaredLimits)
	svc.issuers, svc.single = s.issuers(), p.SingleTenant
	// The accounts are beside the tenant list. The verifier gives each identity the account of its sign-in, so each
	// transport and each handler that verifies has it (ST-SUP-RP33-LC03).
	if svc.accounts, err = account.New(svc.pool, p.Workers.TenantSchema, svc.issuers); err != nil {
		return nil, err
	}
	svc.door = newDoor(limits, svc.probes, p.SubjectType, p.ProblemType, svc.accounts)
	if err := p.Members.fixLimits(svc.door, p.Provisioning); err != nil {
		return nil, err
	}
	trust := verifierSettings(s, p, svc.keys.of)
	trust.Accounts = svc.accounts
	if svc.verifier, err = authn.New(trust); err != nil {
		return nil, err
	}
	config := command.Config{DB: svc.pool, AuditDB: svc.auditDB, ChargeDB: svc.chargeDB, Authz: svc.authz, Audit: svc.writer, SchemaSteps: p.SchemaSteps,
		AuditSettings: p.AuditSettings, Outbox: svc.queue, Probes: svc.probes, Service: p.Service,
		ServiceVersion: s.ServiceVersion, DeclarationVersion: p.DeclarationVersion, ProblemBase: p.ProblemType, Ring: s.Ring,
		// Each command runtime logs through the log provider of the service, so the lines command.attempts.failed and
		// command.attempts.pool_saturated of a command or a collection are JSON lines with stego.* attributes, as each
		// other log line of the runtime (ST-SUP-RP10-LC54; walkthrough 21, U-E).
		Logger: svc.telemetry.LoggerProvider(),
		// A delete of a row removes the entries of who viewed it (ST-SUP-RP11-LC28).
		Viewers: p.ViewersKept > 0}
	if p.Members != nil && len(p.Members.DirectoryRoles) > 0 {
		config.DirectorySchema = p.Workers.TenantSchema
	}
	// The requests of the tenants share the main pool, so that one tenant cannot hold each connection of it. Each
	// command and query runtime of the requests takes from this one share (ST-SUP-RP10-LC68, ST-SUP-RP11-LC29).
	var share limit.Places
	if !p.SingleTenant {
		if share, err = sharedPool(svc.pool.Stats().MaxOpenConnections, s.TenantConnections); err != nil {
			return nil, err
		}
	}
	config.Share = share
	// The counter of the charges of counted checks that cannot commit (ST-SUP-RP10-LC54; security review of PR #482, I4).
	config.Meter = svc.telemetry.MeterProvider()
	// The pod computes the canonical digest of the schema of its own release once, at start, and a reference to a
	// row of the same call is decided by its create only while SpiceDB serves a schema of that digest
	// (ST-SUP-RP10-LC59).
	if p.SchemaText != "" {
		if config.SchemaGate, err = authz.NewSchemaGate(p.SchemaText, svc.provider, svc.authz.DecisionTimeout()); err != nil {
			return nil, fmt.Errorf("service: the authorization schema of the release: %w", err)
		}
	}
	if err := ringNeeded(p, s.Ring); err != nil {
		return nil, err
	}
	svc.ring = s.Ring
	var fileStore *files.Store
	if p.Files != nil {
		if s.Files == nil || s.Files.Transfers == nil {
			return nil, errors.New("service: the service has a file field, and its settings do not hold those of the files")
		}
		if fileStore, err = files.NewStore(s.Ring); err != nil {
			return nil, err
		}
		if config.FileSpace = s.Files.TenantBytes; config.FileSpace == 0 {
			config.FileSpace = p.Files.TenantBytes
		}
		config.Transfers, svc.fileRowGone, svc.fileRemoveShare = s.Files.Transfers, s.Files.RowGone, s.Files.RemoveShare
		if p.Files.ObjectStorage {
			if fileStore, err = svc.openFileStore(ctx, fileStore, s.Files.Outside); err != nil {
				return nil, err
			}
			config.FilesLeave, config.FilesWaiting = s.Files.Outside.to() != "", s.Files.Outside.waiting
		}
		config.Files, svc.files, svc.scanners = fileStore, fileStore, s.Files.Scanners
	}
	gate, err := tenant.NewGate(svc.pool, p.Workers.TenantSchema, tenant.MaxGateAge)
	if err != nil {
		return nil, err
	}
	// A consumer of the service runs no fill for a message of a tenant that is not active (ST-SUP-RC27-OC12).
	config.Tenants = gate
	if len(p.Commands) > 0 {
		config.Entities = p.Commands
		if svc.commands, err = command.New(ctx, config); err != nil {
			return nil, err
		}
	}
	if len(p.Collections) > 0 {
		config.Entities = p.Collections
		if svc.collections, err = command.New(ctx, config); err != nil {
			return nil, err
		}
	}
	if len(p.WorkerEntities) > 0 {
		// The worker runs and the consumed messages run on the runtime of the workers' entities; a consumer runs no
		// fill for a message of a tenant that is not active (ST-SUP-RC27-OC12).
		config.Entities = p.WorkerEntities
		// A consumer attempt that does not commit writes one warn log line through the log provider (ST-SUP-RC35-OC06).
		workers := config
		// The runs of the workers and the consumers have a fixed number of slots already, and take no place of the
		// share of the requests (ST-SUP-RP10-LC68).
		workers.Share = nil
		if p.declaresTenant() && svc.provider != nil {
			// A consumer runs no fill before the tuple of its worker is in SpiceDB, which Provision and the reconcile
			// of the controller write (ST-SUP-RC35-OC18).
			workers.WorkerTuples = svc.provider
		}
		if svc.workers, err = command.New(ctx, workers); err != nil {
			return nil, err
		}
	}
	// Provision and Retire are commands of their own, on a command runtime with no entity (ST-SUP-RC27-OC09), which logs
	// the outcomes that write no audit row (ST-SUP-RC27-OC10).
	config.Entities = nil
	provisioning, err := command.New(ctx, config)
	if err != nil {
		return nil, err
	}
	if svc.tenants, err = newProvisioning(svc, s, provisioning, p.Provisioning, p.Workers.TenantSchema, gate); err != nil {
		return nil, err
	}
	activityMonths := 0
	if p.Activity {
		activityMonths = p.Workers.RetentionMonths
	}
	if svc.queries, err = query.New(query.Config{ActivityMonths: activityMonths, ViewersKept: p.ViewersKept, DB: svc.pool, AuditDB: svc.auditDB, Audit: svc.writer,
		AuditSettings: p.AuditSettings, Authz: svc.authz, Service: p.Service, ServiceVersion: s.ServiceVersion,
		DeclarationVersion: p.DeclarationVersion, CursorKey: s.CursorKey,
		ExtraCursorKeys: extraKeys(s.ExtraCursorKey), ProblemBase: p.ProblemType,
		Meter: svc.telemetry.MeterProvider(), Files: fileStore, Transfers: config.Transfers, Share: share}); err != nil {
		return nil, err
	}
	// The tenant list of the operator, when the schema declares list_tenants (ST-SUP-RC27-OC16); its cursor is sealed
	// as the query cursors are.
	if p.Provisioning.List != "" {
		list := command.TenantListSpec{ResourceType: p.Provisioning.ResourceType, Schema: p.Workers.TenantSchema, SubjectType: p.SubjectType,
			Cursors: svc.queries}
		if svc.tenants.list, err = command.ServeTenantList(svc.tenants.rt, list); err != nil {
			return nil, err
		}
	}
	// The routes of the members of a tenant, whose cursor is sealed as the query cursors are too (ST-SUP-RC27-OC25).
	if p.Members != nil {
		if svc.tenants.people, err = p.Members.serve(svc); err != nil {
			return nil, err
		}
	}
	if p.Guests != nil {
		if svc.tenants.shares, err = p.Guests.serve(svc); err != nil {
			return nil, err
		}
	}
	// The parked-message list and resolve of an operator, which the generated code serves in the api mode only
	// (ST-SUP-RP14-LC09, ST-SUP-RP14-LC10).
	svc.version = s.ServiceVersion
	if svc.parked, err = newParked(svc); err != nil {
		return nil, err
	}
	if p.Provisioning.RetiringRoute != "" {
		if svc.tenants.retiring, err = newRetiring(svc, p.Provisioning, p.Workers.TenantSchema); err != nil {
			return nil, err
		}
	}
	stages.total(ctx)
	return svc, nil
}

// LedgerTable is the migration ledger of the PostgreSQL adapter: one row for each migration that a migration job
// applied, with its name in the column version.
const LedgerTable = "stego_schema.migrations"

// ErrMigrationPending is the refusal of a start on a database whose migration ledger does not hold the last
// migration of the release (ST-SUP-RP14-LC07).
var ErrMigrationPending = errors.New("the migration Job of this release has not finished")

// checkMigrations refuses a database in which the migration Job of the release has not finished: its ledger does not hold
// the last migration (checkRelease), or the lists of the accounts or of the members are not there. An outage of the
// database is a databaseError.
func checkMigrations(ctx context.Context, db *sql.DB, p Parts) error {
	if p.Release != "" {
		if err := checkRelease(ctx, db, p.Service, p.Release, p.Migrations, p.EarlierMigrations); err != nil {
			return databaseFault(err)
		}
	}
	if err := checkAccounts(ctx, db, p.Service, p.Workers.TenantSchema); err != nil {
		return databaseFault(err)
	}
	return databaseFault(checkMembers(ctx, db, p.Service, p.Workers.TenantSchema, p.Members, p.Guests != nil))
}

// checkRelease reads the migration ledger as the runtime role and refuses a database whose ledger is not there, that
// the runtime role cannot read, or that does not hold the migration release, the last migration of this release
// (ST-SUP-RP14-LC07). On plain Kubernetes nothing runs the migration Job before the rollout, so the pod of a new
// release can start first: it waits, alive and not ready, until the Job is done (NewWaiting). The refusal names the
// ledger, the migration and what to do, in its error and on the log line of the level error that New writes
// (logRefusedMigration), because the failure record of the process names no migration. Neither holds a value of a
// setting.
func checkRelease(ctx context.Context, db *sql.DB, service, release string, digests map[string]string, earlier map[string][]string) error {
	// The catalog alone tells whether the ledger is there and readable, so that no name resolution in a schema
	// without USAGE fails the read.
	var present, readable bool
	if err := db.QueryRowContext(ctx, `SELECT count(*) > 0, COALESCE(bool_and(pg_catalog.has_schema_privilege(n.oid, 'USAGE')
  AND pg_catalog.has_table_privilege(c.oid, 'SELECT')), false)
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'stego_schema' AND c.relname = 'migrations' AND c.relkind = 'r'`).Scan(&present, &readable); err != nil {
		return fmt.Errorf("service: read the migration ledger %s in the catalog: %w", LedgerTable, err)
	}
	var applied bool
	if readable {
		if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+LedgerTable+" WHERE version = $1)", release).Scan(&applied); err != nil {
			return fmt.Errorf("service: read the migration ledger %s: %w", LedgerTable, err)
		}
	}
	var state, cause string
	switch {
	case applied:
		if err := checkDigests(ctx, db, release, digests, earlier); err != nil {
			return err
		}
		return checkAhead(ctx, db, release, digests)
	case !present:
		state, cause = "is not in the database, so no migration Job has run on it", MigrationCauseNoLedger
	case !readable:
		state, cause = "is not readable by the runtime role; the migration Job of this release grants SELECT on it", MigrationCauseNotGranted
	default:
		state, cause = "does not hold the migration "+release+", the last migration of this release", MigrationCauseMissing
	}
	text := fmt.Sprintf("the migration ledger %s %s. Run the migration Job of this release (the service binary with the argument migrate, "+
		"in Kubernetes the Job %s-migrate-<release> of the base) and wait until it completes; this process is not ready until then",
		LedgerTable, state, service)
	return &migrationError{err: fmt.Errorf("service: %w: %s", ErrMigrationPending, text), cause: cause, text: text, migration: release}
}

// ErrMigrationChanged is the refusal of a start on a database whose migration ledger holds another body of a
// migration of the release (ST-SUP-RP14-LC13).
var ErrMigrationChanged = errors.New("the ledger holds another body of a migration of this release")

// checkDigests reads, as the runtime role, the ledger row of each migration of digests and refuses a row whose
// digest is not the digest of this release (ST-SUP-RP14-LC13), and a migration of digests that has no row, as the
// migration Job of this release writes a row for each (ErrMigrationPending; security review of PR 448, I1). A row of
// a name that digests does not give, such as a step of a later release, passes. The refusal names the migration, no
// digest and no part of a body, and the remedy, on a log line of the level error and in its error; New writes
// nothing before it. A row that holds an earlier digest of its migration (earlier) passes.
func checkDigests(ctx context.Context, db *sql.DB, release string, digests map[string]string, earlier map[string][]string) error {
	if len(digests) == 0 {
		return nil
	}
	// The ledger holds one row for each applied migration, so the check reads them all.
	rows, err := db.QueryContext(ctx, "SELECT version, digest FROM "+LedgerTable)
	if err != nil {
		return fmt.Errorf("service: read the digests of the migration ledger %s: %w", LedgerTable, err)
	}
	defer rows.Close()
	seen := make(map[string]bool, len(digests))
	for rows.Next() {
		var name, digest string
		if err := rows.Scan(&name, &digest); err != nil {
			return fmt.Errorf("service: read the digests of the migration ledger %s: %w", LedgerTable, err)
		}
		want, ok := digests[name]
		seen[name] = ok
		if ok && digest != want && !slices.Contains(earlier[name], digest) {
			// The text names the migration only, no digest of the ledger or of the release, as checkAhead does (sec-95).
			text := fmt.Sprintf("the migration ledger %s holds another digest for the migration %s than this release gives for its body. "+
				"The body of an applied migration never changes, so a change comes as a new schema step: deploy the release that applied it, "+
				"or a release that keeps its body and brings the change in a new schema step; nothing repairs the digest", LedgerTable, name)
			return &migrationError{err: fmt.Errorf("service: %w: %s", ErrMigrationChanged, text), cause: MigrationCauseDigest, text: text, migration: name}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("service: read the digests of the migration ledger %s: %w", LedgerTable, err)
	}
	missing := make([]string, 0)
	for name := range digests {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	text := fmt.Sprintf("the migration ledger %s holds no row of the migration %s of this release, which the migration Job of this release applies "+
		"before the release migration %s. Run the migration Job of this release and wait until it completes; this process is not ready until then",
		LedgerTable, strings.Join(missing, ", "), release)
	return &migrationError{err: fmt.Errorf("service: %w: %s", ErrMigrationPending, text), cause: MigrationCauseMissing, text: text, migration: missing[0]}
}

// ErrMigrationLedger is the refusal of a start on a database whose migration ledger holds a migration of a later
// release that this release cannot accept (ST-SUP-RC01-OC28, decision on ST-SUP-Q252 (b)).
var ErrMigrationLedger = errors.New("the ledger holds a migration of a later release that this release cannot accept")

// checkAhead reads, as the runtime role, the ledger rows in the byte order of their names, as the migration job
// orders the ledger, and refuses each row of a migration that this release does not hold (digests and release),
// whatever its name, unless the row has a compatible_with set and this release holds each migration that the set
// names (ST-SUP-RC01-OC28; security review sec-95 E1). A row that sorts before release is a row of a later release
// or of another history too, such as a base migration that a later release added. With no digests (the parts of an
// earlier generator), the release names only its last migration, so only the rows after it are checked. A row with no set, as a release before the sets wrote it or as a
// ledger with no column compatible_with holds it, needs an exact match, so it refuses. The main case is a rollback:
// an older release starts on a database after the contract step of a later release, whose schema it does not
// satisfy (decision on ST-SUP-Q252 (b)). The refusal names the migrations only, no digest and no other value of the
// ledger, on a log line of the level error and in its error; New writes nothing before it.
func checkAhead(ctx context.Context, db *sql.DB, release string, digests map[string]string) error {
	held := map[string]bool{release: true}
	for name := range digests {
		held[name] = true
	}
	var column bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
WHERE attrelid = 'stego_schema.migrations'::pg_catalog.regclass AND attname = 'compatible_with' AND attnum > 0 AND NOT attisdropped)`).Scan(&column); err != nil {
		return fmt.Errorf("service: read the migration ledger %s in the catalog: %w", LedgerTable, err)
	}
	query := "SELECT version, NULL::pg_catalog.text FROM " + LedgerTable
	if column {
		query = "SELECT version, pg_catalog.array_to_json(compatible_with)::pg_catalog.text FROM " + LedgerTable
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("service: read the compatible_with sets of the migration ledger %s: %w", LedgerTable, err)
	}
	defer rows.Close()
	type row struct {
		name string
		set  sql.NullString
	}
	var ahead []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.name, &r.set); err != nil {
			return fmt.Errorf("service: read the compatible_with sets of the migration ledger %s: %w", LedgerTable, err)
		}
		// Go compares strings byte by byte, the order of COLLATE "C" in which the migration job reads the ledger.
		if !held[r.name] && (len(digests) > 0 || r.name > release) {
			ahead = append(ahead, r)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("service: read the compatible_with sets of the migration ledger %s: %w", LedgerTable, err)
	}
	sort.Slice(ahead, func(i, j int) bool { return ahead[i].name < ahead[j].name })
	for _, r := range ahead {
		var text, migration string
		var set []string
		switch {
		case !r.set.Valid:
			text, migration = fmt.Sprintf("the migration ledger %s holds the migration %s, which this release (last migration %s) does not hold and which has no compatible_with set: "+
				"a later release applied it, or a build of another history, and this release cannot run on its schema", LedgerTable, cleanName(r.name), release), cleanName(r.name)
		case json.Unmarshal([]byte(r.set.String), &set) != nil:
			text, migration = fmt.Sprintf("the migration ledger %s holds the migration %s of a later release, whose compatible_with set this release cannot read", LedgerTable, cleanName(r.name)), cleanName(r.name)
		default:
			for _, name := range set {
				if !held[name] {
					text, migration = fmt.Sprintf("the migration ledger %s holds the schema step %s of a later release, which needs the migration %s, and this release does not hold it",
						LedgerTable, cleanName(r.name), cleanName(name)), cleanName(r.name)
					break
				}
			}
		}
		if text == "" {
			continue
		}
		text += ". Deploy that release or a later one; this release does not start on the database, and nothing in the database changed"
		return &migrationError{err: fmt.Errorf("service: %w: %s", ErrMigrationLedger, text), cause: MigrationCauseLater, text: text, migration: migration}
	}
	return nil
}

// cleanName gives a migration name of the ledger for a refusal: the name as it is when it is a migration
// name of the adapter, and a fixed text else, so no other value of the ledger leaves the check.
func cleanName(name string) string {
	if migrationName.MatchString(name) {
		return name
	}
	return "(a name that is not a migration name)"
}

// migrationName is the form of a migration name of the adapter, which the release report of the ledger takes too:
// lower case letters, digits, _ and -, at most 200.
var migrationName = regexp.MustCompile(`^[0-9a-z_-]{1,200}$`)

// migrationError is a start that the check of the migration ledger refused (ST-SUP-RP14-LC07, ST-SUP-RP14-LC13): its
// error is ErrMigrationPending or ErrMigrationChanged with the text of the log line. The failure record of the
// process names its fault class, the ledger as its object, a fixed remedy and a cause class, so the record tells the
// reason with no separate log line (walkthrough 24, D-l). None of them holds a migration name, a digest or a value.
type migrationError struct {
	err   error
	cause string
	// text is the text of the log line, and migration or table is the migration or the table that it names.
	text, migration, table string
}

func (e *migrationError) Error() string { return e.err.Error() }
func (e *migrationError) Unwrap() error { return e.err }

// Transient tells that the migration Job of the release ends the refusal: a migration that is pending. A changed
// body and a migration of a later release stay until a person deploys another release.
func (e *migrationError) Transient() bool { return errors.Is(e.err, ErrMigrationPending) }

// logRefusedMigration writes the log line of a refusal of the check of the migration ledger, which names the
// migration. New writes it, so that the later checks of a start that waits do not repeat it.
func logRefusedMigration(ctx context.Context, err error) {
	var refused *migrationError
	if errors.As(err, &refused) {
		what := []any{"migration", refused.migration, "ledger", LedgerTable}
		if refused.table != "" {
			what = []any{"table", refused.table}
		}
		slog.ErrorContext(ctx, "service: "+refused.text, append([]any{otel.SlogEventKey, "service.start.migration_refused", "stage", "service.start.migration"}, what...)...)
	}
}

// The fault classes of a start that the check of the migration ledger refused: a migration of the release that the
// ledger does not hold, and a migration whose ledger row holds another digest.
const (
	MigrationPendingFault = "migration.pending"
	MigrationChangedFault = "migration.changed"
	MigrationLaterFault   = "migration.later"
)

// The cause classes of a refused check of the migration ledger: no ledger, a ledger that the runtime role may not
// read, a migration of the release that it does not hold, and another digest of a migration of the release.
const (
	MigrationCauseNoLedger   = "ledger_missing"
	MigrationCauseNotGranted = "ledger_not_granted"
	MigrationCauseMissing    = "migration_missing"
	MigrationCauseDigest     = "digest_changed"
	MigrationCauseLater      = "migration_later"
)

// FaultClass gives the fault class: pending, changed or later.
func (e *migrationError) FaultClass() string {
	if errors.Is(e.err, ErrMigrationChanged) {
		return MigrationChangedFault
	}
	if errors.Is(e.err, ErrMigrationLedger) {
		return MigrationLaterFault
	}
	return MigrationPendingFault
}

// FaultObject gives the object of the fault, the migration ledger.
func (e *migrationError) FaultObject() string { return "migration_ledger" }

// FaultRemedy gives what to do, a fixed text for each fault class.
func (e *migrationError) FaultRemedy() string {
	if errors.Is(e.err, ErrMigrationChanged) {
		return "the ledger holds another body of a migration of this release, and the body of an applied migration never changes: deploy the release that applied it, or a release that keeps its body and brings the change in a new schema step"
	}
	if errors.Is(e.err, ErrMigrationLedger) {
		return "a later release applied a migration that this release cannot accept, such as the contract step of a schema change: deploy that release or a later one; the log line service.start.migration_refused names the migrations"
	}
	return "run the migration Job of this release (the service binary with the argument migrate); this process waits, not ready, until it completes. After that, look at the line service.start.migration_refused, the database name and the rights of the runtime role"
}

// CauseClass gives the class of the cause, a fixed name.
func (e *migrationError) CauseClass() string { return e.cause }

// MaxLoggedFaults is the most faults of the schema manifest check that the start of a service logs, each on its own
// line.
const MaxLoggedFaults = 50

// checkSchema checks the database against the schema manifest of the service, of the audit record, of the outbox, of
// the authorization runtime and of the key table (ST-SUP-RP14-LC06): it reads the catalog as the runtime role before
// New opens anything else. A database that does not satisfy the manifest is an alert and not a refusal (decision on
// finding F10 of the schema-change research, owner, 2026-11-13): checkSchema logs each fault, up to MaxLoggedFaults, on a line of its own at
// the level error, with its class (manifest.FaultClass), which names only objects of the catalog and no row value,
// and gives the classes of the faults, each once, so that New emits the probe observation schema.manifest.mismatch
// for each class and starts, and the faults that block (manifest.Mismatch.Blocking), with which the process starts
// not ready (ST-SUP-RP14-LC06); the migration job refuses the same database. Any other failure of the check,
// and parts that give no manifest, it refuses. The audit triggers' functions are those that the audit DDL makes for
// the declared anchor period (Parts.Workers.AnchorPeriod), and audit_maintain is the one of the declared retention
// (Parts.Workers.RetentionMonths).
func checkSchema(ctx context.Context, db *sql.DB, p Parts) (classes, blocking []string, err error) {
	// The check runs as the runtime role, which alone may run audit_maintain.
	var runtimeRole string
	if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&runtimeRole); err != nil {
		return nil, nil, fmt.Errorf("service: read the runtime role: %w", err)
	}
	// The runtime role is not the owner role and is no member of it (ST-SUP-RC01-OC21), which New refuses and does not
	// alert: the owner role owns the tables, so it is not held by their row-level security, and it runs the backfill,
	// whose sync trigger passes the writes of a transaction that names the change in stego.backfill_change, a setting
	// that any role can set (security review of PR #348). A role is a member of itself, and a superuser of each role,
	// so the one test refuses the owner role, each member of it and a superuser.
	var owner bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
WHERE r.rolname = $1::pg_catalog.text AND pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER'))`, p.OwnerRole).Scan(&owner); err != nil {
		return nil, nil, fmt.Errorf("service: read the membership of the runtime role: %w", err)
	}
	if owner {
		return nil, nil, fmt.Errorf("service: the runtime role %s is the owner role %s or a member of it; give DATABASE_URL the login of the runtime role: %w", runtimeRole, p.OwnerRole, pgconn.ErrRuntimeRole)
	}
	want, err := joinedManifest(p, runtimeRole)
	if err != nil {
		return nil, nil, err
	}
	err = manifest.Check(ctx, db, want)
	var mismatch *manifest.Mismatch
	if errors.As(err, &mismatch) {
		for i, fault := range mismatch.Faults {
			class := manifest.FaultClass(fault)
			// At most MaxLoggedFaults lines, and one line with the count of the rest, as a role that can make
			// catalog objects can make thousands of faults (review of PR #305, L2). Each fault still gives its class.
			// A fault that blocks says that the service starts not ready (ST-SUP-RP14-LC06, ST-SUP-RP15-LC05).
			if i < MaxLoggedFaults {
				text := "service: the database does not satisfy the schema manifest; the service starts, and the migration job refuses it"
				if slices.Contains(mismatch.Blocking, fault) {
					text = "service: the database does not satisfy the schema manifest; the service starts not ready, and the migration job refuses it"
				}
				slog.ErrorContext(ctx, text, otel.SlogEventKey, "service.schema_manifest.fault", "class", class, "fault", fault)
			}
			if !slices.Contains(classes, class) {
				classes = append(classes, class)
			}
		}
		if rest := len(mismatch.Faults) - MaxLoggedFaults; rest > 0 {
			slog.ErrorContext(ctx, "service: the database does not satisfy the schema manifest; more faults are not logged", otel.SlogEventKey, "service.schema_manifest.faults_held", "faults", rest)
		}
		return classes, mismatch.Blocking, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("service: %w", err)
	}
	return nil, nil, nil
}

// Blocked gives, for each mode of selection, the error of a mode that is not ready because the start check found a
// table or a column of the manifest missing (ST-SUP-RP14-LC06, ST-SUP-RP09-LC05), or nil. The generated readiness of
// a process that runs the api mode alone, which starts no worker, reads it too.
func (svc *Service) Blocked(selection modes.Selection) error {
	if svc == nil || svc.blocked == "" {
		return nil
	}
	var errs []error
	for _, m := range selection.Modes() {
		errs = append(errs, fmt.Errorf("%s: %w: %s", m, modes.ErrNotReady, svc.blocked))
	}
	return errors.Join(errs...)
}

// blockedReason gives the reason of the readiness of a process whose start check found the faults blocking, each a
// missing table or column of the manifest (ST-SUP-RP14-LC06): a fixed text with the count of the faults and the
// remedy. It is empty with no fault.
func blockedReason(blocking []string) string {
	if len(blocking) == 0 {
		return ""
	}
	// The readiness answers network callers, so the reason names no table or column; the log lines of the start name
	// each one (security review of PR #457, L3).
	return fmt.Sprintf("the database does not hold the schema manifest of this release (%d faults, which the log of the start names); a later release changed the database, so roll forward to that release", len(blocking))
}

// Ping gives, for a process of the api mode alone, which starts no worker, the error of an api mode that is not ready
// because the database does not answer a ping, with the fixed reason of modes.DatabaseUnreachable, or nil (ST-SUP-RP09-LC05).
// The error of the ping goes only to the log (security review of PR #457, L3).
func (svc *Service) Ping(ctx context.Context) error {
	if svc == nil || svc.pool == nil {
		return fmt.Errorf("%s: %w: %s", modes.API, modes.ErrNotReady, modes.DatabaseUnreachable)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := svc.pool.PingContext(ctx); err != nil {
		slog.WarnContext(ctx, "service: the database is not reachable", otel.SlogEventKey, "service.database.unreachable", "mode", string(modes.API), "error", err)
		return fmt.Errorf("%s: %w: %s", modes.API, modes.ErrNotReady, modes.DatabaseUnreachable)
	}
	return nil
}

// joinedManifest is the schema manifest that New checks at the start and the migration job checks at its end: the
// manifest of the declared parts (Parts.Schema) joined with the manifests of the audit record, the outbox, the
// authorization runtime and the key table for the runtime role runtimeRole, owned by the owner role of the parts.
func joinedManifest(p Parts, runtimeRole string) (manifest.Manifest, error) {
	record, err := audit.Manifest(audit.Config{AnchorPeriod: p.Workers.AnchorPeriod, RetentionMonths: p.Workers.RetentionMonths, RuntimeRole: runtimeRole,
		Activity: p.Activity})
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("service: the manifest of the audit record: %w", err)
	}
	sink, err := auditsink.Manifest(runtimeRole, p.Workers.RetentionMonths)
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("service: the manifest of the audit sink: %w", err)
	}
	queue, err := outbox.Manifest(p.OutboxRelayRole, runtimeRole, p.WorkerRole)
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("service: the manifest of the outbox: %w", err)
	}
	// The outbox relay role owns the state hook functions of the authorization runtime too, so its manifest is in
	// the check, or the confined relay role would own functions that the manifest does not name.
	revocations, err := authz.Manifest(p.AuthzSchema, runtimeRole, p.RelayRole, p.OutboxRelayRole, p.WorkerRole)
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("service: the manifest of the authorization runtime: %w", err)
	}
	// The migration job makes the key table in idempotency.KeySchema, where Wrap and Purge name it.
	keys, err := idempotency.ManifestWithConsumers(idempotency.KeySchema, p.PurgeRole, runtimeRole, consumerRoles(&p, p.WorkerRole))
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("service: the manifest of the key table: %w", err)
	}
	var viewers manifest.Manifest
	if p.ViewersKept > 0 {
		// The removal of the rows below a deleted row of a tree forgets who viewed each row, as the worker role.
		var removers []string
		if len(p.Workers.TreeTables) > 0 {
			removers = []string{p.WorkerRole}
		}
		if viewers, err = query.ViewersManifest(runtimeRole, removers...); err != nil {
			return manifest.Manifest{}, fmt.Errorf("service: the manifest of the viewers: %w", err)
		}
	}
	stored, err := fileManifest(&p, runtimeRole)
	if err != nil {
		return manifest.Manifest{}, fmt.Errorf("service: the manifest of the files: %w", err)
	}
	want := manifest.Join(p.Schema, record, sink, queue, revocations, keys, viewers, stored, identityManifest(p, runtimeRole))
	want.Owner = p.OwnerRole
	if err := entityGrants(&want, p, runtimeRole); err != nil {
		return manifest.Manifest{}, err
	}
	// The grants of a consuming worker and of the removal of a tree on a table whose grants the manifest checks; the
	// key table names its consumer roles itself (ST-SUP-Q136).
	for _, g := range append(consumerGrants(&p), treeGrants(&p)...) {
		for i := range want.Tables {
			t := &want.Tables[i]
			if t.CheckGrants && t.Schema == g.schema && t.Name == g.table && t.Name != "idempotency_keys" && t.Name != idempotency.RowsTable {
				t.Grants = append(t.Grants, manifest.Grant{Role: p.WorkerRole, Privileges: g.privileges, Columns: g.columns})
			}
		}
	}
	return want, nil
}

// runtimeGrant reads a GRANT statement of the runtime role, without its grantee: its privileges, the kind of its
// object and the quoted object. grantedTable reads the schema and the name of a table from its object. The manifest
// of the entity tables reads the grants on a table only.
var (
	runtimeGrant = regexp.MustCompile(`^GRANT ([A-Z]+(?:, [A-Z]+)*) ON (TABLE|SEQUENCE|SCHEMA) ("[^"]+"(?:\."[^"]+")?)$`)
	grantedTable = regexp.MustCompile(`^"([^"]+)"\."([^"]+)"$`)
)

// tableKind is the kind of the object of a grant on a table.
const tableKind = "TABLE"

// The columns of the grants of the worker role on the table of an entity with a resource type, which the
// authorization migration gives so the worker stores the token of each row (ST-SUP-RC29).
var (
	tokenReadColumns  = []string{"tenant_id", "id"}
	tokenWriteColumns = []string{"authz_token"}
)

// entityGrants makes the manifest check the grants of the table of each declared entity (ST-SUP-RP14-LC06): the
// privileges of the runtime role that the GRANT statements of the parts give on it, and, on a table with the
// authorization token, SELECT of the tenant and the key and UPDATE of the token for the worker role. The worker's
// grants of a consuming worker follow. So a grant that the migration job did not give, and one that it gave and that
// is gone, is a fault. It refuses a statement on a table that is not of the form that the generated code writes.
func entityGrants(want *manifest.Manifest, p Parts, runtimeRole string) error {
	granted := map[[2]string][]string{}
	for _, statement := range p.Grants {
		match := runtimeGrant.FindStringSubmatch(statement)
		var table []string
		if match != nil && match[2] == tableKind {
			table = grantedTable.FindStringSubmatch(match[3])
		}
		if match != nil && match[2] != tableKind {
			continue
		}
		if table == nil {
			return fmt.Errorf("service: the runtime grant %q of the parts is not of the form that the generated code writes, with each table named with its schema, so the schema manifest cannot check it (Parts.Grants)", statement)
		}
		key := [2]string{table[1], table[2]}
		granted[key] = append(granted[key], strings.Split(match[1], ", ")...)
	}
	for i := range want.Tables {
		t := &want.Tables[i]
		if !t.Entity {
			continue
		}
		t.CheckGrants = true
		if privileges := granted[[2]string{t.Schema, t.Name}]; len(privileges) > 0 {
			t.Grants = append(t.Grants, manifest.Grant{Role: runtimeRole, Privileges: privileges})
		}
		if slices.ContainsFunc(t.Columns, func(c manifest.Column) bool { return c.Name == tokenWriteColumns[0] }) {
			t.Grants = append(t.Grants, manifest.Grant{Role: p.WorkerRole, Privileges: []string{"SELECT"}, Columns: tokenReadColumns},
				manifest.Grant{Role: p.WorkerRole, Privileges: []string{"UPDATE"}, Columns: tokenWriteColumns})
		}
	}
	return nil
}

// consumerRoles are the roles that run a consuming worker's fill: the worker role, whose outbox worker runs it in
// the transaction of the claimed message, when the service has a consuming worker (ST-SUP-RC35-OC06, ST-SUP-Q136), or a
// tree whose rows hold personal values or files, whose removal closes stored answers (ST-SUP-RP10-LC67).
func consumerRoles(p *Parts, workerRole string) []string {
	if p == nil || p.Workers.Consumers == nil && !p.Workers.TreeValues {
		return nil
	}
	return []string{workerRole}
}

// openDatabase opens a pool within ReachTimeout; the pool does not keep the limit.
func openDatabase(ctx context.Context, cfg pgconn.Config) (*sql.DB, error) {
	ctx, cancel := context.WithTimeout(ctx, ReachTimeout)
	defer cancel()
	return pgconn.Open(ctx, cfg)
}

// reach checks that SpiceDB answers its health check within ReachTimeout and takes the preshared key, so a service
// whose SpiceDB it cannot use does not serve. The health check of SpiceDB asks for no key, so reach also makes one
// call that does (authz.CheckKey): with it a wrong key stops each mode at its start, and not only the relay.
func reach(ctx context.Context, conn *grpc.ClientConn) error {
	ctx, cancel := context.WithTimeout(ctx, ReachTimeout)
	defer cancel()
	answer, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return &spiceDBError{err: err}
	}
	if answer.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		return &spiceDBError{notServing: true}
	}
	if err := authz.CheckKey(ctx, conn); err != nil {
		return &spiceDBError{err: err}
	}
	return nil
}

// dialAndReach opens the connection to SpiceDB and checks it (reach). It gives the connection with an error of the
// check too, so the caller closes it.
func dialAndReach(ctx context.Context, s SpiceDB) (*grpc.ClientConn, error) {
	handshake := &handshake{}
	conn, err := dialSpiceDB(s, handshake)
	if err != nil {
		return nil, &spiceDBError{err: err, settings: true}
	}
	if err := reach(ctx, conn); err != nil {
		// gRPC gives a certificate that the handshake refused as UNAVAILABLE with a text alone, the code of a
		// SpiceDB that is away. The handshake keeps the error itself, so a start does not wait for a certificate.
		if refused := handshake.refused(); refused != nil {
			return conn, &spiceDBError{err: refused}
		}
		return conn, err
	}
	return conn, nil
}

// refusedCertificate tells that a certificate that does not verify caused err.
func refusedCertificate(err error) bool {
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	return errors.As(err, &authority) || errors.As(err, &invalid) || errors.As(err, &hostname)
}

// handshake keeps the last certificate error of the TLS handshakes of a connection.
type handshake struct{ last atomic.Pointer[error] }

func (h *handshake) refused() error {
	if last := h.last.Load(); last != nil {
		return *last
	}
	return nil
}

// recordingTLS is a TLS transport whose certificate errors handshake keeps.
type recordingTLS struct {
	credentials.TransportCredentials
	handshake *handshake
}

func (c recordingTLS) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, raw)
	var refused *tls.CertificateVerificationError
	if errors.As(err, &refused) {
		// The class of the cause alone: the error of the library holds the certificate.
		var cause error = refused.Err
		c.handshake.last.Store(&cause)
	} else if err == nil {
		c.handshake.last.Store(nil)
	}
	return conn, info, err
}

func (c recordingTLS) Clone() credentials.TransportCredentials {
	return recordingTLS{TransportCredentials: c.TransportCredentials.Clone(), handshake: c.handshake}
}

// spiceDBError is a start whose SpiceDB the service cannot use: the settings of the connection are refused
// (settings), SpiceDB does not answer its health check within ReachTimeout, it answers that it does not serve
// (notServing), it refuses the preshared key, or its certificate is refused. The failure record of the process names
// the fault class, spicedb as its object, a fixed remedy and a cause class, with no text of the cause, as the failure
// record of the migration job does for its SpiceDB steps (walkthrough 24, D-m). Its error text names only the setting,
// never the endpoint, the key or the text of the cause.
type spiceDBError struct {
	err                  error
	settings, notServing bool
}

// keyRefused tells that SpiceDB answered and refused the preshared key.
func (e *spiceDBError) keyRefused() bool {
	switch e.CauseClass() {
	case "authentication_failed", "permission_denied":
		return true
	}
	return false
}

// certificateRefused tells that the certificate of SpiceDB does not verify.
func (e *spiceDBError) certificateRefused() bool { return e.CauseClass() == "certificate_refused" }

// Transient tells whether the refusal ends by itself: a SpiceDB that is away or that does not serve yet. Refused
// settings, a refused key, a refused certificate and each other answer of SpiceDB stop the start.
func (e *spiceDBError) Transient() bool {
	if e.settings {
		return false
	}
	switch e.CauseClass() {
	case "not_serving", "unavailable", "timeout", "insufficient_resources":
		return true
	}
	return false
}

func (e *spiceDBError) Error() string {
	switch {
	case e.settings:
		return fmt.Sprintf("service: SpiceDB needs the settings %s and %s", SpiceDBEndpointSetting, SpiceDBKeyFileSetting)
	case e.notServing:
		return fmt.Sprintf("service: SpiceDB at the setting %s is not serving", SpiceDBEndpointSetting)
	case e.keyRefused():
		return fmt.Sprintf("service: SpiceDB refuses the preshared key of the setting %s", SpiceDBKeyFileSetting)
	case e.certificateRefused():
		return fmt.Sprintf("service: the certificate of SpiceDB at the setting %s does not verify", SpiceDBEndpointSetting)
	}
	return fmt.Sprintf("service: SpiceDB at the setting %s cannot be reached", SpiceDBEndpointSetting)
}

// Unwrap gives the cause of the health check, so the failure record classes it; the error text never shows it.
func (e *spiceDBError) Unwrap() error { return e.err }

// The fault classes of a start whose SpiceDB the service cannot use: the connection, as the migration job names it
// (MigrateSpiceDBFault), the settings of the connection, the preshared key and the certificate.
const (
	SpiceDBConnectionFault  = MigrateSpiceDBFault
	SpiceDBSettingsFault    = "spicedb.settings"
	SpiceDBKeyFault         = "spicedb.key"
	SpiceDBCertificateFault = "spicedb.certificate"
)

// FaultClass gives the fault class: the settings, the preshared key, the certificate or the connection.
func (e *spiceDBError) FaultClass() string {
	switch {
	case e.settings:
		return SpiceDBSettingsFault
	case e.keyRefused():
		return SpiceDBKeyFault
	case e.certificateRefused():
		return SpiceDBCertificateFault
	}
	return SpiceDBConnectionFault
}

// FaultObject gives the object of the fault, the SpiceDB of the service.
func (e *spiceDBError) FaultObject() string { return "spicedb" }

// FaultRemedy gives what to do, a fixed text for each fault class.
func (e *spiceDBError) FaultRemedy() string {
	switch e.FaultClass() {
	case SpiceDBSettingsFault:
		return "the settings of SpiceDB are refused: set " + SpiceDBEndpointSetting + " and " + SpiceDBKeyFileSetting + ", then start the service again"
	case SpiceDBKeyFault:
		return "SpiceDB refuses the preshared key: give the file of " + SpiceDBKeyFileSetting + " the key that the SpiceDB at " + SpiceDBEndpointSetting + " takes, then start the service again"
	case SpiceDBCertificateFault:
		return "the certificate of SpiceDB does not verify: check that it is valid and names the host of " + SpiceDBEndpointSetting + ", and, when a private authority signs it, that " +
			SpiceDBCAFileSetting + " names the file of that authority; then start the service again"
	}
	lead := "the service waits for SpiceDB"
	if !e.Transient() {
		lead = "the service cannot use SpiceDB"
	}
	return lead + "; check " + SpiceDBEndpointSetting + ", " + SpiceDBKeyFileSetting + " and, for a certificate of SpiceDB that a private authority signs, that " +
		SpiceDBCAFileSetting + " names the file of that authority"
}

// CauseClass gives the class of the cause: invalid_setting for refused settings, not_serving for a health check that
// answers that SpiceDB does not serve, certificate_refused for a certificate that does not verify, the class of the
// gRPC status code of the check, such as unavailable or deadline_exceeded (authz.StatusClass), and else
// connection_failed. It never holds the text of the cause.
func (e *spiceDBError) CauseClass() string {
	switch {
	case e.settings:
		return "invalid_setting"
	case e.notServing:
		return "not_serving"
	case refusedCertificate(e.err):
		return "certificate_refused"
	}
	if class := authz.StatusClass(e.err); class != "" {
		return class
	}
	// An error of the provider of the service, such as of the first write of the relay, gives its class itself.
	var classed interface{ CauseClass() string }
	if errors.As(e.err, &classed) && classed.CauseClass() != "" {
		return classed.CauseClass()
	}
	return "connection_failed"
}

// DialSpiceDB connects to SpiceDB with its preshared key, over TLS 1.2 or later that the roots of the settings verify
// (the system roots, with the CA file added; ST-SUP-RP14-LC14), or without TLS to a loopback address when the
// settings allow it for a local test.
func DialSpiceDB(s SpiceDB) (*grpc.ClientConn, error) { return dialSpiceDB(s, &handshake{}) }

func dialSpiceDB(s SpiceDB, handshake *handshake) (*grpc.ClientConn, error) {
	if s.Endpoint == "" || s.Key == "" {
		return nil, fmt.Errorf("service: SpiceDB needs the settings %s and %s", SpiceDBEndpointSetting, SpiceDBKeyFileSetting)
	}
	var transport credentials.TransportCredentials = recordingTLS{handshake: handshake,
		TransportCredentials: credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.Roots})}
	if s.InsecureLoopback {
		transport = insecure.NewCredentials()
	}
	return grpc.NewClient(s.Endpoint, grpc.WithTransportCredentials(transport), grpc.WithConnectParams(spiceDBReconnect),
		grpc.WithPerRPCCredentials(presharedKey{token: s.Key, plaintext: s.InsecureLoopback}))
}

// spiceDBReconnect are the waits between two tries to connect to SpiceDB (ST-SUP-RP14-LC28). Each request needs a
// decision and each revocation a write, and while the connection waits, all of them fail. The default of gRPC waits up to
// two minutes, so after an outage of some minutes the service stayed down long after SpiceDB was back. A process has one
// connection, so a try each second is no load.
var spiceDBReconnect = grpc.ConnectParams{
	Backoff:           backoff.Config{BaseDelay: 250 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: time.Second},
	MinConnectTimeout: 5 * time.Second,
}

// presharedKey sends the preshared key of SpiceDB on each call.
type presharedKey struct {
	token     string
	plaintext bool
}

func (k presharedKey) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + k.token}, nil
}

func (k presharedKey) RequireTransportSecurity() bool { return !k.plaintext }

// databaseError is a start whose database pool did not open or did not answer: the connection configuration of the
// adapter (settings), the connection, or the checks of the runtime role refused it. The failure record of the process
// names which of them as its fault class, the database as its object, the remedy and a cause class, fixed texts with
// no text of the cause (walkthrough 21, U-F).
type databaseError struct {
	err      error
	settings bool
	// login is the database login of the pool; the zero value is the one of the service (serviceLogin).
	login databaseLogin
}

// databaseLogin is one of the database logins of a process: the object of a fault and the setting that names it.
type databaseLogin struct{ object, setting string }

// The database logins of the process. An empty login is serviceLogin.
var (
	serviceLogin = databaseLogin{object: "database", setting: DatabaseURLSetting}
	workerLogin  = databaseLogin{object: "worker_database", setting: WorkerDatabaseURLSetting}
	relayLogin   = databaseLogin{object: "relay_database", setting: RelayDatabaseURLSetting}
)

// databaseFault gives an error of a step that reads the database as a databaseError when the server or the network
// is its cause, so the failure record names its class, object and remedy, and each other error as it is.
func databaseFault(err error) error {
	var classed interface{ FaultClass() string }
	if err == nil || errors.As(err, &classed) {
		return err
	}
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) || health.Transient(err) {
		return &databaseError{err: err}
	}
	return err
}

func (e *databaseError) Error() string {
	return "service: the database pool did not open: " + e.err.Error()
}

func (e *databaseError) Unwrap() error { return e.err }

// Transient tells whether the refusal ends by itself, as while the database starts (health.Transient). Refused
// settings and a login that is not the runtime role stay until a person corrects them.
func (e *databaseError) Transient() bool {
	return !e.settings && !errors.Is(e.err, pgconn.ErrRuntimeRole) && health.Transient(e.err)
}

// The fault classes of a database pool that did not open.
const (
	DatabaseSettingsFault       = "database.settings"
	DatabaseRuntimeRoleFault    = "database.runtime_role"
	DatabaseConnectionFault     = "database.connection"
	DatabaseAuthenticationFault = "database.authentication"
	DatabaseNotFoundFault       = "database.not_found"
	DatabaseHostFault           = "database.host"
	DatabaseCertificateFault    = "database.certificate"
)

// FaultClass gives the fault class: the settings, the runtime role, the certificate of the server, the login, the
// database that is not there, the host name, or the connection.
func (e *databaseError) FaultClass() string {
	var coded interface{ SQLState() string }
	var dns *net.DNSError
	switch {
	case e.settings:
		return DatabaseSettingsFault
	case errors.Is(e.err, pgconn.ErrRuntimeRole):
		return DatabaseRuntimeRoleFault
	case refusedCertificate(e.err):
		return DatabaseCertificateFault
	case errors.As(e.err, &coded):
		switch code := coded.SQLState(); {
		case strings.HasPrefix(code, "28"):
			return DatabaseAuthenticationFault
		case code == "3D000":
			return DatabaseNotFoundFault
		}
	case errors.As(e.err, &dns):
		return DatabaseHostFault
	}
	return DatabaseConnectionFault
}

// of gives the login of the error.
func (e *databaseError) of() databaseLogin {
	if e.login == (databaseLogin{}) {
		return serviceLogin
	}
	return e.login
}

// FaultObject gives the object of the fault: the database of the service, of the outbox worker or of the relay.
func (e *databaseError) FaultObject() string { return e.of().object }

// FaultRemedy gives what to do, a fixed text for each fault class, which names the setting of the login.
func (e *databaseError) FaultRemedy() string {
	setting := e.of().setting
	switch e.FaultClass() {
	case DatabaseSettingsFault:
		return "the connection settings of the database are refused: correct " + setting + " and the TLS settings of the database, then start the service again"
	case DatabaseRuntimeRoleFault:
		return "the role of " + setting + " fails a check, such as a role that owns a table or holds BYPASSRLS: give the service the role that the migration job makes for it, then start the service again"
	case DatabaseAuthenticationFault:
		return "the database refused the login of " + setting + ": correct its user and its password, and check that the role may log in; then start the service again"
	case DatabaseNotFoundFault:
		return "the server has no database of the name in " + setting + ": make the database or correct the name, then start the service again"
	case DatabaseCertificateFault:
		return "the certificate of the database does not verify: check that it is valid, names the host of " + setting + " and is signed by an authority that the service trusts, then start the service again"
	case DatabaseHostFault:
		return "the host name in " + setting + " does not resolve; the service waits, not ready, and tries again. When it does not pass, correct the host name or its DNS record"
	}
	if !e.Transient() {
		return "the database refused the connection of " + setting + " for a reason that does not end by itself: check the setting, the TLS settings and the log of the database, then start the service again"
	}
	return "the database did not accept the connection or closed it, as while it starts; the service waits, not ready, and tries again. When it does not pass, check " + setting + " and that the database runs"
}

// CauseClass gives the class of the cause that the failure record cannot class from the standard library or the
// SQLSTATE: connection_closed for a connection that ended in the middle of a message, as when the database server
// restarts (walkthrough 21, step 11); refused for a runtime role that fails a check; invalid_setting for a refused
// connection setting; and connection_failed for any other cause of the connection. It never holds the text of the
// cause.
func (e *databaseError) CauseClass() string {
	switch {
	case errors.Is(e.err, io.EOF) || errors.Is(e.err, io.ErrUnexpectedEOF):
		return "connection_closed"
	case e.settings:
		return "invalid_setting"
	case errors.Is(e.err, pgconn.ErrRuntimeRole):
		return "refused"
	}
	return "connection_failed"
}

// UseJSONLog makes log/slog, and the standard logger with it, write each line of the process as one JSON line on
// standard error, in the format of the console lines of the log provider, with the attributes under stego.
// (otel.SlogHandler; ST-SUP-RP03-LC16, walkthrough 21, U-E). So the lines of the runtime that do not go through the
// log provider, such as the lines of the seal jobs of the controller and the refused step of the migration job, are
// JSON lines too. The generated code calls it first in NewService and in Migrate. The handler writes the lines of
// the level of STEGO_LOG_LEVEL or higher, INFO when it has no value (decision on ST-SUP-Q210); a value that is not a
// level gives INFO here, and the start of the service and the migration job refuse it (probe.Start, Migrate).
func UseJSONLog() { slog.SetDefault(slog.New(otel.NewProcessHandler(""))) }

// identifyLog gives the handler of log/slog that UseJSONLog set the service name and the instance identity that its
// lines name (walkthrough 25, L-1). It does nothing when another handler is the default.
func identifyLog(service, instance string) {
	if h, ok := slog.Default().Handler().(*otel.SlogHandler); ok {
		h.SetIdentity(service, instance)
	}
}

// StartStage gives the stage of a start that ReadSettings or New refused, for the failure record of the process,
// which holds no error text and no value (ST-SUP-RP14-LC05): service.start.setting.<component>.<variable> for a
// setting that ReadSettings refused, with the fixed name of the setting and the registry component that reads it,
// such as service.start.setting.postgres-adapter.DATABASE_URL; service.start.database for a database pool that did
// not open; service.start.spicedb for a SpiceDB that the service cannot use; service.start.authn.discovery for a discovery document that the key set refused,
// service.start.authn.keys for another key source that it refused, service.start.schema_manifest for a database that
// does not hold the schema manifest (ST-SUP-RP14-LC06), service.start.migration for a database whose migration
// ledger does not hold the last migration of the release (ST-SUP-RP14-LC07) or holds a migration of a later release
// that this release cannot accept (ST-SUP-RC01-OC28), and empty for every other failure.
func StartStage(err error) string {
	var setting *SettingError
	var database *databaseError
	var spice *spiceDBError
	switch {
	case errors.As(err, &setting) && setting.Component != "" && setting.Variable != "":
		return "service.start.setting." + setting.Component + "." + setting.Variable
	case errors.As(err, &database):
		return "service.start.database"
	case errors.As(err, &spice):
		return "service.start.spicedb"
	case errors.Is(err, manifest.ErrNotSatisfied):
		return "service.start.schema_manifest"
	case errors.Is(err, ErrMigrationPending) || errors.Is(err, ErrMigrationChanged) || errors.Is(err, ErrMigrationLedger):
		return "service.start.migration"
	case errors.Is(err, authn.ErrDiscovery):
		return "service.start.authn.discovery"
	case errors.Is(err, authn.ErrKeys):
		return "service.start.authn.keys"
	}
	return ""
}

// Verifier is the verifier of the bearer tokens; Middleware verifies the token of each request before next.
func (svc *Service) Verifier() *authn.Verifier { return svc.verifier }

// Accounts are the accounts of the people of the service. Its Ensure makes the account of a sign-in in the transaction of
// the act that first gives the person something (ST-SUP-RP33-LC02).
func (svc *Service) Accounts() *account.Accounts { return svc.accounts }

// Middleware verifies the bearer token of each request before next; a request whose token the verifier refuses is
// answered 401 and reaches no handler. A request that names no tenant is answered 400 with the code tenant.required, and
// one that names a tenant to which the verified person does not belong 403 with the code tenant.not_provisioned
// (ST-SUP-RC27-OC11). Middleware knows no router, so it exempts no route: a service that serves the routes of the
// provisioning wraps its main router with RoutedMiddleware.
func (svc *Service) Middleware(next http.Handler) http.Handler {
	return svc.RoutedMiddleware(nil, next)
}

// RoutedMiddleware is Middleware for the main router of the service, router, which next ends in. The tenant check
// lets a request that names no tenant through only when router matches it to the pattern of a route of the provisioning,
// so a route of another handler under <base path>/stego/ is never exempt (ST-SUP-RC27-OC11). With no router, no request
// is exempt. A request over a rate limit is answered 429: the sign-in counts after the verification and before the read
// of its account, the account before the tenant check, and the tenant after it (ST-SUP-RP14-LC19, ST-SUP-RP14-LC25). Only router tells the limit of a route, so with no
// router each request takes from the service budget.
func (svc *Service) RoutedMiddleware(router *http.ServeMux, next http.Handler) http.Handler {
	if svc.door != nil {
		next = svc.door.tenantLimited(next)
	}
	next = svc.tenants.gated(router, next)
	if svc.door != nil {
		return svc.verifier.GatedMiddleware(svc.door.callerGate(router, svc.tenants.exempted), svc.door.personLimited(next))
	}
	return svc.verifier.Middleware(next)
}

// Commands is the command runtime of the declared commands, and nil when the service declares none.
func (svc *Service) Commands() *command.Runtime { return svc.commands }

// WorkerCommands is the command runtime of the declared workers, and nil when the service declares none.
func (svc *Service) WorkerCommands() *command.Runtime { return svc.workers }

// Collections is the command runtime of the generated collection commands, and nil when the service has none.
func (svc *Service) Collections() *command.Runtime { return svc.collections }

// Queries is the query runtime.
func (svc *Service) Queries() *query.Runtime { return svc.queries }

// Probes is the probe runtime, which binds the probe call of each query call.
func (svc *Service) Probes() *probe.Runtime { return svc.probes }

// Authz is the authorization runtime, Writer the audit writer and Queue the outbox queue.
func (svc *Service) Authz() *authz.Runtime    { return svc.authz }
func (svc *Service) Writer() *audit.Writer    { return svc.writer }
func (svc *Service) Queue() *outbox.Queue     { return svc.queue }
func (svc *Service) Telemetry() *otel.Runtime { return svc.telemetry }

// Close releases what New opened, and deletes the report of the process.
func (svc *Service) Close() error {
	var errs []error
	svc.fileStores.close()
	if svc.probes != nil {
		errs = append(errs, svc.probes.Close(context.Background()))
	} else if svc.telemetry != nil {
		errs = append(errs, svc.telemetry.Shutdown(context.Background()))
	}
	if svc.verifier != nil {
		svc.verifier.Stop()
	}
	svc.keys.stop()
	if svc.spice != nil {
		errs = append(errs, svc.spice.Close())
	}
	if svc.beat != nil {
		errs = append(errs, svc.beat.Stop(context.Background()))
	}
	for _, db := range []*sql.DB{svc.chargeDB, svc.auditDB, svc.pool} {
		if db != nil {
			errs = append(errs, db.Close())
		}
	}
	return errors.Join(errs...)
}

// chargeConnections is the most connections of the pool of the charges: a charge is one short statement, so a few
// connections serve the checks of all the commands that the main pool runs at one time.
const chargeConnections = 4

// identityManifest is the manifest of the table of the release identity row in the schema of the tenant list: one
// row, read by the runtime role only (ST-SUP-RP14-LC06).
func identityManifest(p Parts, runtimeRole string) manifest.Manifest {
	schema := p.Workers.TenantSchema
	if schema == "" {
		schema = "public"
	}
	return manifest.Manifest{Tables: []manifest.Table{{
		Schema: schema, Name: tenant.IdentityTable,
		Columns: []manifest.Column{
			{Name: "only_row", Type: "boolean", NotNull: true, Default: "true"},
			{Name: "release", Type: "text", NotNull: true},
			{Name: "workers", Type: "text", NotNull: true},
			{Name: "written_at", Type: "timestamp with time zone", NotNull: true, Default: "now()"},
		},
		Constraints: []manifest.Constraint{
			{Name: tenant.IdentityTable + "_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (only_row)"},
			{Name: tenant.IdentityTable + "_only_row_check", Kind: manifest.KindCheck, Definition: "CHECK (only_row)"},
		},
		Indexes:     []manifest.Index{{Name: tenant.IdentityTable + "_pkey", Columns: []string{"only_row"}}},
		CheckGrants: true,
		Grants:      []manifest.Grant{{Role: runtimeRole, Privileges: []string{"SELECT"}}},
	}}}
}

// extraKeys gives the extra cursor key as the list of query.Config, or none.
func extraKeys(key []byte) [][]byte {
	if len(key) == 0 {
		return nil
	}
	return [][]byte{key}
}

// ringNeeded refuses a service with a secret field, readable or compare-only, or a pii field, and no key ring: with
// no ring the idempotency store keeps an unkeyed SHA-256 fingerprint of each request body, which a reader of the
// database can test with guessed values of a short secret such as a PIN, and an answer in clear (ST-SUP-RP14-LC12;
// security review of PR #444, M1).
func ringNeeded(p Parts, ring *sealed.Ring) error {
	if ring == nil && (p.KeyRing || len(p.Reseal) > 0 || len(p.Seal) > 0 || p.Files != nil) {
		return settingError(KeyRingFileSetting, "is not read: the service has a secret, a pii or a file field and no key ring")
	}
	return nil
}

// keySource gives the key source of the settings: the discovery document of the issuer, the declared public key
// file with its declared key ID, or the key document of the environment. A declared key ID goes with each, so the
// key set refuses it with any source but a key file (ST-SUP-RP13-LC19).
func keySource(s Settings) authn.KeySource {
	switch {
	case s.Discovery:
		return authn.KeySource{Issuer: s.Issuer, CAFile: s.CAFile, KeyID: s.KeyID}
	case s.KeyFile != "":
		return authn.KeySource{PEMFile: s.KeyFile, KeyID: s.KeyID}
	}
	return authn.KeySource{URL: s.KeysURL, File: s.KeysFile, CAFile: s.CAFile, KeyID: s.KeyID}
}
