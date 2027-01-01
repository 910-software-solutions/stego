package service

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The steps of the start that make the objects of a service from its declared parts, on the pools, the connection to
// SpiceDB and the key set that the service holds. New runs them on what it opened, and Check on stand-ins that open
// nothing, so the check and the start refuse the same declaration at the same step. A step makes no call to the network.
// A part of the declaration that a step refuses is a fault of the declaration (fault.Declared), which the failure record
// of the process names; a refused setting stays as it is.

// wireQueue makes the outbox queue of the runtime role's pool, the audit enqueuer on it and the audit writer.
func (svc *Service) wireQueue() (err error) {
	p := svc.parts
	if svc.queue, err = p.NewQueue(svc.pool); err != nil {
		return fault.Declared("outbox", "queue", "", err)
	}
	auditQueue, err := p.AuditQueue(svc.queue)
	if err != nil {
		return fault.Declared("outbox", "audit_queue", "", err)
	}
	if svc.writer, err = audit.NewWriter(auditQueue, nil); err != nil {
		return fault.Declared("audit", "writer", "", err)
	}
	return nil
}

// wireAuthz makes the decision provider on the connection to SpiceDB and the authorization runtime.
func (svc *Service) wireAuthz() (err error) {
	p := svc.parts
	if svc.provider, err = authz.NewSpiceDB(svc.spice); err != nil {
		return err
	}
	if svc.authz, err = p.NewAuthz(svc.pool, svc.provider, svc.queue); err == nil {
		// A service with no guests serves none, also from what a release before it left.
		guests := ""
		if p.Guests != nil {
			guests = p.Workers.TenantSchema
		}
		err = svc.authz.GuestsIn(guests)
	}
	if err != nil {
		return fault.Declared("authorization", "runtime", "", err)
	}
	return nil
}

// wireTelemetry starts the telemetry runtime and the probes.
func (svc *Service) wireTelemetry() (err error) {
	p := svc.parts
	// The telemetry runtime takes the instance identity of the HTTP telemetry of the process, when the generated code
	// gives it, so each line of one process names one instance (core49 follow-up).
	if p.Instance != "" {
		svc.telemetry, err = otel.NewWithInstance(p.Service, p.Instance, probe.SpanNames()...)
	} else {
		svc.telemetry, err = otel.New(p.Service, probe.SpanNames()...)
	}
	if err != nil {
		return err
	}
	identifyLog(svc.telemetry.Service(), svc.telemetry.Instance())
	workerNames := p.WorkerNames
	if len(p.Workers.Trees) > 0 {
		// The runs of the removal of a tree have the observations of a declared worker (ST-SUP-RP10-LC67).
		workerNames = append(slices.Clone(workerNames), command.TreeRemovalWorker)
	}
	builtins, err := probe.NewBuiltins(workerNames, nil)
	if err != nil {
		return fault.Declared("workers", "names", "", err)
	}
	if svc.probes, err = probe.Start(svc.telemetry, builtins); err != nil {
		return err
	}
	return nil
}

// wireRuntimes makes the accounts, the door of the rate limits limits, the verifier on the key sets, the command runtimes of
// the commands, the collections, the workers and the provisioning, the query runtime, the tenant list, the routes of the
// members and the parked-message routes.
func (svc *Service) wireRuntimes(ctx context.Context, s Settings, limits *limits) (err error) {
	p := svc.parts
	svc.issuers, svc.single = s.issuers(), p.SingleTenant
	// The accounts are beside the tenant list. The verifier gives each identity the account of its sign-in, so each
	// transport and each handler that verifies has it (ST-SUP-RP33-LC03).
	if svc.accounts, err = account.New(svc.pool, p.Workers.TenantSchema, svc.issuers); err != nil {
		return fault.Declared("tenancy", "accounts", "", err)
	}
	svc.door = newDoor(limits, svc.probes, p.SubjectType, p.ProblemType, svc.accounts)
	if err := p.Members.fixLimits(svc.door, p.Provisioning); err != nil {
		return fault.Declared("tenancy", "members", "", err)
	}
	trust := verifierSettings(s, p, svc.keys.of)
	trust.Accounts = svc.accounts
	if svc.verifier, err = authn.New(trust); err != nil {
		return err
	}
	config := command.Config{DB: svc.pool, AuditDB: svc.auditDB, ChargeDB: svc.chargeDB, Authz: svc.authz, Audit: svc.writer, SchemaSteps: p.SchemaSteps,
		AuditSettings: p.AuditSettings, Outbox: svc.queue, Probes: svc.probes, Service: p.Service,
		ServiceVersion: s.ServiceVersion, DeclarationVersion: p.DeclarationVersion, ProblemBase: p.ProblemType, Ring: s.Ring,
		// Each command runtime logs through the log provider of the service, so the lines command.attempts.failed and
		// command.attempts.pool_saturated of a command or a collection are JSON lines with stego.* attributes, as each
		// other log line of the runtime (ST-SUP-RP10-LC54; walkthrough 21, U-E).
		Logger: svc.telemetry.LoggerProvider(),
		// The rows of a child entity go with a row that is deleted from the trash (ST-SUP-RP10-LC76).
		Children: p.Children,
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
			return err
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
			return fault.Declared("authorization", "schema", "", fmt.Errorf("service: the authorization schema of the release: %w", err))
		}
	}
	if err = ringNeeded(p, s.Ring); err != nil {
		return err
	}
	svc.ring = s.Ring
	var fileStore *files.Store
	if p.Files != nil {
		if s.Files == nil || s.Files.Transfers == nil {
			return errors.New("service: the service has a file field, and its settings do not hold those of the files")
		}
		if fileStore, err = files.NewStore(s.Ring); err != nil {
			return err
		}
		if config.FileSpace = s.Files.TenantBytes; config.FileSpace == 0 {
			config.FileSpace = p.Files.TenantBytes
		}
		config.Transfers, svc.fileRowGone, svc.fileRemoveShare = s.Files.Transfers, s.Files.RowGone, s.Files.RemoveShare
		if p.Files.ObjectStorage {
			if fileStore, err = svc.openFileStore(ctx, fileStore, s.Files.Outside); err != nil {
				return err
			}
			config.FilesLeave, config.FilesWaiting = s.Files.Outside.to() != "", s.Files.Outside.waiting
		}
		config.Files, svc.files, svc.scanners = fileStore, fileStore, s.Files.Scanners
	}
	gate, err := tenant.NewGate(svc.pool, p.Workers.TenantSchema, tenant.MaxGateAge)
	if err != nil {
		return fault.Declared("tenancy", "tenant_list", "", err)
	}
	// A consumer of the service runs no fill for a message of a tenant that is not active (ST-SUP-RC27-OC12).
	config.Tenants = gate
	if len(p.Commands) > 0 {
		config.Entities = p.Commands
		if svc.commands, err = command.New(ctx, config); err != nil {
			return fault.Declared("commands", "entities", "", err)
		}
	}
	if len(p.Collections) > 0 {
		config.Entities = p.Collections
		if svc.collections, err = command.New(ctx, config); err != nil {
			return fault.Declared("collections", "entities", "", err)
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
			return fault.Declared("workers", "entities", "", err)
		}
	}
	// Provision and Retire are commands of their own, on a command runtime with no entity (ST-SUP-RC27-OC09), which logs
	// the outcomes that write no audit row (ST-SUP-RC27-OC10).
	config.Entities = nil
	provisioning, err := command.New(ctx, config)
	if err != nil {
		return fault.Declared("tenancy", "provisioning", "", err)
	}
	if svc.tenants, err = newProvisioning(svc, s, provisioning, p.Provisioning, p.Workers.TenantSchema, gate); err != nil {
		return fault.Declared("tenancy", "provisioning", "", err)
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
		return fault.Declared("queries", "runtime", "", err)
	}
	// The tenant list of the operator, when the schema declares list_tenants (ST-SUP-RC27-OC16); its cursor is sealed
	// as the query cursors are.
	if p.Provisioning.List != "" {
		list := command.TenantListSpec{ResourceType: p.Provisioning.ResourceType, Schema: p.Workers.TenantSchema, SubjectType: p.SubjectType,
			Cursors: svc.queries}
		if svc.tenants.list, err = command.ServeTenantList(svc.tenants.rt, list); err != nil {
			return fault.Declared("tenancy", "tenant_list", "", err)
		}
	}
	// The routes of the members of a tenant, whose cursor is sealed as the query cursors are too (ST-SUP-RC27-OC25).
	if p.Members != nil {
		if svc.tenants.people, err = p.Members.serve(svc); err != nil {
			return fault.Declared("tenancy", "members", "", err)
		}
	}
	if p.Guests != nil {
		if svc.tenants.shares, err = p.Guests.serve(svc); err != nil {
			return fault.Declared("tenancy", "guests", "", err)
		}
	}
	// The parked-message list and resolve of an operator, which the generated code serves in the api mode only
	// (ST-SUP-RP14-LC09, ST-SUP-RP14-LC10).
	svc.version = s.ServiceVersion
	if svc.parked, err = newParked(svc); err != nil {
		return fault.Declared("outbox", "destinations", "", err)
	}
	return nil
}
