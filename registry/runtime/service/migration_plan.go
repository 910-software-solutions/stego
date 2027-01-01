package service

import (
	"errors"
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/audit/auditsink"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/internal/runtimeschema"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// migrationPlan is what the migration job makes from the declaration alone, before it opens a database: the texts of its
// steps and the tenant keys of the joined schema manifest. Migrate runs it, and Check only makes it, so a declaration that
// the job refuses at the step settings is refused by the check too.
type migrationPlan struct {
	// tenants is the schema of the tenant list, and tenantList the text of its table, of the release identity row, of the
	// accounts and of the members.
	tenants, tenantList string
	tenantKeys          []tenantKey
	// texts are the migration texts after the tables, in the order that the job runs them.
	texts []stepText
	// viewers is the text of the table of the viewers, for a service whose collection serves them.
	viewers string
}

// stepText is the text of one step of the migration job.
type stepText struct{ name, text string }

// plan makes the plan of the job. Each refusal is a fault of the declaration, which names the part; it reads no setting
// and opens nothing.
func (m Migration) plan() (migrationPlan, error) {
	refuse := func(object string, err error) (migrationPlan, error) {
		return migrationPlan{}, fault.Declared("migration", object, "", err)
	}
	if m.OwnerRole == "" || m.RuntimeRole == "" || m.WorkerRole == "" || m.PurgeRole == "" || m.OutboxRelayRole == "" || m.TenantConfig == nil || m.LedgerCheck == nil || m.Ledger == nil ||
		m.WriteSchema == nil || len(m.Definitions) == 0 || m.Outbox == "" || m.Audit == "" || m.Authorization == "" || m.Parts == nil {
		return refuse("parts", errors.New("the migration job needs its roles, the adapter, the ledger, the migration texts, the schema writer with its definitions and the declared parts"))
	}
	for _, name := range m.SealLeases {
		if !workerName.MatchString(name) {
			return refuse("seal_changes", fmt.Errorf("the seal change %q is not a change ID in lower kebab case", name))
		}
	}
	for _, name := range m.WorkerLeases {
		if !workerName.MatchString(name) {
			return refuse("worker_leases", fmt.Errorf("the worker lease %q is not a worker name in lower kebab case", name))
		}
	}
	keys, err := idempotency.MigrationWithConsumers(idempotency.KeySchema, m.PurgeRole, m.RuntimeRole, consumerRoles(m.Parts, m.WorkerRole))
	if err != nil {
		return refuse("idempotency_keys", err)
	}
	fileTables, err := fileText(m.Parts, m.RuntimeRole, m.WorkerRole)
	if err != nil {
		return refuse("file_tables", err)
	}
	workerText, floorText, err := workerGrants(m)
	if err != nil {
		return refuse("worker_grants", err)
	}
	plan := migrationPlan{tenants: m.TenantSchema}
	if plan.tenants == "" {
		plan.tenants = runtimeschema.Schema
	}
	if plan.tenantList, err = tenant.Migration(plan.tenants, m.RuntimeRole); err != nil {
		return refuse("tenant_list", err)
	}
	// The table of the release identity row, beside the tenant list, which the last step writes (ST-SUP-RP14-LC03).
	identityTable, err := tenant.IdentityMigration(plan.tenants, m.RuntimeRole)
	if err != nil {
		return refuse("release_identity", err)
	}
	plan.tenantList += identityTable
	// The accounts come in this step, so they are there before a later step of the same run that names a person, such as
	// the operators of the deployment (ST-SUP-RP33-LC01).
	accounts, err := account.Migration(plan.tenants, m.RuntimeRole)
	if err != nil {
		return refuse("accounts", err)
	}
	members, err := tenant.MembersMigration(plan.tenants, m.RuntimeRole)
	if err != nil {
		return refuse("members", err)
	}
	plan.tenantList += accounts + members
	if m.Parts.Members != nil {
		roles, err := m.Parts.Members.migration(plan.tenants, m.RuntimeRole)
		if err != nil {
			return refuse("member_roles", err)
		}
		plan.tenantList += roles
	}
	if m.Parts.Guests != nil {
		shares, err := tenant.SharesMigration(plan.tenants, m.RuntimeRole, !m.Parts.Guests.NotInNewTenants)
		if err != nil {
			return refuse("shares", err)
		}
		grants, err := tenant.SharesWorkerGrants(plan.tenants, m.WorkerRole, m.Parts.Workers.TreeShares)
		if err != nil {
			return refuse("shares", err)
		}
		plan.tenantList += shares + grants
		answers, err := idempotency.GuestAnswersMigration(idempotency.KeySchema, m.RuntimeRole, m.WorkerRole, m.Parts.Workers.TreeShares)
		if err != nil {
			return refuse("idempotency_keys", err)
		}
		keys += "\n" + answers
	}
	sinkTable, err := auditsink.Migration(m.WorkerRole)
	if err != nil {
		return refuse("audit_sink", err)
	}
	// The table of the sink of a release before the partitions becomes a partition first, and the maintenance function
	// takes the retention of the audit rows (ST-SUP-RP05-LC15).
	sinkMaintain, err := auditsink.MaintainMigration(m.RuntimeRole, m.Parts.Workers.RetentionMonths)
	if err != nil {
		return refuse("audit_sink", err)
	}
	sinkTable = auditsink.PartitionMigration() + sinkTable + sinkMaintain
	if m.Parts.ViewersKept > 0 {
		if plan.viewers, err = query.ViewersMigration(m.RuntimeRole); err != nil {
			return refuse("viewers", err)
		}
		grants, err := query.ViewersRemoverGrants(m.WorkerRole, len(m.Parts.Workers.TreeTables) > 0)
		if err != nil {
			return refuse("viewers", err)
		}
		plan.viewers += grants
	}
	if plan.tenantKeys, err = tenantKeys(*m.Parts, m.RuntimeRole); err != nil {
		return refuse("tenant_keys", err)
	}
	if err := m.checkBackfills(); err != nil {
		return refuse("backfills", err)
	}
	plan.texts = []stepText{
		{StepOutboxQueue, m.Outbox},
		{StepAuditTables, m.Audit + ";\n" + controllerLease(m.RuntimeRole, m.WorkerLeases, m.SealLeases)},
		{StepAuditSink, sinkTable},
		{StepInbox, inboxText(m.Inbox, plan.tenants, m.WorkerRole)},
		{StepIdempotencyKeys, keys},
		{StepFileTables, fileTables},
		// The grants of the worker role are in the one transaction of the authorization tables: a table-level REVOKE
		// also takes back the column grants on the token of each protected table, which the authorization text gives
		// again, and the floor exists only after that text. So no committed state lacks a grant that the running
		// release needs (security review of PR #337, M2).
		{StepAuthorizationTables, workerText + m.Authorization + ";\n" + floorText},
		{StepRuntimeGrants, granted(m.Grants, m.RuntimeRole)},
	}
	return plan, nil
}

// RefusedMigration gives a refused part of the migration job, such as the text of the outbox queue, as a fault of the
// declaration at the step settings, for the generated code that makes the Migration.
func RefusedMigration(part string, err error) error {
	return failed(StepSettings, fault.Declared("migration", part, "", err))
}

// checkBackfills makes the backfill of each schema change, with no observer, as runBackfills makes them.
func (m Migration) checkBackfills() error {
	if len(m.Backfills) == 0 {
		return nil
	}
	want, err := m.backfilled()
	if err != nil {
		return err
	}
	for _, b := range m.Backfills {
		if _, err := b.make(want, nil); err != nil {
			return err
		}
	}
	return nil
}

// backfilled gives the joined schema manifest whose tables the backfills fill. It refuses a job that lacks what the
// backfills need.
func (m Migration) backfilled() (manifest.Manifest, error) {
	if m.Service == "" {
		return manifest.Manifest{}, errors.New("the backfills need the service name")
	}
	if m.Parts == nil {
		return manifest.Manifest{}, errors.New("the backfills need the declared parts")
	}
	if _, err := m.observedChanges(); err != nil {
		return manifest.Manifest{}, err
	}
	return joinedManifest(*m.Parts, m.RuntimeRole)
}

// observedChanges gives the built-in observations of the progress of the backfills.
func (m Migration) observedChanges() (*probe.Builtins, error) {
	var changes []probe.SchemaChange
	for _, b := range m.Backfills {
		changes = append(changes, probe.SchemaChange{ID: b.Change, Open: true})
	}
	return probe.NewBuiltins(nil, changes)
}

// make gives the backfill of one schema change on its table of the joined schema manifest want, with observer when the
// settings of the change name none.
func (b Backfill) make(want manifest.Manifest, observer lease.Observer) (*lease.Backfill, error) {
	settings := b.Settings
	if settings.Observer == nil {
		settings.Observer = observer
	}
	// Each batch accepts on the table only the triggers that the manifest names for it, the sync trigger of the
	// open change among them (decision on the #305 info, orchestrator under the owner's delegation, 2026-11-14).
	settings.Schema, settings.Table, settings.Triggers = "public", b.Table, nil
	found := false
	for _, t := range want.Tables {
		if t.Schema != "public" || t.Name != b.Table {
			continue
		}
		found = true
		settings.Triggers = map[string]string{}
		for _, trigger := range slices.Concat(t.Triggers, t.OptionalTriggers) {
			settings.Triggers[trigger.Name] = trigger.Function.Name
		}
	}
	if !found {
		return nil, fmt.Errorf("backfill %s: the schema manifest has no table public.%s", b.Change, b.Table)
	}
	return lease.NewBackfill(b.Change, b.Step, settings)
}
