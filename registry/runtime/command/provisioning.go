package command

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The commands of the tenant provisioning, which the audit rows name as their action (ST-SUP-RC27-OC10).
const (
	ProvisionCommand = "provision-tenant"
	RetireCommand    = "retire-tenant"
)

// TenantResourceType is the resource type of the audit rows of Provision and Retire, whose resource is the tenant.
const TenantResourceType = "tenant"

// TenantIDField is the member of the body of a Provision request that names the tenant, and TenantPathValue the
// path value of a Retire request that names it.
const (
	TenantIDField   = "tenant_id"
	TenantPathValue = "tenantId"
)

// The fixed codes of a Provision or Retire that the tenant list refuses: a Provision of a tenant that the list
// holds already, active or retired, so a retired tenant's ID never serves another customer and its rows stay apart;
// and a Retire of a tenant that the list does not hold as active.
const (
	ErrorCodeProvisioned = "tenant.provisioned"
	// ErrorCodeRetired is the code of a Provision of a tenant that the list holds as retired (walkthrough 8, K13).
	ErrorCodeRetired        = "tenant.retired"
	ErrorCodeNotProvisioned = tenant.ErrNotProvisionedCode
)

// MaxTenantBody is the most bytes of the body of a Provision or Retire request.
const MaxTenantBody = 4096

// TenantSpec is what varies with the declared tenant provisioning of a service (ST-DECL-EN27), which the service
// runtime gives ServeTenant for each of the two commands (ST-SUP-RC27-OC09).
type TenantSpec struct {
	// Action is tenant.ProvisionAction or tenant.RetireAction, or, with Members, tenant.AdminsAction.
	Action tenant.RequestAction
	// ResourceType is the type of the service-level resource, whose ID is the service name, and Permission the
	// declared permission of Action on it.
	ResourceType, Permission string
	// Schema is the schema of the tenant list stego_tenants.
	Schema string
	// SubjectType is the subject type of the schema that a verified identity maps to.
	SubjectType string
	// Retention is how long a completed idempotency key is kept; zero is the runtime's default.
	Retention time.Duration
	// Changed, when it is not nil, gets the tenant ID after a commit that changed the tenant list, such as the
	// Forget of the tenant gate.
	Changed func(id string)
	// Active, when it is not nil, tells whether the caller's own tenant is an active tenant of the tenant list, such
	// as the Active of the tenant gate. A denied or failed call of a caller whose tenant is not active, or whose
	// tenant cannot be read, writes no audit row: it writes a counted log line instead (ST-SUP-RC27-OC10), so the
	// claim of a verified token never starts the audit chain of a tenant that the list does not hold.
	Active func(ctx context.Context, t tenant.Tenant) (bool, error)
	// Workers are the names of the declared workers, which the generated code gives (Parts.WorkerNames). A Provision
	// stages, in its transaction and inside the idempotency wrapper of the call, the tuple
	// tenant:<tenant resource ID>#worker_<name in snake case>@service_account:<name> of each, and a Retire stages the
	// delete of each, so no worker holds another's relation and none acts in a retired tenant (ST-SUP-RC35-OC13).
	Workers []string
	// Reader, when it is not nil, reads the relations of the type tenant that SpiceDB serves, and Release is the
	// release of the binary. A Retire then also stages the delete of every tuple of each relation worker_<name> that
	// no declared worker gives, on the tenant resource of the retired tenant, but only when the release identity row
	// is the identity of the release and the workers; the delete of the declared workers' tuples has no fence
	// (ST-SUP-RC35-OC13).
	Reader  WorkerTupleReader
	Release string
	// AdminRelation is the declared relation of ResourceType that a Provision gives each first administrator of the
	// new tenant that its body names, on the tenant-qualified service-level resource of that tenant only, or "" when
	// the provisioning declares none (ST-SUP-RC27-OC13, ST-DECL-EN27).
	AdminRelation string
	// TrustedIssuers are the issuers whose tokens the verifier of the service accepts, and its known-as issuer. A
	// Provision refuses an admin whose issuer is not one of them, so no grant waits for a person whom no trusted issuer
	// can name (ST-SUP-RC27-OC13, security review of PR #414, L1). With an admin relation, it holds at least one issuer.
	TrustedIssuers []string
	// Accepts tells whether the verifier accepts the tokens of an issuer now, such as a former issuer before its end
	// time (ST-SUP-RP13-LC26); a Provision takes an admin of it as of one of TrustedIssuers. Nil: no other issuer.
	Accepts func(issuer string) bool
	// PersonIssuer is the person issuer of the persons of each of these issuers (authn.PersonIssuer), which the tuple
	// of an admin holds in place of the issuer that names them, so the grant reaches the person that the verifier maps
	// from their token (ST-SUP-RP13-LC25). Empty: the issuer that names the admin.
	PersonIssuer string
	// TenantTypes are the resource types whose resource IDs are tenant-qualified (ST-SUP-RP06-LC22): each definition
	// of the schema but the subject type, service_account and ResourceType. A Retire stages, for each, the delete of
	// every relationship of the retired tenant, so no tuple of its rows stays in SpiceDB (ST-SUP-RC27-OC15).
	TenantTypes []string
	// ServiceRelation states that the schema declares the relation service on the type tenant. A Provision then
	// stages the tuple tenant:<tenant resource ID>#service@<ResourceType>:<tenant-qualified service name>, which
	// relates the tenant resource of the new tenant to its service-level resource, and a Retire stages its delete, so
	// the schema decides who reads a row that relates only to the tenant resource (ST-SUP-RC27-OC18,
	// ST-SUP-RP10-LC52).
	ServiceRelation bool
	// Members, when it is not nil, is the list of members of a service whose tenancy source is membership. The caller of
	// the provisioning then has no tenant: the decision is made with none (ST-SUP-RP06-LC17), and each refused or failed
	// call writes the counted log line, which names the principal, in place of an audit row (ST-SUP-RC27-OC10). A
	// Provision makes the first administrators the members of the new tenant, and a Retire deletes the members.
	Members *tenant.Members
	// Roles are the declared roles of the members beside the admin relation. A Retire deletes the tuples of each on the
	// service-level resource of the tenant (ST-DECL-EN29).
	Roles []string
	// Holders reads who holds the admin relation on the service-level resource of a tenant. The change of the
	// administrators needs it (ST-SUP-RC27-OC21).
	Holders AdminReader
	// opening is true for the opening of the caller's own tenant (ServeOpenTenant), whose audit action is
	// OpenTenantCommand and whose first lock has a time limit.
	opening bool
	// perPerson and perHour are the limits of an opening with Members.
	perPerson, perHour int
	// holding is who holds the admin relation of the tenant before a change of its administrators.
	holding adminHolders
}

// TenantServiceRelation is the relation of the type tenant that relates the tenant resource to the service-level
// resource of the same tenant (ST-SUP-RC27-OC18).
const TenantServiceRelation = "service"

// The members of the body of a Provision that name the first administrators, and their bounds (ST-SUP-RC27-OC13).
const (
	AdminsField     = "admins"
	MaxAdmins       = 10
	maxAdminPartLen = 1024
)

// Admin is one first administrator of a new tenant that the body of a Provision names: the subject (sub) claim of
// the person, and the issuer of the person's tokens or the known-as issuer, which defaults to the issuer of the
// verified caller.
type Admin struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer,omitempty"`
}

// errAdmins is the refusal of a body whose admins the provisioning does not take: 400 with the field admins.
var errAdmins = errors.New("command: the admins of the provision request are not valid")

// adminSubjects checks the admins of a Provision body against the spec and gives the subject of each, in order: a
// spec with an admin relation needs 1 to MaxAdmins persons, each once, with a subject and an issuer (the caller's
// issuer when it is left out) that are not empty, are at most 1024 bytes and hold no control character; so does a
// change of the administrators. The subject holds the person issuer, so one person that two issuers of the spec name is
// the same person twice; a spec with
// no admin relation, and a Retire, take no admins (ST-SUP-RC27-OC13).
func (s TenantSpec) adminSubjects(admins []Admin, given bool, callerIssuer string) ([]authz.Subject, error) {
	if (s.Action != tenant.ProvisionAction && s.Action != tenant.AdminsAction) || s.AdminRelation == "" {
		if given {
			return nil, errAdmins
		}
		return nil, nil
	}
	if len(admins) == 0 || len(admins) > MaxAdmins {
		return nil, errAdmins
	}
	subjects := make([]authz.Subject, 0, len(admins))
	seen := map[authz.Subject]bool{}
	for _, admin := range admins {
		issuer := admin.Issuer
		if issuer == "" {
			issuer = callerIssuer
		}
		if !adminPart(admin.Subject) || !adminPart(issuer) ||
			!slices.Contains(s.TrustedIssuers, issuer) && (s.Accepts == nil || !s.Accepts(issuer)) {
			return nil, errAdmins
		}
		if s.PersonIssuer != "" {
			issuer = s.PersonIssuer
		}
		subject, err := authz.PersonSubject(s.SubjectType, issuer, admin.Subject)
		if err != nil || seen[subject] {
			return nil, errAdmins
		}
		seen[subject] = true
		subjects = append(subjects, subject)
	}
	return subjects, nil
}

// adminPart tells whether a subject or an issuer of an admin is not empty, is at most 1024 bytes, is valid UTF-8 and
// holds no control character.
func adminPart(value string) bool {
	if value == "" || len(value) > maxAdminPartLen || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// adminTuples gives the tuple of each first administrator on the tenant-qualified service-level resource of t:
// <resource type>:<base64url tenant>/<base64url service>#<admin relation>@<subject>, never on the unqualified ID of
// the whole service, so the grant allows no Provision or Retire (ST-SUP-RC27-OC13, ST-SUP-Q125).
func (s TenantSpec) adminTuples(t tenant.Tenant, service string, admins []authz.Subject) ([]authz.Tuple, error) {
	if len(admins) == 0 {
		return nil, nil
	}
	resource, err := authz.NewResource(t, s.ResourceType, service)
	if err != nil {
		return nil, err
	}
	tuples := make([]authz.Tuple, len(admins))
	for i, subject := range admins {
		tuples[i] = authz.Tuple{Resource: resource, Relation: s.AdminRelation, Subject: subject}
	}
	return tuples, nil
}

// relateAdmins stages, through an authorization handle bound to the caller in the transaction tx of the Provision of
// t, a touch of the tuple of each first administrator, joined to the revocation of the transaction
// (ST-SUP-RC27-OC13).
func relateAdmins(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant, admins []authz.Subject) error {
	tuples, err := spec.adminTuples(t, rt.cfg.Service, admins)
	if err != nil || len(tuples) == 0 {
		return err
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, []authz.Relation{{ResourceType: spec.ResourceType, Name: spec.AdminRelation}})
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the admin tuples was not bound: %w", err)
	}
	for _, tuple := range tuples {
		if _, err := handle.Relate(ctx, tuple); err != nil {
			return fmt.Errorf("command: the tuple %s#%s of a first administrator was not staged: %w", tuple.Resource.Type, tuple.Relation, err)
		}
	}
	return nil
}

// unrelateAdmins stages, for a Retire of t with a declared admin relation, the delete of every tuple of the admin
// relation on the tenant-qualified service-level resource of t, whatever its subject, through an authorization handle
// bound to the caller in the transaction tx of the Retire, so a retired tenant keeps no administrator (security
// review of PR #414, L4). In a service with roles it does the same for the relation of each role.
func unrelateAdmins(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant) error {
	if spec.Action != tenant.RetireAction || spec.AdminRelation == "" {
		return nil
	}
	resource, err := authz.NewResource(t, spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return err
	}
	relations := []authz.Relation{{ResourceType: spec.ResourceType, Name: spec.AdminRelation}}
	for _, role := range spec.Roles {
		relations = append(relations, authz.Relation{ResourceType: spec.ResourceType, Name: role})
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, relations)
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the admin tuples was not bound: %w", err)
	}
	for _, relation := range relations {
		if _, err := handle.UnrelateAll(ctx, resource, relation.Name); err != nil {
			return fmt.Errorf("command: the delete of the relation %s of the retired tenant was not staged: %w", relation, err)
		}
	}
	return nil
}

// unrelateTenant stages, for a Retire of t, the delete of every relationship of each type of TenantTypes whose
// resource ID is of t, through an authorization handle bound to the caller in the transaction tx of the Retire; the
// relay deletes them in bounded parts (ST-SUP-RC27-OC15).
func unrelateTenant(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant) error {
	if spec.Action != tenant.RetireAction || len(spec.TenantTypes) == 0 {
		return nil
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, nil)
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the tuples of the tenant was not bound: %w", err)
	}
	for _, resourceType := range spec.TenantTypes {
		if _, err := handle.UnrelateTenant(ctx, resourceType); err != nil {
			return fmt.Errorf("command: the delete of the tuples of %s of the retired tenant was not staged: %w", resourceType, err)
		}
	}
	return nil
}

// serviceTuple gives the tuple that relates the tenant resource of t to the tenant-qualified service-level resource of
// t: tenant:<tenant resource ID>#service@<resource type>:<base64url tenant>/<base64url service>, never the
// unqualified service-level resource of the whole service (ST-SUP-RC27-OC18).
func (s TenantSpec) serviceTuple(t tenant.Tenant, service string) (authz.Tuple, error) {
	resource, err := authz.TenantResource(t)
	if err != nil {
		return authz.Tuple{}, err
	}
	of, err := authz.NewResource(t, s.ResourceType, service)
	if err != nil {
		return authz.Tuple{}, err
	}
	return authz.Tuple{Resource: resource, Relation: TenantServiceRelation, Subject: authz.Subject{Type: of.Type, ID: of.ID}}, nil
}

// relateService stages, when the spec states the service relation, a touch of the service tuple of t for a Provision
// and its delete for a Retire, through an authorization handle bound to the caller in the transaction tx of the
// change, joined to the revocation of the transaction (ST-SUP-RP10-LC52).
func relateService(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant) error {
	if !spec.ServiceRelation {
		return nil
	}
	tuple, err := spec.serviceTuple(t, rt.cfg.Service)
	if err != nil {
		return fmt.Errorf("command: the service tuple of the tenant was not built: %w", err)
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, []authz.Relation{{ResourceType: tuple.Resource.Type, Name: tuple.Relation}})
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the service tuple was not bound: %w", err)
	}
	write := handle.Relate
	if spec.Action == tenant.RetireAction {
		write = handle.Unrelate
	}
	if _, err := write(ctx, tuple); err != nil {
		return fmt.Errorf("command: the tuple %s#%s of the tenant was not staged: %w", tuple.Resource.Type, tuple.Relation, err)
	}
	return nil
}

// WorkerTenantRelation is the relation of the type tenant that holds the tuple of the worker name in each tenant:
// worker_<name in snake case> (ST-SUP-RC35-OC13).
func WorkerTenantRelation(name string) string { return "worker_" + strings.ReplaceAll(name, "-", "_") }

// workerTuples gives the tuple of each worker's relation on the tenant resource of t (ST-SUP-RC35-OC13): the subject
// is the worker's own service account, never a wildcard, and the resource is of t only.
func (s TenantSpec) workerTuples(t tenant.Tenant) ([]authz.Tuple, error) {
	if len(s.Workers) == 0 {
		return nil, nil
	}
	resource, err := authz.TenantResource(t)
	if err != nil {
		return nil, err
	}
	tuples := make([]authz.Tuple, 0, len(s.Workers))
	for _, name := range s.Workers {
		subject, err := authz.ServiceAccount(name)
		if err != nil {
			return nil, fmt.Errorf("command: the worker %q is no service account of a tuple: %w", name, err)
		}
		tuples = append(tuples, authz.Tuple{Resource: resource, Relation: WorkerTenantRelation(name), Subject: subject})
	}
	return tuples, nil
}

// relateWorkers stages, through an authorization handle bound to the caller in the transaction tx of the change of
// t, a touch of each worker's tuple for a Provision and a delete of each for a Retire, joined to the revocation of the
// transaction (ST-SUP-RC35-OC13).
func relateWorkers(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant) error {
	tuples, err := spec.workerTuples(t)
	if err != nil || len(tuples) == 0 {
		return err
	}
	allowed := make([]authz.Relation, len(tuples))
	for i, tuple := range tuples {
		allowed[i] = authz.Relation{ResourceType: tuple.Resource.Type, Name: tuple.Relation}
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, allowed)
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the worker tuples was not bound: %w", err)
	}
	write := handle.Relate
	if spec.Action == tenant.RetireAction {
		write = handle.Unrelate
	}
	for _, tuple := range tuples {
		if _, err := write(ctx, tuple); err != nil {
			return fmt.Errorf("command: the tuple %s#%s of the worker %s was not staged: %w", tuple.Resource.Type, tuple.Relation, tuple.Subject.ID, err)
		}
	}
	return nil
}

// unrelateUndeclared stages, for a Retire, the delete of every tuple of each relation of undeclared on the tenant
// resource of t, in the transaction tx of the change, only when the release identity row is the identity of the
// binary (ST-SUP-RC35-OC13).
func unrelateUndeclared(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant, undeclared []string) error {
	if len(undeclared) == 0 {
		return nil
	}
	own := tenant.ReleaseIdentity{Release: spec.Release, Workers: tenant.WorkersDigest(spec.Workers)}
	ok, _, err := fenceIdentity(ctx, rt, tx, spec.Schema, own, RetireCommand)
	if err != nil || !ok {
		return err
	}
	resource, err := authz.TenantResource(t)
	if err != nil {
		return err
	}
	allowed := make([]authz.Relation, len(undeclared))
	for i, relation := range undeclared {
		allowed[i] = authz.Relation{ResourceType: resource.Type, Name: relation}
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, allowed)
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the undeclared worker tuples was not bound: %w", err)
	}
	for _, relation := range undeclared {
		if _, err := handle.UnrelateAll(ctx, resource, relation); err != nil {
			return fmt.Errorf("command: the delete of the relation %s of the retired tenant was not staged: %w", relation, err)
		}
	}
	return nil
}

// undeclaredRelations reads, for a Retire with a reader, the relations worker_<name> of the type tenant that no
// declared worker gives.
func (s TenantSpec) undeclaredRelations(ctx context.Context) ([]string, error) {
	if s.Action != tenant.RetireAction || s.Reader == nil {
		return nil, nil
	}
	relations, err := s.Reader.RelationsOf(ctx, authz.TenantType)
	if err != nil {
		return nil, err
	}

	declared := map[string]bool{}
	for _, name := range s.Workers {
		declared[WorkerTenantRelation(name)] = true
	}
	var undeclared []string
	for _, relation := range relations {
		if strings.HasPrefix(relation, WorkerRelationPrefix) && !declared[relation] {
			undeclared = append(undeclared, relation)
		}
	}
	return undeclared, nil
}

func (s TenantSpec) command() string {
	switch {
	case s.opening:
		return OpenTenantCommand
	case s.Action == tenant.RetireAction:
		return RetireCommand
	case s.Action == tenant.AdminsAction:
		return SetAdminsCommand
	}
	return ProvisionCommand
}

func (s TenantSpec) check(rt *Runtime) error {
	switch {
	case rt == nil || rt.cfg.DB == nil:
		return errors.New("command: the tenant provisioning needs the command runtime")
	case s.Action != tenant.ProvisionAction && s.Action != tenant.RetireAction && s.Action != tenant.AdminsAction:
		return errors.New("command: the tenant provisioning serves provision, retire and the change of the administrators only")
	case s.Action == tenant.AdminsAction && (s.Members == nil || s.Holders == nil):
		return errors.New("command: the change of the administrators of a tenant needs the list of members and the reader of the admin relation")
	case s.Members != nil && s.AdminRelation == "":
		return errors.New("command: the tenant provisioning of a service whose tenancy source is membership needs the admin relation, or the first person of a tenant would hold no grant in it")
	case s.ResourceType == "" || s.Permission == "" || s.Schema == "" || s.SubjectType == "":
		return errors.New("command: the tenant provisioning needs the resource type, the permission, the schema of the tenant list and the subject type")
	}
	if s.AdminRelation != "" && len(s.TrustedIssuers) == 0 {
		return errors.New("command: the admin relation of the tenant provisioning needs the trusted issuers of the verifier")
	}
	if s.PersonIssuer != "" && !slices.Contains(s.TrustedIssuers, s.PersonIssuer) {
		return errors.New("command: the person issuer of the tenant provisioning is not one of its trusted issuers")
	}
	if s.AdminRelation != "" {
		// The relation tenant and each worker relation are the runtime's own (ST-DECL-INV95).
		if s.AdminRelation == authz.TenantRelation || strings.HasPrefix(s.AdminRelation, WorkerRelationPrefix) {
			return fmt.Errorf("command: the admin relation %q of the tenant provisioning is a relation of the runtime", s.AdminRelation)
		}
		if _, err := authz.ParseRelation(s.ResourceType + "#" + s.AdminRelation); err != nil {
			return fmt.Errorf("command: the admin relation %q of the tenant provisioning is no relation of %s: %w", s.AdminRelation, s.ResourceType, err)
		}
	}
	relations := map[string]string{}
	for _, name := range s.Workers {
		// Two workers with one relation would hold each other's grant (ST-SUP-RC35-OC13).
		if other, taken := relations[WorkerTenantRelation(name)]; taken {
			return fmt.Errorf("command: the workers %q and %q of the tenant provisioning both give the relation tenant#%s, so each would hold the other's grant", other, name, WorkerTenantRelation(name))
		}
		relations[WorkerTenantRelation(name)] = name
		if _, err := authz.ServiceAccount(name); err != nil {
			return fmt.Errorf("command: the worker %q of the tenant provisioning is no service account that a tuple can hold: %w", name, err)
		}
		if _, err := authz.ParseRelation(authz.TenantType + "#" + WorkerTenantRelation(name)); err != nil {
			return fmt.Errorf("command: the worker %q of the tenant provisioning gives no relation of the type tenant: %w", name, err)
		}
	}
	return nil
}

// errTenantState is the refusal of a change that the tenant list does not take: the code is ErrorCodeProvisioned or
// ErrorCodeNotProvisioned.
type errTenantState struct{ code string }

func (e *errTenantState) Error() string {
	return "command: the tenant list refuses the change: " + e.code
}

// errAnswered ends a provisioning hook whose idempotency wrapper answered without the handler: the change of the
// tenant list rolls back, and the request gets the wrapper's answer.
var errAnswered = errors.New("command: the idempotency key of the request answered it")

// tenantOutcome maps an error of a Provision or Retire to its answer: a deny is 404 denied, as every operation
// answers a deny (ST-SUP-RC29-OC02); a change that the tenant list refuses is 409 with its code; a permission that
// the provider could not decide now is 503 undecided with Retry-After, as for each other command (ST-SUP-Q140;
// security review of PR #453, INFO); an opening of a tenant over the limit of the hour is 503 tenant.open_busy with
// Retry-After (ST-SUP-RC27-OC19); a database that cannot serve now (ErrUnavailable), such as a server in
// recovery, is 503 unavailable with Retry-After, as OutcomeOf answers it (walkthrough 24, D-k); any other error is
// 500 internal. Each is audited as denied or failed (ST-SUP-RC27-OC10).
func tenantOutcome(err error) Outcome {
	var state *errTenantState
	var busy *errOpenBusy
	switch {
	case errors.As(err, &busy):
		return Outcome{Status: http.StatusServiceUnavailable, Code: ErrorCodeOpenBusy, Audit: audit.OutcomeFailed}
	case errors.Is(err, ErrDenied):
		return Outcome{Status: http.StatusNotFound, Code: ErrorCodeDenied, Audit: audit.OutcomeDenied}
	case errors.As(err, &state):
		return Outcome{Status: http.StatusConflict, Code: state.code, Audit: audit.OutcomeFailed}
	case errors.Is(err, ErrUndecided):
		return Outcome{Status: http.StatusServiceUnavailable, Code: audit.ErrorCodeUndecided, Audit: audit.OutcomeFailed}
	case errors.Is(err, ErrUnavailable):
		return Outcome{Status: http.StatusServiceUnavailable, Code: ErrorCodeUnavailable, Audit: audit.OutcomeFailed}
	}
	return Outcome{Status: http.StatusInternalServerError, Code: ErrorCodeInternal, Audit: audit.OutcomeFailed}
}

// ServeTenant gives the HTTP handler of Provision or Retire, POST <base path>/stego/tenants and POST <base
// path>/stego/tenants/{tenantId}/retire (ST-SUP-RC27-OC09). It binds the verified caller before any transaction
// (401), requires an Idempotency-Key (400), takes the tenant ID from the member tenant_id of the body of a Provision
// or the path value tenantId of a Retire and checks it with tenant.ValidID before any decision (400 invalid with the
// field tenant_id). It decides the declared permission on the service-level resource <resource type>:<service
// name>, whose ID is not tenant-qualified (ST-SUP-RP06-LC22), through the authorization port at the floor
// (ST-SUP-RP06-LC17), and only on an allow
// builds the tenant from the decision with tenant.Requested; then tenant.Provision or tenant.Retire changes the
// tenant list with a hook that runs the idempotency wrapper and writes the one audit row of the change in the same
// transaction, with the command as the action, the caller as the actor and the tenant as the resource
// (ST-SUP-RC27-OC10). A deny is 404 and changes nothing. A denied or failed call writes its outcome row in its own
// short transaction in the caller's tenant, so a caller without the permission writes no row into the tenant it
// names; when the caller's own tenant is not an active tenant of the list (Active), it writes no row at all, only a
// counted log line (UnlistedOutcomes). A Provision of a tenant that the list holds, active (tenant.provisioned) or retired (tenant.retired), and a Retire of a
// tenant that the list does not hold as active are 409, unless the key of the request holds the answer of an earlier call, which is replayed.
// Retire deletes no row (ST-SUP-RC27-OC12).
func ServeTenant(rt *Runtime, spec TenantSpec) (http.Handler, error) {
	if err := spec.check(rt); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := spec.bind(r.Context())
		if err != nil {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		key, err := idempotency.KeyFrom(r.Header, true)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, rt.problemType(idempotency.Problem(err)), "")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxTenantBody))
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		id, named, err := requestedTenant(spec.Action, r, body)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		// In a service whose tenancy source is membership a request names its tenant in a header, so nobody could select a
		// tenant with another ID (ST-SUP-RC27-OC13).
		if err := tenant.ValidID(id); err != nil || (spec.Members != nil && spec.Action == tenant.ProvisionAction && !tenant.Selectable(id)) {
			rt.writeFieldProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid, TenantIDField)
			return
		}
		var callerIssuer string
		if identity, ok := authn.FromContext(r.Context()); ok {
			callerIssuer = identity.Issuer()
		}
		// The admins are checked after the decision (runTenant), so a caller who may not provision learns nothing
		// of them, such as whether the provisioning declares an admin relation (security review of PR #414, L3).
		admins := func() ([]authz.Subject, error) {
			return spec.adminSubjects(named.Admins, named.Admins != nil, callerIssuer)
		}
		fingerprint, err := idempotency.Fingerprint(r.Method, r.URL.Path, body)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, Key: key, Fingerprint: fingerprint, Body: body,
			Resource: id, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(),
			Retention: spec.Retention}
		result, made, err := runTenantOf(r.Context(), rt, spec, req, admins)
		if errors.Is(err, errAdmins) {
			rt.writeFieldProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid, AdminsField)
			return
		}
		rt.answerTenant(w, r, spec, b, req, result, made, err)
	}), nil
}

// answerTenant sends the answer of a change of the tenant list: the stored or new answer of result, or the outcome of
// err, which it writes as one outcome row in the caller's own tenant b.Tenant when that is an active tenant of the
// list, and else as a counted log line (ST-SUP-RC27-OC10).
func (rt *Runtime) answerTenant(w http.ResponseWriter, r *http.Request, spec TenantSpec, b Bound, req Request, result Result, made tenantRevocation, err error) {
	if err != nil {
		o := tenantOutcome(err)
		if spec.callerListed(r.Context(), b.Tenant) {
			_ = rt.RecordFailure(r.Context(), req, spec.command(), TenantResourceType, o)
		} else {
			rt.unlistedOutcome(r.Context(), spec.command(), o, spec.logged(b.Principal))
		}
		rt.writeProblem(w, o.Status, "", o.AnswerCode())
		return
	}
	rt.answerChange(w, r, b.Principal, result, made)
}

// answerChange sends the answer of a committed change of the tenant list or of the members of a tenant by p, or the
// stored one of an earlier call.
func (rt *Runtime) answerChange(w http.ResponseWriter, r *http.Request, p authz.Principal, result Result, made tenantRevocation) {
	if result.Problem != "" {
		rt.writeProblem(w, result.Response.Status, rt.problemType(result.Problem), "")
		return
	}
	for name, values := range result.Response.Header {
		w.Header()[name] = values
	}
	// With Prefer: wait=N, a Provision waits for the revocation of its grants after the commit, so the client
	// knows when the first command of an administrator is decided at a floor that holds the grant
	// (ST-SUP-RP10-LC41; walkthrough 10, B6). A replay does not wait.
	if wait, ok := authz.PreferWait(r.Header); ok && wait > 0 && made.made && rt.startProvisionWait(p) {
		defer rt.endProvisionWait(p)
		status, allowed, err := rt.cfg.Authz.WaitFor(r.Context(), made.tenant, p, made.revocation.ID(), wait)
		if err == nil {
			w.Header().Set(authz.RevocationHeader, string(status.State))
		}
		if allowed > 0 {
			w.Header().Set("Preference-Applied", "wait="+strconv.Itoa(int(allowed/time.Second)))
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(result.Response.Body)))
	w.WriteHeader(result.Response.Status)
	_, _ = w.Write(result.Response.Body)
}

// MaxProvisionWaits is the most Provision waits of one principal at one time, over all the tenants that it provisions:
// a Provision over it answers its revocation pending at once and does not wait (security review of PR #434, L1).
const MaxProvisionWaits = authz.DefaultPrincipalWaiters

// startProvisionWait takes a place of the Provision waits of principal p, and tells whether it took one.
func (rt *Runtime) startProvisionWait(p authz.Principal) bool {
	rt.provisionWaitMu.Lock()
	defer rt.provisionWaitMu.Unlock()
	if rt.provisionWaits == nil {
		rt.provisionWaits = map[string]int{}
	}
	key := p.Subject().String()
	if rt.provisionWaits[key] >= MaxProvisionWaits {
		return false
	}
	rt.provisionWaits[key]++
	return true
}

// endProvisionWait gives back the place that startProvisionWait took for p.
func (rt *Runtime) endProvisionWait(p authz.Principal) {
	rt.provisionWaitMu.Lock()
	defer rt.provisionWaitMu.Unlock()
	key := p.Subject().String()
	if rt.provisionWaits[key]--; rt.provisionWaits[key] <= 0 {
		delete(rt.provisionWaits, key)
	}
}

// callerListed tells whether the outcome row of a denied or failed call goes into the chain of the caller's tenant
// t: always when the spec has no Active, else only when Active holds t as an active tenant of the list. A failed
// read of the list is not active, so no row is written.
func (s TenantSpec) callerListed(ctx context.Context, t tenant.Tenant) bool {
	if s.Members != nil {
		return false // The caller has no tenant whose chain could hold the row.
	}
	if s.Active == nil {
		return true
	}
	active, err := s.Active(ctx, t)
	return err == nil && active
}

// unlistedOutcome counts and logs a denied or failed Provision or Retire of a caller whose tenant is not an active
// tenant of the list, which writes no audit row (ST-SUP-RC27-OC10). The log line holds the command, the outcome and
// the fixed code only, and no tenant ID, principal or tenant that the request names. In a service whose tenancy source is
// membership the caller has no tenant, so caller is not zero, and the line then names it by its opaque subject: it is the
// only trace of who made the call.
func (rt *Runtime) unlistedOutcome(ctx context.Context, command string, o Outcome, caller authz.Principal) {
	otel.SetErrorCode(ctx, o.AnswerCode())
	rt.unlistedOutcomes.Add(1)
	if rt.logger == nil {
		return
	}
	var record otellog.Record
	record.SetSeverity(otellog.SeverityWarn)
	record.SetEventName("command.tenant_outcome.unlisted")
	record.SetBody(attribute.StringValue("a provisioning call of a caller whose tenant is not active wrote no audit row"))
	if command == AcceptCommand {
		record.SetBody(attribute.StringValue("a refused acceptance of an invitation wrote no audit row, because it names no tenant"))
	}
	if command == JoinTenantCommand {
		record.SetBody(attribute.StringValue("a refused join of a tenant wrote no audit row, because the caller has no tenant"))
	}
	record.AddAttributes(
		attribute.String("stego.action", command),
		attribute.String("stego.outcome", string(o.Audit)),
		attribute.String("stego.error_code", o.Code),
	)
	if !caller.IsZero() {
		if o.Audit == audit.OutcomeOK {
			record.SetSeverity(otellog.SeverityInfo)
		}
		record.SetBody(attribute.StringValue("a provisioning call wrote no audit row, because its caller has no tenant"))
		record.AddAttributes(attribute.String("stego.principal", caller.Subject().String()))
	}
	rt.logger.Emit(ctx, record)
}

// undeclaredReadFailed logs the one warn line of a Retire whose read of the undeclared worker relations failed: the
// command and the class of the failure only, and no tenant.
func (rt *Runtime) undeclaredReadFailed(ctx context.Context) {
	if rt.logger == nil {
		return
	}
	var record otellog.Record
	record.SetSeverity(otellog.SeverityWarn)
	record.SetEventName("command.worker_tuples.read_failed")
	record.SetBody(attribute.StringValue("the retire did not read the undeclared worker relations; it deletes the tuples of its declared workers, and the reconcile of the worker tuples deletes the others later"))
	record.AddAttributes(
		attribute.String("stego.job", RetireCommand),
		attribute.String("stego.error_class", ReconcileSchemaRead),
	)
	rt.logger.Emit(ctx, record)
}

// UnlistedOutcomes returns how many denied or failed provisioning calls of a caller whose tenant is not active wrote
// no audit row (ST-SUP-RC27-OC10).
func (rt *Runtime) UnlistedOutcomes() int64 { return rt.unlistedOutcomes.Load() }

// tenantBody is the body of a Provision request; a Retire takes no body, or one whose tenant_id is its path value.
type tenantBody struct {
	TenantID string  `json:"tenant_id"`
	Admins   []Admin `json:"admins"`
}

// requestedTenant gives the tenant ID that a request names: the member tenant_id of the body of a Provision, which
// must be one JSON object with no other member, or the path value tenantId of a Retire.
func requestedTenant(action tenant.RequestAction, r *http.Request, body []byte) (string, tenantBody, error) {
	var named tenantBody
	if len(bytes.TrimSpace(body)) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&named); err != nil {
			return "", tenantBody{}, ErrBadRequest
		}
		if decoder.More() {
			return "", tenantBody{}, ErrBadRequest
		}
		if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
			return "", tenantBody{}, ErrBadRequest
		}
	}
	if action == tenant.ProvisionAction {
		return named.TenantID, named, nil
	}
	id := r.PathValue(TenantPathValue)
	if named.TenantID != "" && named.TenantID != id {
		return "", tenantBody{}, ErrBadRequest
	}
	return id, named, nil
}

// runTenant decides the request and changes the tenant list. It gives the answer to send, or the error whose
// outcome the handler answers and audits.
func runTenant(ctx context.Context, rt *Runtime, spec TenantSpec, req Request, adminsOf func() ([]authz.Subject, error)) (Result, error) {
	result, _, err := runTenantOf(ctx, rt, spec, req, adminsOf)
	return result, err
}

// tenantRevocation is the revocation of the transaction of a committed Provision or Retire, of the changed tenant and
// the caller, which the answer may wait for (ST-SUP-RP10-LC41).
type tenantRevocation struct {
	tenant     tenant.Tenant
	revocation authz.Revocation
	made       bool
}

// runTenantOf is runTenant, and gives also the revocation of the transaction when the call committed and staged a
// tuple; a replay gives none.
func runTenantOf(ctx context.Context, rt *Runtime, spec TenantSpec, req Request, adminsOf func() ([]authz.Subject, error)) (Result, tenantRevocation, error) {
	var made tenantRevocation
	decision, err := decideTenant(ctx, rt, spec, req)
	if err != nil {
		return Result{}, made, err
	}
	admins, err := adminsOf()
	if err != nil {
		return Result{}, made, err
	}
	target, err := tenant.New(tenant.Requested(spec.Action, req.Resource, decision))
	if err != nil {
		return Result{}, made, internalf("the decided tenant was not built")
	}
	if spec.Action == tenant.AdminsAction {
		// Who holds the relation is read before the transaction, so no call to SpiceDB holds it open; setAdmins tells why
		// that read and the list of members together name each holder.
		if spec.holding, err = holdersOf(ctx, rt, spec, target); err != nil {
			return Result{}, made, err
		}
	}
	return changeTenant(ctx, rt, spec, req, target, admins)
}

// changeTenant changes the tenant list for target, whose decision the caller has made, with every hook of the
// provisioning in the one transaction of the change: the idempotency wrapper, the audit row, and the tuples of the
// administrators admins, the workers and the service relation. The caller builds target from the decision
// (tenant.Requested), or from the verified claim of the person who opens it (tenant.Claim).
func changeTenant(ctx context.Context, rt *Runtime, spec TenantSpec, req Request, target tenant.Tenant, admins []authz.Subject) (Result, tenantRevocation, error) {
	var made tenantRevocation
	// A runtime with a key ring keys the fingerprint and seals the answer, as for each other command (ST-SUP-RP16-LC05,
	// ST-SUP-RP07-LC13; security review of PR #443, I5): the Wrap and the Replay of the change take the same request.
	keyRequest := rt.keyed(idempotency.Request{Tenant: target.ID(), Principal: req.Principal.Subject().String(), Key: req.Key,
		Fingerprint: req.Fingerprint, Retention: req.Retention})
	// The undeclared worker relations are read before the transaction, so no call to SpiceDB holds it open. A
	// schema with no definition tenant has none. A failed read never fails the Retire: it still deletes the tuples of
	// its declared workers and retires the tenant, and only the extra deletes are left to the reconcile, with one
	// warn line (security re-review of PR #379, H1).
	undeclared, err := spec.undeclaredRelations(ctx)
	switch {
	case errors.Is(err, authz.ErrNoDefinition):
		undeclared = nil
	case err != nil:
		undeclared = nil
		rt.undeclaredReadFailed(ctx)
	}
	var result Result
	// changed are the persons whose memberships the change wrote.
	changed := personsOf(admins)
	// hooked is true once the hook ended with no error: an error of the change after it is one of the COMMIT, whose
	// outcome may not be known.
	hooked := false
	hook := func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		// The audit writer stages the row for the audit sink in the outbox of this transaction, which needs the
		// transaction itself; the hook still neither commits nor rolls back.
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the provisioning hook has no transaction of the tenant runtime")
		}
		if _, err := q.ExecContext(ctx, setLockTimeout, fmt.Sprintf("%dms", DefaultLockTimeout.Milliseconds())); err != nil {
			return err
		}
		// The lock of the worker tuples of t, which the reconcile takes too, comes first: before the key of the
		// request and the chain lock of the audit row, which is the last lock of the transaction (ST-SUP-RP10-LC06),
		// in the order of the reconcile, so the two never wait on each other (security review of PR #379, M1).
		// A spec with the service relation takes it too, as the reconcile touches the service tuple (decision
		// ST-SUP-Q220 (a)).
		if len(spec.Workers) > 0 || len(undeclared) > 0 || spec.ServiceRelation {
			if _, err := q.ExecContext(ctx, workerTuplesLock, t.ID()); err != nil {
				return fmt.Errorf("command: the lock of the worker tuples of the tenant was not taken: %w", err)
			}
		}
		wrapped, err := idempotency.Wrap(ctx, hookTx{q: q}, keyRequest, func(ctx context.Context) (idempotency.Response, error) {
			// The rows of the members come before the chain lock of the audit row, the last lock of the transaction
			// (ST-SUP-RP10-LC06): the lock of a person comes after that of the tenant and before each other.
			removed, err := writeMembers(ctx, spec, q, t, admins)
			if err != nil {
				return idempotency.Response{}, err
			}
			changed = append(changed, removed...)
			event, err := tenantEvent(ctx, rt, spec, req, t, len(admins))
			if err != nil {
				return idempotency.Response{}, err
			}
			if _, err := rt.cfg.Audit.Record(ctx, tx, t, []audit.Event{event}); err != nil {
				return idempotency.Response{}, err
			}
			// The grants of the first administrators commit with the new tenant, or not at all; a replay of the key
			// stages none again (ST-SUP-RC27-OC13).
			if err := relateAdmins(ctx, rt, spec, tx, req, t, admins); err != nil {
				return idempotency.Response{}, err
			}
			// A change of the administrators deletes the tuple of each other holder, after the touches, so a person who
			// stays never loses the grant (ST-SUP-RC27-OC21).
			if err := unrelateOthers(ctx, rt, spec, tx, req, t, admins, removed); err != nil {
				return idempotency.Response{}, err
			}
			// A Retire deletes the admin tuples of the tenant with its worker tuples (security review of PR #414, L4).
			if err := unrelateAdmins(ctx, rt, spec, tx, req, t); err != nil {
				return idempotency.Response{}, err
			}
			// A Retire deletes the counts of wrong attempts of the tenant in its transaction, so they go only with the
			// retire; it deletes no row of an entity (decision ST-SUP-Q216 (a), ST-SUP-RC27-OC12).
			if spec.Action == tenant.RetireAction {
				if _, err := tx.ExecContext(ctx, PurgeTenantStatement, t.ID()); err != nil {
					return idempotency.Response{}, fmt.Errorf("command: the counts of wrong attempts of the tenant were not deleted: %w", err)
				}
			}
			// The tuples of the workers commit with the change of the tenant list, or not at all; a replay of the
			// key stages none again (ST-SUP-RC35-OC13).
			if err := relateWorkers(ctx, rt, spec, tx, req, t); err != nil {
				return idempotency.Response{}, err
			}
			if err := unrelateUndeclared(ctx, rt, spec, tx, req, t, undeclared); err != nil {
				return idempotency.Response{}, err
			}
			// The tenant resource reaches the service-level resource of the tenant, so the schema decides who reads a
			// row that a worker made with no parent (ST-SUP-RC27-OC18).
			if err := relateService(ctx, rt, spec, tx, req, t); err != nil {
				return idempotency.Response{}, err
			}
			// A Retire deletes the tuples of the rows of the tenant, which stay in the database (ST-SUP-RC27-OC15).
			if err := unrelateTenant(ctx, rt, spec, tx, req, t); err != nil {
				return idempotency.Response{}, err
			}
			response, err := tenantResponse(spec.Action, t.ID())
			if err != nil {
				return idempotency.Response{}, err
			}
			// A Provision that staged a tuple answers its revocation, which the tenant runtime makes complete only
			// after the relay lands it (ST-SUP-RP10-LC41; walkthrough 10, B6).
			handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, nil)
			if err != nil {
				return idempotency.Response{}, err
			}
			revocation, ok, err := handle.Current(ctx)
			if err != nil {
				return idempotency.Response{}, err
			}
			if ok && spec.Action != tenant.RetireAction {
				response.Header.Set(authz.RevocationHeader, string(authz.RevocationPending))
				made = tenantRevocation{tenant: t, revocation: revocation, made: true}
			}
			return response, nil
		})
		if err != nil {
			return err
		}
		result = Result{Response: wrapped.Response, Problem: wrapped.Problem, Replayed: wrapped.Replayed}
		if !wrapped.Commit {
			return errAnswered
		}
		hooked = true
		return nil
	}
	change := tenant.Provision
	if spec.opening {
		change = func(ctx context.Context, db *sql.DB, schema string, t tenant.Tenant, hooks []tenant.Hook) error {
			return tenant.ProvisionOwn(ctx, db, schema, t, DefaultLockTimeout, hooks)
		}
	}
	if spec.opening && spec.Members != nil {
		change = func(ctx context.Context, db *sql.DB, schema string, t tenant.Tenant, hooks []tenant.Hook) error {
			opened, err := tenant.OpenTenant(ctx, db, spec.openingOf(req), t, req.Principal, hooks)
			if err != nil || opened == t {
				return err
			}
			// The key of the request opened a tenant before: the answer names that one again, also when the stored answer
			// is gone.
			if result.Response, err = tenantResponse(tenant.ProvisionAction, opened.ID()); err != nil {
				return err
			}
			result.Replayed = true
			return errAnswered
		}
	}
	unchanged, code := tenant.ErrProvisioned, ErrorCodeProvisioned
	switch spec.Action {
	case tenant.RetireAction:
		change, unchanged, code = tenant.Retire, tenant.ErrNotProvisioned, ErrorCodeNotProvisioned
	case tenant.AdminsAction:
		change, unchanged, code = tenant.ChangeAdmins, tenant.ErrNotProvisioned, ErrorCodeNotProvisioned
	}
	var busy *tenant.OpenBusy
	err = change(ctx, rt.cfg.DB, spec.Schema, target, []tenant.Hook{hook})
	switch {
	case err == nil:
		if spec.Changed != nil {
			spec.Changed(target.ID())
		}
		if spec.Members != nil {
			spec.Members.ForgetTenant(target.ID())
			spec.Members.Forget(changed...)
		}
		return result, made, nil
	case errors.Is(err, errAnswered):
		return result, tenantRevocation{}, nil
	case errors.As(err, &busy):
		logOpenBusy(ctx, rt.cfg.Service, spec.perHour, busy.Wait)
		return Result{}, made, &errOpenBusy{wait: busy.Wait}
	case errors.Is(err, tenant.ErrTenantLimit):
		return Result{}, made, &errTenantState{code: ErrorCodeTenantLimit}
	case errors.Is(err, tenant.ErrMemberLimit):
		return Result{}, made, &errTenantState{code: ErrorCodeMemberLimit}
	case spec.opening && spec.Members != nil && errors.Is(err, tenant.ErrRetired):
		return Result{}, made, &errTenantState{code: ErrorCodeRetired}
	case errors.Is(err, unchanged):
		// The list holds the change already: a request that is sent again gets the stored answer of its first call.
		if errors.Is(err, tenant.ErrRetired) {
			code = ErrorCodeRetired
		}
		replayed, found, err := replayTenant(ctx, rt, target, keyRequest)
		if err != nil {
			if unavailableDB(err) {
				return Result{}, made, unavailablef("the idempotency key of the request was not read")
			}
			return Result{}, made, internalf("the idempotency key of the request was not read")
		}
		if found {
			return replayed, tenantRevocation{}, nil
		}
		return Result{}, made, &errTenantState{code: code}
	case (spec.opening || spec.Members != nil) && !hooked && sqlState(err) == "55P03":
		// Another call holds the lock of the tenant, of the person or of the openings: nothing committed, and a retry
		// gets the answer of the tenant list.
		return Result{}, made, unavailablef("the lock of the tenant was not taken in time")
	case !hooked && unavailableDB(err):
		// A database that cannot serve now, such as a server in recovery (SQLSTATE 57P03) or a lost connection, before
		// the COMMIT: nothing committed, so the answer is 503 unavailable with Retry-After, and a retry under the same
		// key may pass (walkthrough 24, D-k). An error of the COMMIT itself stays 500, as its outcome may not be known.
		return Result{}, made, unavailablef("the tenant list was not changed")
	}
	if hooked && spec.Members != nil {
		// The connection broke at the COMMIT, so the change can hold: a person who is taken out must not stay admitted from
		// the cache of this replica.
		spec.Members.ForgetTenant(target.ID())
		spec.Members.Forget(changed...)
	}
	return Result{}, made, internalf("the tenant list was not changed")
}

// unavailableDB tells whether err is of a database that cannot serve now: an error of the driver or the server
// (tenant.Unavailable), or a step of the runtime that ended with ErrUnavailable.
func unavailableDB(err error) bool {
	return tenant.Unavailable(err) || errors.Is(err, ErrUnavailable)
}

// decideTenant decides the declared permission of the request on the service-level resource <resource type>:<service
// name>, which is of the whole service and not of a tenant, so its ID is not tenant-qualified (authz.ServiceResource,
// ST-SUP-RP06-LC22). It reads the floor in a read-only transaction of the caller's tenant, through a handle bound with
// no relation, and gives the decision that tenant.Requested takes, or ErrDenied (ST-SUP-RC27-OC09,
// ST-SUP-RP06-LC17). A grant on a resource of one tenant, such as service:<tenant>/<service name>, decides nothing.
func decideTenant(ctx context.Context, rt *Runtime, spec TenantSpec, req Request) (tenant.Decision, error) {
	if spec.Members != nil {
		return decideWithNoTenant(ctx, rt, spec, req)
	}
	tx, err := tenant.Begin(ctx, rt.cfg.DB, req.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	decided := tenantLogKey{service: rt.cfg.Service, step: "decide_tenant", permission: spec.Permission}
	begun := decided
	begun.begin = true
	// The begin has a run of its own, which a begin that succeeds ends (security review of PR #458, I2).
	logTenantDecision(ctx, begun, err)
	if err != nil {
		if authz.Transient(err) {
			// A database that cannot serve now, such as for a lost connection, is 503 with Retry-After, as the
			// tenant list answers it (security review of PR #455, I1).
			return nil, ErrUndecided
		}
		return nil, internalf("the transaction of the decision did not begin")
	}
	defer func() { _ = tx.Rollback() }()
	handle, err := rt.cfg.Authz.Bind(tx, req.Tenant, req.Principal, nil)
	if err != nil {
		return nil, internalf("the authorization handle was not bound")
	}
	resource, err := authz.ServiceResource(spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return nil, internalf("the service-level resource was not built")
	}
	decision, allowed, err := handle.DecideTenantPermission(ctx, spec.Action, spec.Permission, req.Resource, resource, nil)
	logTenantDecision(ctx, decided, err)
	return decidedTenant(decision, allowed, err)
}

// decidedTenant gives the outcome of the decision of a tenant permission: the Decision of an allow, ErrDenied, or the
// error of a provider that did not decide.
func decidedTenant(decision tenant.Decision, allowed bool, err error) (tenant.Decision, error) {
	switch {
	case authz.Transient(err):
		// The provider could not decide now, such as for some seconds after a schema write: 503 with Retry-After
		// (ST-SUP-Q140).
		return nil, ErrUndecided
	case err != nil:
		return nil, internalf("the permission of the tenant provisioning was not decided")
	case !allowed:
		return nil, ErrDenied
	}
	return decision, nil
}

// LongUndecided is the length of a run of failures of one cause in the decisions of one tenant permission after which
// the log line of a transient failure is an error, not a warning. It is longer than the wait of the migration job for
// the schema (authz.SchemaPolls rounds authz.SchemaPause apart, about 30 s), so a run this long tells an outage or a
// permission that the schema does not declare, which SpiceDB never serves, not a schema write that SpiceDB serves
// some seconds later (security review of PR #455, I3).
const LongUndecided = 2 * time.Minute

// tenantRuns keeps the run of failures of each tenant decision, by its tenantLogKey key.
var tenantRuns = authz.NewCauseRuns(nil)

// tenantLogKey names a decision of a tenant permission in the log: the service, the step, such as decide_tenant
// or list_tenants, and the permission. Its key holds all three, so the runtimes of two services in one process, or a
// TenantSpec permission named list_tenants and the tenant list, do not share a run or a log limit (security review of
// PR #456, I2). begin tells a failure to begin the transaction of the decision, before the provider is asked. The key
// holds begin too, so a failure to begin and a failure of the provider of the same cause, such as a store that cannot
// serve, do not share a run or a log limit (security review of PR #458, I2).
type tenantLogKey struct {
	service, step, permission string
	begin                     bool
}

func (d tenantLogKey) key() string {
	k := d.service + "/" + d.step + "/" + d.permission
	if d.begin {
		k += "/begin"
	}
	return k
}

// logTenantDecision records err, the outcome of the decision d, and logs a failure with the permission and the fixed
// cause, as each other failed decision is logged (ST-SUP-Q140): at most one line for each decision and cause in each
// authz.LogEvery, with the count held back and the length of the run of that cause, and no text of the provider or
// of the database (ST-SUP-RP06-LC20). The line of a failure to begin names the transaction, not the provider
// (security review of PR #456, I3).
func logTenantDecision(ctx context.Context, d tenantLogKey, err error) {
	run := tenantRuns.Observe(d.key(), err)
	if err == nil {
		return
	}
	cause := authz.Cause(err)
	ok, held := decisionLog.Allow("tenant/" + d.key() + "/" + cause)
	if !ok {
		return
	}
	message, long := "command: the authorization provider could not decide",
		"command: the authorization provider has not decided the tenant permission for a long time"
	if d.begin {
		message, long = "command: the transaction of the tenant decision did not begin",
			"command: the transaction of the tenant decision has not begun for a long time"
	}
	level := slog.LevelWarn
	if authz.Transient(err) && run >= LongUndecided {
		level, message = slog.LevelError, long
	}
	slog.Log(ctx, level, message, otel.SlogEventKey, "command.provisioning.undecided", "step", d.step, "permission", d.permission, "cause", cause,
		"transient", authz.Transient(err), "held_back", held, "run_seconds", int64(run/time.Second))
}

// replayTenant reads the key of a request whose change the tenant list holds already, in a read-only transaction of
// the tenant.
func replayTenant(ctx context.Context, rt *Runtime, t tenant.Tenant, req idempotency.Request) (Result, bool, error) {
	tx, err := tenant.Begin(ctx, rt.cfg.DB, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Result{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	replayed, found, err := idempotency.Replay(ctx, idempotency.SQLTx(tx), req)
	if err != nil || !found {
		return Result{}, false, err
	}
	return Result{Response: replayed.Response, Problem: replayed.Problem, Replayed: replayed.Replayed}, true, nil
}

// tenantEvent is the audit row of a change of the tenant list: the command as the action, the caller as the actor
// and the tenant as the resource, in the tenant's own chain (ST-SUP-RC27-OC10). A Provision that grants first
// administrators records the admin relation and their count as its after state, and no subject or issuer
// (ST-SUP-RC27-OC13).
func tenantEvent(ctx context.Context, rt *Runtime, spec TenantSpec, req Request, t tenant.Tenant, admins int) (audit.Event, error) {
	cfg := rt.cfg
	e := audit.Event{
		TenantID: t.ID(), ActorID: req.Principal.Subject().String(), ActorKind: actorKind(req.Principal),
		ActorIP: audit.Untrusted(req.ActorIP), UserAgent: audit.Untrusted(req.UserAgent),
		Action: spec.command(), Operation: spec.command(), ResourceType: TenantResourceType, ResourceID: t.ID(),
		Outcome: audit.OutcomeOK, RequestID: req.RequestID, IdempotencyKey: req.Key,
		Service: cfg.Service, ServiceVersion: cfg.ServiceVersion, DeclarationVersion: cfg.DeclarationVersion,
	}
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		e.TraceID, e.SpanID = span.TraceID().String(), span.SpanID().String()
	}
	if admins > 0 {
		after := map[string]any{"admin_relation": spec.AdminRelation, AdminsField: admins}
		fields := audit.Fields{"admin_relation": audit.Plain, AdminsField: audit.Plain}
		if err := e.SetStates(cfg.AuditSettings, fields, nil, after); err != nil {
			return audit.Event{}, err
		}
	}
	return e, nil
}

// tenantResponse is the answer of a committed change: 201 with the tenant ID for a Provision, and 200 with the
// tenant ID and retired true for a Retire, and 200 with the tenant ID for a change of the administrators.
func tenantResponse(action tenant.RequestAction, id string) (idempotency.Response, error) {
	status, document := http.StatusCreated, map[string]any{TenantIDField: id}
	switch action {
	case tenant.RetireAction:
		status, document["retired"] = http.StatusOK, true
	case tenant.AdminsAction:
		status = http.StatusOK
	}
	body, err := json.Marshal(document)
	if err != nil {
		return idempotency.Response{}, err
	}
	return idempotency.Response{Status: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}, nil
}

// hookTx is the transaction of a provisioning hook as the idempotency wrapper takes it. The tenant runtime commits
// and rolls back; the hook cannot.
type hookTx struct{ q tenant.Querier }

func (h hookTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return h.q.ExecContext(ctx, query, args...)
}

func (h hookTx) QueryRowContext(ctx context.Context, query string, args ...any) idempotency.Row {
	return h.q.QueryRowContext(ctx, query, args...)
}

func (hookTx) Rollback() error { return errors.New("command: a provisioning hook does not roll back") }

// ListTenantsCommand is the action of the audit rows of the operator's tenant list, and ListTenantsPermission the
// permission of the service-level resource that decides it (ST-SUP-RC27-OC16, ST-SUP-Q172 (a)).
const (
	ListTenantsCommand    = "list-tenants"
	ListTenantsPermission = "list_tenants"
	// DefaultTenantPage is the page of a tenant list request with no limit.
	DefaultTenantPage = 100
)

// TenantCursors seals and opens the cursor of the tenant list, as the query runtime does for a list query
// (ST-SUP-RP11-LC15).
type TenantCursors interface {
	CursorText(q *query.Query, t tenant.Tenant, p authz.Principal, c query.Cursor) (string, error)
	ParseCursor(q *query.Query, t tenant.Tenant, p authz.Principal, text string) (query.Cursor, error)
}

// TenantListSpec is what the tenant list of a service needs: the service-level resource type, the schema of the
// tenant list, the subject type of the persons, the Active of the tenant gate, and the cursors.
type TenantListSpec struct {
	ResourceType, Schema, SubjectType string
	Active                            func(ctx context.Context, t tenant.Tenant) (bool, error)
	Cursors                           TenantCursors
	// ServiceCursors, when it is not nil, are the cursors of a service whose tenancy source is membership, whose operator
	// has no tenant: they take the place of Cursors, the decision is made with no tenant, and each call writes the counted
	// log line, which names the principal, and no audit row (ST-SUP-RC27-OC16).
	ServiceCursors ServiceCursors
}

// tenantItem is one tenant of the answer of the tenant list.
type tenantItem struct {
	TenantID      string     `json:"tenant_id"`
	State         string     `json:"state"`
	ProvisionedAt time.Time  `json:"provisioned_at"`
	RetiredAt     *time.Time `json:"retired_at,omitempty"`
}

// tenantListQuery is the name of the query of the cursor of the tenant list.
const tenantListQuery = "stego-list-tenants"

// ServeTenantList gives the handler of GET <base path>/stego/tenants, the tenant list of the operator
// (ST-SUP-RC27-OC16, ST-SUP-Q172 (a)). It binds the verified caller (401), reads the limit and the cursor with the rules
// of the declared lists (400 invalid), and decides the permission list_tenants on the service-level resource
// <resource type>:<service name> at the floor before it reads the list; a deny is 404 denied. It answers 200 with
// items, each tenant in tenant ID order with tenant_id, state, provisioned_at and retired_at, and next, the cursor of
// the next page, which only the same caller can open. Each call writes one audit row list-tenants in the chain of the
// caller's tenant, with the outcome ok or denied; when the caller's tenant is not an active tenant of the list, it
// writes a counted log line instead, as Provision does (ST-SUP-RC27-OC10).
func ServeTenantList(rt *Runtime, spec TenantListSpec) (http.Handler, error) {
	switch {
	case rt == nil || rt.cfg.DB == nil:
		return nil, errors.New("command: the tenant list needs the command runtime")
	case spec.ResourceType == "" || spec.Schema == "" || spec.SubjectType == "" || (spec.Cursors == nil && spec.ServiceCursors == nil):
		return nil, errors.New("command: the tenant list needs the resource type, the schema of the tenant list, the subject type and the cursors")
	}
	q, err := query.NewQuery(tenantListQuery)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := spec.bind(r.Context())
		if err != nil {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		limit, err := query.Limit(r)
		if err != nil || limit > tenant.MaxListPage {
			rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
			return
		}
		if limit == 0 {
			limit = DefaultTenantPage
		}
		cursor, err := spec.parse(q, b, r.URL.Query().Get(query.CursorParameter))
		after, ok := cursor.Key()
		if err != nil || !ok {
			rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr),
			UserAgent: r.UserAgent(), Resource: rt.cfg.Service}
		outcome := func(o Outcome) {
			if spec.ServiceCursors != nil {
				rt.unlistedOutcome(r.Context(), ListTenantsCommand, o, b.Principal)
				return
			}
			listed := spec.Active == nil
			if !listed {
				active, err := spec.Active(r.Context(), b.Tenant)
				listed = err == nil && active
			}
			if !listed {
				rt.unlistedOutcome(r.Context(), ListTenantsCommand, o, authz.Principal{})
				return
			}
			recordCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), OutcomeTimeout)
			defer cancel()
			if o.Audit != audit.OutcomeOK {
				_ = rt.RecordOutcome(recordCtx, req, ListTenantsCommand, spec.ResourceType, rt.cfg.Service, o.Audit, o.Code)
				return
			}
			_ = rt.recordListed(recordCtx, req, spec.ResourceType)
		}
		allowed, err := decideTenantList(r.Context(), rt, spec, b)
		logTenantDecision(r.Context(), tenantLogKey{service: rt.cfg.Service, step: "list_tenants", permission: ListTenantsPermission}, err)
		if err != nil {
			o := Outcome{Status: http.StatusInternalServerError, Code: ErrorCodeInternal, Audit: audit.OutcomeFailed}
			if authz.Transient(err) {
				// The provider could not decide now: 503 undecided with Retry-After (ST-SUP-Q140).
				o = tenantOutcome(ErrUndecided)
			}
			outcome(o)
			rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		if !allowed {
			o := Outcome{Status: http.StatusNotFound, Code: ErrorCodeDenied, Audit: audit.OutcomeDenied}
			outcome(o)
			rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		entries, more, err := tenant.Entries(r.Context(), rt.cfg.DB, spec.Schema, after, limit)
		if err != nil {
			o := Outcome{Status: http.StatusInternalServerError, Code: ErrorCodeInternal, Audit: audit.OutcomeFailed}
			outcome(o)
			rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		next := ""
		if more && len(entries) > 0 {
			if next, err = spec.text(q, b, query.KeyCursor(entries[len(entries)-1].ID)); err != nil {
				// Each failed call after the allow is audited too (security review of PR #437, I6a).
				o := Outcome{Status: http.StatusInternalServerError, Code: ErrorCodeInternal, Audit: audit.OutcomeFailed}
				outcome(o)
				rt.writeProblem(w, o.Status, "", o.AnswerCode())
				return
			}
		}
		items := make([]tenantItem, len(entries))
		for i, e := range entries {
			items[i] = tenantItem{TenantID: e.ID, State: "active", ProvisionedAt: e.ProvisionedAt.UTC()}
			if e.RetiredAt != nil {
				at := e.RetiredAt.UTC()
				items[i].State, items[i].RetiredAt = "retired", &at
			}
		}
		body, err := query.EncodePage(items, next)
		if err != nil {
			o := Outcome{Status: http.StatusInternalServerError, Code: ErrorCodeInternal, Audit: audit.OutcomeFailed}
			outcome(o)
			rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		outcome(Outcome{Status: http.StatusOK, Audit: audit.OutcomeOK})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}), nil
}

// recordListed writes the audit row ok of an allowed tenant list in a short transaction of the caller's tenant: the
// action list-tenants, the caller as the actor and the service-level resource (ST-SUP-RC27-OC16).
func (rt *Runtime) recordListed(ctx context.Context, req Request, resourceType string) error {
	cfg := rt.cfg
	e := audit.Event{
		TenantID: req.Tenant.ID(), ActorID: req.Principal.Subject().String(), ActorKind: actorKind(req.Principal),
		ActorIP: audit.Untrusted(req.ActorIP), UserAgent: audit.Untrusted(req.UserAgent),
		Action: ListTenantsCommand, Operation: ListTenantsCommand, ResourceType: resourceType, ResourceID: cfg.Service,
		Outcome: audit.OutcomeOK, RequestID: req.RequestID,
		Service: cfg.Service, ServiceVersion: cfg.ServiceVersion, DeclarationVersion: cfg.DeclarationVersion,
	}
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		e.TraceID, e.SpanID = span.TraceID().String(), span.SpanID().String()
	}
	tx, err := tenant.Begin(ctx, cfg.DB, req.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := cfg.Audit.Record(ctx, tx, req.Tenant, []audit.Event{e}); err != nil {
		rt.outcomeFailures.Add(1)
		rt.logOutcomeFailure(ctx, e)
		return err
	}
	return tenant.Commit(ctx, tx, req.Tenant)
}

// decideTenantList decides list_tenants on the service-level resource for the caller at the floor, in a read-only
// transaction of the caller's tenant (ST-SUP-RC27-OC16).
func decideTenantList(ctx context.Context, rt *Runtime, spec TenantListSpec, b Bound) (bool, error) {
	if spec.ServiceCursors != nil {
		resource, err := authz.ServiceResource(spec.ResourceType, rt.cfg.Service)
		if err != nil {
			return false, err
		}
		return rt.cfg.Authz.DecideServiceFor(ctx, b.Principal, ListTenantsPermission, resource)
	}
	tx, err := tenant.Begin(ctx, rt.cfg.DB, b.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	handle, err := rt.cfg.Authz.Bind(tx, b.Tenant, b.Principal, nil)
	if err != nil {
		return false, err
	}
	resource, err := authz.ServiceResource(spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return false, err
	}
	return handle.DecideService(ctx, ListTenantsPermission, resource)
}
