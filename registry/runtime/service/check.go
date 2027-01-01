package service

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/internal/opened"
	"github.com/910-software-solutions/stego/registry/runtime/outbox/kafkaoutbox"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// CheckArgument is the one argument of the service binary that checks the start and does not start the service, beside
// tenant.MigrationJob. It is an argument and no mode: a mode runs a part of the service, takes its settings and has its
// own Deployment, and the check runs no part and takes no setting.
const CheckArgument = "check"

// CheckConfig is what Check takes from the generated code: the settings of the verifier that the declaration states, the
// declared parts, what varies in the migration job, and how the process starts the worker and the controller modes that the
// declaration states.
type CheckConfig struct {
	Auth      Auth
	Parts     Parts
	Migration Migration
	// Start is the configuration of Start, with a Selection of the declared worker and controller modes; an empty
	// Selection checks neither.
	Start StartConfig
}

// The stand-ins of the values that only a deployment gives. None names a real host: the pools and the connection to
// SpiceDB refuse to open, and the brokers are at a loopback address that nothing dials.
const (
	checkIssuer      = "https://check.invalid"
	checkAudience    = "check"
	checkDatabaseURL = "postgres://check@127.0.0.1:1/check?sslmode=disable"
	checkBroker      = "127.0.0.1:1"
	checkTopic       = "check"
)

// CheckApart makes the process of the argument check one that has no setting of the machine: a process with a variable of its
// environment starts its own executable again with none, gives the output and the exit code of that process as its own,
// and ends. A process with no variable goes on. The package initialisation ran before main and can keep a value of a
// variable, such as a connection string, so a process that had one can write no panic value. The generated main calls it
// first.
func CheckApart() {
	if fault.Bare() {
		return
	}
	name, err := os.Executable()
	if err != nil {
		name = os.Args[0]
	}
	cmd := exec.Command(name, CheckArgument)
	cmd.Env = []string{}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		fmt.Fprintln(os.Stderr, "the check cannot start its own executable again with no environment: run it with env -i")
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 0 {
		os.Exit(1)
	}
	os.Exit(0)
}

// CheckEnvironment gives the whole process environment of the argument check: a stand-in for each of the few settings that
// the constructors of the service read there, those of the Kafka connection and the topic of each subscription of
// subscriptions. The generated main gives the check a process with no variable (CheckApart), sets these, and only then calls Check. So the
// check reads no setting of the machine that runs it, gives the same result on each machine, and no text that it writes can
// hold a value of a setting. The library changes nothing of the process itself (ST-STD-RUNTIME-R01).
func CheckEnvironment(subscriptions ...string) map[string]string {
	settings := map[string]string{
		// The lines of a start that has no fault stay out of the output, but for those of the telemetry.
		logLevelSetting: "error",
		// Lets the connection configuration of the adapter take checkDatabaseURL, which has no TLS and is never opened.
		"STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK": "1",
		kafkaoutbox.BrokersSetting:               checkBroker,
		kafkaoutbox.InsecureLoopbackSetting:      "1",
		kafkaoutbox.TopicSetting:                 checkTopic,
	}
	for _, subscription := range subscriptions {
		settings[kafkaoutbox.SubscriptionSetting(kafkaoutbox.ConsumerSubscriptionTopicSetting, subscription)] = checkTopic
	}
	return settings
}

// Check makes every part of the start of a service that needs no setting, with the functions that New, Start and Migrate
// run, and starts nothing: the declared parts, the verifier with the declared claims, the joined schema manifest, the texts
// of the migration job, the command, query and authorization runtimes, the provisioning, the outbox worker with every
// destination, the relay, the tickers, the consumers, the Kafka inboxes and the jobs of the controller. Its pools and its
// connection to SpiceDB refuse to open, so a part that reaches for the network fails the check and does not wait. The
// caller sets the process environment to CheckEnvironment first, registers its routes on the service that Check gives, and closes it.
//
// A refusal is a fault of the declaration with its class, its object, its remedy and its reason, and StartStage gives the
// stage where the real process would stop. The check is the test of a configuration by the program that runs it, before a
// release, as nginx -t is.
func Check(ctx context.Context, c CheckConfig) (_ *Service, err error) {
	const start = "component.stego-runtime.constructor[0]"
	refuse := func(stage string, err error) error {
		return &checkError{stage: stage, err: fault.Declared("start", "service", "", err)}
	}
	identifyLog(c.Parts.Service, "")
	s, err := checkSettings(c)
	if err != nil {
		return nil, refuse(start, err)
	}
	if err := checkDeclaration(s, c.Parts); err != nil {
		return nil, refuse(start, err)
	}
	keys := keySource(s)
	if err := keys.Check(); err != nil {
		return nil, refuse(start, fault.Declared("authentication", "key_source", "", err))
	}
	if _, err := c.Migration.plan(); err != nil {
		return nil, refuse("migrate."+StepSettings, err)
	}
	svc := &Service{parts: c.Parts, checking: true}
	defer func() {
		if err != nil {
			_ = svc.Close()
		}
	}()
	svc.pool, svc.auditDB, svc.chargeDB = closedPool(pgconn.PoolBounds{}), closedPool(pgconn.PoolBounds{}), closedPool(pgconn.PoolBounds{MaxOpen: chargeConnections})
	if svc.spice, err = closedConnection(); err != nil {
		return nil, refuse(start, err)
	}
	// A key set with no key: the verifier takes it and refuses every token.
	svc.keys = &keySets{of: []*authn.KeySet{{}}}
	limits, err := newLimits(c.Parts.Limits, c.Parts.SingleTenant, nil)
	if err != nil {
		return nil, refuse(start, err)
	}
	for _, wire := range []func() error{svc.wireQueue, svc.wireAuthz, svc.wireTelemetry, func() error { return svc.wireRuntimes(ctx, s, limits) }} {
		if err := wire(); err != nil {
			return nil, refuse(start, err)
		}
	}
	if len(c.Start.Selection) > 0 {
		c.Start.Workers = WorkerSettings{WorkerDatabaseURL: checkDatabaseURL, RelayDatabaseURL: checkDatabaseURL}
		w := &Workers{selection: c.Start.Selection}
		defer w.closePools()
		if _, err := svc.components(ctx, c.Start, w); err != nil {
			return nil, refuse("service.run", err)
		}
	}
	return svc, nil
}

// checkSettings gives the settings of the check: what the declaration states, and stand-ins for the rest.
func checkSettings(c CheckConfig) (_ Settings, err error) {
	stated := func(declared, standIn string) string {
		if declared != "" {
			return declared
		}
		return standIn
	}
	s := Settings{Issuer: stated(c.Auth.Issuer, checkIssuer), Audience: stated(c.Auth.Audience, checkAudience),
		KeyFile: c.Auth.KeyFile, KeyID: c.Auth.KeyID, Discovery: c.Auth.Discovery, CAFile: c.Auth.CAFile,
		Algorithms: c.Auth.Algorithms, SubjectClaim: c.Auth.SubjectClaim, AcceptIDToken: c.Auth.AcceptIDToken,
		Header: c.Auth.Header, RoleClaim: c.Auth.RoleClaim, CursorKey: make([]byte, query.MinCursorKey)}
	if !s.Discovery && s.KeyFile == "" {
		s.KeysURL = checkIssuer
	}
	if ringNeeded(c.Parts, nil) != nil {
		// The start reads the key ring from a file of the deployment. The key of the check seals nothing.
		if s.Ring, err = sealed.ParseRing([]byte("1 " + base64.StdEncoding.EncodeToString(make([]byte, sealed.KeySize)) + "\n")); err != nil {
			return s, err
		}
	}
	if c.Parts.Files != nil {
		s.Files, err = checkFiles(c.Parts)
	}
	return s, err
}

// checkFiles gives the settings of the files with the default places, a store that holds nothing and a scanner for each
// provider that a declared scan names.
func checkFiles(p Parts) (*FileSettings, error) {
	transfers, err := files.NewTransfers(0, 0, p.SingleTenant)
	if err != nil {
		return nil, err
	}
	if err := transfers.AddLarge(0, 0); err != nil {
		return nil, err
	}
	s := &FileSettings{Transfers: transfers, RowGone: files.RowGoneFor}
	if p.Files.ObjectStorage {
		s.Outside = &FileStoreSettings{stores: []files.Outside{checkedStore{}}, home: filesHomeOutside, above: files.MoveAbove}
	}
	for _, scan := range p.Files.Scans {
		s.Scanners = append(s.Scanners, checkedScanner{name: scan.Provider})
	}
	return s, nil
}

// checkedStore is the object storage of the check, which the check never calls but for its name and its settings.
type checkedStore struct{ files.Outside }

func (checkedStore) Name() string { return "check" }
func (checkedStore) Check(context.Context) (files.BucketState, error) {
	return files.BucketState{}, errClosed
}
func (checkedStore) Close() {}

// checkedScanner is the scanner name of the check, with the size that the scan provider of the runtime takes
// (ReadFileScanners).
type checkedScanner struct {
	files.Scanner
	name string
}

func (s checkedScanner) Name() string  { return s.name }
func (checkedScanner) MaxBytes() int64 { return files.ScanBytes }

// checkDeclaration refuses parts that lack a part (Parts.check), and a value of the declaration that the verifier refuses:
// it gives the verifier each declared value with sound values for the others, so the refusal names the key of the
// declaration. New runs it before it opens anything.
func checkDeclaration(s Settings, p Parts) error {
	if err := p.check(); err != nil {
		return fault.Declared("parts", "service", "", err)
	}
	if p.Workers.TenantSchema == "" {
		return fault.Declared("tenancy", "tenant_list", "", errors.New("service: the tenant provisioning needs the schema of the tenant list"))
	}
	if _, err := newLimits(p.Limits, p.SingleTenant, nil); err != nil {
		return fault.Declared("rate_limits", "rate_limits", "", err)
	}
	for _, declared := range []struct {
		object, remedy string
		set            func(*authn.Settings)
	}{
		{"error_type_base", "the verifier does not take the problem type base of the declaration: give error_type_base an absolute URL with a host and with no user, query or fragment, run stego apply and build the service again",
			func(v *authn.Settings) { v.ProblemType = p.ProblemType }},
		{"name", "the name of the service gives no problem code prefix of 1 to 32 letters and digits: change name, run stego apply and build the service again",
			func(v *authn.Settings) { v.ProblemCode = p.ProblemCode }},
		{"auth_provider.algorithms", "the verifier does not take the signing algorithms of the declaration: give each of RS256 and ES256 at most once, run stego apply and build the service again",
			func(v *authn.Settings) { v.Algorithms = s.Algorithms }},
		{"auth_provider.subject_claim", "the verifier does not take the subject claim of the declaration: give sub or oid, run stego apply and build the service again",
			func(v *authn.Settings) { v.SubjectClaim = s.SubjectClaim }},
		{"auth_provider.header", "the verifier does not take the token header of the declaration: give the name of an HTTP header field, run stego apply and build the service again",
			func(v *authn.Settings) { v.Header = s.Header }},
		{"auth_provider.role_claim", "the verifier does not take the role claim of the declaration: give a dotted path of claim names that the runtime takes, run stego apply and build the service again",
			func(v *authn.Settings) { v.RoleClaim = s.RoleClaim }},
	} {
		sound := authn.Settings{Issuer: checkIssuer, Audience: checkAudience, ProblemCode: "CHECK", Keys: &authn.KeySet{}}
		declared.set(&sound)
		if _, err := authn.New(sound); err != nil {
			return fault.Declared("authentication", declared.object, declared.remedy, err)
		}
	}
	return nil
}

// checkError is a refusal of Check with the stage where the process of a deployment would stop.
type checkError struct {
	stage string
	err   error
}

func (e *checkError) Error() string { return e.err.Error() }
func (e *checkError) Unwrap() error { return e.err }

// errClosed is the error of a connection that the check does not open.
var errClosed = errors.New("service: the check of the start opens no connection")

// closedConnector is the connector of a pool that opens no connection.
type closedConnector struct{}

func (closedConnector) Connect(context.Context) (driver.Conn, error) { return nil, errClosed }
func (closedConnector) Driver() driver.Driver                        { return closedDriver{} }

type closedDriver struct{}

func (closedDriver) Open(string) (driver.Conn, error) { return nil, errClosed }

// CheckDatabase gives a pool that opens no connection, for a part of the start outside Service that takes a pool, such as
// the purge job of the idempotency keys. Each statement on it fails.
func CheckDatabase() *sql.DB { return closedPool(pgconn.PoolBounds{}) }

// closedPool gives a pool with bounds that opens no connection, so each statement on it fails with errClosed. It is in the
// set of the pools that the runtimes take (tenant.Opened): that set keeps a pool out whose connection could keep the tenant
// of an earlier transaction, and this pool has no connection.
func closedPool(bounds pgconn.PoolBounds) *sql.DB {
	db := sql.OpenDB(closedConnector{})
	if bounds.MaxOpen > 0 {
		db.SetMaxOpenConns(bounds.MaxOpen)
	}
	opened.Remember(db)
	return db
}

// closedConnection gives a gRPC connection that dials nothing, so each call on it fails.
func closedConnection() (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:///check.invalid", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return nil, errClosed }))
}

// relationships gives the port that the relay writes through: SpiceDB, or the stand-in of the check.
func (svc *Service) relationships() authz.Relationships {
	if svc.checking {
		return checkedRelationships{Relationships: svc.provider, definitions: svc.parts.Definitions}
	}
	return svc.provider
}

// checkedRelationships is the port of the relay in the check. The relay writes its floor marker once at its start, so a
// service whose schema lacks the marker does not start (authz.Relay.Check): the stand-in writes nothing, and refuses a
// tuple of a definition that the authorization schema of the declaration does not hold.
type checkedRelationships struct {
	authz.Relationships
	definitions []string
}

func (c checkedRelationships) Touch(_ context.Context, tuples []authz.Tuple, _ []authz.Precondition) (authz.Token, error) {
	for _, tuple := range tuples {
		if !slices.Contains(c.definitions, tuple.Resource.Type) {
			return authz.Token{}, fmt.Errorf("service: the authorization schema of the declaration has no definition %s", tuple.Resource.Type)
		}
	}
	return authz.Token{}, nil
}
