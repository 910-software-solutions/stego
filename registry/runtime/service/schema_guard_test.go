package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// guardServer is the one SpiceDB serve-testing container of the guard tests, which keeps a datastore of its own for
// each preshared key, so each case starts with an empty SpiceDB.
var guardServer struct {
	once           sync.Once
	name, endpoint string
	err            error
}

// guardSpiceDB gives the settings of an empty datastore of a real SpiceDB, and a connection to it.
func guardSpiceDB(t *testing.T) (SpiceDB, *grpc.ClientConn) {
	t.Helper()
	guardServer.once.Do(func() {
		if _, err := exec.LookPath("docker"); err != nil {
			guardServer.err = errors.New("docker is not on the PATH: this test needs a local SpiceDB container")
			return
		}
		tag := make([]byte, 6)
		_, _ = rand.Read(tag)
		guardServer.name = "stego-guard-spicedb-" + hex.EncodeToString(tag)
		if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", guardServer.name, "--memory", "256m", "--cpus", "1",
			"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-p", "127.0.0.1::50051", spiceDBImage, "serve-testing").CombinedOutput(); err != nil {
			guardServer.err = fmt.Errorf("start the SpiceDB container: %v: %s", err, out)
			return
		}
		pgtest.Reap("docker", guardServer.name)
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if out, err := exec.Command("docker", "port", guardServer.name, "50051/tcp").Output(); err == nil && len(out) > 0 {
				guardServer.endpoint = strings.TrimSpace(strings.Split(string(out), "\n")[0])
				return
			}
		}
		guardServer.err = errors.New("the SpiceDB container publishes no port")
	})
	if guardServer.err != nil {
		if os.Getenv(pgtest.NoContainersVariable) == "1" {
			t.Skip(guardServer.err)
		}
		t.Fatal(guardServer.err)
	}
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	settings := SpiceDB{Endpoint: guardServer.endpoint, Key: hex.EncodeToString(key), InsecureLoopback: true}
	conn, err := DialSpiceDB(settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		_, err := v1.NewSchemaServiceClient(conn).ReadSchema(context.Background(), &v1.ReadSchemaRequest{})
		if status.Code(err) == codes.NotFound {
			return settings, conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("the SpiceDB server gives no empty datastore: %v", err)
		}
	}
}

func stopGuardSpiceDB() {
	if guardServer.name != "" {
		_ = exec.Command("docker", "rm", "-f", guardServer.name).Run()
	}
}

// ownMark is the mark of the service of the guard tests, shop, and otherMark that of another service, back-office.
const (
	ownMark   = authz.ServiceMarkPrefix + "sshop"
	otherMark = authz.ServiceMarkPrefix + "sback_office"
)

// otherSchema is the schema of another service, with its mark, or as a release from before the marks wrote it.
func otherSchema(mark string) string {
	schema := "definition user {}\ndefinition invoice {\n\trelation payer: user\n}\n"
	if mark != "" {
		schema += "definition " + mark + " {}\n"
	}
	return schema
}

// guardCase is a job of the service shop on a new database and a new SpiceDB.
type guardCase struct {
	t        *testing.T
	f        *fixture
	conn     *grpc.ClientConn
	settings MigrationSettings
	// name is the name of the service shop in the schema of its next job, or empty when the name is the ID.
	name   string
	writes int
	logs   bytes.Buffer
}

// named gives the definition of a mark with the comment that holds the name of its service, as the generator writes it.
func named(name, mark string) string {
	definition := "definition " + mark + " {}\n"
	if name != "" {
		definition = "// Service name: " + name + "\n" + definition
	}
	return definition
}

// newGuardCase makes the case with served as the schema that SpiceDB serves, or none when served is empty.
func newGuardCase(t *testing.T, served string) *guardCase {
	t.Helper()
	spice, conn := guardSpiceDB(t)
	c := &guardCase{t: t, f: newFixture(t), conn: conn}
	c.settings = MigrationSettings{DatabaseURL: c.f.database, SpiceDB: spice}
	if served != "" {
		c.write(served)
	}
	previous, wait := slog.Default(), awaitSchema
	slog.SetDefault(slog.New(otel.NewSlogHandler(&c.logs)))
	// The wait for the quantized revisions of SpiceDB has tests of its own (ST-SUP-RP14-LC03-T30).
	awaitSchema = func(context.Context, grpc.ClientConnInterface, []string, authz.Token) error { return nil }
	t.Cleanup(func() { slog.SetDefault(previous); awaitSchema = wait })
	return c
}

func (c *guardCase) write(schema string) {
	c.t.Helper()
	if _, err := v1.NewSchemaServiceClient(c.conn).WriteSchema(context.Background(), &v1.WriteSchemaRequest{Schema: schema}); err != nil {
		c.t.Fatal(err)
	}
}

func (c *guardCase) served() string {
	c.t.Helper()
	response, err := v1.NewSchemaServiceClient(c.conn).ReadSchema(context.Background(), &v1.ReadSchemaRequest{})
	if status.Code(err) == codes.NotFound {
		return ""
	}
	if err != nil {
		c.t.Fatal(err)
	}
	return response.GetSchemaText()
}

// release puts the ledger into the database, as the migration job of an earlier release left it, with rows rows.
func (c *guardCase) release(rows int) {
	c.t.Helper()
	statements := []string{"SET ROLE " + c.f.owner, "CREATE SCHEMA IF NOT EXISTS stego_schema",
		"CREATE TABLE stego_schema.migrations (version text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now(), compatible_with text[])",
		fmt.Sprintf("INSERT INTO stego_schema.migrations (version, digest) SELECT 'v' || n, 'digest' FROM generate_series(1, %d) AS n", rows)}
	if _, err := c.f.admin.Exec(strings.Join(statements, ";\n") + ";\nRESET ROLE"); err != nil {
		c.t.Fatal(err)
	}
}

// run runs the job with the take-over setting.
func (c *guardCase) run(takeOver string) error {
	c.t.Helper()
	c.logs.Reset()
	c.writes = 0
	m := c.f.migration(nil)
	m.ServiceMark, m.Schema = ownMark, spiceSchema+"\n"+named(c.name, ownMark)
	m.WriteSchema = func(ctx context.Context, conn grpc.ClientConnInterface) error {
		c.writes++
		_, err := v1.NewSchemaServiceClient(conn).WriteSchema(ctx, &v1.WriteSchemaRequest{Schema: m.Schema})
		return err
	}
	settings := c.settings
	settings.SpiceDBTakeOver = takeOver
	return Migrate(context.Background(), settings, m)
}

// warnings gives the event names of the WARN lines of the last run.
func (c *guardCase) warnings() string {
	c.t.Helper()
	var events []string
	for _, line := range jobLines(c.t, &c.logs) {
		if line["severity"] == "WARN" {
			events = append(events, fmt.Sprint(line["event.name"]))
		}
	}
	return strings.Join(events, ",")
}

// refused checks that err is the refusal of the SpiceDB of service at step, after writes schema writes, and that
// SpiceDB still serves before.
func (c *guardCase) refused(err error, step, service string, writes int, before string) {
	c.t.Helper()
	var owner *SchemaOwnerError
	if !errors.As(err, &owner) || owner.Service != service || Stage(err) != "migrate."+step {
		c.t.Fatalf("the job gave %v at %s, want the refusal of the SpiceDB of %q at the step %s", err, Stage(err), service, step)
	}
	if got := c.served(); got != before || c.writes != writes {
		c.t.Fatalf("after the refusal the job had written the schema %d times, want %d, and SpiceDB serves\n%s\nwant\n%s", c.writes, writes, got, before)
	}
	var failure *StepError
	if !errors.As(err, &failure) || failure.FaultClass() != MigrateSchemaOwnerFault || failure.FaultObject() != "spicedb" || failure.CauseClass() != "refused" ||
		!strings.Contains(failure.FaultRemedy(), SpiceDBTakeOverSetting) {
		c.t.Fatalf("the refusal gives the failure record no fault, object, cause and remedy of its own: %v", err)
	}
	if !strings.Contains(err.Error(), "each service needs its own SpiceDB") || !strings.Contains(err.Error(), service) {
		c.t.Fatalf("the error %q does not name the service %q and say that each service needs its own SpiceDB", err, service)
	}
	value := service
	if value == "" {
		value = TakeOverNoService
	}
	told := false
	for _, line := range jobLines(c.t, &c.logs) {
		if line["event.name"] == StepRefusedEvent {
			told = strings.Contains(fmt.Sprint(line["message"]), SpiceDBTakeOverSetting+" to "+value+" ")
		}
	}
	if !told {
		c.t.Fatalf("no line %s gives the value %s of %s: %s", StepRefusedEvent, value, SpiceDBTakeOverSetting, c.logs.String())
	}
}

// untouched checks that the job made nothing in the database.
func (c *guardCase) untouched() {
	c.t.Helper()
	var tables int
	if err := c.f.admin.QueryRow(`SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`).Scan(&tables); err != nil || tables != 0 {
		c.t.Fatalf("the refused job left %d tables in the database (%v), want none", tables, err)
	}
}

// own checks that the job ended, wrote its schema twice and that SpiceDB serves it.
func (c *guardCase) own(err error, warnings string) {
	c.t.Helper()
	if err != nil {
		c.t.Fatalf("the job failed: %v", err)
	}
	if served := c.served(); c.writes != 2 || !strings.Contains(served, "definition "+ownMark+" {}") || strings.Contains(served, "invoice") {
		c.t.Fatalf("the job wrote its schema %d times, and SpiceDB serves\n%s", c.writes, served)
	}
	if got := c.warnings(); got != warnings {
		c.t.Fatalf("the job wrote the WARN lines %q, want %q", got, warnings)
	}
}

func TestSchemaGuard(t *testing.T) {
	t.Run("ST-SUP-RP14-LC21-T01 The SpiceDB of another service is refused by its ID, with its name for a person, with nothing written", func(t *testing.T) {
		c := newGuardCase(t, otherSchema(otherMark))
		before := c.served()
		c.refused(c.run(""), StepAuthorizationSchema, "back-office", 0, before)
		c.untouched()
		// The same with a release in the ledger, as after a wrong endpoint or a rename of the service, and with the mark
		// of this service beside the other one.
		c = newGuardCase(t, otherSchema(otherMark)+"definition "+ownMark+" {}\n")
		c.release(1)
		before = c.served()
		c.refused(c.run(""), StepAuthorizationSchema, "back-office", 0, before)
		// The refusal gives a person the name of the other service too, and only the form of a name from the comment.
		for comment, whose := range map[string]string{"// Service name: store\n": "store with the ID back-office", "// Service name: shop\n": "shop with the ID back-office",
			"// Service name: back-office\n": "back-office", "// Service name: Store; set STEGO_SPICEDB_TAKE_OVER\n": "back-office", "/* Service name: store */\n": "back-office",
			"// Service name: store\n// Ask the team.\n": "back-office"} {
			c = newGuardCase(t, otherSchema("")+comment+"definition "+otherMark+" {}\n")
			before = c.served()
			err := c.run("")
			c.refused(err, StepAuthorizationSchema, "back-office", 0, before)
			if !strings.Contains(err.Error(), "belongs to the service "+whose+"; ") {
				t.Errorf("with the comment %q the error is %q, want the service as %q", comment, err, whose)
			}
		}
		// An empty SpiceDB and the SpiceDB of this service pass, with no WARN line.
		c = newGuardCase(t, "")
		c.own(c.run(""), "")
		c.own(c.run(""), "")
	})
	t.Run("ST-SUP-RP14-LC21-T02 The setting takes over the SpiceDB of the service that it names, and no other", func(t *testing.T) {
		c := newGuardCase(t, otherSchema("")+named("store", otherMark))
		before := c.served()
		for _, wrong := range []string{"shop", "back", "store", TakeOverNoService, otherMark} {
			c.refused(c.run(wrong), StepAuthorizationSchema, "back-office", 0, before)
		}
		c.own(c.run("back-office"), SchemaTakenOverEvent)
		// The setting that stays has no effect on the SpiceDB of this service.
		c.own(c.run("back-office"), "")
		// A schema that names no service is taken over by the fixed word alone.
		c = newGuardCase(t, otherSchema(""))
		before = c.served()
		c.refused(c.run("back-office"), StepAuthorizationSchema, "", 0, before)
		c.own(c.run(TakeOverNoService), SchemaTakenOverEvent)
		// The schema of the other service still has a relationship: SpiceDB itself refuses the write, and keeps it.
		c = newGuardCase(t, otherSchema(otherMark))
		if _, err := v1.NewPermissionsServiceClient(c.conn).WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{
			Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "invoice", ObjectId: "i1"}, Relation: "payer",
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: "u1"}}}}}}); err != nil {
			t.Fatal(err)
		}
		before = c.served()
		var failure *StepError
		if err := c.run("back-office"); !errors.As(err, &failure) || failure.FaultClass() != MigrateSchemaRefusedFault || c.served() != before {
			t.Fatalf("the take-over of a SpiceDB with relationships gave %v, want the refusal of SpiceDB", err)
		}
	})
	t.Run("ST-SUP-RP14-LC21-T03 A schema that names no service is taken with one WARN line when the ledger holds a release, and refused at the first release, also when its failed job runs again", func(t *testing.T) {
		// The same service, deployed by a release from before the marks: its next release adopts the mark with no
		// setting, and the release after it finds it.
		c := newGuardCase(t, spiceSchema)
		c.release(1)
		c.own(c.run(""), SchemaAdoptedEvent)
		c.own(c.run(""), "")
		// The first release of a database: with no ledger, and with a ledger that no release has written to. The refused
		// job run again, as Kubernetes does, is refused again.
		c = newGuardCase(t, otherSchema(""))
		before := c.served()
		c.refused(c.run(""), StepAuthorizationSchema, "", 0, before)
		c.untouched()
		c.refused(c.run(""), StepAuthorizationSchema, "", 0, before)
		c = newGuardCase(t, otherSchema(""))
		c.release(0)
		before = c.served()
		c.refused(c.run(""), StepAuthorizationSchema, "", 0, before)
		// The first job of the database fails after it wrote its ledger rows, because another service wrote a schema that
		// names none. The same job run again does not take that schema: no release came to its end on the database.
		c = newGuardCase(t, "")
		stepped = func(step string, _ *sql.Conn) {
			if step == StepSchemaAgain {
				c.release(1)
				c.write(otherSchema(""))
				before = c.served()
			}
		}
		err := c.run("")
		stepped = nil
		c.refused(err, StepSchemaAgain, "", 1, before)
		c.refused(c.run(""), StepAuthorizationSchema, "", 0, before)
		// After a job that came to its end, a schema that names no service is the one of a release from before the marks,
		// such as after a roll back.
		c.own(c.run(TakeOverNoService), SchemaTakenOverEvent)
		c.write(spiceSchema)
		c.own(c.run(""), SchemaAdoptedEvent)
	})
	t.Run("ST-SUP-RP14-LC21-T04 The second write is checked too", func(t *testing.T) {
		for _, mark := range []string{otherMark, ""} {
			c := newGuardCase(t, "")
			var before string
			stepped = func(step string, _ *sql.Conn) {
				if step == StepSchemaAgain {
					// The ledger rows that the job itself wrote by now are no release before it.
					c.release(1)
					c.write(otherSchema(mark))
					before = c.served()
				}
			}
			err := c.run("")
			stepped = nil
			service := ""
			if mark != "" {
				service = "back-office"
			}
			c.refused(err, StepSchemaAgain, service, 1, before)
		}
	})
	t.Run("ST-SUP-RP14-LC21-T05 SpiceDB takes the marks of IDs of 1, 2 and 63 characters and with hyphens, and each gives its ID back", func(t *testing.T) {
		long := "a" + strings.Repeat("b-", 30) + "c9"
		marks := map[string]string{"x_a": "a", "sab": "ab", "sa_b": "a-b", "sa__b": "a--b", "sx": authz.ServiceMarkPrefix + "sx", "sx_a": "x-a",
			"s" + strings.ReplaceAll(long, "-", "_"): long, "s" + strings.Repeat("z", 63): strings.Repeat("z", 63)}
		_, conn := guardSpiceDB(t)
		seen := map[string]bool{}
		for form, id := range marks {
			mark := authz.ServiceMarkPrefix + form
			if got := authz.MarkedService(mark); got != id || seen[got] {
				t.Errorf("the mark %s names %q, want %q alone", mark, got, id)
			}
			seen[id] = true
			if form == "sx" {
				continue // No service has this mark: SpiceDB takes no name of two characters.
			}
			// SpiceDB gives the comment with the name back beside the mark, for a name of each length too.
			name := id
			if form == "sab" {
				name = ""
			}
			if _, err := v1.NewSchemaServiceClient(conn).WriteSchema(context.Background(), &v1.WriteSchemaRequest{Schema: "definition user {}\n// The last line of the author.\n\n" + named(name, mark)}); err != nil {
				t.Errorf("SpiceDB refuses the mark %s: %v", mark, err)
				continue
			}
			owner, err := authz.ReadSchemaOwner(context.Background(), conn)
			if err != nil || owner.Empty || len(owner.Marks) != 1 || owner.Marks[0] != (authz.ServiceMark{Definition: mark, Name: name}) {
				t.Errorf("SpiceDB serves the owner %+v (%v), want the mark %s with the name %q", owner, err, mark, name)
			}
		}
		// A mark of another form is its own name, so it is refused, and never read as the name of a service.
		for _, mark := range []string{"x_ab", "x_1", "s1ab", "sab_", "id_0f3", "s"} {
			if got := authz.MarkedService(authz.ServiceMarkPrefix + mark); got != authz.ServiceMarkPrefix+mark {
				t.Errorf("the unknown mark %s names the service %q", mark, got)
			}
		}
		if _, err := v1.NewSchemaServiceClient(conn).WriteSchema(context.Background(), &v1.WriteSchemaRequest{Schema: "caveat small(n int) { n < 3 }\n// definition " + ownMark + " {}\ndefinition user {}\n"}); err != nil {
			t.Fatal(err)
		}
		if owner, err := authz.ReadSchemaOwner(context.Background(), conn); err != nil || owner.Empty || len(owner.Marks) != 0 {
			t.Errorf("a mark in a comment gives the owner %+v (%v), want no mark", owner, err)
		}
	})
	t.Run("ST-SUP-RP14-LC21-T06 The setting takes the ID of a service, the fixed word or a mark, and refuses each other value by its name alone", func(t *testing.T) {
		t.Setenv(MigrationDatabaseURLSetting, "postgres://owner@db/app")
		t.Setenv(SpiceDBEndpointSetting, "spicedb.shop.svc:50051")
		t.Setenv(SpiceDBKeyFileSetting, writeFile(t, "spicedb.key", []byte("key\n")))
		for _, value := range []string{"", "a", "back-office", TakeOverNoService, authz.ServiceMarkPrefix + "id_0f3"} {
			t.Setenv(SpiceDBTakeOverSetting, value)
			if got, err := ReadMigrationSettings(); err != nil || got.SpiceDBTakeOver != value {
				t.Errorf("the value %q gives %q (%v)", value, got.SpiceDBTakeOver, err)
			}
		}
		for _, value := range []string{"1", "true!", "Back-Office", "back_office", "back-", "back-office ", "a\nb", strings.Repeat("a", 64), authz.ServiceMarkPrefix} {
			t.Setenv(SpiceDBTakeOverSetting, value)
			_, err := ReadMigrationSettings()
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != SpiceDBTakeOverSetting || StartStage(err) != "service.start.setting.spicedb-authz."+SpiceDBTakeOverSetting ||
				(len(value) > 2 && strings.Contains(err.Error(), value)) {
				t.Errorf("the value %q gives %v, want a refusal of the setting with no value", value, err)
			}
		}
	})
	t.Run("ST-SUP-RP14-LC21-T07 A service with a new name and the same ID keeps its SpiceDB, its running pods and its roll back, with no step of an operator", func(t *testing.T) {
		c := newGuardCase(t, "")
		c.own(c.run(""), "")
		first := spiceSchema + "\n" + named("", ownMark)
		provider, err := authz.NewSpiceDB(c.conn)
		if err != nil {
			t.Fatal(err)
		}
		// Two new names, the name that is the ID of another service, and the first name again after a roll back.
		for _, name := range []string{"store", "big-store", "back-office", ""} {
			c.name = name
			c.own(c.run(""), "")
			if served := c.served(); strings.Contains(served, "// Service name: ") != (name != "") || !strings.Contains(served, named(name, ownMark)) {
				t.Errorf("after the name %q SpiceDB serves\n%s", name, served)
			}
			// A pod of the first release, which runs on, still finds its own schema.
			gate, err := authz.NewSchemaGate(first, provider, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if !gate.Holds(context.Background()) {
				t.Errorf("after the name %q a pod of the release before no longer finds its schema", name)
			}
		}
	})
}
