package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// grantsSchema is the schema of the test service with the relations of the operators and the openers.
var grantsSchema = strings.Replace(spiceSchema, "	relation operator: user\n	permission create_order = operator\n",
	"	relation operator: user\n	relation opener: user | user:* | service#operator | user with expiration\n	relation watcher: user\n	permission create_order = operator\n", 1)

// grantsFixture runs the migration job of a service that declares the relations operator and opener.
type grantsFixture struct {
	*fixture
	spice    SpiceDB
	conn     *grpc.ClientConn
	declared Parts
	// auth is what the declaration states of the auth provider, and wrote, when it is set, runs at each write of the
	// schema.
	auth  Auth
	wrote func()
}

func newGrantsFixture(t *testing.T) *grantsFixture {
	t.Helper()
	endpoint, key := startSpiceDB(t)
	g := &grantsFixture{fixture: newFixture(t), spice: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}, declared: parts(nil, nil)}
	g.declared.Provisioning = &Provisioning{ResourceType: "service", Provision: "provision", Retire: "retire", AdminRelation: "admin",
		ProvisionRoute: "POST /api/v1/stego/tenants", RetireRoute: "POST /api/v1/stego/tenants/{tenantId}/retire",
		Open: "open_tenant", OpenRoute: "POST /api/v1/stego/my-tenants", OpenPerHour: 100,
		OperatorRelation: "operator", OpenerRelation: "opener", OpenersMayBeEveryone: true}
	conn, err := DialSpiceDB(g.spice)
	if err != nil {
		t.Fatal(err)
	}
	g.conn = conn
	t.Cleanup(func() {
		// The schema of the next test has no relation opener, which SpiceDB refuses while a tuple of it is there.
		_, err := v1.NewPermissionsServiceClient(conn).DeleteRelationships(context.Background(), &v1.DeleteRelationshipsRequest{
			RelationshipFilter: &v1.RelationshipFilter{ResourceType: "service"}})
		if err != nil {
			t.Errorf("delete the tuples of the test: %v", err)
		}
		_ = conn.Close()
	})
	for _, name := range []string{OperatorsSetting, OperatorsFileSetting, OpenersSetting, OpenersFileSetting} {
		t.Setenv(name, "")
	}
	t.Setenv(IssuerSetting, "https://issuer.example")
	g.migrate(t)
	return g
}

// job runs the migration job as the generated code does, with the settings of the environment.
func (g *grantsFixture) job() error {
	grants, err := ReadProvisioningGrants(g.auth, g.declared)
	if err != nil {
		return &StepError{Step: StepSettings, Err: err}
	}
	m := g.migration(nil)
	m.WriteSchema = func(ctx context.Context, conn grpc.ClientConnInterface) error {
		if g.wrote != nil {
			g.wrote()
		}
		_, err := v1.NewSchemaServiceClient(conn).WriteSchema(ctx, &v1.WriteSchemaRequest{Schema: "use expiration\n" + grantsSchema})
		return err
	}
	return Migrate(context.Background(), MigrationSettings{DatabaseURL: g.database, SpiceDB: g.spice, Grants: grants}, m)
}

func (g *grantsFixture) migrate(t *testing.T) {
	t.Helper()
	if err := g.job(); err != nil {
		t.Fatalf("the migration job: %v", err)
	}
}

// write touches the tuple <resource>#<relation>@<subject type>:<subject ID> by hand, as zed does.
func (g *grantsFixture) write(t *testing.T, id, relation, subjectType, subject, subjectRelation string, expires bool) {
	t.Helper()
	tuple := &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "service", ObjectId: id}, Relation: relation,
		Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: subjectType, ObjectId: subject}, OptionalRelation: subjectRelation}}
	if expires {
		tuple.OptionalExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
	}
	if _, err := v1.NewPermissionsServiceClient(g.conn).WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{
		Updates: []*v1.RelationshipUpdate{{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: tuple}}}); err != nil {
		t.Fatal(err)
	}
}

// tuples gives each tuple of the type service, sorted.
func (g *grantsFixture) tuples(t *testing.T) []string {
	t.Helper()
	stream, err := v1.NewPermissionsServiceClient(g.conn).ReadRelationships(context.Background(), &v1.ReadRelationshipsRequest{
		Consistency:        &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: "service"}})
	if err != nil {
		t.Fatal(err)
	}
	var tuples []string
	for {
		r, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			slices.Sort(tuples)
			return tuples
		}
		if err != nil {
			t.Fatal(err)
		}
		held := r.GetRelationship()
		text := fmt.Sprintf("%s#%s@%s:%s", held.GetResource().GetObjectId(), held.GetRelation(), held.GetSubject().GetObject().GetObjectType(), held.GetSubject().GetObject().GetObjectId())
		if relation := held.GetSubject().GetOptionalRelation(); relation != "" {
			text += "#" + relation
		}
		if held.GetOptionalExpiresAt() != nil {
			text += " expires"
		}
		tuples = append(tuples, text)
	}
}

func personID(issuer, sub string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(issuer)) + "|" + base64.RawURLEncoding.EncodeToString([]byte(sub))
}

func TestProvisioningGrants(t *testing.T) {
	const issuer = "https://issuer.example"
	g := newGrantsFixture(t)
	name := g.declared.Service
	tuple := func(relation, issuer, sub string) string {
		return name + "#" + relation + "@user:" + personID(issuer, sub)
	}
	want := func(t *testing.T, tuples ...string) {
		t.Helper()
		tuples = slices.Sorted(slices.Values(tuples))
		if got := g.tuples(t); !slices.Equal(got, tuples) {
			t.Fatalf("SpiceDB holds %q, want %q", got, tuples)
		}
	}
	logged := func(run func()) string {
		var logs bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		defer slog.SetDefault(previous)
		run()
		return logs.String()
	}

	t.Run("ST-SUP-RP14-LC15-T02 With no list the job reads and writes no grant", func(t *testing.T) {
		g.write(t, name, "operator", "user", personID(issuer, "by-hand"), "", false)
		text := logged(func() { g.migrate(t) })
		want(t, tuple("operator", issuer, "by-hand"))
		if strings.Contains(text, StepProvisioningGrants) || strings.Contains(text, GrantsEvent) {
			t.Fatalf("a job with no list has the step of the grants: %s", text)
		}
	})

	t.Run("ST-SUP-RP14-LC15-T01 The job makes each relation exactly its list, and a second run changes nothing", func(t *testing.T) {
		// Openers with no operator: the list of the operators stays as it is.
		t.Setenv(OpenersSetting, " everyone\n")
		text := logged(func() { g.migrate(t) })
		want(t, tuple("operator", issuer, "by-hand"), name+"#opener@user:*")
		if !strings.Contains(text, `"relation":"opener","added":1,"removed":0,"everyone":true`) || strings.Count(text, GrantsEvent) != 1 {
			t.Fatalf("the line of the openers is %s", text)
		}
		// Two operators, one with the issuer of the service; the one that a person wrote by hand is not in the list and goes. The
		// openers become two persons, in place of everyone, a group and a grant that ends.
		g.write(t, name, "opener", "service", name, "operator", false)
		g.write(t, name, "opener", "user", personID(issuer, "bob"), "", true)
		t.Setenv(OperatorsSetting, `[{"subject": "ann"}, {"subject": "dan", "issuer": "https://issuer.example"}]`)
		t.Setenv(OpenersSetting, "")
		t.Setenv(OpenersFileSetting, writeFile(t, "openers.json", []byte(`[{"subject":"bob"},{"subject":"mallory"}]`)))
		text = logged(func() { g.migrate(t) })
		full := []string{tuple("operator", issuer, "ann"), tuple("operator", issuer, "dan"), tuple("opener", issuer, "bob"), tuple("opener", issuer, "mallory")}
		want(t, full...)
		if !strings.Contains(text, `"relation":"operator","added":2,"removed":1,"everyone":false`) || !strings.Contains(text, `"relation":"opener","added":2,"removed":2,"everyone":false`) {
			t.Fatalf("the lines of the grants are %s", text)
		}
		for _, person := range []string{"ann", "dan", "bob", "mallory", "by-hand"} {
			if strings.Contains(text, person) || strings.Contains(text, base64.RawURLEncoding.EncodeToString([]byte(person))) {
				t.Errorf("the log names the person %s: %s", person, text)
			}
		}
		text = logged(func() { g.migrate(t) })
		want(t, full...)
		if strings.Count(text, `"added":0,"removed":0`) != 2 {
			t.Fatalf("the second run changed the grants: %s", text)
		}
		t.Setenv(OpenersFileSetting, "")
		t.Setenv(OpenersSetting, "none")
		g.migrate(t)
		want(t, full[0], full[1])
	})

	t.Run("ST-SUP-RP14-LC15-T07 A move of the sign-in provider keeps each operator that the deployment names", func(t *testing.T) {
		const next = "https://next.example"
		t.Setenv(OpenersSetting, `[{"subject": "bob"}]`)
		t.Setenv(OperatorsSetting, `[{"subject": "ann"}]`)
		g.migrate(t)
		held := []string{tuple("operator", issuer, "ann"), tuple("opener", issuer, "bob")}
		want(t, held...)

		// The provider moves, and the deployment states the first issuer as the known-as issuer.
		t.Setenv(IssuerSetting, next)
		t.Setenv(KnownAsSetting, issuer)
		t.Setenv(KnownAsForSetting, next)
		// A second move: the issuer between the two is the former one, whose end time is past.
		g.auth = Auth{Discovery: true, Component: "oidc-auth"}
		defer func() { g.auth = Auth{} }()
		t.Setenv(FormerIssuerSetting, "https://between.example")
		t.Setenv(FormerUntilSetting, "2026-01-01T00:00:00Z")
		for title, list := range map[string]string{
			"no issuer":          `[{"subject": "ann"}]`,
			"the present issuer": `[{"subject": "ann", "issuer": "https://next.example"}]`,
			"the first issuer":   `[{"subject": "ann", "issuer": "https://issuer.example"}]`,
			"the former issuer":  `[{"subject": "ann", "issuer": "https://between.example"}]`,
		} {
			t.Setenv(OperatorsSetting, list)
			text := logged(func() { g.migrate(t) })
			want(t, held...)
			if strings.Count(text, `"added":0,"removed":0`) != 2 {
				t.Fatalf("an operator with %s changed a grant: %s", title, text)
			}
		}

		// The two issuers of the service name one person, and a statement for another issuer changes nothing.
		t.Setenv(OperatorsSetting, `[{"subject": "ann"}, {"subject": "ann", "issuer": "https://next.example"}, {"subject": "zoe"}]`)
		refused := func(names string) {
			t.Helper()
			err := g.job()
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != names || strings.Contains(err.Error(), "ann") {
				t.Fatalf("the job gave %v, want a refusal that names %s and no person", err, names)
			}
			want(t, held...)
		}
		refused(OperatorsSetting)
		t.Setenv(OperatorsSetting, `[{"subject": "zoe"}]`)
		t.Setenv(IssuerSetting, "https://third.example")
		refused(KnownAsForSetting)

		// After a second move, an entry with the address between the two moves names nobody who can sign in, so the job
		// stops and the person keeps the grant.
		t.Setenv(KnownAsForSetting, "https://third.example")
		t.Setenv(OpenersSetting, "")
		t.Setenv(OperatorsSetting, `[{"subject": "ann", "issuer": "https://next.example"}]`)
		refused(OperatorsSetting)
		t.Setenv(OperatorsSetting, "")
		t.Setenv(OpenersSetting, `[{"subject": "bob"}, {"subject": "ann", "issuer": "https://next.example"}]`)
		refused(OpenersSetting)
	})

	t.Run("ST-SUP-RP14-LC15-T04 The job changes no other relation and no other resource", func(t *testing.T) {
		t.Setenv(OperatorsSetting, `[{"subject": "ann"}]`)
		t.Setenv(OpenersSetting, "everyone")
		g.migrate(t)
		others := []string{name + "#watcher@user:w", "other-svc#operator@user:x", "other-svc#opener@user:*", "YWNtZQ/" + name + "#operator@user:y"}
		g.write(t, name, "watcher", "user", "w", "", false)
		g.write(t, "other-svc", "operator", "user", "x", "", false)
		g.write(t, "other-svc", "opener", "user", "*", "", false)
		g.write(t, "YWNtZQ/"+name, "operator", "user", "y", "", false)
		t.Setenv(OperatorsSetting, `[{"subject": "bob"}]`)
		t.Setenv(OpenersSetting, "none")
		g.migrate(t)
		want(t, append(others, tuple("operator", issuer, "bob"))...)
	})

	t.Run("ST-SUP-RP14-LC15-T01 A list of more persons than one request holds is exact too", func(t *testing.T) {
		list := func(prefix string, n int) string {
			var persons []string
			for i := range n {
				persons = append(persons, fmt.Sprintf(`{"subject":"%s-%d"}`, prefix, i))
			}
			return "[" + strings.Join(persons, ",") + "]"
		}
		t.Setenv(OperatorsSetting, list("a", MaxGrantPersons))
		g.migrate(t)
		t.Setenv(OperatorsSetting, list("b", 2))
		g.migrate(t)
		t.Setenv(OperatorsSetting, "")
		held := slices.DeleteFunc(g.tuples(t), func(s string) bool { return !strings.HasPrefix(s, name+"#operator@") })
		if len(held) != 2 || !slices.Contains(held, tuple("operator", issuer, "b-0")) || !slices.Contains(held, tuple("operator", issuer, "b-1")) {
			t.Fatalf("%d operators after a list of %d and then of 2", len(held), MaxGrantPersons)
		}
	})

	t.Run("ST-SUP-RP14-LC15-T03 A list that the job cannot take is refused before it writes anything", func(t *testing.T) {
		before := g.tuples(t)
		long := strings.Repeat("s", maxGrantPart+1)
		many := "[" + strings.TrimSuffix(strings.Repeat(`{"subject":"x"},`, MaxGrantPersons+1), ",") + "]"
		type refusal struct {
			env   map[string]string
			names string
			parts func(*Parts)
		}
		operators := func(text string) map[string]string { return map[string]string{OperatorsSetting: text} }
		for title, c := range map[string]refusal{
			"an empty list of operators":        {env: operators(`[]`), names: OperatorsSetting},
			"everyone as an operator":           {env: operators("everyone"), names: OperatorsSetting},
			"none as an operator":               {env: operators("none"), names: OperatorsSetting},
			"a wildcard operator":               {env: operators(`[{"subject":"*"}]`), names: OperatorsSetting},
			"a wildcard opener in a list":       {env: map[string]string{OpenersSetting: `[{"subject":"*"}]`}, names: OpenersSetting},
			"an empty list of openers":          {env: map[string]string{OpenersSetting: `[]`}, names: OpenersSetting},
			"a word that is no list":            {env: map[string]string{OpenersSetting: "Everyone"}, names: OpenersSetting},
			"only space":                        {env: map[string]string{OpenersSetting: "  "}, names: OpenersSetting},
			"null":                              {env: operators("null"), names: OperatorsSetting},
			"an object":                         {env: operators(`{"subject":"zoe"}`), names: OperatorsSetting},
			"text after the list":               {env: operators(`[{"subject":"zoe"}] x`), names: OperatorsSetting},
			"an unknown member":                 {env: operators(`[{"subject":"zoe","role":"x"}]`), names: OperatorsSetting},
			"no subject":                        {env: operators(`[{"issuer":"https://issuer.example"}]`), names: OperatorsSetting},
			"a control character":               {env: operators(`[{"subject":"zoe\u0000"}]`), names: OperatorsSetting},
			"a long subject":                    {env: operators(`[{"subject":"` + long + `"}]`), names: OperatorsSetting},
			"a subject over the subject limit":  {env: operators(`[{"subject":"` + long[:300] + `"}]`), names: OperatorsSetting},
			"the same person twice":             {env: operators(`[{"subject":"zoe"},{"subject":"zoe","issuer":"https://issuer.example"}]`), names: OperatorsSetting},
			"another issuer":                    {env: operators(`[{"subject":"zoe","issuer":"https://next.example"}]`), names: OperatorsSetting},
			"the issuer with a slash":           {env: operators(`[{"subject":"zoe","issuer":"https://issuer.example/"}]`), names: OperatorsSetting},
			"no issuer but the one of an entry": {env: map[string]string{OperatorsSetting: `[{"subject":"zoe","issuer":"https://issuer.example"}]`, IssuerSetting: ""}, names: IssuerSetting},
			"too many persons":                  {env: operators(many), names: OperatorsSetting},
			"the setting and its file":          {env: map[string]string{OperatorsSetting: `[{"subject":"zoe"}]`, OperatorsFileSetting: "/tmp/x"}, names: OperatorsSetting},
			"a file that is not there":          {env: map[string]string{OperatorsFileSetting: "/no/such/file"}, names: OperatorsFileSetting},
			"no issuer at all":                  {env: map[string]string{OperatorsSetting: `[{"subject":"zoe"}]`, IssuerSetting: ""}, names: IssuerSetting},
			"good operators and bad openers":    {env: map[string]string{OperatorsSetting: `[{"subject":"zoe"}]`, OpenersSetting: "all"}, names: OpenersSetting},
			"operators with no relation":        {env: operators(`[{"subject":"zoe"}]`), names: OperatorsSetting, parts: func(p *Parts) { p.Provisioning.OperatorRelation = "" }},
			"openers with no relation":          {env: map[string]string{OpenersSetting: "none"}, names: OpenersSetting, parts: func(p *Parts) { p.Provisioning.OpenerRelation = "" }},
			"everyone with no wildcard allowed": {env: map[string]string{OpenersSetting: "everyone"}, names: OpenersSetting, parts: func(p *Parts) { p.Provisioning.OpenersMayBeEveryone = false }},
		} {
			t.Run(title, func(t *testing.T) {
				for name, value := range c.env {
					if value == "" {
						t.Setenv(name, "")
						_ = os.Unsetenv(name)
						continue
					}
					if strings.Contains(value, "\x00") {
						t.Fatal("the test cannot set a NUL")
					}
					t.Setenv(name, value)
				}
				one := *g
				provisioning := *g.declared.Provisioning
				one.declared.Provisioning = &provisioning
				if c.parts != nil {
					c.parts(&one.declared)
				}
				_, err := ReadProvisioningGrants(Auth{}, one.declared)
				var setting *SettingError
				if !errors.As(err, &setting) || setting.Variable != c.names || strings.Contains(err.Error(), "zoe") || strings.Contains(err.Error(), long[:20]) {
					t.Fatalf("the settings gave %v, want a refusal that names %s and no person", err, c.names)
				}
			})
		}
		t.Setenv(OperatorsSetting, `[]`)
		if err := g.job(); Stage(err) != "migrate."+StepSettings {
			t.Fatalf("the job gave %v, want a fault of the step %s", err, StepSettings)
		}
		if got := g.tuples(t); !slices.Equal(got, before) {
			t.Fatalf("the refused lists left %q, want %q", got, before)
		}
	})

	t.Run("ST-SUP-RP14-LC15-T03 A call to SpiceDB that fails names the relation and the class of the failure, and no person", func(t *testing.T) {
		t.Setenv(OperatorsSetting, `[{"subject":"zoe"}]`)
		one := *g
		provisioning := *g.declared.Provisioning
		provisioning.OperatorRelation = "missing"
		one.declared.Provisioning = &provisioning
		err := one.job()
		var step *StepError
		if !errors.As(err, &step) || step.Step != StepProvisioningGrants || !strings.HasPrefix(step.CauseClass(), "precondition_failed") || step.FaultClass() != MigrateSpiceDBFault ||
			!strings.Contains(err.Error(), "the relation missing") || strings.Contains(err.Error(), personID(issuer, "zoe")) {
			t.Fatalf("a relation that the schema lacks gave %v (%s), want a fault of the step %s", err, step.CauseClass(), StepProvisioningGrants)
		}
	})

	t.Run("ST-SUP-RP14-LC15-T03 One relation cannot hold the operators and the openers", func(t *testing.T) {
		p := *g.declared.Provisioning
		p.OpenerRelation = p.OperatorRelation
		if err := p.check(false); err == nil {
			t.Fatal("the same relation for the two was taken")
		}
	})

	t.Run("ST-SUP-RP14-LC15-T01 The issuer of a person with none is the one that the declaration states", func(t *testing.T) {
		t.Setenv(IssuerSetting, "")
		_ = os.Unsetenv(IssuerSetting)
		t.Setenv(OperatorsSetting, `[{"subject":"ann"}]`)
		grants, err := ReadProvisioningGrants(Auth{Issuer: "https://declared.example"}, g.declared)
		if err != nil || len(grants.lists) != 1 || len(grants.lists[0].persons) != 1 || grants.lists[0].persons[0].ID != personID("https://declared.example", "ann") {
			t.Fatalf("the declared issuer gave %+v and %v", grants, err)
		}
	})
}

// TestMigratePersonIssuer proves that a migration job that gives grants to persons stops before its first write when
// the person issuer of the settings is not the one of the database and nothing states why (ST-SUP-RP14-LC18).
func TestMigratePersonIssuer(t *testing.T) {
	const first, second, third = "https://issuer.example", "https://next.example", "https://third.example"
	ctx := context.Background()
	g := newGrantsFixture(t)
	name := g.declared.Service
	operator := func(issuer string) string { return name + "#operator@user:" + personID(issuer, "ann") }
	// started gives the person issuer of a start to the row, as New does as the runtime role.
	started := func(t *testing.T, issuer, replaces string) {
		t.Helper()
		db, err := sql.Open("pgx", g.runtimeURL())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := tenant.HoldPersonIssuer(ctx, db, "public", issuer, replaces); err != nil {
			t.Fatal(err)
		}
	}
	// run runs the job with its lines, and gives them with the names of its steps and the count of its schema writes.
	run := func(f *grantsFixture) (steps []string, writes int, logs string, err error) {
		var buffer bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buffer, nil)))
		stepped = func(step string, _ *sql.Conn) { steps = append(steps, step) }
		defer func() { stepped = nil; slog.SetDefault(previous) }()
		f.wrote = func() { writes++ }
		defer func() { f.wrote = nil }()
		err = f.job()
		return steps, writes, buffer.String(), err
	}
	passes := func(t *testing.T, f *grantsFixture, tuples ...string) {
		t.Helper()
		steps, writes, _, err := run(f)
		if err != nil || writes != 2 || steps[slices.Index(steps, StepLedgerCheck)+1] != StepPersonIssuer {
			t.Fatalf("the job gave %v with %d writes of the schema and the steps %v, want it to end, with %s before the first write", err, writes, steps, StepPersonIssuer)
		}
		if got := g.tuples(t); !slices.Equal(got, slices.Sorted(slices.Values(tuples))) {
			t.Fatalf("SpiceDB holds %q, want %q", got, tuples)
		}
	}
	refused := func(t *testing.T, what string, tuples ...string) {
		t.Helper()
		steps, writes, logs, err := run(g)
		var setting *SettingError
		if !errors.As(err, &setting) || setting.Variable != IssuerSetting || setting.Component != "oidc-auth" || Stage(err) != "migrate.person_issuer" {
			t.Fatalf("%s: the job gave %v at the stage %s, want a refusal of %s of oidc-auth at migrate.person_issuer", what, err, Stage(err), IssuerSetting)
		}
		if want := []string{StepOwnerRole, StepJobLock, StepLedgerCheck, StepPersonIssuer}; !slices.Equal(steps, want) || writes != 0 {
			t.Errorf("%s: the job ran the steps %v and wrote the schema %d times, want %v and no write", what, steps, writes, want)
		}
		if got := g.tuples(t); !slices.Equal(got, tuples) {
			t.Errorf("%s: SpiceDB holds %q, want %q", what, got, tuples)
		}
		var failure *StepError
		if !errors.As(err, &failure) || failure.FaultClass() != SettingFault || failure.FaultObject() != "stego_authn_issuer" {
			t.Fatalf("%s: the fault of the job is %v", what, err)
		}
		for _, name := range []string{KnownAsSetting, KnownAsForSetting, ReplacesSetting} {
			if !strings.Contains(failure.FaultRemedy(), name) {
				t.Errorf("%s: the remedy does not name %s: %s", what, name, failure.FaultRemedy())
			}
		}
		for _, value := range []string{".example", "ann", personID(first, "ann")} {
			if strings.Contains(err.Error()+failure.FaultRemedy()+logs, value) {
				t.Errorf("%s: the refusal or the log holds %s", what, value)
			}
		}
	}
	state := func(t *testing.T, issuer, knownAs, knownFor, replaces string) {
		t.Helper()
		t.Setenv(IssuerSetting, issuer)
		t.Setenv(KnownAsSetting, knownAs)
		t.Setenv(KnownAsForSetting, knownFor)
		t.Setenv(ReplacesSetting, replaces)
	}
	g.auth = Auth{Component: "oidc-auth"}
	t.Setenv(OperatorsSetting, `[{"subject": "ann"}]`)

	t.Run("ST-SUP-RP14-LC18-T05 A database of a release from before the person issuer row stops no job", func(t *testing.T) {
		if _, err := g.admin.ExecContext(ctx, `DROP TABLE public.stego_person_issuer`); err != nil {
			t.Fatal(err)
		}
		state(t, first, "", "", "")
		passes(t, g, operator(first))
	})

	t.Run("ST-SUP-RP14-LC18-T01 A changed issuer that nothing states stops the job before its first write, and each grant stays", func(t *testing.T) {
		started(t, first, "")
		state(t, first, "", "", "")
		passes(t, g, operator(first))
		state(t, second, "", "", "")
		refused(t, "another issuer", operator(first))
		state(t, second, "", "", third)
		refused(t, "a replaced issuer that the database does not hold", operator(first))
		state(t, second, third, second, "")
		refused(t, "another known-as issuer", operator(first))
		state(t, first+"/", "", "", "")
		refused(t, "the issuer with a slash", operator(first))
		// Openers with no person are refused too.
		state(t, second, "", "", "")
		t.Setenv(OperatorsSetting, "")
		t.Setenv(OpenersSetting, OpenersEveryone)
		refused(t, "everyone as the openers", operator(first))
		// With no grant to give, the job has no such step, and the start of the pod refuses the issuer.
		t.Setenv(OpenersSetting, "")
		if steps, _, _, err := run(g); err != nil || slices.Contains(steps, StepPersonIssuer) {
			t.Errorf("a job with no list gave %v and the steps %v", err, steps)
		}
	})

	t.Run("ST-SUP-RP14-LC18-T02 A planned change that the deployment states goes on", func(t *testing.T) {
		t.Setenv(OperatorsSetting, `[{"subject": "ann"}]`)
		state(t, second, first, second, "")
		passes(t, g, operator(first))
		// New persons: the job gives the grant to the new ID, before and after the first pod records the new issuer.
		state(t, second, "", "", first)
		passes(t, g, operator(second))
		// The first new pod fails, and the deployment sets the issuer back: the job gives the grant back.
		state(t, first, "", "", "")
		passes(t, g, operator(first))
		state(t, second, "", "", first)
		passes(t, g, operator(second))
		started(t, second, first)
		passes(t, g, operator(second))
		state(t, second, "", "", "")
		passes(t, g, operator(second))
		state(t, first, "", "", "")
		refused(t, "the replaced issuer", operator(second))
	})

	t.Run("ST-SUP-RP14-LC18-T04 An issuer that is not the declared one is refused before the job opens the database", func(t *testing.T) {
		g.auth.Issuer = second
		t.Setenv(OperatorsSetting, "")
		t.Setenv(OpenersSetting, OpenersEveryone)
		everyone := name + "#opener@user:*"
		state(t, first, "", "", "")
		steps, writes, _, err := run(g)
		var setting *SettingError
		if !errors.As(err, &setting) || setting.Variable != IssuerSetting || Stage(err) != "migrate.settings" || len(steps) != 0 || writes != 0 {
			t.Fatalf("the job gave %v after the steps %v", err, steps)
		}
		state(t, "", "", "", "")
		passes(t, g, operator(second), everyone)
		// With no issuer in the declaration and in the environment there is nothing to compare.
		g.auth.Issuer = ""
		if steps, _, _, err := run(g); err != nil || slices.Contains(steps, StepPersonIssuer) {
			t.Errorf("a job with no issuer gave %v and the steps %v", err, steps)
		}
	})

	// The last one, because the parts of the test service name the owner role of the last fixture.
	t.Run("ST-SUP-RP14-LC18-T03 A first install stops no job, nor does a corrected issuer before the first start", func(t *testing.T) {
		t.Setenv(OpenersSetting, OpenersNone)
		fresh := *g
		fresh.fixture = newFixture(t)
		state(t, first, "", "", "")
		passes(t, &fresh, operator(first))
		state(t, second, "", "", "")
		passes(t, &fresh, operator(second))
	})
}
