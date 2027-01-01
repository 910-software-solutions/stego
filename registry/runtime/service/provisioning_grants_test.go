package service

import (
	"bytes"
	"context"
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

	"github.com/910-software-solutions/stego/registry/runtime/account"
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
}

func newGrantsFixture(t *testing.T) *grantsFixture {
	t.Helper()
	endpoint, key := startSpiceDB(t)
	g := &grantsFixture{fixture: newFixture(t), spice: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}, declared: parts(nil, nil)}
	p := g.declared.Provisioning
	p.OperatorRelation, p.OpenerRelation, p.OpenersMayBeEveryone = "operator", "opener", true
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
	grants, err := ReadProvisioningGrants(Auth{}, g.declared)
	if err != nil {
		return &StepError{Step: StepSettings, Err: err}
	}
	m := g.migration(nil)
	m.WriteSchema = func(ctx context.Context, conn grpc.ClientConnInterface) error {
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

// person gives the account of the person sub of issuer, which it makes when the job made none.
func (g *grantsFixture) person(t *testing.T, issuer, sub string) (id string) {
	t.Helper()
	if err := g.admin.QueryRow("SELECT public.stego_ensure_account($1, $2)", issuer, sub).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// firstWrite runs act before the first write of the relationships goes out.
type firstWrite struct {
	grpc.ClientConnInterface
	act func()
}

func (c *firstWrite) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	if act := c.act; act != nil && strings.HasSuffix(method, "/WriteRelationships") {
		c.act = nil
		act()
	}
	return c.ClientConnInterface.Invoke(ctx, method, args, reply, opts...)
}

func TestProvisioningGrants(t *testing.T) {
	const issuer = "https://issuer.example"
	g := newGrantsFixture(t)
	name := g.declared.Service
	tuple := func(relation, issuer, sub string) string {
		return name + "#" + relation + "@user:" + g.person(t, issuer, sub)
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
		g.write(t, name, "operator", "user", g.person(t, issuer, "by-hand"), "", false)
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
		// The operators, one of another issuer; the one that a person wrote by hand is not in the list and goes. The
		// openers become two persons, in place of everyone, a group and a grant that ends.
		g.write(t, name, "opener", "service", name, "operator", false)
		g.write(t, name, "opener", "user", g.person(t, issuer, "bob"), "", true)
		t.Setenv(OperatorsSetting, `[{"subject": "ann"}, {"subject": "ann", "issuer": "https://next.example"}]`)
		t.Setenv(OpenersSetting, "")
		t.Setenv(OpenersFileSetting, writeFile(t, "openers.json", []byte(`[{"subject":"bob"},{"subject":"mallory"}]`)))
		text = logged(func() { g.migrate(t) })
		full := []string{tuple("operator", issuer, "ann"), tuple("operator", "https://next.example", "ann"), tuple("opener", issuer, "bob"), tuple("opener", issuer, "mallory")}
		want(t, full...)
		if !strings.Contains(text, `"relation":"operator","added":2,"removed":1,"everyone":false`) || !strings.Contains(text, `"relation":"opener","added":2,"removed":2,"everyone":false`) {
			t.Fatalf("the lines of the grants are %s", text)
		}
		for _, person := range []string{"ann", "bob", "mallory", "by-hand"} {
			if strings.Contains(text, person) || strings.Contains(text, g.person(t, issuer, person)) {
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

	t.Run("ST-SUP-RP14-LC15-T07 The job makes the account of each person of a list who has none, once, and one account with two sign-ins gets one grant", func(t *testing.T) {
		count := func() (n int) {
			t.Helper()
			if err := g.admin.QueryRow("SELECT count(*) FROM public.stego_sign_ins WHERE subject = 'newcomer'").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		t.Setenv(OpenersSetting, "none")
		t.Setenv(OperatorsSetting, `[{"subject":"newcomer"}]`)
		for range 2 {
			g.migrate(t)
			if n := count(); n != 1 {
				t.Fatalf("%d sign-ins of the person after the job, want 1", n)
			}
		}
		want(t, tuple("operator", issuer, "newcomer"))
		if _, err := g.admin.Exec(`INSERT INTO public.stego_sign_ins (issuer, subject, sign_in_id, account_id)
			SELECT 'https://next.example', subject, gen_random_uuid(), account_id FROM public.stego_sign_ins WHERE subject = 'newcomer'`); err != nil {
			t.Fatal(err)
		}
		t.Setenv(OperatorsSetting, `[{"subject":"newcomer"},{"subject":"newcomer","issuer":"https://next.example"}]`)
		g.migrate(t)
		want(t, tuple("operator", issuer, "newcomer"))
	})

	t.Run("ST-SUP-RP14-LC15-T08 A grant follows a sign-in that moves while the job writes, and a listed sign-in that was taken off gives a line", func(t *testing.T) {
		t.Setenv(OperatorsSetting, `[{"subject": "mover"}, {"subject": "leaver"}]`)
		grants, err := ReadProvisioningGrants(Auth{}, g.declared)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := g.admin.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		exec := func(statement string, args ...any) {
			t.Helper()
			if _, err := g.admin.Exec(statement, args...); err != nil {
				t.Fatal(err)
			}
		}
		to := g.person(t, issuer, "the account that stays")
		g.person(t, issuer, "leaver")
		exec("INSERT INTO public.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in) SELECT 'detached', account_id, sign_in_id, issuer, sha256(convert_to(issuer, 'UTF8') || '\\x00'::bytea || convert_to(subject, 'UTF8')) FROM public.stego_sign_ins WHERE subject = 'leaver'")
		exec("DELETE FROM public.stego_sign_ins WHERE subject = 'leaver'")
		moves := &firstWrite{ClientConnInterface: g.conn, act: func() { exec("UPDATE public.stego_sign_ins SET account_id = $1 WHERE subject = 'mover'", to) }}
		text := logged(func() {
			if err := grants.apply(context.Background(), moves, conn, g.migration(nil).OwnerRole, "public"); err != nil {
				t.Error(err)
			}
		})
		if got := g.person(t, issuer, "mover"); got != to {
			t.Fatalf("the sign-in opens %s, want %s", got, to)
		}
		for _, person := range []string{to, g.person(t, issuer, "leaver")} {
			if !slices.Contains(g.tuples(t), name+"#operator@user:"+person) {
				t.Errorf("the account %s has no grant: %q", person, g.tuples(t))
			}
		}
		if n := strings.Count(strings.Join(g.tuples(t), " "), "#operator@"); n != 2 {
			t.Errorf("%d persons are operators, want the two of the list", n)
		}
		if strings.Count(text, SignInTakenOffEvent) != 1 || !strings.Contains(text, `"place":2`) || strings.Contains(text, "leaver") {
			t.Errorf("the lines of the job are %s", text)
		}
		// A recovery that ended the sign-in gives the same line.
		exec("UPDATE public.stego_sign_in_changes SET change = 'ended' WHERE change = 'detached'")
		exec("DELETE FROM public.stego_sign_ins WHERE subject = 'leaver'")
		text = logged(func() {
			if err := grants.apply(context.Background(), g.conn, conn, g.migration(nil).OwnerRole, "public"); err != nil {
				t.Error(err)
			}
		})
		if strings.Count(text, SignInTakenOffEvent) != 1 || !strings.Contains(text, `"place":2`) {
			t.Errorf("the lines of the job after a recovery are %s", text)
		}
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
			"the same person twice":             {env: operators(`[{"subject":"zoe"},{"subject":"zoe","issuer":"https://issuer.example"}]`), names: OperatorsSetting},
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
			!strings.Contains(err.Error(), "the relation missing") || strings.Contains(err.Error(), g.person(t, issuer, "zoe")) {
			t.Fatalf("a relation that the schema lacks gave %v (%s), want a fault of the step %s", err, step.CauseClass(), StepProvisioningGrants)
		}
	})

	t.Run("ST-SUP-RP14-LC15-T03 One relation cannot hold the operators and the openers", func(t *testing.T) {
		p := *g.declared.Provisioning
		p.OpenerRelation = p.OperatorRelation
		if err := p.check(); err == nil {
			t.Fatal("the same relation for the two was taken")
		}
	})

	t.Run("ST-SUP-RP14-LC15-T01 The issuer of a person with none is the one that the declaration states", func(t *testing.T) {
		t.Setenv(IssuerSetting, "")
		_ = os.Unsetenv(IssuerSetting)
		t.Setenv(OperatorsSetting, `[{"subject":"ann"}]`)
		grants, err := ReadProvisioningGrants(Auth{Issuer: "https://declared.example"}, g.declared)
		if err != nil || len(grants.lists) != 1 || len(grants.lists[0].persons) != 1 || grants.lists[0].persons[0] != (account.SignIn{Issuer: "https://declared.example", Subject: "ann"}) {
			t.Fatalf("the declared issuer gave %+v and %v", grants, err)
		}
	})
}
