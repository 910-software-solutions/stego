package tenant

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const directoryIssuer = "https://idp.corp.com"

// newDirectoryPG is newRolesPG with the accounts, the domains and the directories, and the tenant t1 of user:a with a
// connection, whose ID it gives.
func newDirectoryPG(t *testing.T) (*pgEnv, string) {
	t.Helper()
	env := newRolesPG(t)
	// The accounts are another package, which this one cannot import: the directory calls this one function of it.
	adminExec(t, env.ownerDB, `CREATE TABLE test_sign_ins (issuer text, subject text, account_id uuid);
CREATE FUNCTION public.stego_account_of(p_issuer text, p_subject text) RETURNS TABLE (o_account uuid, o_sign_in uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT account_id, account_id FROM public.test_sign_ins WHERE issuer = p_issuer AND subject = p_subject $$`)
	for range 2 {
		domains, err := DomainsMigration("public", env.runtime, "admin")
		if err != nil {
			t.Fatal(err)
		}
		directory, err := DirectoryMigration("public", env.runtime, "admin", true)
		if err != nil {
			t.Fatal(err)
		}
		adminExec(t, env.ownerDB, domains)
		adminExec(t, env.ownerDB, directory)
	}
	if ready, err := DirectoryReady(context.Background(), env.runtimeDB, "public"); err != nil || !ready {
		t.Fatalf("the directories are ready: %t, %v", ready, err)
	}
	env.admins(t, "t1", "user:a")
	return env, env.connect(t, "t1")
}

func (e *pgEnv) must(t *testing.T, id string, hook func(ctx context.Context, q Querier, tenant Tenant) error) {
	t.Helper()
	if err := e.change(t, id, hook); err != nil {
		t.Fatal(err)
	}
}

func (e *pgEnv) connect(t *testing.T, id string) string {
	t.Helper()
	d := Directory{ID: uuid.NewString(), Issuer: directoryIssuer, Company: "corp", MadeBy: "user:a", DirectorySettings: DirectorySettings{DefaultRole: "editor"}}
	e.must(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		return ConnectDirectory(ctx, q, "public", tenant, d)
	})
	return d.ID
}

// sent is the person sub as the directory sends them.
func sent(sub string, active bool) DirectoryUser {
	return DirectoryUser{ID: uuid.NewSHA1(uuid.Nil, []byte(sub)).String(), ExternalID: sub, UserName: sub + "@corp.com", NameKey: sub + "@corp.com", EmailKey: sub + "@corp.com",
		Active: active, Attributes: json.RawMessage(`{"displayName": "` + sub + `"}`), SignIn: directorySignIn(sub)}
}

func directorySignIn(sub string) [SignInDigestSize]byte {
	return sha256.Sum256([]byte(directoryIssuer + "\x00" + sub))
}

// put sends u, and sets each member right as the command runtime does.
func (e *pgEnv) put(t *testing.T, id, directory string, u DirectoryUser, made bool) error {
	return e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		if err := PutDirectoryUser(ctx, q, "public", tenant, directory, "user", u, made); err != nil {
			return err
		}
		return settle(ctx, q, tenant)
	})
}

func settle(ctx context.Context, q Querier, tenant Tenant) error {
	drifted, err := Drift(ctx, q, "public", tenant, []string{"editor", "manager"}, 100)
	if err != nil {
		return err
	}
	for _, d := range drifted {
		if d.Out {
			err = EndByDirectory(ctx, q, "public", tenant, d.Person)
		} else {
			_, err = GrantByDirectory(ctx, q, "public", tenant, d.Person, d.Roles, false)
		}
		if err != nil {
			return err
		}
	}
	_, err = RaiseBackup(ctx, q, "public", tenant)
	return err
}

// visit is the join of who with the sign-in sub of the company.
func (e *pgEnv) visit(t *testing.T, id, who, sub, company string) error {
	return e.change(t, id, func(ctx context.Context, q Querier, tenant Tenant) error {
		j := DirectoryJoiner{SignIn: directorySignIn(sub), Company: company, Person: who}
		in, err := DirectoryOpens(ctx, q, "public", tenant, j, []string{"editor", "manager"})
		if err != nil {
			return err
		}
		came := newcomer(who, "")
		came.Digest = j.SignIn
		already, err := Admit(ctx, q, "public", tenant, Admission{Newcomer: came, Way: ByDirectory, Source: in.Record, Roles: in.Roles, MaxMembers: 100})
		if err != nil {
			return err
		}
		if _, err := GrantByDirectory(ctx, q, "public", tenant, who, in.Roles, !already); err != nil {
			return err
		}
		if in.AdminAgain {
			return AdminAgain(ctx, q, "public", tenant, who)
		}
		return nil
	})
}

func TestDirectory(t *testing.T) {
	ctx := context.Background()
	group := func(t *testing.T, env *pgEnv, directory, id string, c GroupChange, roles ...string) {
		t.Helper()
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			if err := PutDirectoryGroup(ctx, q, "public", tenant, directory, id, c, true); err != nil {
				return err
			}
			if err := SetGroupRoles(ctx, q, "public", tenant, id, roles); err != nil {
				return err
			}
			return settle(ctx, q, tenant)
		})
	}
	name := "Group"
	t.Run("ST-SUP-RP04-LC18-T01 A person of the directory waits, comes in by their own sign-in once, and no other sign-in opens the record", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		if err := env.put(t, "t1", d, sent("bob", true), true); err != nil {
			t.Fatal(err)
		}
		if got := env.listed(t, "t1"); got != "user:a=admin" {
			t.Fatalf("the record made a member: %q", got)
		}
		for what, err := range map[string]error{"another subject": env.visit(t, "t1", "user:x", "eve", "corp"), "another company of the issuer": env.visit(t, "t1", "user:x", "bob", "evil"),
			"no company": env.visit(t, "t1", "user:x", "bob", "")} {
			if !errors.Is(err, ErrNotOpen) {
				t.Errorf("%s gave %v, want ErrNotOpen", what, err)
			}
		}
		if err := env.visit(t, "t1", "user:b", "bob", "corp"); err != nil {
			t.Fatal(err)
		}
		// Another account with the same sign-in digest cannot take the bound record.
		if err := env.visit(t, "t1", "user:x", "bob", "corp"); !errors.Is(err, ErrNotOpen) {
			t.Errorf("a second account gave %v, want ErrNotOpen", err)
		}
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=editor" {
			t.Errorf("the members are %q", got)
		}
	})
	t.Run("ST-SUP-RP04-LC18-T01 Whom the directory ends is out at once, stays out by each way in, and comes back when the directory or a later invitation says so", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		if err := errors.Join(env.put(t, "t1", d, sent("bob", true), true), env.visit(t, "t1", "user:b", "bob", "corp"), env.put(t, "t1", d, sent("bob", false), false)); err != nil {
			t.Fatal(err)
		}
		if got := env.listed(t, "t1"); got != "user:a=admin" {
			t.Fatalf("the members are %q", got)
		}
		byDomain := admission("user:b")
		byDomain.Digest = directorySignIn("bob")
		other := admission("user:new")
		other.Digest = directorySignIn("bob")
		for what, a := range map[string]Admission{"the domain": byDomain, "a new account": other} {
			if _, err := env.admit(t, "t1", a); !errors.Is(err, ErrBlocked) {
				t.Errorf("%s gave %v, want ErrBlocked", what, err)
			}
		}
		if err := env.visit(t, "t1", "user:b", "bob", "corp"); !errors.Is(err, ErrNotOpen) {
			t.Errorf("the directory gave %v, want ErrNotOpen", err)
		}
		if err := errors.Join(env.put(t, "t1", d, sent("bob", true), false), env.visit(t, "t1", "user:b", "bob", "corp")); err != nil {
			t.Fatal(err)
		}
		// The delete leaves the digest alone.
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			if err := EndByDirectory(ctx, q, "public", tenant, "user:b"); err != nil {
				return err
			}
			return DropDirectoryUser(ctx, q, "public", tenant, d, sent("bob", true).ID)
		})
		if _, err := env.admit(t, "t1", byDomain); !errors.Is(err, ErrBlocked) || env.count(t, "SELECT count(*) FROM stego_directory_users") != 0 {
			t.Errorf("after the delete the domain gave %v, or the record stays", err)
		}
	})
	t.Run("ST-SUP-RP04-LC18-T01 A block of an administrator holds against the directory, and an invitation after the end holds against an old end", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		if err := errors.Join(env.put(t, "t1", d, sent("bob", true), true), env.visit(t, "t1", "user:b", "bob", "corp")); err != nil {
			t.Fatal(err)
		}
		env.remove(t, "t1", "user:b")
		if err := env.put(t, "t1", d, sent("bob", true), false); err != nil {
			t.Fatal(err)
		}
		if err := env.visit(t, "t1", "user:b", "bob", "corp"); !errors.Is(err, ErrNotOpen) {
			t.Errorf("the directory gave %v after a removal by an administrator, want ErrNotOpen", err)
		}
		if err := env.put(t, "t1", d, sent("bob", false), false); err != nil {
			t.Fatal(err)
		}
		env.invite(t, "t1", "user:a", "s", "manager")
		if _, err := env.accept(t, "user:b", "s", 100); err != nil {
			t.Fatal(err)
		}
		env.must(t, "t1", settle)
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=manager" {
			t.Errorf("the members are %q", got)
		}
		if err := env.put(t, "t1", d, sent("bob", false), false); err != nil || env.listed(t, "t1") != "user:a=admin" {
			t.Errorf("a new end gave %v and left %q", err, env.listed(t, "t1"))
		}
	})
	t.Run("ST-SUP-RP04-LC18-T01 A member who was there is bound when the directory sends them, so its end counts", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		account := uuid.NewString()
		adminExec(t, env.ownerDB, "INSERT INTO test_sign_ins VALUES ('"+directoryIssuer+"', 'bob', '"+account+"')")
		if _, err := env.admit(t, "t1", admission("user:"+account)); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(env.setRoles(t, "t1", "user:"+account, "manager"), env.put(t, "t1", d, sent("bob", true), true)); err != nil {
			t.Fatal(err)
		}
		if got := env.listed(t, "t1"); !strings.Contains(got, account+"=editor+manager") {
			t.Fatalf("the members are %q", got)
		}
		if err := env.put(t, "t1", d, sent("bob", false), false); err != nil || env.listed(t, "t1") != "user:a=admin" {
			t.Errorf("the end gave %v and left %q", err, env.listed(t, "t1"))
		}
	})
	t.Run("ST-SUP-RP04-LC18-T02 A group gives and takes its roles, takes no role by hand, and gives the admin role only with the switch", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		bob, id := sent("bob", true), uuid.NewString()
		if err := errors.Join(env.put(t, "t1", d, bob, true), env.visit(t, "t1", "user:b", "bob", "corp"), env.setRoles(t, "t1", "user:b", "editor", "manager")); err != nil {
			t.Fatal(err)
		}
		group(t, env, d, id, GroupChange{Name: &name, Add: []string{bob.ID}}, "manager", "admin")
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=editor+manager" {
			t.Fatalf("with the switch off the members are %q", got)
		}
		set := func(on bool) {
			env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
				if err := SetDirectory(ctx, q, "public", tenant, DirectorySettings{DefaultRole: "editor", GivesAdmin: on}); err != nil {
					return err
				}
				return settle(ctx, q, tenant)
			})
		}
		set(true)
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=admin+editor+manager" {
			t.Fatalf("with the switch on the members are %q", got)
		}
		set(false)
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			if err := DropDirectoryGroup(ctx, q, "public", tenant, d, id); err != nil {
				return err
			}
			return settle(ctx, q, tenant)
		})
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=editor+manager" {
			t.Errorf("after the end of the group the members are %q", got)
		}
	})
	t.Run("ST-SUP-RP04-LC20-T01 The last administrator goes too: the backup persons rise in order, and a mistake of the directory heals itself", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		for _, sub := range []string{"ann", "bob", "cid"} {
			if err := errors.Join(env.put(t, "t1", d, sent(sub, true), true), env.visit(t, "t1", "user:"+sub, sub, "corp")); err != nil {
				t.Fatal(err)
			}
		}
		env.admins(t, "t1", "user:ann")
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			if err := SetBackups(ctx, q, "public", tenant, []string{"user:nobody"}); !errors.Is(err, ErrNoMember) {
				t.Errorf("a backup person who is no member gave %v", err)
			}
			return SetBackups(ctx, q, "public", tenant, []string{"user:bob", "user:cid"})
		})
		for _, step := range []struct{ sub, want string }{{"ann", "user:bob=admin+editor user:cid=editor"}, {"bob", "user:cid=admin+editor"}, {"cid", ""}} {
			if err := env.put(t, "t1", d, sent(step.sub, false), false); err != nil {
				t.Fatal(err)
			}
			if got := env.listed(t, "t1"); got != step.want {
				t.Fatalf("after the end of %s the members are %q, want %q", step.sub, got, step.want)
			}
		}
		for _, sub := range []string{"bob", "ann"} {
			if err := errors.Join(env.put(t, "t1", d, sent(sub, true), false), env.visit(t, "t1", "user:"+sub, sub, "corp")); err != nil {
				t.Fatal(err)
			}
		}
		if got := env.listed(t, "t1"); got != "user:ann=editor user:bob=admin+editor" {
			t.Errorf("after the directory took it back the members are %q", got)
		}
	})
	t.Run("ST-SUP-RP04-LC18-T03 A secret opens its own tenant until it ends, two are the most, and a token ends with its secret", func(t *testing.T) {
		env, _ := newDirectoryPG(t)
		digest := func(text string) [SecretDigestSize]byte { return sha256.Sum256([]byte(text)) }
		ids := []string{uuid.NewString(), uuid.NewString(), uuid.NewString()}
		for i, id := range ids {
			err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
				return AddDirectorySecret(ctx, q, "public", tenant, id, digest(id), "user:a")
			})
			if (i < 2) != (err == nil) || i == 2 && !errors.Is(err, ErrDirectoryLimit) {
				t.Fatalf("the secret %d gave %v", i, err)
			}
		}
		key, err := DirectoryBySecret(ctx, env.runtimeDB, "public", digest(ids[0]))
		if err != nil || key.Tenant.ID() != "t1" || key.Issuer != directoryIssuer || key.Secret != ids[0] {
			t.Fatalf("the secret gave %+v, %v", key, err)
		}
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			return AddDirectoryToken(ctx, q, "public", key, uuid.NewString(), digest("token"), time.Hour)
		})
		if key, err := DirectoryBySecret(ctx, env.runtimeDB, "public", digest("token")); err != nil || key.Secret != ids[0] {
			t.Errorf("the token gave %+v, %v", key, err)
		}
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			return EndDirectorySecret(ctx, q, "public", tenant, ids[0])
		})
		for _, text := range []string{ids[0], "token", "unknown"} {
			if _, err := DirectoryBySecret(ctx, env.runtimeDB, "public", digest(text)); !errors.Is(err, ErrNoDirectory) {
				t.Errorf("%s gave %v, want ErrNoDirectory", text, err)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC18-T03 One tenant sees and changes nothing of the directory of another, also with the ID of its connection", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		env.admins(t, "t2", "user:z")
		env.connect(t, "t2")
		if err := env.put(t, "t1", d, sent("bob", true), true); err != nil {
			t.Fatal(err)
		}
		bob, id := sent("bob", true), uuid.NewString()
		group(t, env, d, id, GroupChange{Name: &name, Add: []string{bob.ID}}, "manager")
		env.must(t, "t2", func(ctx context.Context, q Querier, tenant Tenant) error {
			if users, total, err := DirectoryUsers(ctx, q, "public", tenant, d, DirectoryFilter{Limit: 10}); err != nil || total != 0 || len(users) != 0 {
				t.Errorf("t2 reads %d people, %v", total, err)
			}
			if groups, total, err := DirectoryGroups(ctx, q, "public", tenant, d, DirectoryFilter{Limit: 10}); err != nil || total != 0 || len(groups) != 0 {
				t.Errorf("t2 reads %d groups, %v", total, err)
			}
			if members, err := DirectoryGroupMembers(ctx, q, "public", tenant, d, []string{id}); err != nil || len(members) != 0 {
				t.Errorf("t2 reads %v, %v", members, err)
			}
			for what, err := range map[string]error{
				"put user":    PutDirectoryUser(ctx, q, "public", tenant, d, "user", sent("bob", false), false),
				"drop user":   DropDirectoryUser(ctx, q, "public", tenant, d, bob.ID),
				"put group":   PutDirectoryGroup(ctx, q, "public", tenant, d, id, GroupChange{Reset: true}, false),
				"drop group":  DropDirectoryGroup(ctx, q, "public", tenant, d, id),
				"group roles": SetGroupRoles(ctx, q, "public", tenant, id, []string{"editor"}),
			} {
				if !errors.Is(err, ErrNoDirectory) {
					t.Errorf("%s gave %v, want ErrNoDirectory", what, err)
				}
			}
			return nil
		})
		for _, table := range []string{"stego_directories", "stego_directory_secrets", "stego_directory_users", "stego_directory_groups", "stego_directory_group_members", "stego_directory_grants", "stego_backup_persons"} {
			if _, err := env.runtimeDB.ExecContext(ctx, "SELECT 1 FROM "+table); err == nil {
				t.Errorf("the runtime role reads %s", table)
			}
		}
		for _, function := range directoryInner {
			var may bool
			if err := env.ownerDB.QueryRowContext(ctx, "SELECT has_function_privilege('"+env.runtime+"', 'public."+function+"', 'EXECUTE')").Scan(&may); err != nil || may {
				t.Errorf("the runtime role may call %s: %t, %v", function, may, err)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC18-T04 The end of the connection deletes each name and secret and keeps the members, and a retired tenant keeps nothing", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		if err := errors.Join(env.put(t, "t1", d, sent("bob", true), true), env.visit(t, "t1", "user:b", "bob", "corp")); err != nil {
			t.Fatal(err)
		}
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			if came, err := DirectoryMembers(ctx, q, "public", tenant, "", 10); err != nil || !slices.Equal(came, []string{"user:b"}) {
				t.Errorf("the members of the directory are %v, %v", came, err)
			}
			return Disconnect(ctx, q, "public", tenant)
		})
		if got := env.listed(t, "t1"); got != "user:a=admin user:b=editor" || env.count(t, "SELECT count(*) FROM stego_directory_users") != 0 {
			t.Errorf("the members are %q, or a record stays", got)
		}
		d = env.connect(t, "t1")
		if err := env.put(t, "t1", d, sent("bob", true), true); err != nil {
			t.Fatal(err)
		}
		if err := Retire(ctx, env.runtimeDB, "public", mustRequested(t, "t1"), []Hook{func(ctx context.Context, q Querier, tenant Tenant) error { return EndMembers(ctx, q, "public", tenant) }}); err != nil {
			t.Fatal(err)
		}
		if n := env.count(t, "SELECT (SELECT count(*) FROM stego_directories) + (SELECT count(*) FROM stego_directory_users) + (SELECT count(*) FROM stego_members)"); n != 0 {
			t.Errorf("a retired tenant keeps %d rows", n)
		}
	})
	t.Run("ST-SUP-RP04-LC18-T01 A disable whose transaction began before a join, and that comes after it, ends the place", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		if err := env.put(t, "t1", d, sent("bob", true), true); err != nil {
			t.Fatal(err)
		}
		env.invite(t, "t1", "user:a", "s", "editor")
		target := mustRequested(t, "t1")
		// The time of a transaction is that of its start, before the join.
		tx, err := Begin(ctx, env.runtimeDB, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		q := querier{tx: tx}
		var began time.Time
		if err := q.QueryRowContext(ctx, "SELECT now()").Scan(&began); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte("s"))
		if err := env.change(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			who := newcomer("user:b", "")
			who.Digest = directorySignIn("bob")
			_, err := Accept(ctx, q, "public", tenant, digest, who, []string{"editor"}, 100)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(PutDirectoryUser(ctx, q, "public", target, d, "user", sent("bob", false), false), settle(ctx, q, target), tx.Commit()); err != nil {
			t.Fatal(err)
		}
		if got := env.listed(t, "t1"); got != "user:a=admin" {
			t.Errorf("the members are %q", got)
		}
		// The block of the end is also later than an invitation that was open then.
		env.invite(t, "t1", "user:a", "later", "editor")
		if _, err := env.accept(t, "user:b", "later", 100); err != nil {
			t.Errorf("an invitation after the end gave %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC18-T01 Two records never share a user name or a sign-in, and a new external ID ends the binding", func(t *testing.T) {
		env, d := newDirectoryPG(t)
		if err := errors.Join(env.put(t, "t1", d, sent("bob", true), true), env.visit(t, "t1", "user:b", "bob", "corp")); err != nil {
			t.Fatal(err)
		}
		sameName, sameID := sent("eve", true), sent("eve", true)
		sameName.NameKey, sameID.SignIn, sameID.ExternalID = "bob@corp.com", directorySignIn("bob"), "bob"
		for _, u := range []DirectoryUser{sameName, sameID} {
			if err := env.put(t, "t1", d, u, true); !errors.Is(err, ErrDirectoryExists) {
				t.Errorf("a second record gave %v, want ErrDirectoryExists", err)
			}
		}
		moved := sent("eve", true)
		moved.ID = sent("bob", true).ID
		env.must(t, "t1", func(ctx context.Context, q Querier, tenant Tenant) error {
			// The caller ends the member of the record before, because the record is another person now.
			if err := EndByDirectory(ctx, q, "public", tenant, "user:b"); err != nil {
				return err
			}
			return PutDirectoryUser(ctx, q, "public", tenant, d, "user", moved, false)
		})
		if err := env.visit(t, "t1", "user:b", "bob", "corp"); !errors.Is(err, ErrNotOpen) {
			t.Errorf("the person before gave %v, want ErrNotOpen", err)
		}
		if err := env.visit(t, "t1", "user:e", "eve", "corp"); err != nil {
			t.Errorf("the new person gave %v", err)
		}
	})
}
