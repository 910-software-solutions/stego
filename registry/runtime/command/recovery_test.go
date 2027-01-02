package command

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// newRecoveryFixture is a rolesFixture with the member bob, an editor, and the two routes of a recovery. held are the
// subjects whose account holds a permission of the whole service.
func newRecoveryFixture(t *testing.T, held map[string]bool) *rolesFixture {
	t.Helper()
	f := newRolesFixture(t, func(s *MembersSpec) {
		s.Free = func(_ context.Context, account string) (bool, error) {
			for subject, away := range held {
				if "user:"+account == memberSubject(subject) {
					if away {
						return false, errors.New("the provider is away")
					}
					return false, nil
				}
			}
			return true, nil
		}
	})
	f.join(t, "bob", `"editor"`)
	f.provider.land(t)
	return f
}

type recoveryAnswer struct {
	RecoveryID  string    `json:"recovery_id"`
	Account     string    `json:"account"`
	Secret      string    `json:"secret"`
	SecretShown bool      `json:"secret_shown"`
	ReadyAt     time.Time `json:"ready_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func accountID(subject string) string { return strings.TrimPrefix(memberSubject(subject), "user:") }

func (f *rolesFixture) recovery(t *testing.T, by, of, key, more string) recoveryAnswer {
	t.Helper()
	body := f.must(t, http.StatusCreated, "", by, "POST /stego/members/recovery", key, `{"account":"`+accountID(of)+`"`+more+`}`)
	var a recoveryAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil || !secretOf(RecoveryPrefix, a.Secret) || !a.SecretShown {
		t.Fatalf("the recovery answered %s: %v", body, err)
	}
	return a
}

func (f *rolesFixture) use(t *testing.T, by, secret string) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(t, by, "POST /stego/my-account/recover", "", `{"secret":"`+secret+`"}`)
}

func (f *rolesFixture) wantUse(t *testing.T, status int, text, by, secret string) {
	t.Helper()
	if w := f.use(t, by, secret); w.Code != status || !strings.Contains(w.Body.String(), text) {
		t.Errorf("the recovery by %s answered %d %s, want %d with %s", by, w.Code, w.Body, status, text)
	}
}

// identity gives the verified sign-in of sub, with the account that it opens now.
func (f *rolesFixture) identity(t *testing.T, sub string) authn.Identity {
	t.Helper()
	keys, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	v, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: f.accounts})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Stop()
	id, err := accounttest.Verified(t, v, authntest.Mint(t, authntest.Header("k1"), authntest.Claims(memberIssuer, "orders", sub, time.Now()), f.signing))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// signIns counts the sign-ins of the first account of a subject, also when that subject opens it no more.
func (f *rolesFixture) signIns(t *testing.T, _, subject string) int {
	t.Helper()
	return f.count(`SELECT count(*) FROM stego.stego_sign_ins WHERE account_id = '` + accountID(subject) + `'`)
}

// opens gives the tenants that the sign-in of sub opens, as the tenant check of the service finds them.
func (f *rolesFixture) opens(t *testing.T, sub string) string {
	t.Helper()
	var tenants string
	if err := f.admin.QueryRow(`SELECT coalesce(string_agg(m.tenant_id, ',' ORDER BY m.tenant_id), '') FROM stego.stego_sign_ins AS s
		JOIN stego.stego_members AS m ON m.person = 'user:' || s.account_id WHERE s.issuer = $1 AND s.subject = $2`, memberIssuer, sub).Scan(&tenants); err != nil {
		t.Fatal(err)
	}
	return tenants
}

func (f *rolesFixture) wantNone(t *testing.T, sub string) {
	t.Helper()
	if got := f.opens(t, sub); got != "" {
		t.Errorf("the sign-in %s opens %q, want nothing", sub, got)
	}
}

// guestOf is the statement that gives name a share of a row in the tenant.
func guestOf(tenant, name string) string {
	return `INSERT INTO stego.stego_shares (tenant_id, entity, row_id, person, relation, member, invitation_id) VALUES ('` + tenant + `', 'order', 'r1', '` +
		memberSubject(name) + `', 'viewer', false, gen_random_uuid())`
}

func TestRecovery(t *testing.T) {
	t.Run("ST-SUP-RC27-OC35-T01 A person whose administrator made a recovery opens their own account with a new sign-in, and the two audit rows name who did what", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		replay := f.must(t, http.StatusCreated, `"secret_shown":false`, "ann", "POST /stego/members/recovery", "r-1", `{"account":"`+accountID("bob")+`"}`)
		if strings.Contains(replay, RecoveryPrefix) {
			t.Error("a replay shows the secret")
		}
		for range 2 { // The second one is the same person whose first answer did not come.
			f.wantUse(t, http.StatusOK, `"account":"`+accountID("bob")+`"`, "bob-new", made.Secret)
		}
		f.must(t, http.StatusOK, `"account":"`+accountID("bob")+`","roles":[{"role":"editor","label":"Contributor"}],`, "bob-new", "GET /stego/members", "", "")
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'recover-member' AND outcome = 'ok' AND actor_id = '` + memberSubject("ann") + `' AND resource_id = '` + memberSubject("bob") + `'`); n != 1 {
			t.Errorf("%d audit rows of the making, want 1", n)
		}
		if n := f.count(`SELECT count(*) FROM stego.audit_event AS e WHERE action = 'recover-account' AND outcome = 'ok' AND resource_id = '` + memberSubject("bob") + `' AND e::text LIKE '%` + made.RecoveryID + `%' AND e::text LIKE '%` + memberSubject("ann") + `%' AND e::text LIKE '%` + memberIssuer + `%'`); n != 1 {
			t.Errorf("%d audit rows of the use that name the recovery, its maker and the provider, want 1", n)
		}
		if n := f.count(`SELECT (SELECT count(*) FROM stego.audit_event AS e WHERE e::text LIKE '%` + RecoveryPrefix + `%') + (SELECT count(*) FROM stego.stego_recoveries AS r WHERE r::text LIKE '%` + RecoveryPrefix + `%')`); n != 0 {
			t.Error("a row holds the secret")
		}
	})

	t.Run("ST-SUP-RC27-OC35-T02 A secret is good for one person, once, and each secret that is not good gets one answer", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		first := f.recovery(t, "ann", "bob", "r-1", "")
		second := f.recovery(t, "ann", "bob", "r-2", "")
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", first.Secret) // The second one took its place.
		f.wantUse(t, http.StatusOK, "", "bob-new", second.Secret)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "eve", second.Secret)
		third := f.recovery(t, "ann", "bob", "r-3", "")
		f.exec(`UPDATE stego.stego_recoveries SET expires_at = now()`)
		for _, secret := range []string{third.Secret, "", "x", RecoveryPrefix, strings.ToUpper(third.Secret), RecoveryPrefix + strings.Repeat("A", 43), third.Secret + "A"} {
			f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "eve", secret)
		}
		f.must(t, http.StatusOK, "", "bob-new", "GET /stego/members", "", "")
		f.wantNone(t, "eve")
	})

	t.Run("ST-SUP-RC27-OC35-T03 Only an administrator makes a recovery, with a recent sign-in, for another member of the tenant", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		f.join(t, "cid", `"manager"`)
		f.provider.land(t)
		ask := func(status int, text, by, of, key string) {
			t.Helper()
			f.must(t, status, text, by, "POST /stego/members/recovery", key, `{"account":"`+accountID(of)+`"}`)
		}
		ask(http.StatusNotFound, "", "cid", "bob", "r-1")
		ask(http.StatusNotFound, "", "bob", "cid", "r-2")
		ask(http.StatusNotFound, "", "ann", "stranger", "r-3")
		ask(http.StatusBadRequest, AccountField, "ann", "ann", "r-4")
		f.signedIn.Store(3600)
		ask(http.StatusUnauthorized, "auth.sign_in_not_recent", "ann", "bob", "r-5")
		f.signedIn.Store(0)
		made := f.recovery(t, "ann", "bob", "r-6", "")
		f.signedIn.Store(-1)
		f.wantUse(t, http.StatusUnauthorized, "auth.sign_in_not_recent", "bob-new", made.Secret)
		f.signedIn.Store(0)
		f.wantNone(t, "bob-new")
		// Each administrator may take a recovery back, and nobody else.
		withdraw := func(status int, text, by, key string) {
			t.Helper()
			f.must(t, status, text, by, "POST /stego/members/recovery/withdraw", key, `{"account":"`+accountID("bob")+`"}`)
		}
		withdraw(http.StatusNotFound, "", "cid", "w-1")
		withdraw(http.StatusNotFound, "", "bob", "w-2")
		withdraw(http.StatusOK, made.RecoveryID, "ann", "w-3")
		withdraw(http.StatusNotFound, ErrorCodeRecovery, "ann", "w-4")
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
	})

	t.Run("ST-SUP-RC27-OC35-T05 With a wait the secret is good after it, and until then the person sees the recovery and refuses it", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		spec := f.spec
		spec.RecoveryWait = 72 * time.Hour
		f.release(t, spec)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		if got := made.ReadyAt.Sub(time.Now()); got < 71*time.Hour || got > 72*time.Hour+time.Minute || made.ExpiresAt.Sub(made.ReadyAt) != RecoveryLife {
			t.Errorf("the recovery is good from %s to %s", made.ReadyAt, made.ExpiresAt)
		}
		f.wantUse(t, http.StatusConflict, ErrorCodeRecoveryWaits, "bob-new", made.Secret)
		open, err := tenant.RecoveryFor(t.Context(), f.rt.cfg.DB, "stego", f.principal(t, "bob"))
		if err != nil || open.Tenant.ID() != team || !open.ReadyAt.Equal(made.ReadyAt) {
			t.Fatalf("the open recovery of bob is %+v, %v", open, err)
		}
		f.must(t, http.StatusNotFound, ErrorCodeRecovery, "ann", "POST /stego/my-account/recovery/refuse", "", "")
		f.must(t, http.StatusNotFound, ErrorCodeRecovery, "stranger", "POST /stego/my-account/recovery/refuse", "", "")
		f.signedIn.Store(3600)
		f.must(t, http.StatusUnauthorized, "auth.sign_in_not_recent", "bob", "POST /stego/my-account/recovery/refuse", "", "")
		f.signedIn.Store(0)
		f.must(t, http.StatusOK, accountID("bob"), "bob", "POST /stego/my-account/recovery/refuse", "", "")
		f.must(t, http.StatusNotFound, ErrorCodeRecovery, "bob", "POST /stego/my-account/recovery/refuse", "", "")
		f.exec(`UPDATE stego.stego_recoveries SET ready_at = now()`)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'refuse-recovery' AND outcome = 'ok' AND actor_id = '` + memberSubject("bob") + `'`); n != 1 {
			t.Errorf("%d audit rows of the refusal, want 1", n)
		}
		again := f.recovery(t, "ann", "bob", "r-2", "")
		f.exec(`UPDATE stego.stego_recoveries SET ready_at = now()`)
		f.wantUse(t, http.StatusOK, "", "bob-new", again.Secret)
	})

	t.Run("ST-SUP-RP33-LC08-T01 No recovery opens an account that belongs to another tenant or holds a permission of the service, also when that came after the making", func(t *testing.T) {
		held := map[string]bool{}
		f := newRecoveryFixture(t, held)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		refused := func(key string) {
			t.Helper()
			f.must(t, http.StatusConflict, ErrorCodeNotRecoverable, "ann", "POST /stego/members/recovery", key, `{"account":"`+accountID("bob")+`"}`)
			f.wantUse(t, http.StatusConflict, ErrorCodeNotRecoverable, "bob-new", made.Secret)
		}
		held["bob"] = false
		refused("r-2")
		held["bob"] = true
		f.wantUse(t, http.StatusServiceUnavailable, "", "bob-new", made.Secret)
		delete(held, "bob")
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('other')`, `INSERT INTO stego.stego_members (person, tenant_id) VALUES ('`+memberSubject("bob")+`', 'other')`)
		refused("r-3")
		// A guest of a row of another tenant is tied to it too, in a service that has guests.
		f.exec(`DELETE FROM stego.stego_members WHERE tenant_id = 'other'`, guestOf("other", "bob"), guestOf(team, "bob"))
		refused("r-4")
		f.exec(`UPDATE stego.stego_tenants SET retired_at = now() WHERE tenant_id = 'other'`)
		f.wantUse(t, http.StatusOK, "", "bob-new", made.Secret)
	})

	t.Run("ST-SUP-RP33-LC08-T02 A recovery ends with the membership of the person and with the role of the one who made it", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		f.join(t, "cid", `"editor"`)
		f.provider.land(t)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "a-1", `{"account":"`+accountID("cid")+`","roles":["admin"]}`)
		f.provider.land(t)
		made := f.recovery(t, "cid", "bob", "r-1", "")
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "a-2", `{"account":"`+accountID("cid")+`","roles":["editor"]}`)
		f.provider.land(t)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
		// The role comes back, and the recovery does not.
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "a-4", `{"account":"`+accountID("cid")+`","roles":["admin"]}`)
		f.provider.land(t)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
		made = f.recovery(t, "ann", "bob", "r-2", "")
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "a-3", `{"account":"`+accountID("bob")+`"}`)
		f.provider.land(t)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
		f.wantNone(t, "bob-new")
	})

	t.Run("ST-SUP-RP33-LC08-T03 The older sign-ins and the new one never open the account together, so nobody waits in it for the next tenant of the person", func(t *testing.T) {
		// The administrator uses the secret themselves, with a second sign-in. The member is out at once, and is told why.
		f := newRecoveryFixture(t, nil)
		for range account.MaxPerAccount - 1 {
			f.exec(`INSERT INTO stego.stego_sign_ins (issuer, subject, account_id) VALUES ('` + memberIssuer + `', gen_random_uuid()::text, '` + accountID("bob") + `')`)
		}
		f.must(t, http.StatusOK, "", "bob", "GET /stego/members", "", "") // The cache knows the old sign-in.
		made := f.recovery(t, "ann", "bob", "r-1", "")
		f.wantUse(t, http.StatusOK, accountID("bob"), "ann-private", made.Secret)
		if w := f.do(t, "bob", "GET /stego/members", "", ""); w.Code != http.StatusForbidden {
			t.Errorf("the old sign-in gets %d, want 403 at once", w.Code)
		}
		f.wantNone(t, "bob")
		if n := f.signIns(t, memberIssuer, "bob"); n != 1 {
			t.Errorf("the account has %d sign-ins, want the new one only", n)
		}
		if n := f.count(`SELECT count(*) FROM stego.stego_sign_in_changes WHERE change = 'ended' AND account_id = '` + accountID("bob") + `'`); n != account.MaxPerAccount {
			t.Errorf("%d rows of the ended sign-ins, want %d", n, account.MaxPerAccount)
		}
		told := func(sub, added string) {
			t.Helper()
			last, found, err := f.accounts.LastRecovery(t.Context(), f.identity(t, sub))
			if err != nil || !found || time.Since(last.At) > time.Minute || (last.SignIn != "") != (added != "") {
				t.Errorf("%s reads the last recovery %+v, %t, %v", sub, last, found, err)
			}
		}
		told("bob", "")
		told("ann-private", "added")
		if _, found, err := f.accounts.LastRecovery(t.Context(), f.identity(t, "ann")); found || err != nil {
			t.Errorf("ann reads a recovery: %t, %v", found, err)
		}
		// bob opens a company with his sign-in. It is the one of a new account, which the other sign-in does not open.
		f.exec(`WITH a AS (INSERT INTO stego.stego_accounts DEFAULT VALUES RETURNING account_id)
			INSERT INTO stego.stego_sign_ins (issuer, subject, account_id) SELECT '`+memberIssuer+`', 'bob', account_id FROM a`, `INSERT INTO stego.stego_tenants (tenant_id) VALUES ('other')`,
			`INSERT INTO stego.stego_members (person, tenant_id) SELECT 'user:' || account_id, 'other' FROM stego.stego_sign_ins WHERE subject = 'bob'`)
		f.accounts.Forget(account.SignIn{Issuer: memberIssuer, Subject: "bob"})
		told("bob", "") // Also with the new account.
		if old, added := f.opens(t, "bob"), f.opens(t, "ann-private"); old != "other" || added != team {
			t.Errorf("bob opens %q and the sign-in of the administrator %q, want other and %s", old, added, team)
		}

		// The other way round: an account of the administrator goes to a stranger, and the administrator is out of it.
		f = newRecoveryFixture(t, nil)
		made = f.recovery(t, "ann", "bob", "r-1", "")
		f.wantUse(t, http.StatusOK, "", "stranger", made.Secret)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('other')`, `INSERT INTO stego.stego_members (person, tenant_id) VALUES ('`+memberSubject("bob")+`', 'other')`)
		if old, added := f.opens(t, "bob"), f.opens(t, "stranger"); old != "" || added != "other,"+team {
			t.Errorf("the old sign-in opens %q and the one of the stranger %q", old, added)
		}
	})

	t.Run("ST-SUP-RP33-LC08-T05 The place of a member whom the domain or the directory brought in comes back by the company only", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		for i, way := range []string{"domain", "directory"} {
			f.exec(`UPDATE stego.stego_joins SET way = '` + way + `' WHERE person = '` + memberSubject("bob") + `'`)
			f.must(t, http.StatusConflict, ErrorCodeCompanyMember, "ann", "POST /stego/members/recovery", "r-2"+way, `{"account":"`+accountID("bob")+`"}`)
			f.wantUse(t, http.StatusConflict, ErrorCodeCompanyMember, "bob-new", made.Secret)
			if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'recover-account' AND outcome <> 'ok' AND error_code = '` + ErrorCodeCompanyMember + `' AND resource_id = '` + memberSubject("bob") + `'`); n != i+1 {
				t.Errorf("%d audit rows of the refused uses, want %d", n, i+1)
			}
		}
	})

	t.Run("ST-SUP-RP33-LC09-T01 A recovery never merges: the sign-in of an account in use is refused, and the one of an empty account moves", func(t *testing.T) {
		held := map[string]bool{}
		f := newRecoveryFixture(t, held)
		f.join(t, "cid", `"editor"`)
		f.provider.land(t)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInTaken, "cid", made.Secret)
		// The tenant learns who tried, and of a try by a sign-in with no account too.
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'recover-account' AND error_code = '` + ErrorCodeSignInTaken + `' AND actor_id = '` + memberSubject("cid") + `' AND resource_id = '` + memberSubject("bob") + `'`); n != 1 {
			t.Errorf("%d audit rows of the refused use, want 1", n)
		}
		f.exec(`SELECT stego.stego_ensure_account('` + memberIssuer + `', 'dan')`)
		held["dan"] = false
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInTaken, "dan", made.Secret)
		delete(held, "dan")
		f.exec(guestOf(team, "dan"))
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInTaken, "dan", made.Secret)
		f.exec(`DELETE FROM stego.stego_shares`)
		f.wantUse(t, http.StatusOK, accountID("bob"), "dan", made.Secret)
		if got := f.count(`SELECT count(*) FROM stego.stego_sign_in_changes WHERE change = 'recovered' AND from_account = '` + accountID("dan") + `' AND account_id = '` + accountID("bob") + `'`); got != 1 {
			t.Errorf("%d rows of the move, want 1", got)
		}
	})

	t.Run("ST-SUP-RP33-LC08-T04 Of many persons who use one secret at one time, one opens the account", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		codes := make([]int, 6)
		var wg sync.WaitGroup
		for i := range codes {
			wg.Go(func() { codes[i] = f.use(t, "racer-"+string(rune('a'+i)), made.Secret).Code })
		}
		wg.Wait()
		won := 0
		for _, code := range codes {
			switch code {
			case http.StatusOK:
				won++
			case http.StatusNotFound, http.StatusServiceUnavailable:
			default:
				t.Errorf("a racer got %d", code)
			}
		}
		if n := f.signIns(t, memberIssuer, "bob"); won != 1 || n != 1 {
			t.Errorf("%d won and the account has %d sign-ins, want 1 and 1", won, n)
		}
	})
}
