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
	EndOthers   bool      `json:"end_others"`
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

func (f *rolesFixture) signIns(t *testing.T, subject string) int {
	t.Helper()
	return f.count(`SELECT count(*) FROM public.stego_sign_ins WHERE account_id = '` + accountID(subject) + `'`)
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
		for _, subject := range []string{"bob", "bob-new"} {
			f.must(t, http.StatusOK, `"account":"`+accountID("bob")+`","roles":[{"role":"editor","label":"Contributor"}],`, subject, "GET /stego/members", "", "")
		}
		if n := f.signIns(t, "bob"); n != 2 {
			t.Errorf("the account has %d sign-ins, want 2", n)
		}
		if n := f.count(`SELECT count(*) FROM audit_event WHERE action = 'recover-member' AND outcome = 'ok' AND actor_id = '` + memberSubject("ann") + `' AND resource_id = '` + memberSubject("bob") + `'`); n != 1 {
			t.Errorf("%d audit rows of the making, want 1", n)
		}
		if n := f.count(`SELECT count(*) FROM audit_event AS e WHERE action = 'recover-account' AND outcome = 'ok' AND resource_id = '` + memberSubject("bob") + `' AND e::text LIKE '%` + made.RecoveryID + `%' AND e::text LIKE '%` + memberSubject("ann") + `%'`); n != 1 {
			t.Errorf("%d audit rows of the use that name the recovery and its maker, want 1", n)
		}
		if n := f.count(`SELECT (SELECT count(*) FROM audit_event AS e WHERE e::text LIKE '%` + RecoveryPrefix + `%') + (SELECT count(*) FROM public.stego_recoveries AS r WHERE r::text LIKE '%` + RecoveryPrefix + `%')`); n != 0 {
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
		f.exec(`UPDATE public.stego_recoveries SET expires_at = now()`)
		for _, secret := range []string{third.Secret, "", "x", RecoveryPrefix, strings.ToUpper(third.Secret), RecoveryPrefix + strings.Repeat("A", 43), third.Secret + "A"} {
			f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "eve", secret)
		}
		if n := f.signIns(t, "bob"); n != 2 {
			t.Errorf("the account has %d sign-ins, want 2", n)
		}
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
		if n := f.signIns(t, "bob"); n != 1 {
			t.Errorf("the account has %d sign-ins, want 1", n)
		}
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
		open, err := tenant.RecoveryFor(t.Context(), f.rt.cfg.DB, "public", f.principal(t, "bob"))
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
		f.exec(`UPDATE public.stego_recoveries SET ready_at = now()`)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
		if n := f.count(`SELECT count(*) FROM audit_event WHERE action = 'refuse-recovery' AND outcome = 'ok' AND actor_id = '` + memberSubject("bob") + `'`); n != 1 {
			t.Errorf("%d audit rows of the refusal, want 1", n)
		}
		again := f.recovery(t, "ann", "bob", "r-2", "")
		f.exec(`UPDATE public.stego_recoveries SET ready_at = now()`)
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
		f.exec(`INSERT INTO public.stego_tenants (tenant_id) VALUES ('other')`, `INSERT INTO public.stego_members (person, tenant_id) VALUES ('`+memberSubject("bob")+`', 'other')`)
		refused("r-3")
		// A guest of a row of another tenant is tied to it too, in a service that has guests.
		f.exec(`DELETE FROM public.stego_members WHERE tenant_id = 'other'`, `CREATE TABLE public.stego_shares (tenant_id text, person text)`,
			`INSERT INTO public.stego_shares VALUES ('other', '`+memberSubject("bob")+`'), ('`+team+`', '`+memberSubject("bob")+`')`)
		refused("r-4")
		f.exec(`UPDATE public.stego_tenants SET retired_at = now() WHERE tenant_id = 'other'`)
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
		made = f.recovery(t, "ann", "bob", "r-2", "")
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "a-3", `{"account":"`+accountID("bob")+`"}`)
		f.provider.land(t)
		f.wantUse(t, http.StatusNotFound, ErrorCodeRecovery, "bob-new", made.Secret)
		if n := f.signIns(t, "bob"); n != 1 {
			t.Errorf("the account has %d sign-ins, want 1", n)
		}
	})

	t.Run("ST-SUP-RP33-LC08-T03 A recovery that ends the others takes each older sign-in off, also of a full account", func(t *testing.T) {
		f := newRecoveryFixture(t, nil)
		for range account.MaxPerAccount - 1 {
			f.exec(`INSERT INTO public.stego_sign_ins (issuer, subject, account_id) VALUES ('` + memberIssuer + `', gen_random_uuid()::text, '` + accountID("bob") + `')`)
		}
		full := f.recovery(t, "ann", "bob", "r-1", "")
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInLimit, "bob-new", full.Secret)
		f.must(t, http.StatusOK, "", "bob", "GET /stego/members", "", "") // The cache knows the old sign-in.
		ends := f.recovery(t, "ann", "bob", "r-2", `,"end_others":true`)
		if !ends.EndOthers {
			t.Error("the answer does not tell that the others end")
		}
		f.wantUse(t, http.StatusOK, "", "bob-new", ends.Secret)
		if n := f.signIns(t, "bob"); n != 1 {
			t.Errorf("the account has %d sign-ins, want the new one only", n)
		}
		if w := f.do(t, "bob", "GET /stego/members", "", ""); w.Code != http.StatusForbidden {
			t.Errorf("the old sign-in gets %d, want 403", w.Code)
		}
		f.must(t, http.StatusOK, "", "bob-new", "GET /stego/members", "", "")
		if n := f.count(`SELECT count(*) FROM public.stego_sign_in_changes WHERE change = 'detached'`); n != account.MaxPerAccount {
			t.Errorf("%d rows of the ended sign-ins, want %d", n, account.MaxPerAccount)
		}
	})

	t.Run("ST-SUP-RP33-LC09-T01 A recovery never merges: the sign-in of an account in use is refused, and the one of an empty account moves", func(t *testing.T) {
		held := map[string]bool{}
		f := newRecoveryFixture(t, held)
		f.join(t, "cid", `"editor"`)
		f.provider.land(t)
		made := f.recovery(t, "ann", "bob", "r-1", "")
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInTaken, "cid", made.Secret)
		f.exec(`SELECT public.stego_ensure_account('` + memberIssuer + `', 'dan')`)
		held["dan"] = false
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInTaken, "dan", made.Secret)
		delete(held, "dan")
		f.exec(`CREATE TABLE public.stego_shares (tenant_id text, person text)`, `INSERT INTO public.stego_shares VALUES ('`+team+`', '`+memberSubject("dan")+`')`)
		f.wantUse(t, http.StatusConflict, ErrorCodeSignInTaken, "dan", made.Secret)
		f.exec(`DELETE FROM public.stego_shares`)
		f.wantUse(t, http.StatusOK, accountID("bob"), "dan", made.Secret)
		if got := f.count(`SELECT count(*) FROM public.stego_sign_in_changes WHERE change = 'recovered' AND from_account = '` + accountID("dan") + `' AND account_id = '` + accountID("bob") + `'`); got != 1 {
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
		if n := f.signIns(t, "bob"); won != 1 || n != 2 {
			t.Errorf("%d won and the account has %d sign-ins, want 1 and 2", won, n)
		}
	})
}
