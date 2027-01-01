package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/money"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"
)

// authorizer is the service authorizer of a test: it denies each permission in deny and each account in noDebit,
// allows the rest, and records each decision it was asked for.
type authorizer struct {
	mu      sync.Mutex
	deny    []string // permissions, such as edit
	noDebit []string // account IDs
	asked   []string // "permit <resource type> <permission> <ledger>" and "debit <ledger> <account> <code> <owner>"
}

func (a *authorizer) Permitted(_ context.Context, tx *sql.Tx, t tenant.Tenant, resourceType, permission, ledger string) (bool, error) {
	if tx == nil || t.IsZero() {
		return false, errors.New("a decision without the transaction of the request or its tenant")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, "permit "+resourceType+" "+permission+" "+ledger)
	return !slices.Contains(a.deny, permission), nil
}

func (a *authorizer) MayDebit(_ context.Context, tx *sql.Tx, t tenant.Tenant, ledger, account, code, owner string) (bool, error) {
	if tx == nil || t.IsZero() {
		return false, errors.New("a decision without the transaction of the request or its tenant")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, "debit "+ledger+" "+account+" "+code+" "+owner)
	return !slices.Contains(a.noDebit, account), nil
}

// decisions gives the decisions asked since the last call, and forgets them.
func (a *authorizer) decisions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.asked
	a.asked = nil
	return out
}

// routes registers the emitted Routes with auth on a new mux.
func (f *fixture) routes(auth Authorizer) *http.ServeMux {
	f.t.Helper()
	mux := http.NewServeMux()
	if err := Routes(mux, f.runtime, auth); err != nil {
		f.t.Fatal(err)
	}
	return mux
}

// pendBody is the body of a create of a pending transfer of 300 from settlement to customer_wallet with the key %s.
const pendBody = `{"idempotency_key": "%s", "code": "topup", "pending": true, "entries": [
 {"account": "st", "side": "debit", "amount": 300, "currency": "EUR"},
 {"account": "cw", "side": "credit", "amount": 300, "currency": "EUR"}]}`

// created sends a create of body and gives the transfer of its answer 201.
func (f *fixture) created(mux *http.ServeMux, body string) TransferBody {
	f.t.Helper()
	status, answer := f.serve(mux, "POST", "/wallets", body)
	if status != http.StatusCreated {
		f.t.Fatalf("create: %d %s, want 201", status, answer)
	}
	var out TransferBody
	if err := json.Unmarshal([]byte(answer), &out); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// ledgerRows is the text of every transfer and entry of the ledger, read by the superuser.
func (f *fixture) ledgerRows() string {
	f.t.Helper()
	return strings.Join(f.rows(`SELECT id::text, kind, status, amount FROM stego.transfers ORDER BY id`), "; ") + " | " +
		strings.Join(f.rows(`SELECT transfer_id::text, seq, account_id, side, amount FROM stego.entries ORDER BY transfer_id, seq`), "; ")
}

// notFound fails unless the answer is 404 with the text of a transfer or an account that is not in the ledger.
func notFound(t *testing.T, what string, status int, body string) {
	t.Helper()
	if status != http.StatusNotFound || !strings.Contains(body, "the transfer or the account is not in the ledger") {
		t.Fatalf("%s: %d %s, want 404 with the text of a transfer or an account that is not in the ledger", what, status, body)
	}
}

// serve sends one request of a verified person to the emitted endpoints, behind the tenant check that admits the person to
// the tenant acme, as the service mounts them, and gives the status and the body of the answer.
func (f *fixture) serve(mux *http.ServeMux, method, target, body string) (int, string) {
	f.t.Helper()
	return f.send(tenanttest.Handler(f.t, "user", acme, mux), method, target, body)
}

// send sends one request with the token of a person to next, behind the verifier of the service.
func (f *fixture) send(next http.Handler, method, target, body string) (int, string) {
	f.t.Helper()
	const issuer = "https://issuer.example"
	key := authntest.NewKey(f.t, "k1")
	keys, err := authn.ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		f.t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: issuer, Audience: "wallets", ProblemCode: "WALLETS", Keys: keys, Accounts: accounttest.Source(f.t)})
	if err != nil {
		f.t.Fatal(err)
	}
	defer verifier.Stop()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+authntest.Mint(f.t, authntest.Header("k1"), authntest.Claims(issuer, "wallets", "ann", time.Now()), key))
	rec := httptest.NewRecorder()
	verifier.Middleware(next).ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestAPI(t *testing.T) {
	t.Run("ST-SUP-RC31-OC09-T01 Endpoints exist only for the declared operations", func(t *testing.T) {
		f := newFixture(t)
		mux := f.routes(&authorizer{})
		pend := pendBody
		status, body := f.serve(mux, "POST", "/wallets", strings.Replace(pend, "%s", "k1", 1))
		if status != http.StatusCreated {
			t.Fatalf("create: %d %s, want 201", status, body)
		}
		var created TransferBody
		if err := json.Unmarshal([]byte(body), &created); err != nil || created.Status != "pending" || created.Amount != 300 {
			t.Fatalf("create gave %s (%v), want a pending transfer of 300", body, err)
		}
		status, body = f.serve(mux, "POST", "/wallets/"+created.ID+"/post", `{"idempotency_key": "k2", "amount": 300, "currency": "EUR"}`)
		if status != http.StatusCreated || !strings.Contains(body, `"pending_id":"`+created.ID+`"`) {
			t.Fatalf("post: %d %s, want 201 with the row that names the pending transfer", status, body)
		}
		status, body = f.serve(mux, "GET", "/wallets/"+created.ID, "")
		if status != http.StatusOK || !strings.Contains(body, `"status":"posted"`) {
			t.Fatalf("read: %d %s, want 200 with the posted transfer", status, body)
		}
		status, body = f.serve(mux, "POST", "/wallets", strings.Replace(pend, "%s", "k3", 1))
		if status != http.StatusCreated {
			t.Fatalf("create: %d %s, want 201", status, body)
		}
		if err := json.Unmarshal([]byte(body), &created); err != nil {
			t.Fatal(err)
		}
		transfers := f.count("transfers")
		for _, r := range [][3]string{
			{"POST", "/wallets/" + created.ID + "/void", `{"idempotency_key": "k4"}`},
			{"POST", "/wallets/" + created.ID + "/reverse", `{"idempotency_key": "k5"}`},
			{"GET", "/wallets", ""},
			{"PUT", "/wallets/" + created.ID, `{"amount": 1}`},
			{"PATCH", "/wallets/" + created.ID, `{"amount": 1}`},
			{"DELETE", "/wallets/" + created.ID, ""},
		} {
			if status, body := f.serve(mux, r[0], r[1], r[2]); status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s, an operation the collection does not declare: %d %s, want 404 or 405", r[0], r[1], status, body)
			}
		}
		if n := f.count("transfers"); n != transfers {
			t.Fatalf("%d transfers after the undeclared operations, want %d", n, transfers)
		}
	})
}

func TestTenantOfRequest(t *testing.T) {
	t.Run("ST-SUP-RC31-OC09-T05 An endpoint takes the tenant that the tenant check proved for the caller, and answers 401 with none", func(t *testing.T) {
		f := newFixture(t)
		mux := f.routes(&authorizer{})
		created := f.created(mux, strings.Replace(pendBody, "%s", "k1", 1))
		body := strings.Replace(pendBody, "%s", "k2", 1)
		for _, r := range [][3]string{{"GET", "/wallets/" + created.ID, ""}, {"POST", "/wallets", body}} {
			if status, answer := f.serve(mux, r[0], r[1], r[2]); status != http.StatusOK && status != http.StatusCreated {
				t.Errorf("%s %s in the tenant gave %d %s", r[0], r[1], status, answer)
			}
			// The caller is verified, and no tenant check ran.
			if status, answer := f.send(mux, r[0], r[1], strings.Replace(r[2], "k2", "k3", 1)); status != http.StatusUnauthorized {
				t.Errorf("%s %s with no tenant gave %d %s, want 401", r[0], r[1], status, answer)
			}
		}
		if status, answer := f.send(tenanttest.Handler(t, "user", "another", mux), "GET", "/wallets/"+created.ID, ""); status != http.StatusNotFound {
			t.Errorf("the transfer read in another tenant gave %d %s, want 404", status, answer)
		}
	})
}

func TestConflict(t *testing.T) {
	t.Run("ST-SUP-RC31-OC09-T03 A settle that loses a race answers 409 with a fixed text and no database message", func(t *testing.T) {
		f := newFixture(t)
		mux := f.routes(&authorizer{})
		pending := f.created(mux, strings.Replace(pendBody, "%s", "k1", 1))
		// A second session posts the pending transfer and holds its transaction open, so the request below passes the
		// checks of the runtime ledger in Go and meets the post only in the owner function, which raises.
		tn := f.tn()
		tx, err := tenant.Begin(f.ctx, f.runtime, tn, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		ports, err := BindAll(tx, tn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ports.Wallet.PostPending(f.ctx, pending.ID, "k-first", eur(300)); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			status int
			body   string
		}
		done := make(chan answer, 1)
		go func() {
			status, body := f.serve(mux, "POST", "/wallets/"+pending.ID+"/post", `{"idempotency_key": "k-second", "amount": 300, "currency": "EUR"}`)
			done <- answer{status, body}
		}()
		f.awaitLockWait()
		if err := tenant.Commit(f.ctx, tx, tn); err != nil {
			t.Fatal(err)
		}
		got := <-done
		var problem struct {
			Status int    `json:"status"`
			Detail string `json:"detail"`
		}
		if err := json.Unmarshal([]byte(got.body), &problem); err != nil {
			t.Fatalf("the answer %d %s is not a problem: %v", got.status, got.body, err)
		}
		if got.status != http.StatusConflict || problem.Detail != "already_posted: the pending transfer is posted already" {
			t.Fatalf("the post that lost the race: %d %s, want 409 with the fixed text of already_posted", got.status, got.body)
		}
		for _, leak := range []string{"SQLSTATE", "ERROR", "LG00", pending.ID, "ledger wallet"} {
			if strings.Contains(got.body, leak) {
				t.Fatalf("the answer 409 holds %q, a part of the database message: %s", leak, got.body)
			}
		}
		// The answer of a second post that the runtime ledger refuses in Go is the same text.
		status, body := f.serve(mux, "POST", "/wallets/"+pending.ID+"/post", `{"idempotency_key": "k-third", "amount": 300, "currency": "EUR"}`)
		if status != http.StatusConflict || !strings.Contains(body, `"detail":"already_posted: the pending transfer is posted already"`) {
			t.Fatalf("a later post: %d %s, want 409 with the same fixed text", status, body)
		}
		if n := f.count("transfers"); n != 2 {
			t.Fatalf("%d transfers, want the pending transfer and one post", n)
		}
	})
}

func TestAuthorization(t *testing.T) {
	t.Run("ST-SUP-RC31-OC13-T01 A caller without the declared permission gets 404 and nothing is written", func(t *testing.T) {
		f := newFixture(t)
		if err := Routes(http.NewServeMux(), f.runtime, nil); !errors.Is(err, ErrNoAuthorizer) {
			t.Fatalf("Routes without an authorizer: %v, want ErrNoAuthorizer", err)
		}
		auth := &authorizer{}
		mux := f.routes(auth)
		pending := f.created(mux, strings.Replace(pendBody, "%s", "k1", 1))
		// create is public: it decides no permission, only the account it moves money out of.
		if got, want := auth.decisions(), []string{"debit wallet st settlement "}; !slices.Equal(got, want) {
			t.Fatalf("the public create asked %q, want %q", got, want)
		}
		before := f.ledgerRows()

		// A caller that holds view and not edit: the post (edit) is denied before anything is written.
		auth.deny = []string{"edit"}
		status, body := f.serve(mux, "POST", "/wallets/"+pending.ID+"/post", `{"idempotency_key": "k2", "amount": 300, "currency": "EUR"}`)
		notFound(t, "a post by a caller without edit", status, body)
		if got := auth.decisions(); !slices.Equal(got, []string{"permit wallet edit wallet"}) {
			t.Fatalf("the post asked %q, want the permission edit on wallet first and nothing more", got)
		}
		if after := f.ledgerRows(); after != before {
			t.Fatalf("the denied post changed the ledger:\nbefore %s\nafter  %s", before, after)
		}
		// The read (view) is allowed to that caller.
		if status, body := f.serve(mux, "GET", "/wallets/"+pending.ID, ""); status != http.StatusOK || !strings.Contains(body, `"status":"pending"`) {
			t.Fatalf("a read by a caller with view: %d %s, want 200 with the pending transfer", status, body)
		}
		if got := auth.decisions(); !slices.Equal(got, []string{"permit wallet view wallet"}) {
			t.Fatalf("the read asked %q, want the permission view on wallet", got)
		}

		// A caller without view: the read is denied, and the answer holds nothing of the transfer.
		auth.deny = []string{"view"}
		status, body = f.serve(mux, "GET", "/wallets/"+pending.ID, "")
		notFound(t, "a read by a caller without view", status, body)
		if strings.Contains(body, pending.ID) || strings.Contains(body, "300") {
			t.Fatalf("the denied read answered the transfer: %s", body)
		}

		// With edit the post goes through, so the deny above was the decision and not another refusal.
		auth.deny = nil
		auth.decisions()
		status, body = f.serve(mux, "POST", "/wallets/"+pending.ID+"/post", `{"idempotency_key": "k2", "amount": 300, "currency": "EUR"}`)
		if status != http.StatusCreated {
			t.Fatalf("the post by a caller with edit: %d %s, want 201", status, body)
		}
		if got, want := auth.decisions(), []string{"permit wallet edit wallet", "debit wallet st settlement "}; !slices.Equal(got, want) {
			t.Fatalf("the post asked %q, want %q", got, want)
		}
	})

	t.Run("ST-SUP-RC31-OC13-T02 A caller who may not debit an account gets 404 and nothing is written", func(t *testing.T) {
		f := newFixture(t)
		auth := &authorizer{}
		mux := f.routes(auth)
		// cw gets 100 from settlement; the caller may not debit cw.
		f.post("k0", 100)
		auth.noDebit = []string{"cw"}
		before := f.ledgerRows()
		spend := `{"idempotency_key": "%s", "code": "purchase", "pending": %s, "entries": [
 {"account": "cw", "side": "debit", "amount": 40, "currency": "EUR"},
 {"account": "fe", "side": "credit", "amount": 40, "currency": "EUR"}]}`
		for _, pending := range []string{"false", "true"} {
			body := strings.Replace(strings.Replace(spend, "%s", "k-"+pending, 1), "%s", pending, 1)
			status, answer := f.serve(mux, "POST", "/wallets", body)
			notFound(t, "a create that debits cw, pending "+pending, status, answer)
			if got, want := auth.decisions(), []string{"debit wallet cw customer_wallet customer"}; !slices.Equal(got, want) {
				t.Fatalf("the create asked %q, want %q: the account code and its declared owner", got, want)
			}
		}
		if after := f.ledgerRows(); after != before {
			t.Fatalf("the denied creates changed the ledger:\nbefore %s\nafter  %s", before, after)
		}
		// A credit to cw moves no money out of it, so the caller may make it.
		auth.noDebit = []string{"cw"}
		pending := f.created(mux, strings.Replace(pendBody, "%s", "k1", 1))
		if got := auth.decisions(); slices.ContainsFunc(got, func(d string) bool { return strings.Contains(d, " cw ") }) {
			t.Fatalf("a create that credits cw asked %q, want no decision on cw", got)
		}
		// The post of a pending transfer that debits an account the caller may not debit: denied, nothing written.
		auth.noDebit = []string{"st"}
		before = f.ledgerRows()
		status, body := f.serve(mux, "POST", "/wallets/"+pending.ID+"/post", `{"idempotency_key": "k2", "amount": 300, "currency": "EUR"}`)
		notFound(t, "a post of a pending transfer out of st", status, body)
		if after := f.ledgerRows(); after != before {
			t.Fatalf("the denied post changed the ledger:\nbefore %s\nafter  %s", before, after)
		}
		// An account that is not in the ledger is denied too, before the runtime ledger sees the post.
		auth.noDebit = nil
		auth.decisions()
		status, body = f.serve(mux, "POST", "/wallets", strings.Replace(strings.Replace(pendBody, "%s", "k3", 1), `"st"`, `"nobody"`, 1))
		notFound(t, "a create out of an account that is not in the ledger", status, body)
		if got := auth.decisions(); len(got) != 0 {
			t.Fatalf("a create out of an unknown account asked %q, want no decision", got)
		}
		if after := f.ledgerRows(); after != before {
			t.Fatalf("the create out of an unknown account changed the ledger:\nbefore %s\nafter  %s", before, after)
		}
	})
}

// TestMoneyValue runs from TestMoneyConstraint of the generator, which first checks that checking refuses the
// minimum balance 10.5 of customer_wallet of ST-DECL-TD04.
func TestMoneyValue(t *testing.T) {
	t.Run("ST-VO61-C01-T Money is integer minor units with an ISO 4217 code, a float is refused, and only one currency adds", func(t *testing.T) {
		// 1050 EUR is made as integer minor units with the code EUR, and 1050 EUR and 250 EUR add to 1300 EUR.
		a, err := money.New(1050, "EUR")
		if err != nil || a.Amount() != 1050 || a.Currency().Code() != "EUR" {
			t.Fatalf("money.New(1050, EUR) gave %v, %v, want 1050 EUR", a, err)
		}
		b, err := money.New(250, "EUR")
		if err != nil {
			t.Fatal(err)
		}
		if sum, err := a.Add(b); err != nil || sum.String() != "1300 EUR" {
			t.Fatalf("1050 EUR + 250 EUR gave %v, %v, want 1300 EUR", sum, err)
		}
		// 1050 with the code EURO is not an ISO 4217 amount, and 1050 EUR and 250 USD do not add.
		if m, err := money.New(1050, "EURO"); !errors.Is(err, money.ErrCurrency) {
			t.Fatalf("money.New(1050, EURO) gave %v, %v, want ErrCurrency", m, err)
		}
		c, err := money.New(250, "USD")
		if err != nil {
			t.Fatal(err)
		}
		if sum, err := a.Add(c); !errors.Is(err, money.ErrCurrencyMismatch) {
			t.Fatalf("1050 EUR + 250 USD gave %v, %v, want ErrCurrencyMismatch", sum, err)
		}
		// The emitted endpoints take an amount only as integer minor units with an ISO 4217 code: a create of
		// 10.50 EUR is refused with 400, as a body that does not decode, and a create of 1050 EURO with 422 and an
		// answer that names ISO 4217; neither writes anything. 1050 EUR is created.
		f := newFixture(t)
		mux := f.routes(&authorizer{})
		body := func(key, amount, currency string) string {
			return `{"idempotency_key": "` + key + `", "code": "topup", "entries": [
 {"account": "st", "side": "debit", "amount": ` + amount + `, "currency": "` + currency + `"},
 {"account": "cw", "side": "credit", "amount": ` + amount + `, "currency": "` + currency + `"}]}`
		}
		if status, answer := f.serve(mux, "POST", "/wallets", body("k-float", "10.50", "EUR")); status != http.StatusBadRequest {
			t.Fatalf("a create of 10.50 EUR: %d %s, want 400", status, answer)
		}
		if status, answer := f.serve(mux, "POST", "/wallets", body("k-code", "1050", "EURO")); status != http.StatusUnprocessableEntity || !strings.Contains(answer, "ISO 4217") {
			t.Fatalf("a create of 1050 EURO: %d %s, want 422 that names ISO 4217", status, answer)
		}
		if n, m := f.count("transfers"), f.count("entries"); n != 0 || m != 0 {
			t.Fatalf("the refused creates wrote %d transfers and %d entries, want none", n, m)
		}
		if created := f.created(mux, body("k-ok", "1050", "EUR")); created.Amount != 1050 || created.Currency != "EUR" {
			t.Fatalf("the create of 1050 EUR gave %+v, want 1050 EUR", created)
		}
	})
}
