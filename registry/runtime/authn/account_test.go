package authn

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

const (
	testAccount = "6b1f7c1e-3f0b-4f0e-8a6e-2f1f3b0a9c11"
	testSignIn  = "0d3b0f52-6a0c-4a44-9a55-7f8f6c0e2d22"
)

// accountsFunc is a stand-in for the account runtime.
type accountsFunc func(ctx context.Context, identity Identity) (Identity, error)

func (f accountsFunc) With(ctx context.Context, identity Identity) (Identity, error) {
	return f(ctx, identity)
}

func TestIdentityAccount(t *testing.T) {
	key := authntest.NewKey(t, "k1")
	bearer := authntest.Mint(t, authntest.Header("k1"), goodClaims(), key)
	verifier := func(accounts Accounts) *Verifier {
		v := staticVerifier(t, nil, key)
		v.accounts = accounts
		return v
	}
	given := accountsFunc(func(_ context.Context, id Identity) (Identity, error) {
		return id.WithAccount(seal.NewAccount(id.Issuer(), id.UserID(), testAccount, testSignIn))
	})
	request := func(v *Verifier, token string) (*httptest.ResponseRecorder, *Identity) {
		var got *Identity
		w, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/orders", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		v.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			id, _ := FromContext(r.Context())
			got = &id
		})).ServeHTTP(w, r)
		return w, got
	}

	t.Run("ST-SUP-RP13-LC30-T01 Person is the account for each sign-in of it, and one text for each sign-in with none", func(t *testing.T) {
		sign := func(issuer, subject, account string) Identity {
			id := Identity{issuer: issuer, subject: subject}
			if account == "" {
				return id
			}
			with, err := id.WithAccount(seal.NewAccount(issuer, subject, account, testSignIn))
			if err != nil {
				t.Fatal(err)
			}
			return with
		}
		first, second := sign("https://a.example", "ann", testAccount), sign("https://b.example", "ann two", testAccount)
		if first.Person() != testAccount || second.Person() != testAccount {
			t.Errorf("two sign-ins of one account are %q and %q", first.Person(), second.Person())
		}
		seen := map[string]bool{testAccount: true, "": true}
		for _, id := range []Identity{sign("https://a.example", "ann", ""), sign("https://b.example", "ann", ""), sign("https://a.example", "ann two", ""), sign("https://a.example", testAccount, "")} {
			if seen[id.Person()] {
				t.Errorf("the sign-in %v has the text %q of another person", id.Principal(), id.Person())
			}
			seen[id.Person()] = true
		}
		if (Identity{}).Person() != "" {
			t.Error("the zero Identity is a person")
		}
	})
	t.Run("ST-SUP-RP33-LC03-T04 Middleware and Authenticate give the account and the sign-in, only after the token passes", func(t *testing.T) {
		v := verifier(given)
		_, viaHTTP := request(v, bearer)
		ctx, err := v.Authenticate(context.Background(), "Bearer "+bearer)
		if err != nil || viaHTTP == nil {
			t.Fatalf("the good token was refused: %v", err)
		}
		viaRPC, _ := FromContext(ctx)
		for _, id := range []Identity{*viaHTTP, viaRPC} {
			account, ok := id.Account()
			signIn, known := id.SignIn()
			if !ok || !known || account != testAccount || signIn != testSignIn || id.UserID() != "user-1" {
				t.Errorf("the identity of %s has the account %q and the sign-in %q", id.UserID(), account, signIn)
			}
		}
		asked := 0
		v = verifier(accountsFunc(func(_ context.Context, id Identity) (Identity, error) { asked++; return id, nil }))
		if w, id := request(v, authntest.Mint(t, authntest.Header("k1"), goodClaims(), authntest.NewKey(t, "k1"))); w.Code != http.StatusUnauthorized || id != nil || asked != 0 {
			t.Errorf("a refused token got %d and asked for %d accounts", w.Code, asked)
		}
		for _, v := range []*Verifier{v, verifier(nil)} {
			_, id := request(v, bearer)
			if id == nil {
				t.Fatal("a sign-in with no account did not reach the handler")
			}
			if account, ok := id.Account(); ok {
				t.Errorf("a sign-in with no account has the account %s", account)
			}
		}
	})

	t.Run("ST-SUP-RP33-LC03-T03 Only the account runtime gives an identity an account, and only the one of its own sign-in", func(t *testing.T) {
		_, id := request(verifier(nil), bearer)
		for name, account := range map[string]seal.Account{
			"the zero account":           {},
			"another subject":            seal.NewAccount(testIssuer, "user-2", testAccount, testSignIn),
			"another issuer":             seal.NewAccount("https://evil.example", "user-1", testAccount, testSignIn),
			"no account ID":              seal.NewAccount(testIssuer, "user-1", "", testSignIn),
			"a sub in place of an ID":    seal.NewAccount(testIssuer, "user-1", "user-1", testSignIn),
			"no sign-in ID":              seal.NewAccount(testIssuer, "user-1", testAccount, ""),
			"an ID in upper-case letter": seal.NewAccount(testIssuer, "user-1", strings.ToUpper(testAccount), testSignIn),
		} {
			if got, err := id.WithAccount(account); err == nil || got.UserID() != "" {
				t.Errorf("%s gave %v, %v, want an error and no identity", name, got.Principal(), err)
			}
		}
		if err := checkOutside(t, "package outside\n\nimport \"github.com/910-software-solutions/stego/registry/runtime/authn\"\n\nvar id, _ = authn.Identity{}.WithAccount(authn.Principal{})\n"); err == nil {
			t.Error("an outside package gave an account of its own type")
		}
		var callers []string
		root := ".."
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "NewAccount" {
					callers = append(callers, filepath.ToSlash(filepath.Dir(path)))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(callers)
		if got, want := slices.Compact(callers), []string{"../account", "../account/accounttest"}; !slices.Equal(got, want) {
			t.Errorf("%v call seal.NewAccount, want %v", got, want)
		}
	})

	t.Run("ST-SUP-RP33-LC03-T05 A good token whose account cannot be read is 503 with Retry-After or 500, never 401, and writes one line with no value", func(t *testing.T) {
		var lines bytes.Buffer
		before := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&lines, nil)))
		defer slog.SetDefault(before)
		for _, c := range []struct {
			cause      error
			status     int
			code       string
			retryAfter bool
		}{{driver.ErrBadConn, http.StatusServiceUnavailable, "unavailable", true}, {errors.New("secret text of user-1"), http.StatusInternalServerError, "internal", false}} {
			lines.Reset()
			now := time.Now()
			v := verifier(accountsFunc(func(context.Context, Identity) (Identity, error) { return Identity{}, c.cause }))
			v.now = func() time.Time { return now }
			for range 3 {
				w, id := request(v, bearer)
				var body problem
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if id != nil || w.Code != c.status || body.Status != c.status || body.Code != c.code || (w.Header().Get("Retry-After") != "") != c.retryAfter ||
					w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("the cause %v gave %d %v %s", c.cause, w.Code, w.Header(), w.Body)
				}
				if strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "user-1") {
					t.Errorf("the answer %s holds the cause", w.Body)
				}
			}
			if _, err := v.Authenticate(context.Background(), "Bearer "+bearer); !errors.Is(err, ErrAccounts) || !errors.Is(err, c.cause) || errors.Is(err, ErrDenied) {
				t.Errorf("Authenticate gave %v, want ErrAccounts with its cause and no refusal", err)
			}
			if got := lines.String(); strings.Count(got, AccountsEvent) != 1 || strings.Contains(got, "secret") || strings.Contains(got, "user-1") {
				t.Errorf("the lines are %q, want one, with no value of the cause or the token", got)
			}
		}
	})
}
