package authn

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/typetest"
)

// typeCheck type-checks the package source files that are not tests, with go/types.
func typeCheck(t *testing.T) *types.Package {
	t.Helper()
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	config := types.Config{Importer: typetest.Importer(t, fset)}
	pkg, err := config.Check("github.com/910-software-solutions/stego/registry/runtime/authn", fset, files, nil)
	if err != nil {
		t.Fatalf("type-check the package: %v", err)
	}
	return pkg
}

// checkOutside type-checks one file of a package outside the runtime module.
func checkOutside(t *testing.T, src string) error {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "outside.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	config := types.Config{Importer: typetest.Importer(t, fset)}
	_, err = config.Check("example.com/outside", fset, []*ast.File{file}, nil)
	return err
}

func returnsIdentity(sig *types.Signature, identity types.Type) bool {
	for i := 0; i < sig.Results().Len(); i++ {
		if types.Identical(sig.Results().At(i).Type(), identity) {
			return true
		}
	}
	return false
}

func TestIdentitySeal(t *testing.T) {
	t.Run("ST-SUP-RP13-LC01-T01 Only Verify makes an Identity, and the Identity is sealed", func(t *testing.T) {
		pkg := typeCheck(t)
		scope := pkg.Scope()
		identity := scope.Lookup("Identity").Type()
		var givers []string
		for _, name := range scope.Names() {
			object := scope.Lookup(name)
			if !object.Exported() {
				continue
			}
			if fn, ok := object.(*types.Func); ok && returnsIdentity(fn.Type().(*types.Signature), identity) {
				givers = append(givers, name)
			}
			if typeName, ok := object.(*types.TypeName); ok {
				methods := types.NewMethodSet(types.NewPointer(typeName.Type()))
				for i := 0; i < methods.Len(); i++ {
					fn := methods.At(i).Obj().(*types.Func)
					if fn.Exported() && returnsIdentity(fn.Type().(*types.Signature), identity) {
						givers = append(givers, name+"."+fn.Name())
					}
				}
			}
		}
		// FromContext makes no Identity: it gives back the one that Middleware put in the context after Verify,
		// under an unexported key; ST-SUP-RP13-LC14-T01 proves that.
		// Identity.WithAccount gives the same sign-in with its account, and takes a value of the internal package seal, which
		// no package outside the module can make; ST-SUP-RP33-LC03-T03 proves that.
		if want := []string{"FromContext", "Identity.WithAccount", "Verifier.Verify"}; !slices.Equal(givers, want) {
			t.Errorf("the functions that give an Identity are %v, want %v", givers, want)
		}
		structType := identity.Underlying().(*types.Struct)
		for i := 0; i < structType.NumFields(); i++ {
			if structType.Field(i).Exported() {
				t.Errorf("Identity has the exported field %s", structType.Field(i).Name())
			}
		}
		methods := types.NewMethodSet(types.NewPointer(identity))
		for i := 0; i < methods.Len(); i++ {
			fn := methods.At(i).Obj().(*types.Func)
			sig := fn.Type().(*types.Signature)
			if _, pointer := sig.Recv().Type().(*types.Pointer); pointer || (sig.Params().Len() != 0 && fn.Name() != "WithAccount") {
				t.Errorf("Identity has the method %s, which can change it", fn.Name())
			}
		}

		// An Identity says who the caller is, and nothing of it names a tenant (ST-SUP-RP13-LC13).
		for i := 0; i < methods.Len(); i++ {
			if strings.Contains(strings.ToLower(methods.At(i).Obj().Name()), "tenant") {
				t.Errorf("Identity has the method %s, so a token could name a tenant", methods.At(i).Obj().Name())
			}
		}
		if err := checkOutside(t, `package outside

import "github.com/910-software-solutions/stego/registry/runtime/authn"

var zero = authn.Identity{}
`); err != nil {
			t.Fatalf("the control package does not type-check: %v", err)
		}
		err := checkOutside(t, `package outside

import "github.com/910-software-solutions/stego/registry/runtime/authn"

var forged = authn.Identity{subject: "user-9"}
`)
		if err == nil {
			t.Error("an outside package set a field of Identity")
		}
	})

}

func TestIdentityClaims(t *testing.T) {
	t.Run("ST-SUP-RP13-LC13-T01 Roles come only from their configured path", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		v := staticVerifier(t, nil, key)
		header := authntest.Header("k1")
		roles := func(n int) []string {
			out := make([]string, n)
			for i := range out {
				out[i] = "role-" + strings.Repeat("r", i%8) + string(rune('a'+i%26)) + strings.Repeat("x", i/26)
			}
			return out
		}
		long := strings.Repeat("r", MaxRoleBytes)
		good := goodClaims()
		good["realm_access"] = map[string]any{"roles": append(roles(MaxRoles-1), long)}
		id := expectAccepted(t, v, authntest.Mint(t, header, good, key))
		if want := (Principal{Issuer: testIssuer, Subject: "user-1"}); id.Principal() != want {
			t.Errorf("the principal is %+v, want %+v", id.Principal(), want)
		}
		if id.Issuer() != testIssuer || id.UserID() != "user-1" {
			t.Errorf("the issuer and user ID are %q and %q", id.Issuer(), id.UserID())
		}
		if got := id.Roles(); len(got) != MaxRoles || got[MaxRoles-1] != long {
			t.Errorf("the identity has %d roles, want %d", len(got), MaxRoles)
		}
		// A role path that is absent from the token gives no roles, with no fallback to another claim.
		for name, change := range map[string]func(map[string]any){
			"no role claim":                     func(c map[string]any) { delete(c, "realm_access") },
			"roles under another claim only":    func(c map[string]any) { delete(c, "realm_access"); c["roles"] = []string{"admin"} },
			"an object with no roles member":    func(c map[string]any) { c["realm_access"] = map[string]any{"groups": []string{"admin"}} },
			"roles one level up, not an object": func(c map[string]any) { c["realm_access"] = []string{"admin"} },
		} {
			t.Run(name, func(t *testing.T) {
				claims := goodClaims()
				change(claims)
				id := expectAccepted(t, v, authntest.Mint(t, header, claims, key))
				if id.Roles() != nil {
					t.Errorf("the identity has the roles %v, want none", id.Roles())
				}
			})
		}
		cases := []struct {
			name   string
			change func(map[string]any)
			want   error
		}{
			{"a role claim that is a string", func(c map[string]any) { c["realm_access"] = map[string]any{"roles": "admin"} }, errRoles},
			{"129 roles", func(c map[string]any) { c["realm_access"] = map[string]any{"roles": roles(MaxRoles + 1)} }, errRoles},
			{"a role of 257 bytes", func(c map[string]any) {
				c["realm_access"] = map[string]any{"roles": []string{"reader", long + "r"}}
			}, errRoles},
			{"a role with NUL", func(c map[string]any) { c["realm_access"] = map[string]any{"roles": []string{"ad\x00min"}} }, errRoles},
			{"a role with U+202E", func(c map[string]any) { c["realm_access"] = map[string]any{"roles": []string{"admin\u202eresu"}} }, errRoles},
			{"a role with U+2029", func(c map[string]any) { c["realm_access"] = map[string]any{"roles": []string{"ad\u2029min"}} }, errRoles},
			{"a role that is a number", func(c map[string]any) { c["realm_access"] = map[string]any{"roles": []any{"reader", 7}} }, errRoles},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				claims := goodClaims()
				c.change(claims)
				id, err := v.Verify(context.Background(), authntest.Mint(t, header, claims, key))
				expectRefused(t, id, err, c.want)
			})
		}
		// With no path, the identity has no roles, whatever the token holds.
		bare := staticVerifier(t, func(s *Settings) { s.RoleClaim = "" }, key)
		id = expectAccepted(t, bare, authntest.Mint(t, header, goodClaims(), key))
		if id.Roles() != nil {
			t.Errorf("a verifier with no role claim path gave the roles %v", id.Roles())
		}
	})

	t.Run("ST-SUP-RP13-LC13-T04 A claim that names a tenant changes nothing, whatever it holds", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		v := staticVerifier(t, nil, key)
		claims := goodClaims()
		plain := expectAccepted(t, v, authntest.Mint(t, authntest.Header("k1"), claims, key))
		for name, value := range map[string]any{"text": "t1", "empty text": "", "a list": []string{"t1"}, "an object": map[string]any{"id": "t1"},
			"a number": 7, "a control character": "t\x001"} {
			for _, claim := range []string{"tenant", "tenant_id", "org_id", "organization"} {
				named := maps.Clone(claims)
				named[claim] = value
				if id := expectAccepted(t, v, authntest.Mint(t, authntest.Header("k1"), named, key)); !reflect.DeepEqual(id, plain) {
					t.Errorf("the claim %s with %s changed the identity to %+v", claim, name, id)
				}
			}
		}
	})

	t.Run("ST-SUP-RP13-LC13-T02 The subject comes from the configured subject claim only", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		header := authntest.Header("k1")
		byOID := staticVerifier(t, func(s *Settings) { s.SubjectClaim = "oid" }, key)
		claims := goodClaims()
		claims["oid"] = "object-7"
		id := expectAccepted(t, byOID, authntest.Mint(t, header, claims, key))
		if want := (Principal{Issuer: testIssuer, Subject: "object-7"}); id.Principal() != want || id.UserID() != "object-7" {
			t.Errorf("the principal is %+v, want %+v", id.Principal(), want)
		}
		// A token with sub and no oid gives no subject from sub.
		delete(claims, "oid")
		got, err := byOID.Verify(context.Background(), authntest.Mint(t, header, claims, key))
		expectRefused(t, got, err, errSubject)
		// With no subject claim configured, the subject is sub, and oid is not read.
		bySub := staticVerifier(t, nil, key)
		claims["oid"] = "object-7"
		if id := expectAccepted(t, bySub, authntest.Mint(t, header, claims, key)); id.UserID() != "user-1" {
			t.Errorf("the default subject is %q, want sub user-1", id.UserID())
		}
		for _, name := range []string{"exp", "iss", "aud", "iat", "nbf", "jti", "a.b", "has space", "email", "preferred_username", "upn", "Sub", "OID"} {
			_, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: bySub.trusted[0].keys, SubjectClaim: name})
			if !errors.Is(err, ErrSettings) {
				t.Errorf("New with the subject claim %q gave %v, want a refusal of the settings", name, err)
			}
		}
	})
}

func TestMutableSubject(t *testing.T) {
	t.Run("ST-SUP-RP13-LC13-T03 Two accounts that share a mutable claim never map to one subject", func(t *testing.T) {
		// The attack of the security review of PR #202: a provider where a user picks the email, so an attacker
		// (sub attacker-sub) and a victim (sub victim-sub) hold one email that is not verified.
		key := authntest.NewKey(t, "k1")
		bySub := staticVerifier(t, nil, key)
		if _, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: bySub.trusted[0].keys, SubjectClaim: "email"}); !errors.Is(err, ErrSettings) {
			t.Fatalf("New with the subject claim email gave %v, want a refusal of the settings", err)
		}
		mint := func(sub string) Identity {
			claims := goodClaims()
			claims["sub"], claims["email"], claims["email_verified"] = sub, "victim@example.com", false
			return expectAccepted(t, bySub, authntest.Mint(t, authntest.Header("k1"), claims, key))
		}
		victim, attacker := mint("victim-sub"), mint("attacker-sub")
		if victim.Principal() == attacker.Principal() || victim.UserID() == attacker.UserID() {
			t.Fatalf("the victim %+v and the attacker %+v map to one principal", victim.Principal(), attacker.Principal())
		}
	})
}

// forged is the attack of the security review of PR #144: a type that embeds a verified Identity and declares its
// exported methods again. The check below type-checks the same declaration outside the runtime module.
type forged struct{ Identity }

func (forged) UserID() string  { return "admin" }
func (forged) Roles() []string { return []string{"admin"} }

func TestIdentityEmbedding(t *testing.T) {
	t.Run("ST-SUP-RP13-LC01-T03 Embedding a verified Identity and declaring its methods again changes nothing", func(t *testing.T) {
		if err := checkOutside(t, `package outside

import (
	"context"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
)

type forged struct{ authn.Identity }

func (forged) UserID() string  { return "admin" }
func (forged) Roles() []string { return []string{"admin"} }

func use(id authn.Identity) { _ = context.WithValue(context.Background(), "identity", forged{id}) }
`); err != nil {
			t.Fatalf("the forged type does not type-check outside the module, so the case is not the attack: %v", err)
		}
		key := authntest.NewKey(t, "k1")
		v := staticVerifier(t, nil, key)
		token := authntest.Mint(t, authntest.Header("k1"), goodClaims(), key)
		genuine := expectAccepted(t, v, token)
		// The context holds only the Identity that Verify made, under a key that no other package can name.
		var seen Identity
		handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), struct{}{}, forged{genuine})
			seen, _ = FromContext(ctx)
		}))
		request := httptest.NewRequest(http.MethodGet, "/orders", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		handler.ServeHTTP(httptest.NewRecorder(), request)
		if seen.UserID() != "user-1" || slices.Contains(seen.Roles(), "admin") {
			t.Errorf("FromContext gave user %q and roles %v", seen.UserID(), seen.Roles())
		}
		if _, ok := FromContext(context.WithValue(context.Background(), struct{}{}, forged{genuine})); ok {
			t.Error("FromContext gave an Identity that no middleware put in the context")
		}
	})
}

func TestIdentityProfile(t *testing.T) {
	t.Run("ST-SUP-RP13-LC18-T01 The profile claims reach the Identity", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		v := staticVerifier(t, func(s *Settings) { s.AttributeClaims = []string{"department"} }, key)
		header := authntest.Header("k1")
		claims := goodClaims()
		claims["preferred_username"], claims["email"] = "jdoe", "jdoe@example.com"
		claims["given_name"], claims["family_name"], claims["department"] = "Jane", "Doe", "sales"
		claims["other"] = "not configured"
		id := expectAccepted(t, v, authntest.Mint(t, header, claims, key))
		if id.Username() != "jdoe" || id.Email() != "jdoe@example.com" || id.GivenName() != "Jane" || id.FamilyName() != "Doe" {
			t.Errorf("the profile is %q, %q, %q, %q", id.Username(), id.Email(), id.GivenName(), id.FamilyName())
		}
		if attributes := id.Attributes(); len(attributes) != 1 || attributes["department"] != "sales" {
			t.Errorf("the attributes are %v, want only department", attributes)
		}
		// The email is the person's own only when the provider says so.
		for value, want := range map[any]bool{true: true, "true": true, false: false, "false": false, 1: false, "TRUE": false, nil: false} {
			claims["email_verified"] = value
			if id := expectAccepted(t, v, authntest.Mint(t, header, claims, key)); id.EmailVerified() != want {
				t.Errorf("with email_verified %v the email is verified %t", value, id.EmailVerified())
			}
		}
		if id.EmailVerified() {
			t.Error("the email is verified with no claim email_verified")
		}
		none := expectAccepted(t, v, authntest.Mint(t, header, goodClaims(), key))
		if none.Username() != "" || none.Email() != "" || none.GivenName() != "" || none.FamilyName() != "" || none.Attributes() != nil {
			t.Errorf("a token with no profile claims gave %+v", none)
		}
		for name, change := range map[string]func(map[string]any){
			"an email that is a number":   func(c map[string]any) { c["email"] = 7 },
			"a username with NUL":         func(c map[string]any) { c["preferred_username"] = "j\x00doe" },
			"a username with U+202E":      func(c map[string]any) { c["preferred_username"] = "j\u202eeod" },
			"an email with U+200B":        func(c map[string]any) { c["email"] = "jdoe\u200b@example.com" },
			"a family name with U+2028":   func(c map[string]any) { c["family_name"] = "Do\u2028e" },
			"a given name of 257 bytes":   func(c map[string]any) { c["given_name"] = strings.Repeat("j", MaxProfileBytes+1) },
			"an attribute that is a list": func(c map[string]any) { c["department"] = []string{"sales"} },
		} {
			t.Run(name, func(t *testing.T) {
				c := goodClaims()
				change(c)
				id, err := v.Verify(context.Background(), authntest.Mint(t, header, c, key))
				expectRefused(t, id, err, errProfile)
			})
		}
	})
}
