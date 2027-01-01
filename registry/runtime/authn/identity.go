package authn

import (
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/registry/runtime/companydomain"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// The bounds of the mapped claims (ST-SUP-RP13-LC13, LC18).
const (
	// MaxSubjectBytes is the longest subject of a token.
	MaxSubjectBytes = 1024
	// MaxRoles is the most roles that the role claim may hold.
	MaxRoles = 128
	// MaxRoleBytes is the longest role.
	MaxRoleBytes = 256
	// MaxProfileBytes is the longest profile claim or attribute.
	MaxProfileBytes = 256
	// MaxAttributes is the most attribute claims that the settings may name.
	MaxAttributes = 32

	maxPathBytes    = 128
	maxPathSegments = 8
	maxKeyIDBytes   = 255
)

// Identity is a verified identity. Only Verify makes one that holds a claim: it has no exported field and no setter
// (ST-SUP-RP13-LC01). It says who the caller is, and holds no tenant: the request names its tenant, and the list of
// members proves it (ST-SUP-RP04-LC12). The zero Identity holds no claim.
//
// The issuer and the subject are the sign-in of the caller. The caller is the account of that sign-in, which Account
// gives (ST-SUP-RP33-LC03).
type Identity struct {
	account    string
	signIn     string
	issuer     string
	subject    string
	roles      []string
	attributes map[string]string
	username   string
	email      string
	givenName  string
	familyName string
	// companyDomain and company are what the settings of the issuer read of the company of the person.
	companyDomain companydomain.Domain
	company       string
	// companyMissing tells that the settings name the claim of the company and the token has none.
	companyMissing bool
	expires        time.Time
	issued         time.Time
	// emailVerified tells whether the token says that the provider verified the email.
	emailVerified bool
	// authTime is the time of the active sign-in, and hasAuthTime whether the token holds it (ST-SUP-RP13-LC27).
	authTime    time.Time
	hasAuthTime bool
}

// Principal is the verified issuer and subject pair that names the caller (ST-SUP-RP13-LC13).
type Principal struct {
	Issuer  string
	Subject string
}

// Key is one text for the sign-in, and another one for each other sign-in and for each account: no verified issuer, no
// subject and no account holds the character that joins its parts.
func (p Principal) Key() string { return p.Issuer + "\x00" + p.Subject }

// Account is the ID of the account of the sign-in, and false for a sign-in that has none.
func (id Identity) Account() (string, bool) { return id.account, id.account != "" }

// SignIn is the permanent ID of the sign-in in the list of accounts, and false for a sign-in that has no account. An
// account may have more than one sign-in. It tells which one this request came in by, for a rule that lets only some of
// them in.
func (id Identity) SignIn() (string, bool) { return id.signIn, id.signIn != "" }

// Person is the key by which a limit counts the caller as one person: the account, so that each sign-in of one account
// takes from one budget, or the issuer and the subject of a sign-in that has none. It is empty for the zero Identity. It
// is for a count in memory, and not for an ID that a log line, an answer or a row holds.
func (id Identity) Person() string {
	switch {
	case id.account != "":
		return id.account
	case id.subject == "":
		return ""
	}
	return id.Principal().Key()
}

// WithAccount gives id with the account of its sign-in, for the account runtime only: no other package can make an
// Account that is not zero. It refuses the account of another sign-in.
func (id Identity) WithAccount(account seal.Account) (Identity, error) {
	of, signIn, ok := account.Of(id.issuer, id.subject)
	if !ok || !ValidAccount(of) {
		return Identity{}, errors.New("authn: the account is not one of the sign-in of the identity")
	}
	id.account, id.signIn = of, signIn
	return id, nil
}

// accountForm is the one form of an account ID: a UUID as PostgreSQL gives it.
var accountForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidAccount reports whether text has the form of an account ID. It does not tell whether the account exists.
func ValidAccount(text string) bool { return accountForm.MatchString(text) }

// ValidSubject reports whether a verified token can hold subject: 1 to MaxSubjectBytes bytes of clean text.
func ValidSubject(subject string) bool {
	return subject != "" && len(subject) <= MaxSubjectBytes && clean(subject)
}

// Issuer is the verified issuer.
func (id Identity) Issuer() string { return id.issuer }

// UserID is the verified subject.
func (id Identity) UserID() string { return id.subject }

// Principal is the verified issuer and subject pair.
func (id Identity) Principal() Principal { return Principal{Issuer: id.issuer, Subject: id.subject} }

// Roles is a copy of the roles of the configured role claim; nil when the claim is absent.
func (id Identity) Roles() []string { return slices.Clone(id.roles) }

// Attributes is a copy of the configured attribute claims that the token holds.
func (id Identity) Attributes() map[string]string { return maps.Clone(id.attributes) }

// Username is the preferred_username claim, empty when absent.
func (id Identity) Username() string { return id.username }

// Email is the email claim, empty when absent.
func (id Identity) Email() string { return id.email }

// EmailVerified tells whether the provider says that the email is the person's own: the claim email_verified is true, or the
// text "true", as some providers write it. An address that is not verified is what the person typed, so it names nobody.
func (id Identity) EmailVerified() bool { return id.email != "" && id.emailVerified }

// GivenName is the given_name claim, empty when absent.
func (id Identity) GivenName() string { return id.givenName }

// FamilyName is the family_name claim, empty when absent.
func (id Identity) FamilyName() string { return id.familyName }

// ExpiresAt is the verified expiry.
func (id Identity) ExpiresAt() time.Time { return id.expires }

// claimPath reads a dotted claim path such as realm_access.roles; an empty path is no path.
func claimPath(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	parts := strings.Split(value, ".")
	if len(value) > maxPathBytes || len(parts) > maxPathSegments {
		return nil, setting("a claim path is not valid")
	}
	for _, part := range parts {
		if part == "" {
			return nil, setting("a claim path is not valid")
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return nil, setting("a claim path is not valid")
			}
		}
	}
	return parts, nil
}

// at gives the value at the path, and false when a member of the path is absent or not an object.
func at(claims map[string]json.RawMessage, path []string) (json.RawMessage, bool) {
	object := claims
	for i, name := range path {
		value, ok := object[name]
		if !ok {
			return nil, false
		}
		if i == len(path)-1 {
			return value, true
		}
		object = nil
		if len(value) == 0 || value[0] != '{' || json.Unmarshal(value, &object) != nil || object == nil {
			return nil, false
		}
	}
	return nil, false
}

// readRoles reads the roles only at the configured path, with no fallback (ST-SUP-RC11-OC08). A claim that is
// absent at the path gives no roles; a claim that is present must be an array of at most MaxRoles clean strings of
// at most MaxRoleBytes each. With no path, the identity has no roles.
func readRoles(claims map[string]json.RawMessage, path []string) ([]string, error) {
	if len(path) == 0 {
		return nil, nil
	}
	raw, ok := at(claims, path)
	if !ok {
		return nil, nil
	}
	if len(raw) == 0 || raw[0] != '[' {
		return nil, errRoles
	}
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil || len(values) > MaxRoles {
		return nil, errRoles
	}
	roles := make([]string, 0, len(values))
	for _, value := range values {
		var role string
		if len(value) == 0 || value[0] != '"' || json.Unmarshal(value, &role) != nil || role == "" ||
			len(role) > MaxRoleBytes || !clean(role) {
			return nil, errRoles
		}
		roles = append(roles, role)
	}
	return roles, nil
}

// profile is the profile claims of an Identity (ST-SUP-RP13-LC18).
type profile struct {
	attributes map[string]string
	username   string
	email      string
	givenName  string
	familyName string
	// emailVerified is email_verified: true, or the text "true".
	emailVerified bool
}

// readProfile reads preferred_username, email, given_name, family_name and the configured attribute claims. Each is
// a clean string of at most MaxProfileBytes when present and empty when absent; a present claim of another type is
// refused.
func readProfile(claims map[string]json.RawMessage, attributes []string) (profile, error) {
	var p profile
	for name, field := range map[string]*string{"preferred_username": &p.username, "email": &p.email,
		"given_name": &p.givenName, "family_name": &p.familyName} {
		value, present, err := profileClaim(claims, name)
		if err != nil {
			return profile{}, err
		}
		if present {
			*field = value
		}
	}
	verified := string(claims["email_verified"])
	p.emailVerified = verified == "true" || verified == `"true"`
	for _, name := range attributes {
		value, present, err := profileClaim(claims, name)
		if err != nil {
			return profile{}, err
		}
		if present {
			if p.attributes == nil {
				p.attributes = make(map[string]string, len(attributes))
			}
			p.attributes[name] = value
		}
	}
	return p, nil
}

func profileClaim(claims map[string]json.RawMessage, name string) (string, bool, error) {
	raw, present := claims[name]
	if !present {
		return "", false, nil
	}
	value, ok := stringMember(claims, name)
	if !ok || len(raw) == 0 || len(value) > MaxProfileBytes || !clean(value) {
		return "", false, errProfile
	}
	return value, true, nil
}

// clean reports whether the text is valid UTF-8 with no control character (NUL included), no format character
// (Unicode Cf, such as U+202E and U+200B), no line or paragraph separator (Zl, Zp), no replacement character and no
// space at either end.
func clean(text string) bool {
	if !utf8.ValidString(text) || strings.TrimSpace(text) != text {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return false
		}
	}
	return true
}
