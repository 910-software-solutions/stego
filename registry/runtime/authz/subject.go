package authz

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/internal/staging"
)

// ServiceAccountType is the subject type of a system principal: a worker, a controller or the relay calls with the
// subject service_account:<name> (ST-SUP-RP06-LC07).
const ServiceAccountType = "service_account"

// GuestType is the subject type of a guest: a person who is no member of the tenant of the transaction and was given a
// relation on some of its rows (ST-SUP-RP06-LC07). A guest is guest:<ID>, with the ID that the same person has under the
// declared person type, so no tuple of the person type and no wildcard of it ever counts for a guest.
const GuestType = "guest"

// Subject is the subject of an evaluation or of a tuple, in the shape of OpenID AuthZEN 1.0: a type and an ID.
// There is no wildcard subject: an evaluation or a tuple with the ID * is refused.
type Subject struct {
	Type string
	ID   string
}

// String returns the subject as type:id.
func (s Subject) String() string { return s.Type + ":" + s.ID }

// IsZero reports whether s is the zero value, which no evaluation accepts.
func (s Subject) IsZero() bool { return s.Type == "" && s.ID == "" }

func (s Subject) valid() error {
	if s.IsZero() {
		return errors.New("authz: the request has no subject")
	}
	if err := validType("subject", s.Type); err != nil {
		return err
	}
	return validID("subject", s.ID)
}

// SubjectOf maps a verified identity of the authentication runtime to the subject of the declared subject type, with
// an ID built from both the token's issuer and its subject, the user ID (ST-SUP-RP06-LC07): the unpadded base64url
// form of the issuer, a |, and that of the subject. The two parts hold no |, so two verifiers with the same subject
// value never map to one subject. It takes the concrete authn.Identity, so no other type can declare a user ID of its
// own; the zero Identity has no issuer and no subject and is refused. It refuses the subject type guest, which only Guest
// gives.
func SubjectOf(subjectType string, identity authn.Identity) (Subject, error) {
	if subjectType == GuestType {
		return Subject{}, errPersonGuest
	}
	return subjectOf(subjectType, identity)
}

// errPersonGuest is the error of a declared person type that is the type of a guest: a member would then hold what was
// given to a guest, and a guest what a member holds.
var errPersonGuest = errors.New("authz: the person type cannot be guest, the subject type of a guest")

func subjectOf(subjectType string, identity authn.Identity) (Subject, error) {
	if identity.Issuer() == "" || identity.UserID() == "" {
		return Subject{}, errors.New("authz: the identity has no issuer or no subject")
	}
	subject := Subject{Type: subjectType, ID: subjectID(identity.Issuer(), identity.UserID())}
	if len(subject.String()) > MaxSubjectBytes {
		return Subject{}, ErrSubjectTooLong
	}
	if err := subject.valid(); err != nil {
		return Subject{}, fmt.Errorf("authz: the identity does not map to a subject: %w", err)
	}
	return subject, nil
}

// PersonSubject maps the issuer and the subject (sub) claim of a person who has not called yet, such as a first
// administrator that Provision names, to the subject of the declared subject type with the user ID of SubjectOf, so
// a grant to it allows the same person that SubjectOf maps from a verified token of that issuer (ST-SUP-RC27-OC13,
// ST-SUP-RP06-LC07). It refuses an empty issuer or subject, the subject types service_account and guest, and a subject
// longer than MaxSubjectBytes.
func PersonSubject(subjectType, issuer, sub string) (Subject, error) {
	if issuer == "" || sub == "" {
		return Subject{}, errors.New("authz: the person has no issuer or no subject")
	}
	if subjectType == ServiceAccountType {
		return Subject{}, errors.New("authz: a person cannot have the subject type service_account")
	}
	if subjectType == GuestType {
		return Subject{}, errPersonGuest
	}
	subject := Subject{Type: subjectType, ID: subjectID(issuer, sub)}
	if len(subject.String()) > MaxSubjectBytes {
		return Subject{}, ErrSubjectTooLong
	}
	if err := subject.valid(); err != nil {
		return Subject{}, fmt.Errorf("authz: the person does not map to a subject: %w", err)
	}
	return subject, nil
}

// MaxSubjectBytes is the longest subject, type:id, that SubjectOf gives, so it fits the principal column of an outbox
// message (ST-SUP-RP10-LC16).
const MaxSubjectBytes = 255

// ErrSubjectTooLong is the error of SubjectOf for an identity whose subject would be longer than MaxSubjectBytes.
var ErrSubjectTooLong = errors.New("authz: the subject of the identity is longer than 255 bytes")

// subjectID is the subject ID of the issuer and subject pair.
func subjectID(issuer, subject string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(issuer)) + "|" + base64.RawURLEncoding.EncodeToString([]byte(subject))
}

// ServiceAccount returns the subject service_account:<name> of a worker, a controller or the relay. It refuses a
// name with a /, the separator of a tenant-qualified resource ID (ST-SUP-RP06-LC22), so a service account never has
// the shape of a resource.
func ServiceAccount(name string) (Subject, error) {
	if strings.Contains(name, "/") {
		return Subject{}, errors.New("authz: a service account name holds a /")
	}
	subject := Subject{Type: ServiceAccountType, ID: name}
	if err := subject.valid(); err != nil {
		return Subject{}, fmt.Errorf("authz: the service account: %w", err)
	}
	return subject, nil
}

// principalMark is the seal mark of the module, embedded by an alias so that Principal has no exported field. It
// holds the subject, so the outbox runtime reads the subject of a resolution from a principal that only this
// package makes (ST-SUP-RP01-LC17).
type principalMark = seal.PrincipalMark

// Principal is who acts in a transaction: a person, mapped from a verified identity, or a system, as its service
// account. Its fields are unexported, so a principal comes only from Person, Guest, System or StagingPrincipal, and its
// subject is never zero or a wildcard.
type Principal struct {
	principalMark
	subject Subject
}

// principal is the principal of subject, with its seal mark.
func principal(subject Subject) Principal {
	return Principal{principalMark: seal.NewPrincipalMark(subject.String()), subject: subject}
}

// Person is the principal of a verified identity, as the subject of the declared subject type.
func Person(subjectType string, identity authn.Identity) (Principal, error) {
	subject, err := SubjectOf(subjectType, identity)
	if err != nil {
		return Principal{}, err
	}
	if subject.Type == ServiceAccountType {
		return Principal{}, errors.New("authz: a person cannot have the subject type service_account")
	}
	return principal(subject), nil
}

// Guest is the principal of a verified identity in a tenant that it is no member of, where it holds a relation on some
// rows: the subject guest:<ID> with the ID that Person gives (ST-SUP-RP06-LC07). The command runtime and the query runtime
// refuse a guest each step in which no permission is decided (ST-SUP-RP10-LC78, ST-SUP-RP11-LC31).
func Guest(identity authn.Identity) (Principal, error) {
	subject, err := subjectOf(GuestType, identity)
	if err != nil {
		return Principal{}, err
	}
	return principal(subject), nil
}

// IsGuest reports whether p is a guest.
func (p Principal) IsGuest() bool { return p.subject.Type == GuestType }

// System is the principal of a worker, a controller or the relay named name: its subject is
// service_account:<name> (ST-SUP-RP06-LC07, ST-SUP-RP06-LC10).
func System(name string) (Principal, error) {
	subject, err := ServiceAccount(name)
	if err != nil {
		return Principal{}, err
	}
	return principal(subject), nil
}

// StagingPrincipal is the principal of the principal column of a claimed outbox row, such as user:alice, for the
// command runtime's RunConsumer, which decides a consumed message as its staging principal (ST-SUP-RP06-LC19). key
// is the staging key of the internal package staging, whose NewStaging only the command runtime calls, so no other
// package can call it with effect. The principal maps to the subject of the identity that made the staging
// write. It refuses a zero key, an empty or malformed column and the subject *.
func StagingPrincipal(key staging.Staging, column string) (Principal, error) {
	if !staging.Valid(key) {
		return Principal{}, errors.New("authz: the staging principal needs the staging key")
	}
	subjectType, id, ok := strings.Cut(column, ":")
	if !ok {
		return Principal{}, errors.New("authz: the staging principal is not type:id")
	}
	subject := Subject{Type: subjectType, ID: id}
	if err := subject.valid(); err != nil {
		return Principal{}, errors.New("authz: the staging principal is not a valid subject")
	}
	return principal(subject), nil
}

// Subject returns the subject of the principal.
func (p Principal) Subject() Subject { return p.subject }

// IsZero reports whether p is the zero value, which Bind refuses.
func (p Principal) IsZero() bool { return p.subject.IsZero() }

// Context is the caveat context of an evaluation: a string-keyed map of the declared context fields
// (ST-SUP-RP06-LC08).
type Context map[string]any

// NewContext builds the caveat context of the declared fields from values: it holds each declared field that values
// gives, and no other key, so a value the declaration does not name never reaches the provider. A declared field
// that values lacks stays out, and the provider then answers that the field is missing, which is an error.
func NewContext(declared []string, values map[string]any) Context {
	context := Context{}
	for _, name := range declared {
		if value, ok := values[name]; ok {
			context[name] = value
		}
	}
	return context
}

// ContextError is the error of an evaluation whose caveat lacks context fields: the provider could not decide, so
// the declaration forgot a context field. It is never a deny (ST-SUP-RP06-LC08).
type ContextError struct {
	// Missing names the caveat fields that the context lacks; it is empty when the provider names none.
	Missing []string
}

func (e *ContextError) Error() string {
	if len(e.Missing) == 0 {
		return "authz: the permission is conditional on caveat context that the request does not give"
	}
	return fmt.Sprintf("authz: the caveat context lacks the fields %v", e.Missing)
}
