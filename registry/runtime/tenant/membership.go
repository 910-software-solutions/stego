package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// Header is the request header, and MetadataKey the gRPC metadata key, that names the tenant of a request in a service
// whose tenancy source is membership (ST-SUP-RC27-OC11). It only selects one of the tenants that the verified person
// belongs to: no tenant is built from it.
const (
	Header      = "Stego-Tenant"
	MetadataKey = "stego-tenant"
)

// ErrRequiredCode is the fixed code of a request that names no tenant, or more than one, or something that is no
// tenant ID that a header can carry.
const ErrRequiredCode = "tenant.required"

// Limits of Members.
const (
	// MaxMembersAge is the oldest answer that Members gives from its cache.
	MaxMembersAge = 5 * time.Second
	// MaxMemberReads is the most times in one MaxMembersAge that Members reads the tenants of one person again because a
	// request names a tenant that the cached answer lacks.
	MaxMemberReads = 5
	// MaxCachedPeople and MaxCachedMemberships bound the cache. When one is full, the next answer clears it.
	MaxCachedPeople      = 10_000
	MaxCachedMemberships = 100_000
)

// ErrNotMember is the error of a selection of a tenant that the person does not belong to, whether the tenant exists or
// not.
var ErrNotMember = errors.New("tenant: the person does not belong to the tenant that the request names")

// ErrNoSelection is the error of a request that does not name exactly one tenant with the header or the metadata key.
var ErrNoSelection = errors.New("tenant: the request must name one tenant in " + Header)

// SelectionOf gives the one tenant ID that values, the values of Header or MetadataKey in a request, name: from 1 to 255
// bytes of visible ASCII. It gives ErrNoSelection for no value, more than one, or another value, and it never picks one
// of two.
func SelectionOf(values []string) (string, error) {
	if len(values) != 1 || !Selectable(values[0]) {
		return "", ErrNoSelection
	}
	return values[0], nil
}

// SelectionIn is SelectionOf of the header Header of a request.
func SelectionIn(header http.Header) (string, error) { return SelectionOf(header.Values(Header)) }

// Selectable tells whether id is a tenant ID that a request can name with Header: from 1 to 255 bytes, each a visible
// ASCII character. A service whose tenancy source is membership provisions no other ID, or nobody could select it.
func Selectable(id string) bool {
	if id == "" || len(id) > maxIDLength {
		return false
	}
	for i := range len(id) {
		if id[i] <= ' ' || id[i] > '~' {
			return false
		}
	}
	return true
}

// Membership says that one person belongs to one tenant. Only Members makes one, from a row of stego_members that it
// read for that person, so a Membership is proven and not claimed (ST-SUP-RP04-LC12). It gives its tenant only through
// Member and New, and only for the same person. What the person may do in the tenant it does not say: the authorization
// port decides that.
type Membership struct {
	tenant Tenant
	person string
}

// IsZero reports whether m is the zero value, which gives no tenant.
func (m Membership) IsZero() bool { return m.tenant.IsZero() || m.person == "" }

type memberSource struct {
	membership Membership
	principal  seal.Principal
}

// Member is the source of the tenant of a membership, for principal. New refuses it when the subject in the seal mark of
// principal is not the person of the membership.
func Member(membership Membership, principal seal.Principal) Source {
	return memberSource{membership: membership, principal: principal}
}

func (s memberSource) tenantID() (string, error) {
	person, ok := seal.SubjectOf(s.principal)
	if !ok || s.membership.IsZero() || s.membership.person != person {
		return "", errors.New("tenant: the membership is not one of the principal")
	}
	return s.membership.tenant.id, nil
}

type membershipKey struct{}

// WithMembership returns a copy of ctx that carries membership, the one that the tenant check of the service proved for
// the request. It refuses the zero value.
func WithMembership(ctx context.Context, membership Membership) (context.Context, error) {
	if membership.IsZero() {
		return ctx, ErrZero
	}
	return context.WithValue(ctx, membershipKey{}, membership), nil
}

// OfRequest gives the tenant of a request of principal, whose verified identity is identity: the tenant of the
// membership that the tenant check proved, when ctx carries one, and else the tenant of the verified claim. A verifier
// of a service whose tenancy source is membership reads no tenant claim, so a request of such a service that passed no
// tenant check has no tenant.
func OfRequest(ctx context.Context, identity Identity, principal seal.Principal) (Tenant, error) {
	if membership, ok := ctx.Value(membershipKey{}).(Membership); ok {
		return New(Member(membership, principal))
	}
	return New(Claim(identity))
}

// Members gives the tenants that a person belongs to, from the list of members of a schema (ST-SUP-RP04-LC12). It reads
// the list as the role of its pool, the runtime role in a service, with the person that the seal mark of a principal
// holds, and never by a tenant ID of a request. It keeps the answer of each person for at most MaxMembersAge, so a person
// who is taken out of a tenant on another replica is out of it within that age. It keeps no error.
type Members struct {
	db               *sql.DB
	tenantsOf, adopt string
	maxAge           time.Duration
	now              func() time.Time
	// own gives the tenant ID that is the subject claim of a person, for a service that fills the list from it.
	own func(person string) (tenantID string, ok bool)
	// read, when set by a test, runs after each read of the list and before its answer is stored.
	read func(person string)

	mu     sync.Mutex
	people map[string]*personEntry
	// held counts the tenants of people, and reads numbers the reads of the list.
	held    int
	reads   uint64
	flights map[string]*personRead
}

// personEntry is the cached answer of one person. again counts the reads since window that a request asked for because
// the answer lacks its tenant.
type personEntry struct {
	tenants []Tenant
	at      time.Time
	number  uint64
	window  time.Time
	again   int
}

// personRead is one read of the tenants of a person that runs. done is closed when it ends. stale is true when a Forget
// came after its start, so its answer may be older than the change, and the cache does not take it.
type personRead struct {
	done  chan struct{}
	stale bool
}

// NewMembers returns the reader of the list of members of schema on db, whose cached answers are at most maxAge old.
// own, when it is not nil, gives the tenant ID that is the subject claim of a person, and Members then makes a person
// with no tenant the member of that tenant when nobody belongs to it, for a service that fills the list from its
// subject claim; it does nothing when the database holds no stego_adopt_own.
func NewMembers(db *sql.DB, schema string, maxAge time.Duration, own func(person string) (tenantID string, ok bool)) (*Members, error) {
	if db == nil {
		return nil, errors.New("tenant: the list of members needs a database")
	}
	if maxAge <= 0 || maxAge > MaxMembersAge {
		return nil, fmt.Errorf("tenant: the age of the cached members must be more than 0 and at most %s", MaxMembersAge)
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	return &Members{db: db, maxAge: maxAge, now: time.Now, own: own, people: map[string]*personEntry{}, flights: map[string]*personRead{},
		tenantsOf: "SELECT tenant_id FROM " + quotedSchema + ".stego_tenants_of($1) AS t (tenant_id)",
		adopt:     "SELECT " + quotedSchema + ".stego_adopt_own($1, $2)"}, nil
}

// Of reads the tenants that principal belongs to, active ones only and at most MaxMemberships, from the list and not
// from the cache.
func (m *Members) Of(ctx context.Context, principal seal.Principal) ([]Tenant, error) {
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return nil, errors.New("tenant: the read of the members needs the principal of a person")
	}
	return m.readTenants(ctx, person)
}

// Select gives the membership of principal in the tenant that id names, or ErrNotMember when the person does not belong
// to an active tenant of that ID, whether it exists or not. id is only compared with the tenants of the person, so a
// forged one is no more than a wrong one. When the cached answer lacks id, Select reads the list again, so a person who
// was just added is let in at once, but at most MaxMemberReads times in MaxMembersAge for one person, so a flood of
// forged IDs cannot load the database and touches no other person. A failed read is an error, which the caller refuses.
func (m *Members) Select(ctx context.Context, principal seal.Principal, id string) (Membership, error) {
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return Membership{}, errors.New("tenant: the selection of a tenant needs the principal of a person")
	}
	m.mu.Lock()
	arrived := m.reads
	for {
		now := m.now()
		entry := m.people[person]
		fresh := entry != nil && now.Sub(entry.at) >= 0 && now.Sub(entry.at) < m.maxAge
		if fresh {
			for _, t := range entry.tenants {
				if t.id == id {
					m.mu.Unlock()
					return Membership{tenant: t, person: person}, nil
				}
			}
			// A read that started after this request came holds each change that this request could know of.
			if entry.number > arrived {
				m.mu.Unlock()
				return Membership{}, ErrNotMember
			}
		}
		if flight := m.flights[person]; flight != nil {
			m.mu.Unlock()
			select {
			case <-flight.done:
			case <-ctx.Done():
				return Membership{}, ctx.Err()
			}
			m.mu.Lock()
			continue
		}
		if fresh {
			if now.Sub(entry.window) >= MaxMembersAge || now.Before(entry.window) {
				entry.window, entry.again = now, 0
			}
			if entry.again >= MaxMemberReads {
				m.mu.Unlock()
				return Membership{}, ErrNotMember
			}
			entry.again++
		}
		tenants, err := m.refresh(ctx, person, now)
		if err != nil {
			m.mu.Unlock()
			return Membership{}, err
		}
		for _, t := range tenants {
			if t.id == id {
				m.mu.Unlock()
				return Membership{tenant: t, person: person}, nil
			}
		}
		m.mu.Unlock()
		return Membership{}, ErrNotMember
	}
}

// refresh reads the tenants of person and puts them in the cache. The caller holds m.mu, which refresh gives up while it
// reads, and no other read of the person runs.
func (m *Members) refresh(ctx context.Context, person string, now time.Time) ([]Tenant, error) {
	flight := &personRead{done: make(chan struct{})}
	m.flights[person] = flight
	m.reads++
	number := m.reads
	m.mu.Unlock()
	tenants, err := m.readTenants(ctx, person)
	if err == nil && m.read != nil {
		m.read(person)
	}
	m.mu.Lock()
	close(flight.done)
	if m.flights[person] == flight {
		delete(m.flights, person)
	}
	if err != nil {
		return nil, err
	}
	if flight.stale {
		return tenants, nil
	}
	entry := m.people[person]
	kept := 0
	if entry != nil {
		kept = len(entry.tenants)
	}
	if (entry == nil && len(m.people) >= MaxCachedPeople) || m.held-kept+len(tenants) > MaxCachedMemberships {
		clear(m.people)
		m.held, kept, entry = 0, 0, nil
	}
	if entry == nil {
		entry = &personEntry{}
		m.people[person] = entry
	}
	m.held += len(tenants) - kept
	entry.tenants, entry.at, entry.number = tenants, now, number
	return tenants, nil
}

// readTenants reads the tenants of person from the list. For a person with none, it first gives the person the tenant of
// their own subject claim when the service fills the list from it.
func (m *Members) readTenants(ctx context.Context, person string) ([]Tenant, error) {
	tenants, err := m.query(ctx, person)
	if err != nil || len(tenants) > 0 || m.own == nil {
		return tenants, err
	}
	id, ok := m.own(person)
	if !ok {
		return nil, nil
	}
	var adopted bool
	switch err := m.db.QueryRowContext(ctx, m.adopt, person, id).Scan(&adopted); {
	case undefinedFunction(err):
		// A later release dropped the function with its last use, and this pod is one of the release before.
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("tenant: give a person the tenant of their claim: %w", err)
	case !adopted:
		return nil, nil
	}
	return m.query(ctx, person)
}

func (m *Members) query(ctx context.Context, person string) ([]Tenant, error) {
	rows, err := m.db.QueryContext(ctx, m.tenantsOf, person)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the tenants of a person: %w", err)
	}
	tenants, err := scanTenants(rows)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the tenants of a person: %w", err)
	}
	return tenants, nil
}

// Forget drops the cached answer of each person of persons, the subjects type:id. A change of their memberships calls it
// after its commit, so on the replica that served the change no later selection answers from before it. A read that runs
// gives its answer to the request that started it, and the cache does not take it.
func (m *Members) Forget(persons ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, person := range persons {
		m.forget(person)
	}
}

// ForgetTenant is Forget for each person whose cached answer holds the tenant ID id, and for each read that runs.
func (m *Members) ForgetTenant(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for person, entry := range m.people {
		for _, t := range entry.tenants {
			if t.id == id {
				m.forget(person)
				break
			}
		}
	}
	for person := range m.flights {
		m.forget(person)
	}
}

// forget drops the answer of person; the caller holds m.mu. The count of its reads stays, so a change does not give a
// flood of forged IDs more reads.
func (m *Members) forget(person string) {
	if entry := m.people[person]; entry != nil {
		m.held -= len(entry.tenants)
		entry.tenants, entry.at = nil, time.Time{}
	}
	if flight := m.flights[person]; flight != nil {
		flight.stale = true
		delete(m.flights, person)
	}
}
