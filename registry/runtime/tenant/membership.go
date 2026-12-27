package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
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

// SelectionIn is SelectionOf of the header Header of a request.
func SelectionIn(header http.Header) (string, error) { return SelectionOf(header.Values(Header)) }

// GuestType is the subject type of a guest: a person with a share in a tenant that they are no member of
// (ST-SUP-RP04-LC23).
const GuestType = "guest"

// Membership says that one person belongs to one tenant, as a member or, with a live share and no membership, as a guest.
// Only Members makes one, from a row of stego_members or of stego_shares that it read for that person, so a Membership is
// proven and not claimed (ST-SUP-RP04-LC12). It gives its tenant only through Member and New, and only for the same
// person: for a guest that is the subject guest:<account>, so a request that names the person as a member gets no tenant. What the person may do in the tenant it does not say: the authorization
// port decides that.
type Membership struct {
	tenant Tenant
	person string
	guest  bool
}

// place is one tenant of a person in the cache, and whether they are a guest there.
type place struct {
	tenant Tenant
	guest  bool
}

// membership gives the membership of person, the subject <person type>:<account>, at p.
func (p place) membership(person string) Membership {
	if p.guest {
		_, account, _ := strings.Cut(person, ":")
		person = GuestType + ":" + account
	}
	return Membership{tenant: p.tenant, person: person, guest: p.guest}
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

// AsGuest reports whether the tenant check of the service let the request of ctx in as one of a guest. authz.OfRequest
// makes the principal of the request by it.
func AsGuest(ctx context.Context) bool {
	membership, _ := ctx.Value(membershipKey{}).(Membership)
	return membership.guest
}

// OfRequest gives the tenant of a request of principal: the tenant of the membership that the tenant check of the service
// proved, which ctx carries. A request that passed no tenant check has no tenant.
func OfRequest(ctx context.Context, principal seal.Principal) (Tenant, error) {
	membership, _ := ctx.Value(membershipKey{}).(Membership)
	return New(Member(membership, principal))
}

// Members gives the tenants that a person belongs to, from the list of members of a schema (ST-SUP-RP04-LC12), and in a
// service with guests those of their shares. It reads
// the list as the role of its pool, the runtime role in a service, with the person that the seal mark of a principal
// holds, and never by a tenant ID of a request. It keeps the answer of each person for at most MaxMembersAge, so a person
// who is taken out of a tenant on another replica is out of it within that age. It keeps no error.
type Members struct {
	db        *sql.DB
	tenantsOf string
	// placesOf reads the tenants of a person and those of their shares, with the mark of a guest, or is "" for a service
	// with no guests.
	placesOf string
	maxAge   time.Duration
	now      func() time.Time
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
	places []place
	at     time.Time
	number uint64
	window time.Time
	again  int
}

// personRead is one read of the tenants of a person that runs. done is closed when it ends. stale is true when a Forget
// came after its start, so its answer may be older than the change, and the cache does not take it.
type personRead struct {
	done  chan struct{}
	stale bool
}

// NewMembers returns the reader of the list of members of schema on db, whose cached answers are at most maxAge old.
func NewMembers(db *sql.DB, schema string, maxAge time.Duration) (*Members, error) {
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
	return &Members{db: db, maxAge: maxAge, now: time.Now, people: map[string]*personEntry{}, flights: map[string]*personRead{},
		tenantsOf: "SELECT tenant_id FROM " + quotedSchema + ".stego_tenants_of($1) AS t (tenant_id)",
		placesOf:  strings.ReplaceAll(placesOf, schemaPlaceholder, quotedSchema)}, nil
}

// NewMembersAndGuests is NewMembers for a service with guests, whose Select also gives the tenants of the live shares of a
// person, as a guest (ST-SUP-RP04-LC23). One statement reads both, so a person is never a member and a guest of one tenant.
func NewMembersAndGuests(db *sql.DB, schema string, maxAge time.Duration) (*Members, error) {
	m, err := NewMembers(db, schema, maxAge)
	if err != nil {
		return nil, err
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	m.placesOf = "SELECT tenant_id, false FROM " + quotedSchema + ".stego_tenants_of($1) AS t (tenant_id) UNION ALL SELECT tenant_id, true FROM " +
		quotedSchema + ".stego_guest_tenants_of($1) AS g (tenant_id)"
	return m, nil
}

// Of reads the tenants that principal is a member of, never one of a guest, active ones only and at most MaxMemberships, from the list and not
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
			for _, p := range entry.places {
				if p.tenant.id == id {
					m.mu.Unlock()
					return p.membership(person), nil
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
		places, err := m.refresh(ctx, person, now)
		if err != nil {
			m.mu.Unlock()
			return Membership{}, err
		}
		for _, p := range places {
			if p.tenant.id == id {
				m.mu.Unlock()
				return p.membership(person), nil
			}
		}
		m.mu.Unlock()
		return Membership{}, ErrNotMember
	}
}

// refresh reads the tenants of person and puts them in the cache. The caller holds m.mu, which refresh gives up while it
// reads, and no other read of the person runs.
func (m *Members) refresh(ctx context.Context, person string, now time.Time) ([]place, error) {
	flight := &personRead{done: make(chan struct{})}
	m.flights[person] = flight
	m.reads++
	number := m.reads
	m.mu.Unlock()
	places, err := m.readPlaces(ctx, person)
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
		return places, nil
	}
	entry := m.people[person]
	kept := 0
	if entry != nil {
		kept = len(entry.places)
	}
	if (entry == nil && len(m.people) >= MaxCachedPeople) || m.held-kept+len(places) > MaxCachedMemberships {
		clear(m.people)
		m.held, kept, entry = 0, 0, nil
	}
	if entry == nil {
		entry = &personEntry{}
		m.people[person] = entry
	}
	m.held += len(places) - kept
	entry.places, entry.at, entry.number = places, now, number
	return places, nil
}

// readTenants reads the tenants of person from the list.
func (m *Members) readTenants(ctx context.Context, person string) ([]Tenant, error) {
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

// readPlaces reads the tenants of person, with the mark of a guest.
func (m *Members) readPlaces(ctx context.Context, person string) ([]place, error) {
	if m.placesOf == "" {
		tenants, err := m.readTenants(ctx, person)
		places := make([]place, len(tenants))
		for i, t := range tenants {
			places[i].tenant = t
		}
		return places, err
	}
	rows, err := m.db.QueryContext(ctx, m.placesOf, person)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the tenants of a person: %w", err)
	}
	defer rows.Close()
	var places []place
	for rows.Next() {
		var p place
		if p.tenant, err = ScanRows(rows, &p.guest); err != nil {
			return nil, fmt.Errorf("tenant: read the tenants of a person: %w", err)
		}
		places = append(places, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read the tenants of a person: %w", err)
	}
	return places, nil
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
		for _, p := range entry.places {
			if p.tenant.id == id {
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
		m.held -= len(entry.places)
		entry.places, entry.at = nil, time.Time{}
	}
	if flight := m.flights[person]; flight != nil {
		flight.stale = true
		delete(m.flights, person)
	}
}
