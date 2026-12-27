package limit

import "time"

// ActiveFor is the time for which a tenant stays active after its last call (ST-SUP-RP32-LC03). With a shorter one, a
// tenant that sends a request now and then would wait at each of them beside a tenant that holds every place.
const ActiveFor = 5 * time.Minute

// active tells whether a tenant had another one beside it in the last ActiveFor. It keeps only the two tenants seen
// last: one of them is another one than the tenant that asks, and no other tenant was seen after it. The holder of the
// value keeps its lock.
type active struct {
	last, before seen
}

type seen struct {
	tenant string
	at     time.Time
}

// see records a call of the tenant.
func (a *active) see(tenant string, now time.Time) {
	if a.last.tenant != tenant {
		a.before = a.last
	}
	a.last = seen{tenant, now}
}

// other tells whether another tenant than this one was seen in the last ActiveFor.
func (a *active) other(tenant string, now time.Time) bool {
	other := a.last
	if other.tenant == tenant {
		other = a.before
	}
	return !other.at.IsZero() && now.Sub(other.at) < ActiveFor
}
