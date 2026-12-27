package service

import (
	"context"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
)

// The door counts a caller two times (ST-SUP-RP14-LC25). caller counts the sign-in, which the token gives, in front of the
// read of its account, so a refusal there reads nothing. person counts the account, behind that read, with the same
// numbers: each sign-in of one account takes from the one bucket of the account, so a person with two sign-ins has no
// two budgets.

// person takes one token of the account of the request, and gives the refusal when its bucket holds none and the limit is
// enforced. A sign-in with no account is a person of its own, whom caller has counted.
func (d *door) person(ctx context.Context, p passage) *refusal {
	route := d.limits.routes[p.route]
	fixed := route != nil && route.fixed
	account, ok := p.identity.Account()
	if p.open {
		rate, own := d.limits.callerRate(p.identity)
		if !own {
			return d.judge(ctx, p, probe.LimitCaller, p.wait, limit.Over, false)
		}
		return d.take(ctx, p, probe.LimitCaller, d.persons, account, rate, false)
	}
	// A request over the limit of its sign-in is counted already. It comes here when the mode refuses nobody.
	if !ok || p.signIn == limit.Over || d.limits.mode == LimitNone && !fixed || route != nil && route.unlimited {
		return nil
	}
	if route != nil && !route.caller.IsZero() {
		wait, outcome := d.routePersons.Take(route.name+"\x00"+account, route.caller)
		return d.judgePerson(ctx, p, wait, outcome, fixed)
	}
	rate, _ := d.limits.callerRate(p.identity)
	wait, outcome := d.persons.Take(account, rate)
	return d.judgePerson(ctx, p, wait, outcome, false)
}

// judgePerson is judge, but reports a request that neither table could count one time only.
func (d *door) judgePerson(ctx context.Context, p passage, wait time.Duration, outcome limit.Outcome, fixed bool) *refusal {
	if outcome == limit.Untracked && p.signIn == limit.Untracked {
		return nil
	}
	return d.judge(ctx, p, probe.LimitCaller, wait, outcome, fixed)
}

// accountReads is how many reads of its account a sign-in may cause that is over the limit of each caller, while the
// deployment gives an account a number of its own: the read tells whether the sign-in is of such an account.
var accountReads = func() limit.Rate {
	r, err := limit.ParseRate("1/s", 20)
	if err != nil {
		panic(err)
	}
	return r
}()

// knownAccounts gives the account of a sign-in with no read, as account.Accounts.Cached.
type knownAccounts interface {
	Cached(identity authn.Identity) (authn.Identity, bool)
}

// known gives the identity with its account when that needs no read.
func (d *door) known(identity authn.Identity) (authn.Identity, bool) {
	if d.accounts == nil {
		return identity, false
	}
	return d.accounts.Cached(identity)
}

// ownNumber tells whether a sign-in over the limit of each caller goes on to person, because its account has a number of
// its own, or may have one that only a read tells.
func (d *door) ownNumber(identity authn.Identity) bool {
	if !d.limits.accounts {
		return false
	}
	if known, ok := d.known(identity); ok {
		_, own := d.limits.callerRate(known)
		return own
	}
	_, outcome := d.reads.Take(identity.Principal().Key(), accountReads)
	return outcome == limit.Admitted
}
