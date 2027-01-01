package command

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds the two routes by which an administrator of a tenant says whether its people may share rows with guests
// (ST-SUP-RC27-OC43). The choice ends no share: a tenant that allows guests again has each of them back.

// The actions of the read and of the change of the choice.
const (
	GetGuestSharingCommand = "get-guest-sharing"
	SetGuestSharingCommand = "set-guest-sharing"
)

// GuestSharingResourceType is the resource type of the audit rows of the choice, whose resource ID is the tenant.
const GuestSharingResourceType = "guest-sharing"

// AllowedField is the member of the request body of the change.
const AllowedField = "allowed"

// ErrorCodeGuestsNotAllowed is an invitation to a row in a tenant that does not allow guests: 409.
const ErrorCodeGuestsNotAllowed = "share.guests_not_allowed"

// guestSharing is the choice of a tenant in an answer. Only an administrator gets the numbers: what a change takes away,
// or what it gives back.
type guestSharing struct {
	Allowed bool `json:"allowed"`
	*guestNumbers
}

type guestNumbers struct {
	Guests          int        `json:"guests"`
	Shares          int        `json:"shares"`
	OpenInvitations int        `json:"open_invitations"`
	ChangedAt       *time.Time `json:"changed_at,omitempty"`
}

func numbersOf(g tenant.GuestSharing) *guestNumbers {
	n := &guestNumbers{Guests: g.Guests, Shares: g.Shares, OpenInvitations: g.OpenInvitations}
	if !g.ChangedAt.IsZero() {
		at := g.ChangedAt.UTC()
		n.ChangedAt = &at
	}
	return n
}

// guestSharing tells each member whether the tenant allows guests, so an app can leave its button out, and an
// administrator how many people a change is about. A guest gets not found.
func (s *shareRoutes) guestSharing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.reading(w, r) {
		return
	}
	b, err := BindIdentity(r.Context(), s.SubjectType)
	if err != nil {
		s.rt.writeProblem(w, http.StatusUnauthorized, "", "")
		return
	}
	req := Request{Tenant: b.Tenant, Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}
	var body []byte
	err = s.inRead(r.Context(), b.Tenant, func(ctx context.Context, tx *sql.Tx) error {
		if b.Principal.IsGuest() {
			return ErrDenied
		}
		administrator, err := s.holds(ctx, tx, b.Tenant, b.Principal, s.Administrator, s.ResourceType, s.rt.cfg.Service)
		if err != nil {
			return err
		}
		choice, err := tenant.GuestSharingOf(ctx, sqlQuerier{tx}, s.Shares.Schema, b.Tenant)
		if err != nil {
			return memberFailed(err, "whether the tenant allows guests was not read")
		}
		answer := guestSharing{Allowed: choice.Allowed}
		if administrator {
			answer.guestNumbers = numbersOf(choice)
		}
		body, err = json.Marshal(answer)
		return err
	})
	if err != nil {
		s.refuse(w, r, req, &shareChange{command: GetGuestSharingCommand, resourceType: GuestSharingResourceType, resource: b.Tenant.ID()}, err)
		return
	}
	writeShares(w, body)
}

// setGuestSharing sets whether the tenant allows guests, decided on the permission of an administrator and never on that of
// the guests. Both ways need a recent sign-in: one takes the access of many people away at once, and one gives it back.
func (s *shareRoutes) setGuestSharing(_ *http.Request, body []byte, b Bound) (*shareChange, string, error) {
	var asked struct {
		Allowed *bool `json:"allowed"`
	}
	if err := decodeMembers(body, &asked); err != nil {
		return nil, "", err
	}
	if asked.Allowed == nil {
		return nil, AllowedField, nil
	}
	change := &shareChange{command: SetGuestSharingCommand, resourceType: GuestSharingResourceType, resource: b.Tenant.ID(), recent: true, byAdministrator: true}
	change.write = func(ctx context.Context, q tenant.Querier, t tenant.Tenant) (shareWrite, error) {
		changed, err := tenant.AllowGuests(ctx, q, s.Shares.Schema, t, *asked.Allowed)
		if err != nil {
			return shareWrite{}, err
		}
		choice, err := tenant.GuestSharingOf(ctx, q, s.Shares.Schema, t)
		if err != nil {
			return shareWrite{}, err
		}
		written := shareWrite{status: http.StatusOK, answer: guestSharing{Allowed: choice.Allowed, guestNumbers: numbersOf(choice)}, unchanged: !changed, forgetAll: changed}
		if changed {
			written.before = map[string]any{"allowed": !choice.Allowed, "guests": choice.Guests}
			written.after = map[string]any{"allowed": choice.Allowed, "guests": choice.Guests}
		}
		return written, nil
	}
	return change, "", nil
}
