package command

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file tells an application what the people of a tenant should know of its administrators: by an event, which a
// service with change events sends, by a line in the log, and by the answers of the routes.

// The events. Each is an action of the entity Tenant, whose ID is the tenant.
const (
	// EventOneAdministrator and EventNoAdministrator are a change that left one administrator of two or more, or none.
	EventOneAdministrator = "one_administrator_left"
	EventNoAdministrator  = "no_administrator_left"
	// EventBackupBecameAdmin is a backup person who took over from the last administrator.
	EventBackupBecameAdmin = "backup_became_admin"
	// EventAdminClaimAsked is a member who claims the admin role of a tenant that has no administrator, and
	// EventAdminClaimed one who got it.
	EventAdminClaimAsked = "admin_claim_asked"
	EventAdminClaimed    = "admin_claimed"
	// EventSignInProved is an administrator for whom another sign-in opens the tenant for a day.
	EventSignInProved = "sign_in_proved"
)

// tenantEntity is the name of the tenant in the events.
const tenantEntity = "Tenant"

// noted are the events that the answers show for 30 days.
var noted = map[string]bool{EventBackupBecameAdmin: true, EventAdminClaimed: true, EventSignInProved: true}

// tell tells event of t, with the person that it is about and the domain that proved it, or empty texts, in the
// transaction tx of the change. The event and the notice stand or fall with the change.
func (m *members) tell(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant, event, person, domain string) error {
	slog.WarnContext(ctx, "command: the administrators of a tenant should know of a change", otel.SlogEventKey, "tenant."+event, "stego.tenant", t.ID())
	if noted[event] {
		if err := tenant.AddNotice(ctx, q, m.Schema, t, tenant.Notice{Event: event, Person: person, Domain: domain}); err != nil {
			return err
		}
	}
	if m.Events == "" {
		return nil
	}
	payload, err := json.Marshal(struct {
		Entity  string `json:"entity"`
		Action  string `json:"action"`
		ID      string `json:"id"`
		Account string `json:"account,omitempty"`
	}{tenantEntity, event, t.ID(), m.accountOf(person)})
	if err != nil {
		return err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	name := m.Events + "." + event
	message := outbox.Message{ID: id, Destination: ChangeEventDestination, ResourceKey: "tenant:" + t.ID(), Kind: name, Payload: payload,
		OutgoingKey: idempotency.Derive(t.ID(), "", id.String(), ChangeEventDestination, name), Idempotent: true}
	return m.rt.cfg.Outbox.Enqueue(ctx, tx, message)
}

// administrators counts the administrators of t, or gives -1 in a service with no directory, where nobody but a person
// ends one.
func (m *members) administrators(ctx context.Context, q tenant.Querier, t tenant.Tenant) (int, error) {
	if m.Directory == nil {
		return -1, nil
	}
	standing, err := tenant.StandingOf(ctx, q, m.Schema, t)
	return standing.Administrators, err
}

// fewer tells that a change left one administrator or none of the before ones.
func (m *members) fewer(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant, before int) error {
	now, err := m.administrators(ctx, q, t)
	switch {
	case err != nil:
		return err
	case now < before && now == 0:
		return m.tell(ctx, tx, q, t, EventNoAdministrator, "", "")
	case now < before && now == 1:
		return m.tell(ctx, tx, q, t, EventOneAdministrator, "", "")
	}
	return nil
}

// noticeItem is one notice in an answer.
type noticeItem struct {
	Event   string    `json:"event"`
	Account string    `json:"account"`
	Domain  string    `json:"domain,omitempty"`
	At      time.Time `json:"at"`
}

func (m *members) noticeItems(ctx context.Context, q tenant.Querier, t tenant.Tenant) ([]noticeItem, error) {
	notices, err := tenant.Notices(ctx, q, m.Schema, t)
	items := make([]noticeItem, len(notices))
	for i, n := range notices {
		items[i] = noticeItem{Event: n.Event, Account: m.accountOf(n.Person), Domain: n.Domain, At: n.At.UTC()}
	}
	return items, err
}
