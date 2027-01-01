package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
)

// This file holds the choice of a tenant whether its rows are shared with guests (ST-SUP-RP04-LC24). An administrator of
// the tenant makes it, and the shares stay stored while guests are not allowed.

// ErrGuestsNotAllowed is the error of an invitation to a row in a tenant that does not allow guests.
var ErrGuestsNotAllowed = errors.New("tenant: the tenant does not allow guests")

// newTenantsPlaceholder is where the text of the shares has true when the declaration allows guests in a new tenant.
const newTenantsPlaceholder = "{{guests_in_new_tenants}}"

// guestChoice gives the SQL expression that tells whether the tenant of the expression tenant allows guests. A tenant with
// no stored choice, which the migration job has not seen yet, has the one of a new tenant.
func guestChoice(tenant string) string {
	return "coalesce((SELECT c.allowed FROM {{schema}}.stego_guest_choices AS c WHERE c.tenant_id = " + tenant + "), " + newTenantsPlaceholder + ")"
}

// guestChoicesText creates the choices, inside sharesText: after the tables of the shares and before the functions that
// ask for a choice. Each tenant gets its choice when it is opened, by a trigger on the tenant list, so no way to open one
// passes by it, an older replica in a rollout too. The migration job gives one to each tenant that has none: a tenant
// with a share or an open invitation allows guests, and each other one has the choice of a new tenant. So a later change
// of the declaration is for new tenants only.
//
// The change takes the locks of stego_lock_members, as an invitation, an acceptance and the end of the tenant do, so each
// of them comes before the change or sees it. The retirement deletes the choice. Each tenant has one, so it also goes with
// the row of the tenant list when an operator deletes that row, and never holds it back.
var guestChoicesText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_guest_choices (
	tenant_id text PRIMARY KEY REFERENCES {{schema}}.stego_tenants (tenant_id) ON DELETE CASCADE,
	allowed boolean NOT NULL,
	changed_at timestamptz
);
REVOKE ALL ON {{schema}}.stego_guest_choices FROM PUBLIC, {{runtime_role}};
CREATE OR REPLACE FUNCTION {{schema}}.stego_first_guest_choice() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	INSERT INTO {{schema}}.stego_guest_choices (tenant_id, allowed) VALUES (NEW.tenant_id, ` + newTenantsPlaceholder + `) ON CONFLICT (tenant_id) DO NOTHING;
	RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION {{schema}}.stego_first_guest_choice() FROM PUBLIC;
` + catalogfirst.Unless(catalogfirst.Trigger{Relation: schemaTextPlaceholder + " || '.stego_tenants'", Name: "stego_first_guest_choice",
	Function: schemaTextPlaceholder + " || '.stego_first_guest_choice()'", Type: catalogfirst.Row | catalogfirst.Insert}.Holds(),
	`CREATE OR REPLACE TRIGGER stego_first_guest_choice AFTER INSERT ON {{schema}}.stego_tenants FOR EACH ROW EXECUTE FUNCTION {{schema}}.stego_first_guest_choice();`) + `
INSERT INTO {{schema}}.stego_guest_choices (tenant_id, allowed)
	SELECT t.tenant_id, ` + newTenantsPlaceholder + ` OR EXISTS (SELECT 1 FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = t.tenant_id)
		OR EXISTS (SELECT 1 FROM {{schema}}.stego_share_invitations AS i WHERE i.tenant_id = t.tenant_id AND i.accepted_by IS NULL AND i.expires_at > pg_catalog.now())
	FROM {{schema}}.stego_tenants AS t WHERE t.retired_at IS NULL AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_guest_choices AS c WHERE c.tenant_id = t.tenant_id)
	ON CONFLICT (tenant_id) DO NOTHING;
DELETE FROM {{schema}}.stego_guest_choices AS c USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = c.tenant_id AND t.retired_at IS NOT NULL;

-- Tells of the tenant of the transaction only, and is false for each other one.
CREATE OR REPLACE FUNCTION {{schema}}.stego_guests_allowed(p_tenant text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT coalesce(p_tenant = pg_catalog.current_setting('app.tenant', true), false) AND ` + guestChoice("p_tenant") + `
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_guest_sharing(p_tenant text)
RETURNS TABLE (o_allowed boolean, o_guests bigint, o_shares bigint, o_open bigint, o_changed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT ` + guestChoice("p_tenant") + `,
		(SELECT count(DISTINCT s.person) FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND NOT s.member),
		(SELECT count(*) FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND NOT s.member),
		(SELECT count(*) FROM {{schema}}.stego_share_invitations AS i WHERE i.tenant_id = p_tenant AND i.accepted_by IS NULL AND i.expires_at > pg_catalog.now()),
		(SELECT c.changed_at FROM {{schema}}.stego_guest_choices AS c WHERE c.tenant_id = p_tenant)
		WHERE p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

-- Gives whether the choice changed, or NULL for a tenant that is not active.
CREATE OR REPLACE FUNCTION {{schema}}.stego_allow_guests(p_tenant text, p_allowed boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_allowed IS NULL THEN
		RAISE EXCEPTION 'stego_allow_guests: no choice';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	IF ` + guestChoice("p_tenant") + ` = p_allowed THEN
		RETURN false;
	END IF;
	INSERT INTO {{schema}}.stego_guest_choices (tenant_id, allowed, changed_at) VALUES (p_tenant, p_allowed, pg_catalog.now())
		ON CONFLICT (tenant_id) DO UPDATE SET allowed = excluded.allowed, changed_at = excluded.changed_at;
	RETURN true;
END
$$;
`

// guestsAllowedFunction tells whether the tenant of the transaction allows guests. The worker role may call it too, because
// the outbox worker decides again for the guest who left a message (ST-SUP-RP06-LC31).
const guestsAllowedFunction = "stego_guests_allowed(text)"

// guestChoiceFunctions are the functions of guestChoicesText that the runtime role calls.
var guestChoiceFunctions = []string{guestsAllowedFunction, "stego_guest_sharing(text)", "stego_allow_guests(text, boolean)"}

// GuestsAllowed gives the statement that tells, in an open transaction of the tenant $1, whether that tenant allows guests
// (ST-SUP-RP06-LC31). It is false for each other tenant.
func GuestsAllowed(schema string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	return "SELECT " + quotedSchema + "." + strings.TrimSuffix(guestsAllowedFunction, "(text)") + "($1)", nil
}

// GuestSharing is the choice of a tenant, with what a change of it takes away or gives back: the guests, who are the people
// with a share and no membership, their shares, and the open invitations to rows. ChangedAt is zero when nobody changed the
// choice yet.
type GuestSharing struct {
	Allowed                         bool
	Guests, Shares, OpenInvitations int
	ChangedAt                       time.Time
}

// GuestSharingOf gives the choice of t, through q, an open transaction of t.
func GuestSharingOf(ctx context.Context, q Querier, schema string, t Tenant) (GuestSharing, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return GuestSharing{}, err
	}
	var g GuestSharing
	var changed sql.NullTime
	if err := q.QueryRowContext(ctx, "SELECT o_allowed, o_guests, o_shares, o_open, o_changed_at FROM "+quotedSchema+".stego_guest_sharing($1)", t.id).
		Scan(&g.Allowed, &g.Guests, &g.Shares, &g.OpenInvitations, &changed); err != nil {
		return GuestSharing{}, fmt.Errorf("tenant: read whether %s allows guests: %w", t.id, err)
	}
	g.ChangedAt = changed.Time
	return g, nil
}

// AllowGuests sets whether t allows guests, through q, the transaction of a hook of ChangeMembers, and tells whether that
// changed the choice. It ends no share and no invitation.
func AllowGuests(ctx context.Context, q Querier, schema string, t Tenant, allowed bool) (changed bool, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return false, err
	}
	var done sql.NullBool
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_allow_guests($1, $2)", t.id, allowed).Scan(&done); err != nil {
		return false, fmt.Errorf("tenant: set whether %s allows guests: %w", t.id, err)
	}
	if !done.Valid {
		return false, ErrNotProvisioned
	}
	return done.Bool, nil
}
