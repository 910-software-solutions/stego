package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// AttemptsResetMarker is the one key of the after state of the audit row of a reset of the attempts of a counted
// value, whose value is the counter as <entity>.<field>. The row has no before, and the reset creates nothing, so
// the activity of a row leaves it out (ST-SUP-RP05-LC18).
const AttemptsResetMarker = "attempts_reset"

// MaxActivity is the most entries that one call of Activity gives (ST-SUP-RP05-LC18).
const MaxActivity = 100

// The actions of an activity entry. They come from the stored states of the audit row and not from the name of its
// operation, so a declared command that creates one row and changes another gives the right action for each.
const (
	ActivityCreated = "created"
	ActivityUpdated = "updated"
	ActivityDeleted = "deleted"
)

// ActivityActor is the type and the ID of the subject of an activity entry, such as user and the ID that the
// authorization provider has for the person. The ID is personal data: the service can link it to a person.
type ActivityActor struct {
	Type string
	ID   string
}

// IsZero tells whether the entry has no such actor.
func (a ActivityActor) IsZero() bool { return a == ActivityActor{} }

// ActivityEntry is one change of a resource as its activity gives it: who did what and when, and the names of the
// changed fields. It holds no value of a field and no other column of the audit row (ST-SUP-RP05-LC18).
type ActivityEntry struct {
	// ID is the ID of the audit row, and RecordedAt its time.
	ID         string
	RecordedAt time.Time
	// Action is created, updated or deleted, and Operation the name of the operation, the command or the worker.
	Action    string
	Operation string
	Actor     ActivityActor
	// OnBehalfOf is the staging principal for whom a consuming worker acted, or zero.
	OnBehalfOf ActivityActor
	// Fields are the names of the changed top-level fields of an updated entry, in the order that ActivityOf names
	// them. An update that changed only a field that ActivityOf does not name, or a secret one, which the audit does
	// not store, has none.
	Fields []string
}

// ActivityPosition is the place of an entry in the activity of a resource, after which the next call goes on. The
// zero position is the start, the latest entry.
type ActivityPosition struct {
	recordedAt time.Time
	seq        int64
}

// IsZero tells whether p is the start.
func (p ActivityPosition) IsZero() bool { return p.seq == 0 }

// Text gives the text form of the position, empty for the start. It tells how many audit rows the tenant has, so a
// caller seals it before a client gets it.
func (p ActivityPosition) Text() string {
	if p.IsZero() {
		return ""
	}
	return strconv.FormatInt(p.recordedAt.UnixMicro(), 10) + "." + strconv.FormatInt(p.seq, 10)
}

// ParseActivityPosition reads the text form of a position.
func ParseActivityPosition(text string) (ActivityPosition, error) {
	if text == "" {
		return ActivityPosition{}, nil
	}
	at, number, found := strings.Cut(text, ".")
	micros, err1 := strconv.ParseInt(at, 10, 64)
	seq, err2 := strconv.ParseInt(number, 10, 64)
	if !found || err1 != nil || err2 != nil || seq < 1 {
		return ActivityPosition{}, errors.New("audit: the text is not a position of an activity")
	}
	return ActivityPosition{recordedAt: time.UnixMicro(micros).UTC(), seq: seq}, nil
}

// ActivityOf names the resource whose activity a call reads, and the fields whose names an entry may hold.
type ActivityOf struct {
	ResourceType string
	ResourceID   string
	// Declared are the fields that the release declares and that a caller may see the name of. An audit row that an
	// earlier release wrote can name a field that is gone, which no entry shows.
	Declared []string
	// Sensitive are the sensitivities of the fields. A field that is secret now is in no entry, also when it is one
	// of Declared and an old row, from the time when it was not secret, names it.
	Sensitive Fields
}

// ActivityPredicate is the condition of the rows that an activity reads, which the index of the activity has too, so
// that the planner takes it (ST-SUP-RC28-OC10).
const ActivityPredicate = `action <> '` + ActionRead + `' AND outcome = '` + string(OutcomeOK) + `'`

// activityRows reads the audit rows of one resource of one tenant, the latest first. The states and the values of
// the patch do not leave the database: the statement gives only whether a state is there, and of the patch the first
// segment of each path. It leaves out a row with neither state, which a service at the level metadata wrote, and the
// row of a reset of attempts.
const activityRows = `SELECT id::pg_catalog.text, recorded_at, seq, operation, action, actor_id, on_behalf_of, before IS NOT NULL, after IS NOT NULL,
 CASE WHEN before IS NOT NULL AND after IS NOT NULL THEN (SELECT pg_catalog.jsonb_agg(DISTINCT pg_catalog.split_part(o.op ->> 'path', '/', 2))
  FROM pg_catalog.jsonb_array_elements(CASE WHEN pg_catalog.jsonb_typeof(patch) = 'array' THEN patch ELSE '[]'::pg_catalog.jsonb END) AS o(op))::pg_catalog.text END
 FROM ` + RecordSchema + "." + EventsTable + `
 WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3 AND ` + ActivityPredicate + `
 AND (before IS NOT NULL OR after IS NOT NULL)
 AND NOT (before IS NULL AND after ? '` + AttemptsResetMarker + `' AND after - '` + AttemptsResetMarker + `' = '{}'::pg_catalog.jsonb)`

// The two statements of an activity: from the start, and after a position. The second one also bounds recorded_at
// alone, so that the planner leaves out the months after the position.
const (
	activityOrder = ` ORDER BY recorded_at DESC, seq DESC LIMIT `
	activityFirst = activityRows + activityOrder + `$4`
	activityAfter = activityRows + ` AND recorded_at <= $5 AND (recorded_at, seq) < ($5, $6)` + activityOrder + `$4`
)

// Activity reads the activity of one resource of the tenant t: at most limit entries, 1 to MaxActivity, the latest
// first, that come after the position after, and the position to go on from, which is zero when no entry is left
// (ST-SUP-RP05-LC18). It gives the entries of the local audit table, so a month that the retention dropped is gone
// from it (ActivitySince). It runs in tx, which the caller opens with the tenant of t, and decides nothing: the
// caller decides the permission on the resource first.
func Activity(ctx context.Context, tx Tx, t tenant.Tenant, of ActivityOf, after ActivityPosition, limit int) ([]ActivityEntry, ActivityPosition, error) {
	var none ActivityPosition
	if err := activityResource(t, of.ResourceType, of.ResourceID); err != nil {
		return nil, none, err
	}
	if limit < 1 || limit > MaxActivity {
		return nil, none, fmt.Errorf("audit: a page of an activity holds 1 to %d entries", MaxActivity)
	}
	query, args := activityFirst, []any{t.ID(), of.ResourceType, of.ResourceID, limit + 1}
	if !after.IsZero() {
		query, args = activityAfter, append(args, after.recordedAt, after.seq)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, none, stmtError(ctx, "activity", err)
	}
	defer rows.Close()
	entries := make([]ActivityEntry, 0, limit)
	var last ActivityPosition
	more := false
	for rows.Next() {
		if len(entries) == limit {
			more = true
			break
		}
		var e ActivityEntry
		var at ActivityPosition
		var operation, action, actor, onBehalfOf string
		var before, after bool
		var changed sql.NullString
		if err := rows.Scan(&e.ID, &at.recordedAt, &at.seq, &operation, &action, &actor, &onBehalfOf, &before, &after, &changed); err != nil {
			return nil, none, stmtError(ctx, "activity", err)
		}
		at.recordedAt = at.recordedAt.UTC()
		e.RecordedAt, e.Operation, e.Actor, e.OnBehalfOf = at.recordedAt, operation, activityActor(actor), activityActor(onBehalfOf)
		if e.Operation == "" {
			// A row of hash_version 1 has no operation; its action was the name of the operation.
			e.Operation = action
		}
		switch {
		case !before:
			e.Action = ActivityCreated
		case !after:
			e.Action = ActivityDeleted
		default:
			e.Action = ActivityUpdated
			if e.Fields, err = of.changed(changed); err != nil {
				return nil, none, err
			}
		}
		entries, last = append(entries, e), at
	}
	if err := rows.Err(); err != nil {
		return nil, none, stmtError(ctx, "activity", err)
	}
	if !more {
		last = none
	}
	return entries, last, nil
}

// changed gives the declared fields that are not secret among the names of the patch, in the declared order.
func (of ActivityOf) changed(names sql.NullString) ([]string, error) {
	if !names.Valid {
		return nil, nil
	}
	var paths []string
	if err := json.Unmarshal([]byte(names.String), &paths); err != nil {
		return nil, errors.New("audit: the names of the changed fields do not decode")
	}
	set := make(map[string]bool, len(paths))
	for _, path := range paths {
		set[unescapePointer(path)] = true
	}
	var fields []string
	for _, name := range of.Declared {
		if set[name] && of.Sensitive[name] != Secret {
			fields = append(fields, name)
		}
	}
	return fields, nil
}

// activityActor reads the type and the ID of a stored subject, which is written as type:ID. The type holds no colon.
func activityActor(subject string) ActivityActor {
	kind, id, found := strings.Cut(subject, ":")
	if !found {
		return ActivityActor{ID: subject}
	}
	return ActivityActor{Type: kind, ID: id}
}

// activityResource refuses a zero tenant and a resource with no type or no ID, before any statement.
func activityResource(t tenant.Tenant, resourceType, resourceID string) error {
	if t.IsZero() {
		return errors.New("audit: the activity has no tenant")
	}
	if resourceType == "" || resourceID == "" {
		return errors.New("audit: the activity needs a resource type and a resource id")
	}
	return nil
}

// deletedWithin tells whether the latest deleted entry of a resource had the value in the field. It gives no value.
const deletedWithin = `SELECT COALESCE(before ->> $4::pg_catalog.text = $5::pg_catalog.text, false)
 FROM ` + RecordSchema + "." + EventsTable + `
 WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3 AND ` + ActivityPredicate + `
 AND before IS NOT NULL AND after IS NULL` + activityOrder + `1`

// DeletedWithin tells whether the resource of the tenant t was deleted while its field had the value, such as the
// parent that the path of a request names (ST-SUP-RC20-OC70). It reads the before of the latest deleted entry inside
// the database and gives only the answer: false when the value differs, and when there is no deleted entry, such as
// after the retention. A pii field is stored as the redaction marker and a secret one not at all, so the field is a
// public one (ST-DECL-INV123).
func DeletedWithin(ctx context.Context, tx Tx, t tenant.Tenant, resourceType, resourceID, field, value string) (bool, error) {
	if err := activityResource(t, resourceType, resourceID); err != nil {
		return false, err
	}
	if field == "" || value == "" {
		return false, errors.New("audit: the check of a deleted resource needs a field and a value")
	}
	var within bool
	err := tx.QueryRowContext(ctx, deletedWithin, t.ID(), resourceType, resourceID, field, value).Scan(&within)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, stmtError(ctx, "activity", err)
	}
	return within, nil
}

// ActivitySince gives the time from which the audit keeps its rows at the time now, with the retention in months: the
// maintenance drops a month once it ended that many months before the start of this month (ST-SUP-RP05-LC10).
func ActivitySince(now time.Time, retentionMonths int) time.Time {
	return monthStart(now).AddDate(0, -retentionMonths, 0)
}
