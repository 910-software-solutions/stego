package audit

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Change is one stored change of a resource as its entity history gives it: the redacted before, after and patch
// of one audit row, and no other column (ST-SUP-RC28-OC09). Each is nil when the row holds none, such as the before
// of a create.
type Change struct {
	Before json.RawMessage
	After  json.RawMessage
	Patch  json.RawMessage
}

// historyQuery reads the stored changes of one resource of one tenant from the local audit table, oldest first. seq
// orders two rows of one occurred_at as the chain wrote them.
const historyQuery = `SELECT before, after, patch FROM ` + RecordSchema + "." + EventsTable + `
 WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3
 ORDER BY occurred_at, seq`

// History reads the entity history of one resource: the rows of the local audit table of the tenant t with the
// resource type and the resource id, ordered by occurred_at, each as its redacted before, after and patch only
// (ST-SUP-RC28-OC09). The rows are stored redacted (ST-SUP-RC28-OC01), so History reads no field value that the
// audit record does not hold. It runs in tx, which the caller opens with the tenant of t; it refuses a zero tenant
// and an empty resource type or id before it runs a statement.
func History(ctx context.Context, tx Tx, t tenant.Tenant, resourceType, resourceID string) ([]Change, error) {
	if t.IsZero() {
		return nil, errors.New("audit: the history has no tenant")
	}
	if resourceType == "" || resourceID == "" {
		return nil, errors.New("audit: the history needs a resource type and a resource id")
	}
	rows, err := tx.QueryContext(ctx, historyQuery, t.ID(), resourceType, resourceID)
	if err != nil {
		return nil, stmtError(ctx, "history", err)
	}
	defer rows.Close()
	var changes []Change
	for rows.Next() {
		var before, after, patch []byte
		if err := rows.Scan(&before, &after, &patch); err != nil {
			return nil, stmtError(ctx, "history", err)
		}
		changes = append(changes, Change{Before: raw(before), After: raw(after), Patch: raw(patch)})
	}
	if err := rows.Err(); err != nil {
		return nil, stmtError(ctx, "history", err)
	}
	return changes, nil
}

// raw gives the JSON of a jsonb column, and nil for SQL NULL.
func raw(data []byte) json.RawMessage {
	if data == nil {
		return nil
	}
	return json.RawMessage(append([]byte(nil), data...))
}
