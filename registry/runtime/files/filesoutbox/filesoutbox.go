// Package filesoutbox removes the objects that deleted files leave in a store outside the database, through the
// transactional outbox (ST-SUP-RP31-LC03). The transaction that deletes a file with its key queues one message for each
// object, which holds the name of its store and its own name and nothing of the file. The message must land: the outbox
// tries it until the store took the removal, also over a long stop of the store. It is a package of its own because the
// package files does not know the outbox.
package filesoutbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// DestinationName is the outbox destination of the removals, and Kind the kind of its messages.
const (
	DestinationName = "file-objects"
	Kind            = "remove"
)

// removal is the payload of a message.
type removal struct {
	Store string `json:"store"`
	Name  string `json:"name"`
}

// Messages gives the messages that remove the objects.
func Messages(objects []files.Object) ([]outbox.Message, error) {
	var out []outbox.Message
	for _, o := range objects {
		payload, err := json.Marshal(removal(o))
		if err != nil {
			return nil, err
		}
		id, err := uuid.NewV7()
		if err != nil {
			return nil, err
		}
		out = append(out, outbox.Message{ID: id, Destination: DestinationName, ResourceKey: o.Name, Kind: Kind, Payload: payload, Idempotent: true, MustLand: true})
	}
	return out, nil
}

// Leave queues the removal of the objects in the caller's transaction tx, which tenant.Begin opened.
func Leave(ctx context.Context, queue *outbox.Queue, tx *sql.Tx, objects []files.Object) error {
	messages, err := Messages(objects)
	if err != nil {
		return err
	}
	for batch := range slices.Chunk(messages, outbox.MaxBatchSize) {
		if err := queue.Enqueue(ctx, tx, batch...); err != nil {
			return err
		}
	}
	return nil
}

// Oldest gives the age of the oldest removal of the tenant of tx that did not land yet, or 0. The job that moves files
// shows one of more than 24 hours in its health.
func Oldest(ctx context.Context, tx files.Tx, tenantID string) (time.Duration, error) {
	var seconds float64
	err := tx.QueryRowContext(ctx, `SELECT coalesce(max(extract(epoch FROM pg_catalog.clock_timestamp() - m.created_at)), 0)::double precision
FROM stego_outbox.messages AS m WHERE m.tenant_id = $1 AND m.destination = $2 AND m.state NOT IN ('done', 'discarded')`, tenantID, DestinationName).Scan(&seconds)
	return time.Duration(seconds * float64(time.Second)), err
}

// Rules gives the declared rules of the destination, idempotent and must land, which the resolver of a process that
// does not deliver applies.
func Rules() outbox.Rules {
	return outbox.Rules{Name: DestinationName, Idempotent: true, MustLand: true}
}

// Destination gives the registration of the removals on the outbox worker. store knows each store that a message can
// name. A removal waits while this installation does not hold the store, so a copy of the database never removes an
// object of the live service (ST-SUP-RP31-LC05).
func Destination(store *files.Store) (outbox.Destination, error) {
	if store == nil {
		return outbox.Destination{}, errors.New("filesoutbox: the removals need the file store")
	}
	rules := Rules()
	return outbox.Destination{Name: rules.Name, Idempotent: rules.Idempotent, MustLand: rules.MustLand,
		Handler: func(ctx context.Context, tx *sql.Tx, d outbox.Delivery) error {
			if d.Tenant.IsZero() {
				return outbox.PermanentRefusal(tenant.ErrZero)
			}
			var r removal
			if err := json.Unmarshal(d.Payload, &r); err != nil || r.Store == "" || r.Name == "" {
				return outbox.PermanentRefusal(errors.New("filesoutbox: the message names no object"))
			}
			return store.RemoveObject(ctx, tx, files.Object(r))
		}}, nil
}
