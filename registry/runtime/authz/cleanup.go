package authz

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// CleanupDestination is the outbox destination of the relationships of deleted rows that the command runtime removed
// in a large number (ST-SUP-RP06-LC29). The worker gives each destination a claim slot of its own, so these deletes
// hold back no grant and no revocation of a row that is there, which go to DestinationName.
const CleanupDestination = "authz.cleanup"

// CleanupRows is the most rows of one message of CleanupDestination.
const CleanupRows = 200

const (
	// cleanupCalls is the number of deletes at the provider that one message makes at one time.
	cleanupCalls   = 16
	cleanupVersion = 1
	cleanupKind    = "authz.delete_rows"
)

// ResourceDeleter deletes every relationship of one resource, whatever its relation and its subject. authz.SpiceDB is
// one.
type ResourceDeleter interface {
	DeleteResource(ctx context.Context, resource Resource) error
}

// cleanupPayload is the payload of a message of CleanupDestination: the resource type of the rows and their keys. The
// tenant is the one of the outbox row.
type cleanupPayload struct {
	Version int      `json:"v"`
	Type    string   `json:"resource_type"`
	Keys    []string `json:"keys"`
}

// CleanupRules are the rules of CleanupDestination, which the resolver of its parked messages applies.
func CleanupRules() outbox.Rules {
	return outbox.Rules{Name: CleanupDestination, Idempotent: true, MustLand: true}
}

// RemoveRows enqueues the delete of every relationship of the rows of resourceType with the given keys, in messages of
// at most CleanupRows rows for CleanupDestination. The caller deletes the rows in the same transaction. The deletes
// join no revocation, because they end no access to a row that is there: the caller gives only rows of a type of which
// no row that is left can be reached through one of them (ST-SUP-RP06-LC29). It refuses a type of which the handle may
// write no relation, and a key that is not the ID of a row.
func (h *Handle) RemoveRows(ctx context.Context, resourceType string, keys []string) error {
	bound := false
	for relation := range h.allowed {
		bound = bound || relation.ResourceType == resourceType
	}
	if !bound {
		return fmt.Errorf("authz: the handle may write no relation of %s", resourceType)
	}
	for _, key := range keys {
		if _, err := cleanupResource(h.tenant, resourceType, key); err != nil {
			return err
		}
	}
	var messages []outbox.Message
	for len(keys) > 0 {
		n := min(len(keys), CleanupRows)
		id, err := uuid.NewV7()
		if err != nil {
			return errors.New("authz: no message identity can be made")
		}
		body, err := json.Marshal(cleanupPayload{Version: cleanupVersion, Type: resourceType, Keys: keys[:n]})
		if err != nil {
			return errors.New("authz: the rows cannot be encoded")
		}
		// The order of two of these messages does not matter, so each has a resource key of its own.
		messages = append(messages, outbox.Message{ID: id, Destination: CleanupDestination, ResourceKey: id.String(), Kind: cleanupKind,
			Payload: body, OutgoingKey: id.String(), Principal: h.principal.subject.String(), MustLand: true, Idempotent: true})
		keys = keys[n:]
	}
	if len(messages) == 0 {
		return nil
	}
	if err := h.runtime.outbox.Enqueue(ctx, h.tx, messages...); err != nil {
		return failedStatement(fmt.Sprintf("authz: the delete of the relationships of rows of %s cannot be enqueued", resourceType), err)
	}
	return nil
}

// Removed gives those of the given keys whose rows of resourceType RemoveRows removed and whose relationships the relay
// did not delete yet. A fill chooses the ID of a new row, so it can take one of a deleted row again: the caller asks
// after the row statement of a create, and for each key that Removed gives it deletes the relations of the resource
// through UnrelateAll, before it relates the new row. The clean-up then leaves the row alone (CleanUp).
//
// It reads the open messages of the tenant alone: nearly always none, and one for each CleanupRows rows that wait.
func (h *Handle) Removed(ctx context.Context, resourceType string, keys []string) ([]string, error) {
	rows, err := h.tx.QueryContext(ctx, "SELECT DISTINCT k.key FROM stego_outbox.messages AS m"+
		" CROSS JOIN LATERAL pg_catalog.jsonb_array_elements_text(pg_catalog.convert_from(m.payload, 'UTF8')::jsonb -> 'keys') AS k(key)"+
		" WHERE m.tenant_id = $1 AND m.destination = $2 AND m.state NOT IN ('done', 'discarded')"+
		" AND pg_catalog.convert_from(m.payload, 'UTF8')::jsonb ->> 'resource_type' = $3 AND k.key = ANY($4::text[])",
		h.tenant.ID(), CleanupDestination, resourceType, keys)
	const failed = "authz: the removed rows that wait cannot be read"
	if err != nil {
		return nil, failedStatement(failed, err)
	}
	defer rows.Close()
	var removed []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, failedStatement(failed, err)
		}
		removed = append(removed, key)
	}
	if err := rows.Err(); err != nil {
		return nil, failedStatement(failed, err)
	}
	return removed, nil
}

// cleanupResource gives the resource of a row of tenant t by its key, which must be the text of a UUID in its one form.
func cleanupResource(t tenant.Tenant, resourceType, key string) (Resource, error) {
	if id, err := uuid.Parse(key); err != nil || id.String() != key {
		return Resource{}, fmt.Errorf("authz: a removed row of %s has a key that is no row ID", resourceType)
	}
	return NewResource(t, resourceType, key)
}

// Cleanup returns the registration of CleanupDestination on the outbox worker (ST-SUP-RP06-LC29), idempotent and must
// land, with CleanUp as its handler. It asks for no slot beside its own one.
func (r *Relay) Cleanup() outbox.Destination {
	rules := CleanupRules()
	return outbox.Destination{Name: rules.Name, Idempotent: rules.Idempotent, MustLand: rules.MustLand, Handler: r.CleanUp,
		NotUnderstoodBound: NotUnderstoodBound}
}

// CleanUp is the outbox handler of CleanupDestination. It deletes every relationship of the rows of the message at the
// provider, cleanupCalls at one time and with no lock, and then raises the floor once, so the relay writes other
// tuples meanwhile. A row with an open message of the destination authz is not ready: CleanUp then deletes nothing and
// gives a conflict, so the message comes again and no earlier grant lands after the delete. A message that runs again
// deletes nothing twice. A message of a newer release is not understood, as in Deliver.
//
// It leaves alone a row that is there again, because the create of a row with the ID of a removed one deletes the
// relationships of the first one itself (Removed). CleanUp holds the lock with which Enqueue orders the messages of each
// row until its transaction ends, so no create puts a grant between its look at the rows and its deletes.
func (r *Relay) CleanUp(ctx context.Context, tx *sql.Tx, delivery outbox.Delivery) error {
	if delivery.Tenant.IsZero() {
		return outbox.PermanentRefusal(tenant.ErrZero)
	}
	if tx == nil {
		return errors.New("authz: the delivery has no transaction")
	}
	message, err := readCleanup(delivery.Payload)
	if errors.Is(err, errNewerPayload) {
		return outbox.WithFailureCode(outbox.NotUnderstood(err), NewerPayloadCode)
	}
	if err != nil {
		return outbox.PermanentRefusal(err)
	}
	if message.Type == r.marker.Resource.Type {
		return outbox.PermanentRefusal(errors.New("authz: the removed rows are of the type of the floor marker"))
	}
	if !r.types[message.Type] {
		return outbox.WithFailureCode(outbox.NotUnderstood(fmt.Errorf("authz: the resource type %s is not one of the schema of this release", message.Type)), UnknownTypeCode)
	}
	owner, ok := r.owners[message.Type]
	if !ok {
		return outbox.PermanentRefusal(fmt.Errorf("authz: the rows of the resource type %s have no table", message.Type))
	}
	resources := make(map[string]Resource, len(message.Keys))
	order, locks := make([]string, len(message.Keys)), make([]int64, len(message.Keys))
	for i, key := range message.Keys {
		if resources[key], err = cleanupResource(delivery.Tenant, message.Type, key); err != nil {
			return outbox.PermanentRefusal(err)
		}
		order[i] = resourceKey(message.Type, key)
		locks[i] = outbox.LockKey(delivery.Tenant.ID(), DestinationName, order[i])
	}
	deleter, ok := r.relationships.(ResourceDeleter)
	if !ok {
		return outbox.PermanentRefusal(errors.New("authz: the relationships port deletes no resource"))
	}
	slices.Sort(locks)
	if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.pg_advisory_xact_lock(l.key) FROM pg_catalog.unnest($1::bigint[]) WITH ORDINALITY AS l(key, place) ORDER BY l.place", locks); err != nil {
		return fixed("authz: the order of the messages of the removed rows cannot be locked", err)
	}
	var open bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM stego_outbox.messages WHERE tenant_id = $1 AND destination = $2"+
		" AND resource_key = ANY($3::text[]) AND state NOT IN ('done', 'discarded'))", delivery.Tenant.ID(), DestinationName, order).Scan(&open); err != nil {
		return fixed("authz: the open messages of the removed rows cannot be read", err)
	}
	if open {
		return outbox.Conflict(errors.New("authz: a removed row has a message of the relay that is not done"))
	}
	if err := r.dropThere(ctx, tx, owner, delivery.Tenant, resources); err != nil {
		return err
	}
	gone := slices.Collect(maps.Values(resources))
	if len(gone) == 0 {
		return nil
	}
	if err := each(len(gone), cleanupCalls, func(i int) error { return deleter.DeleteResource(ctx, gone[i]) }); err != nil {
		if IsRefused(err) {
			return outbox.PermanentRefusal(fmt.Errorf("authz: the provider refused the delete of the relationships of %s: %w", message.Type, err))
		}
		return fmt.Errorf("authz: the delete of the relationships of %s failed: %w", message.Type, err)
	}
	return r.raiseFloor(ctx, message.Type)
}

// dropThere takes the rows that are there out of resources, which holds the resource of each row by its key.
func (r *Relay) dropThere(ctx context.Context, tx *sql.Tx, owner ownerTable, t tenant.Tenant, resources map[string]Resource) error {
	const failed = "authz: the removed rows cannot be looked up"
	rows, err := tx.QueryContext(ctx, "SELECT "+owner.key+"::text FROM "+owner.table+" WHERE "+owner.key+" = ANY($1) AND tenant_id = $2",
		slices.Collect(maps.Keys(resources)), t.ID())
	if err != nil {
		return fixed(failed, err)
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return fixed(failed, err)
		}
		delete(resources, key)
	}
	if err := rows.Err(); err != nil {
		return fixed(failed, err)
	}
	return nil
}

// readCleanup reads a payload of CleanupDestination. One of a later version, or of this version with a field that this
// release does not know, is of a newer release.
func readCleanup(body []byte) (cleanupPayload, error) {
	var message cleanupPayload
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&message); err != nil {
		var newer struct {
			Version int `json:"v"`
		}
		if json.Unmarshal(body, &newer) == nil && newer.Version > cleanupVersion || strings.Contains(err.Error(), "unknown field") {
			return cleanupPayload{}, errNewerPayload
		}
		return cleanupPayload{}, errors.New("authz: the payload of the removed rows does not decode")
	}
	switch {
	case message.Version > cleanupVersion:
		return cleanupPayload{}, errNewerPayload
	case message.Version != cleanupVersion || decoder.More():
		return cleanupPayload{}, errors.New("authz: the payload of the removed rows is not valid")
	case len(message.Keys) == 0 || len(message.Keys) > CleanupRows:
		return cleanupPayload{}, fmt.Errorf("authz: the payload names %d removed rows, and at most %d", len(message.Keys), CleanupRows)
	}
	return message, nil
}

// each calls do for each number below n, at most limit at one time, waits for all of them, and gives the first refusal
// of the provider or else the first error by number. A panic of one is a panic of the caller.
func each(n, limit int, do func(i int) error) error {
	errs, panicked := make([]error, n), make([]any, n)
	places := make(chan struct{}, limit)
	var all sync.WaitGroup
	for i := range n {
		places <- struct{}{}
		all.Go(func() {
			defer func() { <-places }()
			defer func() { panicked[i] = recover() }()
			errs[i] = do(i)
		})
	}
	all.Wait()
	for _, value := range panicked {
		if value != nil {
			panic(value)
		}
	}
	for _, err := range errs {
		// A refusal is of one tuple, so it decides before the failure of a call that it or its round ended.
		if IsRefused(err) {
			return err
		}
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
