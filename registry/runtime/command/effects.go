package command

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// Destination is one outbox destination that a command or a worker declares it stages effects for: its name, whether
// its messages must land and whether it is idempotent, as the destination is registered on the outbox worker, and
// whether a worker consumes it, so each message stores the staging principal and stager (ST-SUP-RP10-LC16). Effects
// are the effect names that the declaration states for the destination: a command's Stage refuses every other name
// (ST-SUP-RP10-LC07), and a worker that states none may stage any name, but on the destination kafka, which needs
// its names (ST-SUP-RP10-LC36). Private is true for a destination whose messages copy personal values of the row: Stage
// seals each payload with the key ring at the place of its message and marks the message private, so the payload goes
// when the message is done and when the row is deleted, and the handler of the destination opens it with OpenPrivate
// (ST-SUP-RC20-OC34, ST-SUP-RP01-LC41).
type Destination struct {
	Name       string
	MustLand   bool
	Idempotent bool
	Consumed   bool
	Private    bool
	Effects    []string
}

// reservedDestinations are the destinations that only the authorization handle, the audit runtime and the delete of a
// row of a tree write to (ST-SUP-RP10-LC07, ST-SUP-RP10-LC67).
var reservedDestinations = map[string]bool{authz.DestinationName: true, authz.CleanupDestination: true, audit.SinkDestination: true, TreeRemovalDestination: true}

// checkDestinations checks the declared destinations of a command or a worker and maps them by name.
func checkDestinations(owner string, destinations []Destination) (map[string]Destination, error) {
	byName := make(map[string]Destination, len(destinations))
	for _, d := range destinations {
		if reservedDestinations[d.Name] {
			return nil, fmt.Errorf("command: %s declares the destination %s, which only the runtime writes to", owner, d.Name)
		}
		if d.Name == "" {
			return nil, fmt.Errorf("command: %s declares a destination with no name", owner)
		}
		if _, ok := byName[d.Name]; ok {
			return nil, fmt.Errorf("command: %s declares the destination %s twice", owner, d.Name)
		}
		for i, effect := range d.Effects {
			if effect == "" || slices.Contains(d.Effects[:i], effect) {
				return nil, fmt.Errorf("command: %s declares an empty or a repeated effect name for the destination %s", owner, d.Name)
			}
		}
		// The Kafka destination carries the change events, which only the handle stages: an open list of names would
		// let a worker's fill stage any name there, also one of an entity that the declaration does not write
		// (ST-SUP-RP10-LC36).
		if d.Name == ChangeEventDestination && len(d.Effects) == 0 {
			return nil, fmt.Errorf("command: %s declares the destination %s with no effect names; it states each name that the fill stages there", owner, d.Name)
		}
		d.Effects = slices.Clone(d.Effects)
		byName[d.Name] = d
	}
	return byName, nil
}

// ChangeEventDestination is the outbox destination of the change events that the handle stages for its writes: the
// Kafka destination of the outbox, kafkaoutbox.DestinationName (ST-SUP-RC20-OC40, ST-SUP-RP10-LC36).
const ChangeEventDestination = "kafka"

// The actions of a change event: created for a create, updated for an update and deleted for a delete
// (ST-SUP-RC20-OC40), and those of a change of a mark (ST-SUP-RP10-LC71).
const (
	ActionCreated    = "created"
	ActionUpdated    = "updated"
	ActionDeleted    = "deleted"
	ActionTrashed    = "trashed"
	ActionRestored   = "restored"
	ActionArchived   = "archived"
	ActionUnarchived = "unarchived"
)

// ChangeEvents are the names of the change events of one entity that a command or a worker declares it writes, as
// the generator names them for a collection write of the same entity, such as user-management.org-setting.created
// (ST-SUP-RC20-OC40, ST-SUP-RC32-OC14, ST-SUP-RC35-OC14). With them, each create, update and delete of the entity
// through the handle stages its change event (ST-SUP-RP10-LC36).
type ChangeEvents struct {
	// Entity is the name of the entity, as its EntitySpec gives it.
	Entity string
	// Created, Updated and Deleted are the event names of the three actions.
	Created, Updated, Deleted string
	// Trashed, Restored, Archived and Unarchived are the event names of the changes of a mark, for an entity whose rows can
	// go to the trash or the archive. With an empty one the change stages no event.
	Trashed, Restored, Archived, Unarchived string
}

// name gives the event name of action.
func (c ChangeEvents) name(action string) string {
	switch action {
	case ActionCreated:
		return c.Created
	case ActionUpdated:
		return c.Updated
	case ActionTrashed:
		return c.Trashed
	case ActionRestored:
		return c.Restored
	case ActionArchived:
		return c.Archived
	case ActionUnarchived:
		return c.Unarchived
	}
	return c.Deleted
}

// marked gives the event names of the changes of a mark that are there.
func (c ChangeEvents) marked() []string {
	return slices.DeleteFunc([]string{c.Trashed, c.Restored, c.Archived, c.Unarchived}, func(name string) bool { return name == "" })
}

// checkChangeEvents checks the change events of a command or a worker and maps them by entity name. A declaration
// gives none, or the events of each entity that it writes: so a service with change events stages them for every
// write (ST-SUP-RP10-LC36). It refuses an entity that the declaration does not write, an entity given twice, and an
// event name that is empty, given twice, not an outbox kind, or an effect name of a declared destination, which the
// fill could then stage itself.
func checkChangeEvents(owner string, writes []Declared, destinations map[string]Destination, events []ChangeEvents) (map[string]ChangeEvents, error) {
	if len(events) == 0 {
		return nil, nil
	}
	written := map[string]bool{}
	for _, e := range writes {
		written[e.entityName()] = true
	}
	byEntity := make(map[string]ChangeEvents, len(events))
	names := map[string]bool{}
	for _, c := range events {
		if !written[c.Entity] {
			return nil, fmt.Errorf("command: %s gives the change events of %q, which it does not declare it writes", owner, c.Entity)
		}
		if _, ok := byEntity[c.Entity]; ok {
			return nil, fmt.Errorf("command: %s gives the change events of %s twice", owner, c.Entity)
		}
		for _, name := range append([]string{c.Created, c.Updated, c.Deleted}, c.marked()...) {
			probe := outbox.Message{ID: uuid.Max, Destination: ChangeEventDestination, ResourceKey: c.Entity, Kind: name,
				Payload: json.RawMessage(`{}`)}
			if name == "" || names[name] || outbox.ValidateMessage(probe) != nil {
				return nil, fmt.Errorf("command: %s gives a change event name of %s that is empty, repeated or not an outbox kind: %q", owner, c.Entity, name)
			}
			names[name] = true
		}
		byEntity[c.Entity] = c
	}
	for entity := range written {
		if _, ok := byEntity[entity]; !ok {
			return nil, fmt.Errorf("command: %s gives change events, but none of the entity %s, which it writes", owner, entity)
		}
	}
	for _, d := range destinations {
		for _, effect := range d.Effects {
			if names[effect] {
				return nil, fmt.Errorf("command: %s declares the change event %s as an effect of the destination %s; only the handle stages a change event", owner, effect, d.Name)
			}
		}
	}
	return byEntity, nil
}

// EventValue gives the value of an event field as its change event holds it: a timestamp in UTC, which JSON gives as
// RFC 3339 with nanoseconds, and each other value as it is (ST-SUP-RP10-LC55).
func EventValue(value any) any {
	if t, ok := value.(time.Time); ok {
		return t.UTC()
	}
	return value
}

// JSONValue gives the value of a jsonb event field as its change event holds it: its JSON value, or null for no value
// (ST-SUP-RP10-LC55).
func JSONValue(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return json.RawMessage(value)
}

// eventData is the declared event fields of a row and their version (ST-SUP-RP10-LC55), and the marks of the scans of its
// files by the names of their fields (ST-SUP-RP31-LC06).
type eventData struct {
	declared bool
	fields   map[string]any
	version  int
	scans    map[string]string
}

// changeEventPayload is the payload of a change event: the entity name, the action and the row ID, and, for an entity
// that declares event fields, those fields of the row as data and their version as data_version; an entity with none
// gives no field value, so no pii or secret field leaves the service in its event (ST-SUP-RC20-OC40, ST-SUP-RP10-LC55).
// scan holds the mark of the scan of each file of the row, for a field that declares a scan.
// A field that does not encode is an error that names no value.
func changeEventPayload(entity, action, id string, data *eventData) (json.RawMessage, error) {
	payload := struct {
		Entity      string         `json:"entity"`
		Action      string         `json:"action"`
		ID          string         `json:"id"`
		Data        map[string]any `json:"data,omitempty"`
		DataVersion int            `json:"data_version,omitempty"`

		Scan map[string]string `json:"scan,omitempty"`
	}{Entity: entity, Action: action, ID: id}
	if data != nil {
		payload.Scan = data.scans
	}
	if data != nil && data.declared {
		payload.Data, payload.DataVersion = data.fields, data.version
		if payload.Data == nil {
			payload.Data = map[string]any{}
		}
	}
	return json.Marshal(payload)
}

// stageChange stages, right after a write of the handle, the change event of the written row: the entity entity
// with the resource type resourceType and the ID id, and the action (ST-SUP-RP10-LC36). It is the message that a
// collection write stages for the same row: the same event name, payload, destination and resource key, and so the
// same Kafka message key, so the events of one row keep the order of their commits whichever path wrote it. The
// message joins the staged messages of the attempt in the order of the calls, so it commits or rolls back with its
// write. A declaration with no change events stages none.
func (s *state) stageChange(entity, resourceType, id, action string, data *eventData) error {
	c, ok := s.changeEvents[entity]
	if !ok {
		return nil
	}
	name := c.name(action)
	if name == "" {
		return nil
	}
	r := rowRef{entity: entity, resourceType: resourceType, id: id}
	inbound := s.inbound(id)
	// The first event of one name for one row has the key of a collection write; each later one in the same call,
	// such as a second update of the row, takes its count too, so no two messages of a call share a key.
	unique := lengthPrefixed("change", name, r.resourceKey())
	if n := s.changes[unique]; n > 0 {
		inbound = lengthPrefixed(inbound, strconv.Itoa(n))
	}
	s.changes[unique]++
	key := idempotency.Derive(s.tenant.ID(), s.principal.Subject().String(), inbound, ChangeEventDestination, name)
	messageID, err := uuid.NewV7()
	if err != nil {
		return s.breakWith(internalf("the change event of %s has no message ID", entity))
	}
	payload, err := changeEventPayload(entity, action, id, data)
	if err != nil {
		return s.breakWith(internalf("the change event of %s does not encode its event fields", entity))
	}
	message := outbox.Message{ID: messageID, Destination: ChangeEventDestination, ResourceKey: r.resourceKey(), Kind: name,
		Payload: payload, OutgoingKey: key, Idempotent: true}
	if err := outbox.ValidateMessage(message); err != nil {
		return s.breakWith(internalf("the change event of %s is not a valid outbox message", entity))
	}
	s.staged = append(s.staged, message)
	s.stagedK[lengthPrefixed("key", key)] = true
	return nil
}

// Effects is the handle's effect stager (ST-SUP-RP10-LC07): each effect becomes an outbox message of the bound
// transaction, enqueued with the other messages of the attempt after the fill returns, so nothing is delivered
// before the commit. It holds no broker, provider or network client.
type Effects struct {
	st *state
}

// Stage stages the effect named effect for the declared destination, for the loaded value entity of this handle,
// with payload, a JSON value (ST-SUP-RP10-LC08). The message's outgoing idempotency key is Derive over the tenant,
// the principal, the inbound key, the destination and the effect name, where the inbound key is the run's inbound
// key and then the entity's ID, each prefixed by its length. It refuses the destinations authz and audit-sink, an
// undeclared destination, in a command an effect name that the command does not declare for the destination, which
// breaks the call so it rolls back, a value of another handle, and a second effect of one name for one entity in one call,
// and then stages nothing. In a command it decides the command's permission on an entity with a resource type, as
// a write does, and refuses an entity with none unless the value was locked or written.
func (f *Effects) Stage(ctx context.Context, destination, effect string, entity Ref, payload json.RawMessage, parent ...Ref) error {
	s := f.st
	if err := s.enter(); err != nil {
		return err
	}
	defer s.leave()
	if reservedDestinations[destination] {
		return fmt.Errorf("command: no effect goes to the destination %s: it is written only by the runtime", destination)
	}
	// A change event is staged by the write of its row, never by the fill (ST-SUP-RP10-LC36).
	if s.changeEventName(effect) {
		return s.breakWith(internalf("%s stages the change event %s itself; only a write of the handle stages it", s.action, effect))
	}
	d, ok := s.destinations[destination]
	if !ok {
		return fmt.Errorf("command: %s does not declare the destination %s", s.action, destination)
	}
	// A command stages only the effect names that its declaration states for the destination (ST-SUP-RP10-LC07).
	if (s.mode == modeCommand || len(d.Effects) > 0) && !slices.Contains(d.Effects, effect) {
		// The text names no effect or destination string that the fill gave (security review of PR #416, L2).
		return s.breakWith(internalf("%s stages an effect that its declaration does not state for that destination", s.action))
	}
	if entity == nil {
		return errors.New("command: an effect needs the loaded value it is for")
	}
	r := refOf(entity)
	if r.st != s {
		return s.breakWith(internalf("an effect of %s names a loaded value of another transaction", s.action))
	}
	// A command that only reads an entity stages no effect for its rows: an effect is for a row that the command may
	// act on, and a read-only value is decided with the read permission only (ST-SUP-RP10-LC53; security review
	// sec-104, E2). A worker keeps its effects for a value that it reads, which its own permission decided.
	if ro, _ := r.entityRef.(interface{ readOnly() bool }); s.mode == modeCommand && ro != nil && ro.readOnly() {
		return fmt.Errorf("command: an effect of %s names a value of %s, which the command only reads; an effect is for a row that the command writes or locks", s.action, r.entity)
	}
	if err := s.guestWrite(r.entity, r.id); err != nil {
		return err
	}
	// An effect is for a row the command or the worker may act on (ST-SUP-RP10-LC05): a command decides its
	// permission on an entity with a resource type; a child entity, which has a Parent and no resource type, takes
	// the decision of its parent, whose loaded value parent must give, as a write of it does; and any other entity in
	// a command needs a value that the handle locked or wrote.
	child, _ := r.entityRef.(interface {
		parentsOf(Ref) ([]reference, bool)
	})
	var refs []reference
	isChild := false
	if child != nil {
		refs, isChild = child.parentsOf(entity)
	}
	parent = nonNil(parent)
	switch {
	case isChild:
		used := make([]bool, len(parent))
		rows, err := s.matchParents("effect", r.entity, refs, parent, used)
		if err != nil {
			return err
		}
		if err := s.allUsed("effect", r.entity, used); err != nil {
			return err
		}
		for _, p := range rows {
			if err := s.decideWrite(ctx, p.resourceType, p.entity, p.id, p.token); err != nil {
				return err
			}
		}
	case len(parent) > 0:
		return s.breakWith(internalf("an effect of %s for %s takes no parent: it is not a child entity", s.action, r.entity))
	case s.mode != modeCommand:
	case r.resourceType != "":
		if err := s.decideCommandOn(ctx, r.resourceType, r.entity, r.id, r.token); err != nil {
			return err
		}
	default:
		if _, written := s.written[rowKey{r.entity, r.id}]; r.lock == lockNone && !written {
			return fmt.Errorf("command: an effect of %s for %s needs a value that the handle locked or wrote", s.action, r.entity)
		}
	}
	// One effect of one name for one entity in one call; and, as two entities of two types can share an ID, never
	// two messages with one key.
	unique := lengthPrefixed("effect", effect, r.resourceKey())
	principal := s.principal.Subject().String()
	key := idempotency.Derive(s.tenant.ID(), principal, s.inbound(r.id), destination, effect)
	if s.stagedK[unique] || s.stagedK[lengthPrefixed("key", key)] {
		return fmt.Errorf("command: the effect %s is staged already for this %s in this call", effect, r.entity)
	}
	if s.effects >= outbox.MaxBatchSize {
		return fmt.Errorf("command: a call stages at most %d effects", outbox.MaxBatchSize)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	message := outbox.Message{
		ID: id, Destination: destination, ResourceKey: r.resourceKey(), Kind: effect,
		// A copy, so a fill that changes its payload after the call changes nothing that is staged.
		Payload:     bytes.Clone(payload),
		OutgoingKey: key, MustLand: d.MustLand, Idempotent: d.Idempotent,
	}
	if d.Consumed {
		message.Principal, message.Origin = principal, s.action
	}
	if err := outbox.ValidateMessage(message); err != nil {
		return err
	}
	if d.Private {
		if message.Payload, err = s.rt.sealPrivate(s.tenant.ID(), id, message.Payload); err != nil {
			return s.breakWith(internalf("an effect of %s cannot be sealed: %v", s.action, err))
		}
		message.Private = true
	}
	s.staged = append(s.staged, message)
	s.effects++
	s.stagedK[unique] = true
	s.stagedK[lengthPrefixed("key", key)] = true
	return nil
}

// changeEventName tells whether name is the name of a change event of the declaration.
func (s *state) changeEventName(name string) bool {
	for _, c := range s.changeEvents {
		if name == c.Created || name == c.Updated || name == c.Deleted || slices.Contains(c.marked(), name) {
			return true
		}
	}
	return false
}

// enqueue writes the staged messages of the attempt into the bound transaction's outbox, in the order of the calls,
// after the fill returned and before the audit record (ST-SUP-RP10-LC07, ST-SUP-RP10-LC36): in one batch, or, when
// the change events of many writes make more than one batch holds, in batches of outbox.MaxBatchSize in that order.
// A conflict of the enqueue is a conflict of the call (ST-SUP-RP10-LC25).
func (s *state) enqueue(ctx context.Context) error {
	if len(s.staged) == 0 {
		return nil
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, "outbox enqueue", err)
	}
	s.rt.stepped("enqueue", s.tx)
	for batch := range slices.Chunk(s.batchOrder(), outbox.MaxBatchSize) {
		if err := s.rt.cfg.Outbox.Enqueue(ctx, s.tx, batch...); err != nil {
			return s.fail(ctx, "outbox enqueue", err)
		}
	}
	return nil
}

// batchOrder gives the staged messages in the order that enqueue writes them. Messages that fit one batch keep the
// order of the calls. More messages are sorted, stably, by the advisory lock of their key (outbox.LockKey): each
// batch takes its locks in the one order of all transactions, so two transactions whose keys cross never wait on
// each other in a cycle, and the messages of one key keep the order of the calls, which is the order that the
// outbox delivers (ST-SUP-RP01-LC03, ST-SUP-RP10-LC36).
func (s *state) batchOrder() []outbox.Message {
	if len(s.staged) <= outbox.MaxBatchSize {
		return s.staged
	}
	sorted := slices.Clone(s.staged)
	tenantID := s.tenant.ID()
	slices.SortStableFunc(sorted, func(a, b outbox.Message) int {
		return cmp.Compare(outbox.LockKey(tenantID, a.Destination, a.ResourceKey), outbox.LockKey(tenantID, b.Destination, b.ResourceKey))
	})
	return sorted
}

// lengthPrefixed joins parts, each prefixed by its length in bytes as a 4-byte big-endian unsigned integer.
func lengthPrefixed(parts ...string) string {
	var b []byte
	for _, part := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part)))
		b = append(b, part...)
	}
	return string(b)
}

// commandInbound is the inbound key of an effect of a command: the command's inbound key and then the entity's ID.
func commandInbound(key string) func(id string) string {
	return func(id string) string { return lengthPrefixed(key, id) }
}
