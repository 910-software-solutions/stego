package command

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// maxAnswerRows is the most rows of one entity that an answer keeps one entry each for: with more, one entry stands
// for each row of the entity in the tenant, so the writes of a command have a limit (ST-SUP-RP07-LC14).
const maxAnswerRows = 100

// heldRow is one row of an entity with a pii or a file field that a command read or wrote: its version, and whether the
// command holds a lock on it.
type heldRow struct {
	version int64
	locked  bool
}

// heldRows are the rows of one entity that the answer of a command can hold, and the statement that checks the
// versions of those that the command read with no lock (EntitySpec.Unchanged).
type heldRows struct {
	entity, unchanged string
	rows              map[string]heldRow
}

// keepsAnswer tells whether the attempt stores an answer that can hold a row: only a command with a key does. The
// stored answer of a consumed message is empty.
func (s *state) keepsAnswer() bool { return s.mode == modeCommand && s.request.Key != "" }

// keepsValues tells whether the entity has a field whose value an erasure must reach: a pii field, or a file, whose
// hash, size and type a stored answer holds (ST-SUP-RP07-LC14, ST-SUP-RP10-LC62).
func (e *Entity[T]) keepsValues() bool { return e.spec.PII || len(e.spec.Files) > 0 }

// hold keeps, for the entries of the stored answer, that the attempt read or wrote the row id of e at version. An
// entity with no pii and no file field keeps nothing, and a command whose answer holds the rows of one entity alone keeps no
// other row (CommandSpec.AnswerHolds). A row that the attempt read with no lock and that has another version now was
// changed in between, so the answer can hold a value that an update has emptied since: it is stored closed.
func (e *Entity[T]) hold(s *state, id string, version int64, locked bool) {
	if !e.keepsValues() || !s.keepsAnswer() || (s.answerHolds != "" && s.answerHolds != e.auditType()) {
		return
	}
	held := s.held[e.auditType()]
	if held == nil {
		held = &heldRows{entity: e.spec.Name, unchanged: e.spec.Unchanged, rows: map[string]heldRow{}}
		if s.held == nil {
			s.held = map[string]*heldRows{}
		}
		s.held[e.auditType()] = held
	}
	before, ok := held.rows[id]
	if ok && !before.locked && before.version != version {
		s.heldMoved = true
	}
	held.rows[id] = heldRow{version: version, locked: locked || before.locked}
}

// erase keeps that the attempt erased personal values of the row id of e: a delete of the row, or an update that
// emptied a pii field of it.
func (e *Entity[T]) erase(s *state, id string) {
	if e.keepsValues() {
		s.erased = append(s.erased, idempotency.RowEntry{ResourceType: e.auditType(), RowID: id})
	}
}

// emptiesPII tells whether an update from before to after empties a pii field: a field that held a value holds none.
func (e *Entity[T]) emptiesPII(before, after T) bool {
	if !e.spec.PII {
		return false
	}
	var from, to map[string]any
	for name, sensitivity := range e.spec.Fields {
		if sensitivity != audit.PII {
			continue
		}
		if from == nil {
			from, to = e.spec.State(before), e.spec.State(after)
		}
		if holdsNothing(to[name]) && !holdsNothing(from[name]) {
			return true
		}
	}
	return false
}

// holdsNothing tells whether the state value of a field holds no value: null, an empty text, no bytes, or a JSON
// null, text, array or object with nothing in it.
func holdsNothing(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	}
	text, err := json.Marshal(value)
	if err != nil {
		return false
	}
	switch string(text) {
	case "null", `""`, "[]", "{}":
		return true
	}
	return false
}

// settleAnswers keeps the stored answers true to an erasure (ST-SUP-RP07-LC14, ST-SUP-RP10-LC62). It runs after the
// fill and its effects and before the audit record, so the chain lock stays the last lock. An attempt that deleted a
// row of an entity with a pii field, or emptied such a field, takes the erase lock of the tenant alone and closes
// each stored answer that can hold the row; its own answer is stored closed when it holds anything. A write of a
// collection that emptied a field and deleted no row keeps its own answer as any other write, because that answer is
// the row after the write (CommandSpec.AnswerHolds), so a retry of it gets the answer. Any other command
// with a key and an answer with content writes which rows the answer can hold. When it read one of them with no lock,
// it then takes the erase lock shared and checks that each such row still has the version that it read: a delete that
// committed before is seen here, and one that commits later finds the entries. A failed step fails the attempt.
func (s *state) settleAnswers(ctx context.Context, answer *idempotency.Response) error {
	const step = "close the stored answers"
	stores := answer != nil && s.keepsAnswer() && !transient(*answer) && holdsContent(answer.Body)
	if len(s.erased)+len(s.unguested) > 0 {
		if err := s.closeAnswers(ctx, step); err != nil {
			return err
		}
	}
	if len(s.erased) > 0 {
		if len(s.deleted) > 0 || s.answerHolds == "" {
			s.answerClosed = stores
			return nil
		}
	}
	if !stores || len(s.held) == 0 {
		return nil
	}
	if s.heldMoved {
		s.answerClosed = true
		return nil
	}
	entries, unlocked := s.answerRows()
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	if err := idempotency.KeepRows(ctx, rowsTx{s}, idempotency.Request{Tenant: s.tenant.ID(), Principal: s.principal.Subject().String(),
		Key: s.request.Key, Fingerprint: s.request.Fingerprint, Retention: s.request.Retention}, entries); err != nil {
		return s.fail(ctx, step, err)
	}
	if len(unlocked) == 0 {
		return nil
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	s.rt.stepped("answer rows", s.tx)
	if err := idempotency.LockErasures(ctx, rowsTx{s}, s.tenant.ID(), "", false); err != nil {
		return s.fail(ctx, step, err)
	}
	for _, kind := range unlocked {
		same, err := s.unchanged(ctx, s.held[kind])
		if err != nil {
			return err
		}
		if !same {
			s.answerClosed = true
			return nil
		}
	}
	return nil
}

// answerRows gives the entries of the rows that the answer can hold, in the order of their resource types and IDs,
// and the resource types with a row that the command read with no lock.
func (s *state) answerRows() (entries []idempotency.RowEntry, unlocked []string) {
	kinds := make([]string, 0, len(s.held))
	for kind := range s.held {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	for _, kind := range kinds {
		held := s.held[kind]
		for _, row := range held.rows {
			if !row.locked {
				unlocked = append(unlocked, kind)
				break
			}
		}
		if len(held.rows) > maxAnswerRows {
			entries = append(entries, idempotency.RowEntry{ResourceType: kind})
			continue
		}
		ids := make([]string, 0, len(held.rows))
		for id := range held.rows {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			entries = append(entries, idempotency.RowEntry{ResourceType: kind, RowID: id})
		}
	}
	return entries, unlocked
}

// unchanged tells, in one statement, whether each row of held that the attempt read with no lock is still there with
// the version that it read.
func (s *state) unchanged(ctx context.Context, held *heldRows) (bool, error) {
	var ids []string
	var versions []int64
	for id, row := range held.rows {
		if !row.locked {
			ids, versions = append(ids, id), append(versions, row.version)
		}
	}
	var same int
	if err := s.queryRow(ctx, held.unchanged, s.tenant.ID(), ids, versions).Scan(&same); err != nil {
		return false, s.fail(ctx, "check the rows of "+held.entity, err)
	}
	return same == len(ids), nil
}

// closeAnswers closes, for each row that the attempt erased, the stored answers that can hold it, and each one of a guest
// who lost a share with a deleted row, as the end of the share by a request does.
func (s *state) closeAnswers(ctx context.Context, step string) error {
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	s.rt.stepped("close answers", s.tx)
	if err := idempotency.LockErasures(ctx, rowsTx{s}, s.tenant.ID(), "", true); err != nil {
		return s.fail(ctx, step, err)
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	erasure := idempotency.Erasure{Tenant: s.tenant.ID(), Rows: s.erased, Answer: s.rt.erasedAnswer()}
	if s.rt.cfg.Ring != nil {
		erasure.Sealer = answerSealer{ring: s.rt.cfg.Ring}
	}
	if _, err := idempotency.CloseAnswers(ctx, rowsTx{s}, erasure); err != nil {
		return s.fail(ctx, step, err)
	}
	if len(s.unguested) > 0 {
		erasure.Rows, erasure.Principals = nil, s.unguested
		if _, err := idempotency.CloseAnswers(ctx, rowsTx{s}, erasure); err != nil {
			return s.fail(ctx, step, err)
		}
	}
	return nil
}

// emptyMessages empties the private messages, such as of after slots, of each row that the attempt deleted, in its
// transaction: one that waits or is parked is discarded, and one whose attempt a worker runs goes when that attempt
// ends (ST-SUP-RP10-LC62, ST-SUP-RP01-LC41). A failure fails the attempt.
func (s *state) emptyMessages(ctx context.Context) error {
	if len(s.deleted) == 0 {
		return nil
	}
	const step = "empty the messages of a deleted row"
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	s.rt.stepped("empty messages", s.tx)
	if _, err := s.rt.cfg.Outbox.EmptyPrivate(ctx, s.tx, s.deleted); err != nil {
		return s.fail(ctx, step, err)
	}
	return nil
}

// sealedPayload is the payload of a private message: a JSON object, as the queue takes no other form, with the sealed
// request. Its one member has the name of the first member of a slot request, with an object where the request holds a
// text, so a worker of an earlier release, which decodes the payload as the request, fails and leaves the message for
// a worker of this release instead of running the slot with an empty request.
type sealedPayload struct {
	Entity struct {
		Sealed []byte `json:"sealed"`
	} `json:"Entity"`
}

// privatePlace is the place of the payload of a private message, which the seal binds it to (ST-SUP-RP16-LC01).
func privatePlace(tenantID string, id uuid.UUID) sealed.Place {
	return sealed.Place{Tenant: tenantID, Table: "stego_outbox.messages", Column: "payload", Row: id.String()}
}

// sealPrivate seals the payload of the private message id of the tenant.
func (rt *Runtime) sealPrivate(tenantID string, id uuid.UUID, payload []byte) (json.RawMessage, error) {
	if rt.cfg.Ring == nil {
		return nil, errNoRing
	}
	data, err := rt.cfg.Ring.Seal(payload, privatePlace(tenantID, id))
	if err != nil {
		return nil, err
	}
	var p sealedPayload
	p.Entity.Sealed = data
	return json.Marshal(p)
}

// OpenPrivate gives the payload of a delivery of a private destination (Destination.Private), opened with the key ring
// at the place of its message; the handler of the destination calls it just before it uses the payload
// (ST-SUP-RC20-OC34). A payload that is not sealed, as a release before this one enqueued it, is given as it is.
func (rt *Runtime) OpenPrivate(d outbox.Delivery) (json.RawMessage, error) {
	var p sealedPayload
	decoder := json.NewDecoder(bytes.NewReader(d.Payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil || len(p.Entity.Sealed) == 0 {
		return d.Payload, nil
	}
	if rt.cfg.Ring == nil {
		return nil, errNoRing
	}
	return rt.cfg.Ring.Open(p.Entity.Sealed, privatePlace(d.Tenant.ID(), d.ID))
}

// erasedTitle is the title of the problem of a closed answer.
const erasedTitle = "the request ran, and its answer is no longer kept"

// erasedAnswer is the answer that a delete puts in place of a stored one: 410 with the problem type
// idempotency-answer-erased and no value.
func (rt *Runtime) erasedAnswer() idempotency.Response {
	body := problemBody(http.StatusGone, erasedTitle, rt.problemType(idempotency.ProblemErased), "", "", "", nil)
	return idempotency.Response{Status: http.StatusGone, Body: []byte(body), Header: http.Header{
		"Content-Type": {"application/problem+json"}, "X-Content-Type-Options": {"nosniff"}}}
}

// holdsContent tells whether the body of an answer can hold a value: it is not empty and not an empty JSON object.
func holdsContent(body []byte) bool {
	body = bytes.TrimSpace(body)
	return len(body) > 0 && !bytes.Equal(body, []byte("{}"))
}

// checkUnchanged refuses an entity with a pii or a file field whose statement Unchanged is missing or does not check the
// tenant, the IDs and the versions: without it, an answer could keep the value of a row that a delete removed at the
// same time.
func checkUnchanged(entity string, keeps bool, statement string) error {
	if !keeps {
		return nil
	}
	for _, param := range []string{"$1", "$2", "$3"} {
		if !strings.Contains(statement, param) {
			return fmt.Errorf("command: the entity %s has a pii or a file field, so it needs the statement Unchanged, which takes the tenant as $1, the IDs as $2 and the versions as $3", entity)
		}
	}
	return nil
}

// erasedAnswer gives the closed answer when the answer of the attempt is stored closed, as Request.Erased of the
// idempotency wrapper asks.
func (s *state) erasedAnswer() (idempotency.Response, bool) {
	if !s.answerClosed {
		return idempotency.Response{}, false
	}
	return s.rt.erasedAnswer(), true
}
