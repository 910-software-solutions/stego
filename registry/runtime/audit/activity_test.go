package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The fields of the resource item in the activity tests: title, plan and scope are public, email is personal data,
// and token is secret. updated_by is one that the runtime fills and that no caller names as declared.
var (
	itemFields   = Fields{"email": PII, "token": Secret}
	itemDeclared = []string{"title", "plan", "email", "token", "meta"}
)

func itemOf(id string) ActivityOf {
	return ActivityOf{ResourceType: "item", ResourceID: id, Declared: itemDeclared, Sensitive: itemFields}
}

// recordChange writes one audited change of an item with the states given, and what edit changes in its event.
func (f *pgFixture) recordChange(w *Writer, id, resource, operation string, fields Fields, before, after map[string]any, edit func(*Event)) Event {
	f.t.Helper()
	e := sampleEvent(id, operation)
	e.Operation, e.ResourceID = operation, resource
	e.TraceID, e.IdempotencyKey = "trace-mark", "key-mark"
	if err := e.SetStates(Settings{Level: LevelChange}, fields, before, after); err != nil {
		f.t.Fatal(err)
	}
	if edit != nil {
		edit(&e)
	}
	tx := f.begin(id)
	stored, err := w.Record(f.ctx, tx, f.tn(id), []Event{e})
	if err != nil {
		f.t.Fatalf("Record: %v", err)
	}
	if err := f.commit(tx, id); err != nil {
		f.t.Fatal(err)
	}
	return stored[0]
}

// activity reads one page of the activity as the runtime role in a transaction of the tenant.
func (f *pgFixture) activity(id string, of ActivityOf, after ActivityPosition, limit int) ([]ActivityEntry, ActivityPosition) {
	f.t.Helper()
	var entries []ActivityEntry
	var next ActivityPosition
	if err := f.inTx(f.runtime, id, func(tx *sql.Tx) error {
		var err error
		entries, next, err = Activity(f.ctx, tx, f.tn(id), of, after, limit)
		return err
	}); err != nil {
		f.t.Fatalf("the activity of %s in %s: %v", of.ResourceID, id, err)
	}
	return entries, next
}

func TestActivity(t *testing.T) {
	t.Run("ST-SUP-RP05-LC18-T01 The activity gives who created, updated and deleted one resource and when, the latest first, and only that resource", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		first := map[string]any{"title": "a", "plan": "free"}
		second := map[string]any{"title": "b", "plan": "free"}
		created := f.recordChange(w, "t1", "i-1", "create", itemFields, nil, first, nil)
		f.recordChange(w, "t1", "i-2", "create", itemFields, nil, first, nil)
		f.recordChange(w, "t2", "i-1", "create", itemFields, nil, first, nil)
		f.recordChange(w, "t1", "i-1", "create", itemFields, nil, first, func(e *Event) { e.ResourceType = "order" })
		// A declared command changes the row, and a consuming worker deletes it for the person who staged its message.
		updated := f.recordChange(w, "t1", "i-1", "rename-item", itemFields, first, second, func(e *Event) { e.ActorID = "user:issuer|kim" })
		deleted := f.recordChange(w, "t1", "i-1", "clean-up", itemFields, second, nil, func(e *Event) {
			e.ActorID, e.ActorKind, e.OnBehalfOf = "service_account:clean-up", ActorService, "user:issuer|kim"
		})
		entries, next := f.activity("t1", itemOf("i-1"), ActivityPosition{}, 100)
		want := []ActivityEntry{
			{ID: deleted.ID.String(), RecordedAt: deleted.RecordedAt, Action: ActivityDeleted, Operation: "clean-up", Actor: ActivityActor{"service_account", "clean-up"}, OnBehalfOf: ActivityActor{"user", "issuer|kim"}},
			{ID: updated.ID.String(), RecordedAt: updated.RecordedAt, Action: ActivityUpdated, Operation: "rename-item", Actor: ActivityActor{"user", "issuer|kim"}, Fields: []string{"title"}},
			{ID: created.ID.String(), RecordedAt: created.RecordedAt, Action: ActivityCreated, Operation: "create", Actor: ActivityActor{"user", "u-7"}},
		}
		if !reflect.DeepEqual(entries, want) || !next.IsZero() {
			t.Fatalf("the activity gives %+v and goes on after %+v, want %+v and no position", entries, next, want)
		}
		if entries, _ := f.activity("t1", itemOf("i-9"), ActivityPosition{}, 100); len(entries) != 0 {
			t.Errorf("a resource with no audit row has the activity %+v", entries)
		}
		// The transaction of another tenant reads no row of this one, whatever tenant the caller names.
		if err := f.inTx(f.runtime, "t2", func(tx *sql.Tx) error {
			entries, _, err := Activity(f.ctx, tx, f.tn("t1"), itemOf("i-1"), ActivityPosition{}, 100)
			if len(entries) != 0 {
				t.Errorf("a transaction of t2 reads the activity of t1: %+v", entries)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ST-SUP-RP05-LC18-T02 A read, a denied or failed attempt, a row with no state and a reset of attempts are in no activity", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		row := map[string]any{"title": "a"}
		f.recordChange(w, "t1", "i-1", "create", itemFields, nil, row, nil)
		for _, edit := range []func(*Event){
			func(e *Event) { e.Action = ActionRead },
			func(e *Event) { e.Outcome = OutcomeDenied },
			func(e *Event) { e.Outcome, e.ErrorCode = OutcomeFailed, "conflict" },
			func(e *Event) { e.Before, e.After, e.Patch = State{}, State{}, State{} },
		} {
			f.recordChange(w, "t1", "i-1", "update", itemFields, row, map[string]any{"title": "b"}, edit)
		}
		f.recordChange(w, "t1", "i-1", "reset-pin", itemFields, nil, map[string]any{AttemptsResetMarker: "Item.pin"}, nil)
		// The control: an entity with a field of that name still shows its create.
		f.recordChange(w, "t1", "i-1", "create", itemFields, nil, map[string]any{AttemptsResetMarker: "x", "title": "a"}, nil)
		entries, _ := f.activity("t1", itemOf("i-1"), ActivityPosition{}, 100)
		if len(entries) != 2 || entries[0].Action != ActivityCreated || entries[0].Operation != "create" || entries[1].Action != ActivityCreated {
			t.Fatalf("the activity is %+v, want the two creates only", entries)
		}
	})
	t.Run("ST-SUP-RP05-LC18-T03 An entry holds no value, no address and no request data, and names only the declared fields that are not secret", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		before := map[string]any{"title": "VALUE-1", "plan": "free", "email": "VALUE-2", "token": "VALUE-3", "updated_by": "VALUE-4", "gone": "VALUE-5", "meta": map[string]any{"VALUE-6": 1}}
		after := map[string]any{"title": "VALUE-7", "plan": "free", "email": "VALUE-8", "token": "VALUE-9", "updated_by": "VALUE-A", "gone": "VALUE-B", "meta": map[string]any{"VALUE-C": 1}}
		secretOnly := map[string]any{"title": "VALUE-1", "plan": "free", "email": "VALUE-2", "token": "VALUE-D", "updated_by": "VALUE-4", "gone": "VALUE-5", "meta": map[string]any{"VALUE-6": 1}}
		f.recordChange(w, "t1", "i-1", "update", itemFields, before, after, nil)
		f.recordChange(w, "t1", "i-1", "update", itemFields, before, secretOnly, nil)
		// Rows of a time when token and email were public: their values and the change of token are in the audit row.
		f.recordChange(w, "t1", "i-1", "update", Fields{}, before, after, nil)
		var rows []string
		if err := f.inTx(f.runtime, "t1", func(tx *sql.Tx) error {
			result, err := tx.QueryContext(f.ctx, activityFirst, "t1", "item", "i-1", 10)
			if err != nil {
				return err
			}
			defer result.Close()
			for result.Next() {
				columns, _ := result.Columns()
				values := make([]any, len(columns))
				for i := range values {
					values[i] = new(sql.NullString)
				}
				if err := result.Scan(values...); err != nil {
					return err
				}
				for _, v := range values {
					rows = append(rows, v.(*sql.NullString).String)
				}
			}
			return result.Err()
		}); err != nil {
			t.Fatal(err)
		}
		entries, _ := f.activity("t1", itemOf("i-1"), ActivityPosition{}, 100)
		text, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		// Not only the entries: no value leaves the database at all.
		for _, held := range []string{string(text), strings.Join(rows, "\n")} {
			if found := containsAny(held, "VALUE-", "203.0.113.9", "test-agent", "r-1", "trace-mark", "key-mark", RedactionMarker); found != "" {
				t.Errorf("the activity holds %q: %s", found, held)
			}
		}
		var fields [][]string
		for _, e := range entries {
			fields = append(fields, e.Fields)
		}
		if want := [][]string{{"title", "email", "meta"}, nil, {"title", "email", "meta"}}; !reflect.DeepEqual(fields, want) {
			t.Errorf("the entries name the fields %v, want %v: no secret, no field that is not declared, none for a secret alone", fields, want)
		}
		if n := reflect.TypeOf(ActivityEntry{}).NumField(); n != 7 {
			t.Errorf("an entry has %d fields; it holds the ID, the time, the action, the operation, the two actors and the field names only", n)
		}
	})
	t.Run("ST-SUP-RP05-LC18-T04 The pages give each entry once while others write, also of one transaction, and end", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		// Three entries of one transaction have one recorded_at, so the number of the row orders them.
		tx := f.begin("t1")
		var batch []Event
		for i := range 3 {
			e := sampleEvent("t1", fmt.Sprintf("batch-%d", i))
			if err := e.SetStates(Settings{Level: LevelChange}, nil, nil, map[string]any{"title": i}); err != nil {
				t.Fatal(err)
			}
			batch = append(batch, e)
		}
		if _, err := w.Record(f.ctx, tx, f.tn("t1"), batch); err != nil {
			t.Fatal(err)
		}
		if err := f.commit(tx, "t1"); err != nil {
			t.Fatal(err)
		}
		for i := range 8 {
			f.recordChange(w, "t1", "i-1", fmt.Sprintf("step-%d", i), nil, map[string]any{"title": i}, map[string]any{"title": i + 1}, nil)
		}
		var got []string
		after := ActivityPosition{}
		for page := 0; ; page++ {
			entries, next := f.activity("t1", itemOf("i-1"), after, 4)
			for _, e := range entries {
				got = append(got, e.Operation)
			}
			f.recordChange(w, "t1", "i-1", "later", nil, map[string]any{"title": 1}, map[string]any{"title": 2}, nil)
			if next.IsZero() {
				break
			}
			text, err := ParseActivityPosition(next.Text())
			if err != nil || text != next || page > 5 {
				t.Fatalf("the position %+v reads back as %+v: %v (page %d)", next, text, err, page)
			}
			after = text
		}
		want := []string{"step-7", "step-6", "step-5", "step-4", "step-3", "step-2", "step-1", "step-0", "batch-2", "batch-1", "batch-0"}
		if !slices.Equal(got, want) {
			t.Fatalf("the pages give %v, want %v", got, want)
		}
		// A page that ends at the last entry has no position to go on from.
		if entries, next := f.activity("t1", itemOf("i-1"), after, 3); len(entries) != 3 || !next.IsZero() {
			t.Errorf("the last three entries give %d entries and the position %+v, want 3 and none", len(entries), next)
		}
	})
	t.Run("ST-SUP-RP05-LC18-T05 A call with no tenant, no resource, a page of 0 or 101 entries, or a bad position is refused before any statement", func(t *testing.T) {
		f := newPG(t)
		ctx := context.Background()
		tx := &recordingTx{Tx: f.begin("t1")}
		defer tx.Rollback()
		for _, limit := range []int{0, MaxActivity + 1} {
			if _, _, err := Activity(ctx, tx, f.tn("t1"), itemOf("i-1"), ActivityPosition{}, limit); err == nil {
				t.Errorf("a page of %d entries is taken", limit)
			}
		}
		if _, _, err := Activity(ctx, tx, f.tn("t1"), ActivityOf{ResourceType: "item"}, ActivityPosition{}, 1); err == nil {
			t.Error("an activity with no resource id is taken")
		}
		if _, err := DeletedWithin(ctx, tx, f.tn("t1"), "", "i-1", "plan", "x"); err == nil {
			t.Error("a check of a deleted resource with no type is taken")
		}
		if _, err := DeletedWithin(ctx, tx, f.tn("t1"), "item", "i-1", "", "x"); err == nil {
			t.Error("a check of a deleted resource with no field is taken")
		}
		if len(tx.statements) != 0 {
			t.Errorf("a refused call sent %q", tx.statements)
		}
		for _, text := range []string{"x", "1", "1.", ".1", "1.0", "1.-1", "1.x"} {
			if _, err := ParseActivityPosition(text); err == nil {
				t.Errorf("the position %q is taken", text)
			}
		}
	})
	t.Run("ST-SUP-RP05-LC18-T06 The place of a deleted resource is read from its latest deleted entry, with a yes or a no only", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		within := func(resource, value string) bool {
			t.Helper()
			var got bool
			if err := f.inTx(f.runtime, "t1", func(tx *sql.Tx) (err error) {
				got, err = DeletedWithin(f.ctx, tx, f.tn("t1"), "item", resource, "plan", value)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return got
		}
		f.recordChange(w, "t1", "i-1", "create", nil, nil, map[string]any{"plan": "p-1"}, nil)
		if within("i-1", "p-1") {
			t.Error("a resource that nobody deleted counts as deleted in p-1")
		}
		f.recordChange(w, "t1", "i-1", "delete", nil, map[string]any{"plan": "p-1"}, nil, nil)
		if !within("i-1", "p-1") || within("i-1", "p-2") || within("i-2", "p-1") {
			t.Error("the deleted resource i-1 is not in p-1 alone")
		}
		f.recordChange(w, "t1", "i-1", "delete", nil, map[string]any{"plan": "p-2"}, nil, nil)
		if within("i-1", "p-1") || !within("i-1", "p-2") {
			t.Error("the latest deleted entry of i-1 does not decide")
		}
	})
	t.Run("ST-SUP-RP05-LC18-T07 The statement names the audit table with its schema and keeps no value in its error, and the kept time is the start of the oldest month", func(t *testing.T) {
		f := newPG(t)
		if _, err := f.owner.ExecContext(f.ctx, "CREATE SCHEMA earlier; GRANT USAGE ON SCHEMA earlier TO "+runtimeRole+"; CREATE TABLE earlier."+EventsTable+" (id int); GRANT SELECT ON earlier."+EventsTable+" TO "+runtimeRole); err != nil {
			t.Fatal(err)
		}
		f.recordChange(f.writer(), "t1", "i-1", "create", nil, nil, map[string]any{"plan": "p-1"}, nil)
		if err := f.inTx(f.runtime, "t1", func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(f.ctx, "SET LOCAL search_path = earlier, public"); err != nil {
				return err
			}
			entries, _, err := Activity(f.ctx, tx, f.tn("t1"), itemOf("i-1"), ActivityPosition{}, 1)
			if len(entries) != 1 {
				t.Errorf("a table of the same name earlier on the search path gives %+v", entries)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		tx := f.begin("t1")
		defer tx.Rollback()
		_, _ = tx.ExecContext(f.ctx, "SELECT 1/0")
		_, _, err := Activity(f.ctx, tx, f.tn("t1"), itemOf("mark-of-a-row"), ActivityPosition{}, 1)
		var statement *StatementError
		if !errors.As(err, &statement) || statement.Step != "activity" || strings.Contains(err.Error(), "mark-of-a-row") {
			t.Errorf("a failed read gives %v, want an error that names the step only", err)
		}
		if got, want := ActivitySince(time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC), 13), time.Date(2025, 11, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
			t.Errorf("with 13 months the audit is kept since %v, want %v", got, want)
		}
	})
	t.Run("ST-SUP-RP05-LC18-T08 Readers of the activity wait for no writer of the chain", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		f.recordChange(w, "t1", "i-1", "create", nil, nil, map[string]any{"plan": "p-1"}, nil)
		tx := f.begin("t1")
		defer tx.Rollback()
		if _, err := w.Record(f.ctx, tx, f.tn("t1"), []Event{sampleEvent("t1", "update")}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := f.inTx(f.runtime, "t1", func(tx *sql.Tx) error {
					_, _, err := Activity(ctx, tx, f.tn("t1"), itemOf("i-1"), ActivityPosition{}, 10)
					return err
				}); err != nil {
					t.Errorf("a reader waits for the open command: %v", err)
				}
			}()
		}
		wg.Wait()
	})
}
