package outbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// This file is the removal of a background job: drain first, then remove. A job is taken out in two releases. The
// first one keeps the job and sends it nothing more, so the job works off what waits. The second one takes the job
// out, and its migration job stops while a message is left. The database keeps the record of each destination in
// stego_outbox.destinations, which the migration job writes last, so each environment answers for itself.

// Declared is what the declaration of a release says of one destination: who sends to it.
type Declared struct {
	// Destination is the name of the destination.
	Destination string
	// Worker is the worker that consumes the destination, or empty for a destination of a component.
	Worker string
	// Senders are the commands, the workers and the subscriptions that send to the destination, each with the
	// permission that the consuming worker decides for a message of it.
	Senders map[string]string
	// Runtime is true for a destination that the runtime itself sends to, such as authz, the audit sink and the change
	// events. The declaration names no sender of it.
	Runtime bool
}

// sends tells whether the release can send to the destination.
func (s Declared) sends() bool { return s.Runtime || len(s.Senders) > 0 }

// label is the name that a person knows the destination by: its worker, or else the destination.
func label(worker, destination string) string {
	if worker != "" {
		return worker
	}
	return destination
}

// The states of a destination in the record of the environment.
const (
	// BacklogActive is a destination that the last release of the environment sends to.
	BacklogActive = "active"
	// BacklogRetiring is a destination that a release of the environment sent to and that the last one does not.
	BacklogRetiring = "retiring"
	// BacklogNew is a destination that no release of the environment sent to yet.
	BacklogNew = "new"
	// BacklogUnknown is a destination that holds open messages and that the last release does not have.
	BacklogUnknown = "unknown"
)

// destinationsTable is the record of the destinations of the environment. The owner role writes it in the last step of
// the migration job. The worker role reads it, for the senders of the messages that still wait, and the relay role
// reads it for the function backlog. It holds no row of a tenant.
const destinationsTable = `
-- The record of the destinations of this environment: whether the last release has each and sends to it, whether a
-- release ever did, and each sender that a release declared. The migration job writes it last. The row of a removed
-- destination stays, so a release that brings it back still knows the senders of a message that came too late.
CREATE TABLE IF NOT EXISTS stego_outbox.destinations (
	destination text PRIMARY KEY CHECK (destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
	worker text NOT NULL,
	declared boolean NOT NULL,
	sends boolean NOT NULL,
	sent boolean NOT NULL,
	senders jsonb NOT NULL CHECK (jsonb_typeof(senders) = 'object'),
	since timestamptz NOT NULL
);
REVOKE ALL ON stego_outbox.destinations FROM PUBLIC, {{runtime}};
GRANT SELECT ON stego_outbox.destinations TO {{worker}}, {{relay}};
`

// openMessages counts the open messages of each destination: the waiting ones, the failed ones and, apart, those of
// the retired tenants that {{retired}} lists, which nobody can work off. It gives counts only.
const openMessages = `SELECT m.destination,
		pg_catalog.count(*) FILTER (WHERE NOT m.retired AND m.state <> 'parked') AS waiting,
		pg_catalog.count(*) FILTER (WHERE NOT m.retired AND m.state = 'parked') AS failed,
		pg_catalog.count(*) FILTER (WHERE m.retired) AS retired,
		pg_catalog.min(m.created_at) FILTER (WHERE NOT m.retired) AS oldest
	FROM (SELECT x.destination, x.state, x.created_at, x.tenant_id IN (SELECT pg_catalog.jsonb_array_elements_text({{retired}})) AS retired
		FROM stego_outbox.messages AS x WHERE x.state NOT IN ('done', 'discarded')) AS m
	GROUP BY m.destination`

// backlogFunction is the relay function backlog. It reads the messages of every tenant and gives counts for each
// destination, and nothing of a tenant or a message. Only the worker role may run it. The function failed counts the
// failed messages of one job that retires, with the time of the last failure, and gives no row for another
// destination. The request-path role may run it too, for the operator who resolves those messages. Its caller names
// the retired tenants, so it can tell the number of one tenant, which that role can read under the tenant policy too.
var backlogFunction = `
CREATE OR REPLACE FUNCTION stego_outbox.backlog(p_now timestamptz, p_retired jsonb)
RETURNS TABLE (r_destination text, r_worker text, r_state text, r_waiting bigint, r_failed bigint, r_retired bigint, r_age double precision)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
WITH open AS (` + strings.ReplaceAll(openMessages, "{{retired}}", "COALESCE(p_retired, '[]'::jsonb)") + `)
SELECT COALESCE(d.destination, o.destination), COALESCE(d.worker, ''),
	CASE WHEN d.declared IS NOT TRUE THEN 'unknown' WHEN d.sends THEN 'active' WHEN d.sent THEN 'retiring' ELSE 'new' END,
	COALESCE(o.waiting, 0), COALESCE(o.failed, 0), COALESCE(o.retired, 0),
	COALESCE(GREATEST(pg_catalog.date_part('epoch', COALESCE(p_now, pg_catalog.clock_timestamp()) - o.oldest), 0), 0)
FROM stego_outbox.destinations AS d FULL JOIN open AS o ON o.destination = d.destination
WHERE d.declared OR o.destination IS NOT NULL
ORDER BY 1
$fn$;
CREATE OR REPLACE FUNCTION stego_outbox.failed(p_destination text, p_retired jsonb)
RETURNS TABLE (r_failed bigint, r_last timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
SELECT pg_catalog.count(*), pg_catalog.max(m.parked_at) FROM stego_outbox.messages AS m
WHERE m.destination = p_destination AND m.state = 'parked'
	AND m.tenant_id NOT IN (SELECT pg_catalog.jsonb_array_elements_text(COALESCE(p_retired, '[]'::jsonb)))
HAVING EXISTS (SELECT 1 FROM stego_outbox.destinations AS d
	WHERE d.destination = p_destination AND d.declared AND d.sent AND NOT d.sends)
$fn$;
`

// Backlog is what one destination still holds.
type Backlog struct {
	Destination string
	// Worker is the worker that consumes the destination, or empty.
	Worker string
	// State is one of BacklogActive, BacklogRetiring, BacklogNew and BacklogUnknown.
	State string
	// Waiting are the messages that the worker still takes, and Failed the parked ones, which wait for a person.
	Waiting, Failed int64
	// Retired are the open messages of retired tenants. They stay, and they hold nothing back.
	Retired int64
	// Oldest is the age of the oldest message of Waiting and Failed.
	Oldest time.Duration
}

// Empty tells whether no message waits and none failed, so the job can be removed.
func (b Backlog) Empty() bool { return b.Waiting == 0 && b.Failed == 0 }

// counts writes the counts of b for a person.
func (b Backlog) counts() string {
	text := strconv.FormatInt(b.Waiting, 10) + " waiting, " + strconv.FormatInt(b.Failed, 10) + " failed"
	if b.Retired > 0 {
		text += ", " + strconv.FormatInt(b.Retired, 10) + " of retired tenants stay as they are"
	}
	return text
}

// Backlog counts the open messages of each destination, over every tenant, through the relay function backlog.
// retired are the retired tenants, whose messages it counts apart.
func (q *Queue) Backlog(ctx context.Context, retired []string) ([]Backlog, error) {
	if q == nil || q.db == nil {
		return nil, errors.New("outbox: the queue needs a database")
	}
	list, err := tenantsText(retired)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	rows, err := q.db.QueryContext(ctx, `SELECT * FROM stego_outbox.backlog($1::timestamptz, $2::jsonb)`, q.now(), list)
	if err != nil {
		return nil, canceled(ctx, err)
	}
	defer rows.Close()
	var all []Backlog
	for rows.Next() {
		var b Backlog
		var seconds float64
		if err := rows.Scan(&b.Destination, &b.Worker, &b.State, &b.Waiting, &b.Failed, &b.Retired, &seconds); err != nil {
			return nil, canceled(ctx, err)
		}
		b.Oldest = time.Duration(seconds * float64(time.Second))
		all = append(all, b)
	}
	return all, canceled(ctx, rows.Err())
}

// Failed are the failed messages of a job that retires, as one count saw them.
type Failed struct {
	Count int64
	// Last is the time of the last failure among them. A message that failed later was not counted.
	Last time.Time
}

// FailedOf counts the failed messages of the destination, over every tenant but the retired ones, and tells whether
// the destination retires. The count of another destination is 0.
func (q *Queue) FailedOf(ctx context.Context, destination string, retired []string) (Failed, bool, error) {
	if q == nil || q.db == nil {
		return Failed{}, false, errors.New("outbox: the queue needs a database")
	}
	list, err := tenantsText(retired)
	if err != nil {
		return Failed{}, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var failed Failed
	var last sql.NullTime
	err = q.db.QueryRowContext(ctx, `SELECT r_failed, r_last FROM stego_outbox.failed($1::text, $2::jsonb)`, destination, list).Scan(&failed.Count, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return Failed{}, false, nil
	}
	if err != nil {
		return Failed{}, false, canceled(ctx, err)
	}
	failed.Last = last.Time
	return failed, true, nil
}

// tenantsText writes tenant IDs as the JSON list that the counts take.
func tenantsText(ids []string) (string, error) {
	if len(ids) == 0 {
		return "[]", nil
	}
	list, err := json.Marshal(ids)
	return string(list), err
}

// Senders gives, for each destination, the senders that a release of this environment declared, with the permission of
// each. A worker takes from it the senders of the messages that still wait after the declaration lost their sender.
func (q *Queue) Senders(ctx context.Context) (map[string]map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	rows, err := q.db.QueryContext(ctx, `SELECT destination, senders FROM stego_outbox.destinations`)
	if err != nil {
		return nil, canceled(ctx, err)
	}
	defer rows.Close()
	all := map[string]map[string]string{}
	for rows.Next() {
		var destination string
		var text []byte
		if err := rows.Scan(&destination, &text); err != nil {
			return nil, canceled(ctx, err)
		}
		senders := map[string]string{}
		if err := json.Unmarshal(text, &senders); err != nil {
			return nil, errors.New("outbox: the senders of the destination " + destination + " are not a list of names")
		}
		all[destination] = senders
	}
	return all, canceled(ctx, rows.Err())
}

// NotDrainedError stops the migration job of a release that takes a job out too early. Its text names the job, its
// counts and the next step, and no tenant and no message.
type NotDrainedError struct {
	object, text string
}

func (e *NotDrainedError) Error() string { return "outbox: " + e.text }

// Refusal gives the text for the line of the refused step.
func (e *NotDrainedError) Refusal() string { return e.text }

// FaultClass, FaultObject and FaultRemedy give the failure record of the migration job the class, the job and the next
// step.
func (e *NotDrainedError) FaultClass() string  { return "outbox.job_not_drained" }
func (e *NotDrainedError) FaultObject() string { return e.object }
func (e *NotDrainedError) FaultRemedy() string { return e.text }

// recorded is one row of the record of the environment.
type recorded struct {
	worker                string
	declared, sends, sent bool
	senders               map[string]string
}

// readRecord reads the record of the environment in tx as the owner role, or none on a database without the table.
func readRecord(ctx context.Context, tx *sql.Tx) (map[string]recorded, error) {
	var there bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.to_regclass('stego_outbox.destinations') IS NOT NULL`).Scan(&there); err != nil || !there {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT destination, worker, declared, sends, sent, senders FROM stego_outbox.destinations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	record := map[string]recorded{}
	for rows.Next() {
		var destination string
		var r recorded
		var text []byte
		if err := rows.Scan(&destination, &r.worker, &r.declared, &r.sends, &r.sent, &text); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(text, &r.senders); err != nil {
			return nil, err
		}
		record[destination] = r
	}
	return record, rows.Err()
}

// asRelay runs read in tx as the relay role, the one role that reads the messages of every tenant, and gives the
// transaction back to the owner role.
func asRelay(ctx context.Context, tx *sql.Tx, owner, relay string, read func() error) error {
	for _, role := range []string{owner, relay} {
		if !rolePattern.MatchString(role) {
			return fmt.Errorf("outbox: %q is not a role name", role)
		}
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE "`+relay+`"`); err != nil {
		return err
	}
	if err := read(); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `SET LOCAL ROLE "`+owner+`"`)
	return err
}

// CheckRemoved refuses a release that takes out a destination too early, with a *NotDrainedError. declared are the
// destinations of the release, and retired the retired tenants, whose messages hold nothing back. A destination that
// the record holds and declared does not can go only when the last release of this environment did not send to it, and
// when no message of it waits and none failed. A destination that the runtime itself sends to has no such release, so
// only its messages count. A destination that an earlier release took out holds no later release back: the worker warns
// of a message of it that came too late. The migration job calls it in tx as the owner role before it changes
// anything, also on a database that an earlier runtime made, which has no record yet: there each destination with open
// messages counts.
func CheckRemoved(ctx context.Context, tx *sql.Tx, owner, relay string, declared []Declared, retired []string) error {
	record, err := readRecord(ctx, tx)
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, s := range declared {
		kept[s.Destination] = true
	}
	// The queue of the former outbox component has no tenant, and the migration of the queue refuses it itself.
	var queue bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a
		WHERE a.attrelid = pg_catalog.to_regclass('stego_outbox.messages') AND a.attname = 'tenant_id' AND NOT a.attisdropped)`).Scan(&queue); err != nil || !queue {
		return err
	}
	list, err := tenantsText(retired)
	if err != nil {
		return err
	}
	open := map[string]Backlog{}
	if err := asRelay(ctx, tx, owner, relay, func() error {
		rows, err := tx.QueryContext(ctx, `SELECT o.destination, o.waiting, o.failed, o.retired FROM (`+
			strings.ReplaceAll(openMessages, "{{retired}}", "$1::jsonb")+`) AS o`, list)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b Backlog
			if err := rows.Scan(&b.Destination, &b.Waiting, &b.Failed, &b.Retired); err != nil {
				return err
			}
			open[b.Destination] = b
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	gone := map[string]bool{}
	for destination, r := range record {
		gone[destination] = r.declared && !kept[destination]
	}
	if len(record) == 0 {
		// No record yet: only the open messages show which destinations an earlier release had.
		for destination := range open {
			gone[destination] = !kept[destination]
		}
	}
	for _, destination := range slices.Sorted(maps.Keys(gone)) {
		if !gone[destination] {
			continue
		}
		if err := removable(destination, record[destination], open[destination]); err != nil {
			return err
		}
	}
	return nil
}

// removable tells why the destination cannot go yet, or nothing.
func removable(destination string, r recorded, b Backlog) error {
	name := label(r.worker, destination)
	refuse := func(text string) error { return &NotDrainedError{object: name, text: text} }
	switch {
	case r.sends && len(r.senders) > 0:
		return refuse(name + " cannot be removed yet: the last release of this environment still sends to it. " +
			"Deploy the release that keeps " + name + " and takes its senders out first. This job changed nothing")
	case b.Waiting > 0:
		return refuse(name + " cannot be removed yet: " + b.counts() + ". The release that runs now works them off. " +
			"Run this job again when nothing waits. This job changed nothing")
	case b.Failed > 0:
		return refuse(name + " cannot be removed yet: " + b.counts() + ". Send the failed ones again or drop them, all at once with " +
			"POST /stego/retiring/" + destination + ":resolve or one by one, and then run this job again. This job changed nothing")
	}
	return nil
}

// Record writes the record of the environment for a release that declares the destinations declared: the migration job
// calls it in tx as the owner role, in its last step. It keeps each sender that an earlier release declared, because
// its messages can still wait, and marks each destination that the release does not have.
func Record(ctx context.Context, tx *sql.Tx, owner, relay string, declared []Declared) error {
	record, err := readRecord(ctx, tx)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(declared))
	for _, s := range declared {
		if !labelPattern.MatchString(s.Destination) {
			return fmt.Errorf("outbox: the destination %q is not a label", s.Destination)
		}
		if slices.Contains(names, s.Destination) {
			return fmt.Errorf("outbox: the destination %s is declared twice", s.Destination)
		}
		names = append(names, s.Destination)
		before := record[s.Destination]
		sent := before.sent || s.sends()
		if !sent {
			// A release before the record can have sent to it: then the queue still holds a message of it.
			if err := asRelay(ctx, tx, owner, relay, func() error {
				return tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM stego_outbox.messages AS m WHERE m.destination = $1)`, s.Destination).Scan(&sent)
			}); err != nil {
				return err
			}
		}
		senders := map[string]string{}
		maps.Copy(senders, before.senders)
		maps.Copy(senders, s.Senders)
		text, err := json.Marshal(senders)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO stego_outbox.destinations AS d (destination, worker, declared, sends, sent, senders, since)
			VALUES ($1, $2, true, $3, $4, $5::jsonb, pg_catalog.now())
			ON CONFLICT (destination) DO UPDATE SET worker = EXCLUDED.worker, declared = true, sends = EXCLUDED.sends, sent = EXCLUDED.sent,
				senders = EXCLUDED.senders, since = CASE WHEN d.sends = EXCLUDED.sends THEN d.since ELSE EXCLUDED.since END`,
			s.Destination, s.Worker, s.sends(), sent, string(text)); err != nil {
			return err
		}
	}
	list, err := json.Marshal(names)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE stego_outbox.destinations SET declared = false, sends = false, since = pg_catalog.now()
		WHERE declared AND destination NOT IN (SELECT pg_catalog.jsonb_array_elements_text($1::jsonb))`, string(list))
	return err
}

// The event names of the lines of a job that retires, and of messages that no release delivers any more.
const (
	RetiringEvent = "worker.retiring"
	StrandedEvent = "outbox.stranded"
)

// drainLogEvery is the longest time between two lines with the same text of one destination that a person need not
// act on now. A line with a new text, or of a job that is not ready, comes at each run of the purge timer.
const drainLogEvery = time.Hour

// drainLine is the last line of one destination.
type drainLine struct {
	text string
	at   time.Time
}

// retiredTenants gives the retired tenants of the service, or none.
func (w *Worker) retiredTenants(ctx context.Context) ([]string, error) {
	if w.config.Retired == nil {
		return nil, nil
	}
	return w.config.Retired(ctx)
}

// backlog counts the open messages of each destination, those of retired tenants apart.
func (w *Worker) backlog(ctx context.Context) ([]Backlog, error) {
	retired, err := w.retiredTenants(ctx)
	if err != nil {
		return nil, err
	}
	return w.queue.Backlog(ctx, retired)
}

// logDrain writes the line of each destination that retires, with its counts and whether the job can be removed, and
// one WARN line for each destination that holds messages and that the last release does not have. The purge timer runs
// it, so an operator reads in the log of the worker when the next release may take the job out.
func (w *Worker) logDrain(ctx context.Context) error {
	if w.metrics == nil || w.metrics.logger == nil {
		return nil
	}
	all, err := w.backlog(ctx)
	if err != nil {
		return err
	}
	now := w.now()
	seen := map[string]bool{}
	for _, b := range all {
		name := label(b.Worker, b.Destination)
		var event, text string
		severity, severityText := otellog.SeverityInfo, "INFO"
		urgent := false
		switch {
		case b.State == BacklogRetiring && b.Empty():
			event, text = RetiringEvent, name+" is retiring: "+b.counts()+". Ready to remove"
		case b.State == BacklogRetiring:
			event, text, urgent = RetiringEvent, name+" is retiring: "+b.counts()+". Not ready to remove", true
		case b.State == BacklogUnknown && !b.Empty() && !w.registered(b.Destination):
			event, severity, severityText = StrandedEvent, otellog.SeverityWarn, "WARN"
			text = name + " has messages that no release here delivers: " + b.counts() + ". Deploy the last release that has its job"
		default:
			continue
		}
		seen[b.Destination] = true
		last, logged := w.drainLines[b.Destination]
		if logged && last.text == text && !urgent && now.Sub(last.at) < drainLogEvery {
			continue
		}
		if w.drainLines == nil {
			w.drainLines = map[string]drainLine{}
		}
		w.drainLines[b.Destination] = drainLine{text: text, at: now}
		var record otellog.Record
		record.SetEventName(event)
		record.SetSeverity(severity)
		record.SetSeverityText(severityText)
		record.SetBody(attribute.StringValue(text))
		record.AddAttributes(attribute.String("destination", b.Destination), attribute.String("worker", b.Worker),
			attribute.Int64("waiting", b.Waiting), attribute.Int64("failed", b.Failed),
			attribute.Int64("retired_tenants", b.Retired), attribute.Bool("ready", b.Empty()))
		w.metrics.logger.Emit(ctx, record)
	}
	for destination := range w.drainLines {
		if !seen[destination] {
			delete(w.drainLines, destination)
		}
	}
	return nil
}

// registered tells whether the worker has a registration for the destination.
func (w *Worker) registered(destination string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.destinations[destination]
	return ok
}

// openGauge is the gauge outbox.open: the open messages of each destination by state, waiting or failed. The messages
// of retired tenants are not in it, because nobody can work them off.
func openGauge(meter metric.Meter, w *Worker) (metric.Registration, error) {
	open, err := meter.Int64ObservableGauge("outbox.open",
		metric.WithDescription("The messages of each destination that are not done, by state: waiting, or failed and parked for a person."))
	if err != nil {
		return nil, err
	}
	return meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		all, err := w.backlog(ctx)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		observe := func(destination string, waiting, failed int64) {
			seen[destination] = true
			o.ObserveInt64(open, waiting, metric.WithAttributes(attribute.String("destination", destination), attribute.String("state", "waiting")))
			o.ObserveInt64(open, failed, metric.WithAttributes(attribute.String("destination", destination), attribute.String("state", "failed")))
		}
		for _, b := range all {
			observe(b.Destination, b.Waiting, b.Failed)
		}
		for _, r := range w.Registrations() {
			if !seen[r.Name] {
				observe(r.Name, 0, 0)
			}
		}
		return nil
	}, open)
}

// destinationsManifest is the table of the record as the manifest names it: only the worker role and the relay role
// read it, and only its owner writes it.
func destinationsManifest(relayRole, workerRole string) manifest.Table {
	return manifest.Table{Schema: "stego_outbox", Name: "destinations", Columns: []manifest.Column{
		{Name: "destination", Type: "text", NotNull: true}, {Name: "worker", Type: "text", NotNull: true},
		{Name: "declared", Type: "boolean", NotNull: true},
		{Name: "sends", Type: "boolean", NotNull: true}, {Name: "sent", Type: "boolean", NotNull: true},
		{Name: "senders", Type: "jsonb", NotNull: true}, {Name: "since", Type: "timestamp with time zone", NotNull: true}},
		Constraints: []manifest.Constraint{
			{Name: "destinations_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (destination)"},
			{Name: "destinations_destination_check", Kind: manifest.KindCheck, Definition: "CHECK ((destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'::text))"},
			{Name: "destinations_senders_check", Kind: manifest.KindCheck, Definition: "CHECK ((jsonb_typeof(senders) = 'object'::text))"}},
		Indexes:     []manifest.Index{{Name: "destinations_pkey", Columns: []string{"destination"}}},
		CheckGrants: true, Grants: []manifest.Grant{{Role: workerRole, Privileges: []string{"SELECT"}}, {Role: relayRole, Privileges: []string{"SELECT"}}}}
}
