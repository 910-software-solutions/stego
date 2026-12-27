package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/files/filesoutbox"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// FileChecksName is the service account of the job that writes the answer of a scan: the actor of its audit rows, and
// the action of them. FileChecksEvery is the interval of the job.
const (
	FileChecksName  = "file-checks"
	FileChecksEvery = 5 * time.Second
)

// The bounds of one run of the job: the files of one read, the scans at one time, the scans in a row with no answer
// that end the scans of the run, the times of the retries of one file, and the time between two checks of a provider.
const (
	checksBatch    = 50
	checksAtOnce   = 4
	checksFaults   = 3
	checksRetryMin = 10 * time.Second
	checksRetryMax = 5 * time.Minute
	checksProvider = time.Hour
	checksHeld     = 10000
)

// CheckedField is one file field that declares a scan.
type CheckedField struct {
	// Entity and Field name the field, Provider its scanner, and KeepRefused is how long the bytes of a refused file
	// stay; zero is files.KeepRefused.
	Entity, Field, Provider string
	KeepRefused             time.Duration
}

// FileChecksConfig is what the job needs.
type FileChecksConfig struct {
	// Schema is the schema of the tenant list.
	Schema   string
	Scanners []files.Scanner
	Fields   []CheckedField
	// ChangeEvents are the names of the change events of the entities, as for a worker.
	ChangeEvents []ChangeEvents
}

// FileChecks is the job that gives each file in the state checking to the scanner of its field, and writes the answer
// into the record and the row of the file, with an audit row and a change event (ST-SUP-RP31-LC06). It removes the
// bytes of refused files after their time. The controller runs it under its lease. Two runs at one time do no harm:
// the first answer wins.
//
// The runtime itself acts here, on the state of the file alone, so the write decides no permission: no caller asks for
// it, and no fill can.
type FileChecks struct {
	rt        *Runtime
	cfg       FileChecksConfig
	principal authz.Principal
	scanners  map[string]files.Scanner
	// fields are the fields with a scan by the IDs of their entity and of themselves, which the records of the files hold.
	fields map[[2]string]checked
	events map[string]ChangeEvents
	now    func() time.Time

	mu      sync.Mutex
	retry   map[string]retryAt
	checked map[string]time.Time
	weak    map[string]string
	reasons []string
}

type retryAt struct {
	at    time.Time
	delay time.Duration
}

// checked is a CheckedField with its entity.
type checked struct {
	CheckedField
	settler
}

// settler is an entity whose rows the job can write.
type settler interface {
	settleFile(ctx context.Context, s *state, id, field, file string, v files.Verdict) (bool, error)
	// scanned gives the IDs and the most bytes of the file field, or false when it declares no scan.
	scanned(field string) (ids [2]string, most int64, ok bool)
}

// NewFileChecks checks cfg against the entities of the runtime and gives the job.
func NewFileChecks(rt *Runtime, cfg FileChecksConfig) (*FileChecks, error) {
	if rt == nil || rt.files == nil || cfg.Schema == "" || len(cfg.Fields) == 0 {
		return nil, errors.New("command: the checks of files need the runtime with a key ring, the schema of the tenant list and a field with a scan")
	}
	principal, err := authz.System(FileChecksName)
	if err != nil {
		return nil, err
	}
	c := &FileChecks{rt: rt, cfg: cfg, principal: principal, scanners: map[string]files.Scanner{}, fields: map[[2]string]checked{},
		events: map[string]ChangeEvents{}, now: time.Now, retry: map[string]retryAt{}, checked: map[string]time.Time{}, weak: map[string]string{}}
	for _, s := range cfg.Scanners {
		c.scanners[s.Name()] = s
	}
	for _, e := range cfg.ChangeEvents {
		if e.Entity == "" || e.Updated == "" {
			return nil, errors.New("command: a change event of a file needs its entity and its name")
		}
		c.events[e.Entity] = e
	}
	entities := map[string]settler{}
	for _, e := range rt.cfg.Entities {
		if s, ok := e.(settler); ok && !e.readOnly() {
			entities[e.entityName()] = s
		}
	}
	for _, f := range cfg.Fields {
		if f.KeepRefused == 0 {
			f.KeepRefused = files.KeepRefused
		}
		entity, scanner := entities[f.Entity], c.scanners[f.Provider]
		if entity == nil || scanner == nil || f.KeepRefused < 0 || f.KeepRefused > files.MaxKeepRefused {
			return nil, fmt.Errorf("command: the scan of %s.%s names an entity that the service writes, a provider that it has, and a time of at most 30 days", f.Entity, f.Field)
		}
		ids, most, ok := entity.scanned(f.Field)
		if !ok {
			return nil, fmt.Errorf("command: %s.%s is no file field with a scan", f.Entity, f.Field)
		}
		if most > scanner.MaxBytes() {
			return nil, fmt.Errorf("command: the scanner %s takes files of at most %d bytes, and %s.%s takes %d", f.Provider, scanner.MaxBytes(), f.Entity, f.Field, most)
		}
		c.fields[ids] = checked{f, entity}
	}
	return c, nil
}

// Degraded tells what keeps files from their answer, or gives empty text.
func (c *FileChecks) Degraded() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.reasons, "; ")
}

// Run does the job once for each tenant of the tenant list. A scanner with no answer is a reason of Degraded and no
// error; an error is a failure of the database.
func (c *FileChecks) Run(ctx context.Context) error {
	tenants, err := tenant.ListAll(ctx, c.rt.cfg.DB, c.cfg.Schema)
	if err != nil {
		return err
	}
	p := &pass{checks: c, faults: map[string]int{}, silent: map[string]string{}}
	for name, s := range c.scanners {
		c.checkProvider(ctx, name, s, p)
	}
	var failed []error
	for _, t := range tenants {
		if err := errors.Join(c.scanAll(ctx, t, p), c.empty(ctx, t)); err != nil {
			failed = append(failed, fmt.Errorf("the files of a tenant: %w", err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reasons = nil
	for _, name := range slices.Sorted(maps.Keys(c.scanners)) {
		if why := p.silent[name]; why != "" {
			c.reasons = append(c.reasons, "the scanner "+name+" gives no answer: "+why)
		} else if why := c.weak[name]; why != "" {
			c.reasons = append(c.reasons, why)
		}
	}
	if p.oldest > files.CheckLate {
		c.reasons = append(c.reasons, "a file waits for more than 1 hour for the answer of its scan")
	}
	if p.lost {
		c.reasons = append(c.reasons, "a file waits for a scan that its field does not declare any more")
	}
	return errors.Join(append(failed, ctx.Err())...)
}

// pass is the state of one run.
type pass struct {
	checks *FileChecks
	mu     sync.Mutex
	// faults counts the scans in a row with no answer of each provider, and silent holds the cause of the last one for
	// a provider that gets no more files in this run.
	faults map[string]int
	silent map[string]string
	oldest time.Duration
	lost   bool
}

func (c *FileChecks) checkProvider(ctx context.Context, name string, s files.Scanner, p *pass) {
	c.mu.Lock()
	at, ok := c.checked[name]
	c.mu.Unlock()
	if ok && c.now().Sub(at) < checksProvider {
		return
	}
	err := s.Check(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case errors.Is(err, files.ErrScanner):
		// It is asked again in the next run, and gets no file before.
		delete(c.checked, name)
		p.silent[name] = err.Error()
		return
	case err != nil:
		c.weak[name] = err.Error()
	default:
		delete(c.weak, name)
	}
	c.checked[name] = c.now()
}

// scanAll gives each file of the tenant that waits to its scanner.
func (c *FileChecks) scanAll(ctx context.Context, t tenant.Tenant, p *pass) error {
	var after *files.Waiting
	for ctx.Err() == nil {
		var batch []files.Waiting
		if err := c.rt.inTenant(ctx, t, func(tx files.Tx) (err error) {
			batch, err = files.ListChecking(ctx, tx, t.ID(), after, checksBatch)
			return err
		}); err != nil {
			return err
		}
		places := make(chan struct{}, checksAtOnce)
		var wg sync.WaitGroup
		for _, w := range batch {
			p.mu.Lock()
			p.oldest = max(p.oldest, w.Waited)
			field, ok := c.fields[[2]string{w.Owner.EntityID, w.Owner.FieldID}]
			p.lost = p.lost || !ok
			skip := !ok || p.silent[field.Provider] != ""
			p.mu.Unlock()
			if skip || !c.due(w.ID) {
				continue
			}
			places <- struct{}{}
			wg.Go(func() {
				defer func() { <-places }()
				err := c.scan(ctx, t, w, field)
				c.after(ctx, w, field.CheckedField, err, p)
			})
		}
		wg.Wait()
		if len(batch) < checksBatch {
			return nil
		}
		after = &batch[len(batch)-1]
	}
	return nil
}

// due tells whether the file may be scanned now, after the wait that a scan with no answer set.
func (c *FileChecks) due(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.retry[id]
	return !ok || !c.now().Before(r.at)
}

// after keeps the time of the next scan of a file with no answer, and counts the scans in a row with none.
func (c *FileChecks) after(ctx context.Context, w files.Waiting, field CheckedField, err error, p *pass) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		delete(c.retry, w.ID)
		p.faults[field.Provider] = 0
		return
	}
	if ctx.Err() != nil {
		return
	}
	if len(c.retry) >= checksHeld {
		clear(c.retry)
	}
	delay := min(max(2*c.retry[w.ID].delay, checksRetryMin), checksRetryMax)
	c.retry[w.ID] = retryAt{at: c.now().Add(delay), delay: delay}
	slog.WarnContext(ctx, "a file has no answer of its scan", otel.SlogEventKey, "command.file.unchecked", "entity", field.Entity, "field", field.Field, "error", err.Error())
	if errors.Is(err, files.ErrScanner) {
		if p.faults[field.Provider]++; p.faults[field.Provider] >= checksFaults {
			p.silent[field.Provider] = err.Error()
		}
	}
}

// scan gives one file to the scanner and writes its answer. It holds no transaction while the scanner works.
func (c *FileChecks) scan(ctx context.Context, t tenant.Tenant, w files.Waiting, field checked) error {
	scanner := c.scanners[field.Provider]
	in := func(ctx context.Context, read func(ctx context.Context, tx files.Tx) error) error {
		return c.rt.inTenant(ctx, t, func(tx files.Tx) error { return read(ctx, tx) })
	}
	var reader *files.Reader
	err := in(ctx, func(ctx context.Context, tx files.Tx) (err error) {
		reader, err = c.rt.files.OpenToCheck(ctx, tx, t.ID(), w.ID)
		return err
	})
	if errors.Is(err, files.ErrNotFound) {
		// The row went, or another run wrote the answer.
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	verdict, err := scanner.Scan(ctx, w.Bytes, reader.Body(ctx, in))
	if errors.Is(err, files.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	settled, err := c.settle(ctx, t, w, field, verdict)
	if err == nil && settled && verdict.Refused {
		slog.WarnContext(ctx, "the scan refused a file", otel.SlogEventKey, "command.file.refused", "entity", field.Entity, "field", field.Field, "scanner", scanner.Name(), "found", verdict.Name)
	}
	return err
}

// settle writes the answer into the record and the row in one transaction. It gives false when the row or its file
// went meanwhile.
func (c *FileChecks) settle(ctx context.Context, t tenant.Tenant, w files.Waiting, field checked, v files.Verdict) (bool, error) {
	tx, err := tenant.Begin(ctx, c.rt.cfg.DB, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := c.rt.markStep(ctx, tx); err != nil {
		return false, err
	}
	s := newState(ctx, c.rt, tx, t, c.principal, modeWorker, FileChecksName, nil, nil)
	s.changeEvents = c.events
	s.request = Request{RequestID: uuid.NewString()}
	s.lockTimeout = DefaultLockTimeout
	s.inbound = func(id string) string { return lengthPrefixed(FileChecksName, w.ID, id) }
	if err := s.setLockTimeout(ctx); err != nil {
		return false, s.fail(ctx, "lock timeout", err)
	}
	settled, err := field.settleFile(ctx, s, w.Owner.Row, field.Field, w.ID, v)
	if err != nil || !settled {
		return false, err
	}
	s.close()
	for _, step := range []func(context.Context) error{s.enqueue, func(ctx context.Context) error { return s.settleAnswers(ctx, nil) }, s.recordEvents} {
		if err := step(ctx); err != nil {
			return false, err
		}
	}
	return true, commit(ctx, s)
}

func (e *Entity[T]) scanned(field string) ([2]string, int64, bool) {
	for _, f := range e.spec.Files {
		if f.Name == field && f.Scan {
			return [2]string{f.EntityID, f.ID}, f.MaxBytes, true
		}
	}
	return [2]string{}, 0, false
}

// settleFile locks the row id, and writes the answer of the scan of its file into the row and into the record of the
// file. It gives false when the row does not hold the file in the state checking any more.
func (e *Entity[T]) settleFile(ctx context.Context, s *state, id, name, file string, v files.Verdict) (bool, error) {
	i := slices.IndexFunc(e.spec.Files, func(f FileField[T]) bool { return f.Name == name })
	if i < 0 {
		return false, internalf("%s has no file field %s", e.spec.Name, name)
	}
	field, st := e.spec.Files[i], e.statements()
	step := "write the answer of a scan of " + e.spec.Name
	before, meta, err := st.scan(s.opening(s.queryRow(ctx, st.forUpdate, s.tenant.ID(), id)))
	if err = scanFailed(err); errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, s.failOf(ctx, e, step, err)
	}
	held := field.Get(before)
	if held.ID() != file || held.State() != files.Checking {
		return false, nil
	}
	after := before
	field.Set(&after, held.Checked(v))
	if ok, err := files.Settle(ctx, filesTx{rowsTx{s}}, s.tenant.ID(), field.Get(after)); err != nil || !ok {
		return false, err
	}
	values, err := s.sealArgs(ctx, st.values(after))
	if err != nil {
		return false, err
	}
	row, err := s.lockedRow(ctx, step, st.update, append([]any{s.tenant.ID(), meta.ID, meta.Version}, values...)...)
	if err != nil {
		return false, err
	}
	stored, now, err := st.scan(s.opening(row))
	if err = scanFailed(err); err != nil {
		return false, s.failOf(ctx, e, step, err)
	}
	if err := s.buffer(e.auditType(), e.spec.Fields, now.ID, e.spec.State(before), e.spec.State(stored)); err != nil {
		return false, err
	}
	return true, s.stageChange(e.spec.Name, e.spec.ResourceType, now.ID, ActionUpdated, e.eventData(stored))
}

// empty removes the bytes of the files of the tenant that a scan refused longer ago than their field keeps them.
func (c *FileChecks) empty(ctx context.Context, t tenant.Tenant) error {
	for ids, f := range c.fields {
		for n := int64(files.CleanBatch); n == files.CleanBatch && ctx.Err() == nil; {
			if err := c.rt.inTenantTx(ctx, t, func(tx *sql.Tx) (err error) {
				var left []files.Object
				if n, left, err = files.EmptyRefused(ctx, tx, t.ID(), ids[0], ids[1], f.KeepRefused); err != nil {
					return err
				}
				return filesoutbox.Leave(ctx, c.rt.cfg.Outbox, tx, left)
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
