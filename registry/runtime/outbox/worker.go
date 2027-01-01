package outbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"

	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Handler delivers one message to its destination. tx is a transaction of the message's tenant, which the worker
// opened with tenant.Begin (ST-SUP-RP01-LC19): a consumer writes through it, and the worker moves the message to
// done in it and commits both together when the handler returns nil, or rolls it back otherwise. The handler must
// not commit or roll back tx. It must return only after the delivery succeeds or fails, must honor the deadline of
// ctx, and must send d.OutgoingKey as the idempotency key of every request. It marks an error with NotSent,
// TransientRefusal, PermanentRefusal or Conflict when it knows the outcome; an error with no mark is an outcome that
// is not known (ST-SUP-RP01-LC09). A panic is an outcome that is not known (ST-SUP-RP01-LC27).
type Handler func(ctx context.Context, tx *sql.Tx, d Delivery) error

// Destination is the registration of one destination on the worker (ST-SUP-RP01-LC14): its name, its handler,
// whether it is idempotent, whether its messages must land, and an optional status lookup with its settle time. A
// destination that does not say it is idempotent or must land counts as neither.
type Destination struct {
	Name       string
	Handler    Handler
	Idempotent bool
	MustLand   bool
	Lookup     Lookup
	SettleTime time.Duration
	// StateHook, when set, follows the state of the destination's messages in the transaction of each change
	// (ST-SUP-RP01-LC25).
	StateHook StateHook
	// ActiveTenants, when true, sends the handler only a message of a tenant that WorkerConfig.Tenants holds as an
	// active tenant of the tenant list: a message of a tenant that it does not hold as active, such as a retired
	// tenant, is parked with an alert before the handler runs, also for a destination that must land, and a failed
	// read of the list sends the message back to pending (ST-SUP-RC27-OC12). With no WorkerConfig.Tenants it checks
	// nothing.
	ActiveTenants bool
	// NotUnderstoodBound is how long a message that the handler cannot read (NotUnderstood) waits in pending for a
	// worker of a newer release that reads it, from its enqueue; then it is parked with the cause not_understood
	// (ST-SUP-RP01-LC40). Zero is DefaultNotUnderstoodBound, one hour; Register refuses a negative bound and one
	// longer than seven days.
	NotUnderstoodBound time.Duration
	// Slots is the number of claim slots that the destination asks for, 0 to MaxBatchSize. A destination that asks for
	// more than its part of Concurrency gets extra slots within MaxBatchSize slots in all and within the connections
	// that the pool of the queue already has; Worker.Slots tells how many had no room. An extra slot claims only while
	// the destination has messages, so an idle worker polls as one with no extra slot (ST-SUP-RP01-LC34,
	// ST-SUP-RP01-LC05). Zero asks for none.
	Slots int
	// Ahead, when true, makes one slot of the destination claim the oldest message that does not yield
	// (Message.Yields) before any that does, so a small write does not wait behind the messages of a large delete. That
	// slot takes the messages that yield when there is no other, so each slot works. A destination with one slot
	// keeps the order of the queue (ST-SUP-RP01-LC43).
	Ahead bool
	// Failing, when set, gives the fixed failure class of the destination while it fails each delivery in a row, or
	// empty. The readiness of the worker mode names it (Worker.Failing), as it names a Kafka inbox that fails.
	Failing func() string
	// RetryMax is the longest wait between two attempts of a message of the destination, 10 ms to 24 h, for a
	// destination whose messages must land soon after it is back, such as authz (ST-SUP-RP01-LC44). Zero, and a value
	// over WorkerConfig.RetryMax, give WorkerConfig.RetryMax.
	RetryMax time.Duration
}

// TenantList tells whether a tenant is an active tenant of the tenant list, as tenant.Gate does.
type TenantList interface {
	Active(ctx context.Context, t tenant.Tenant) (bool, error)
}

// WorkerConfig holds the limits of the worker. NewWorker refuses a value outside its bounds (ST-SUP-RP01-LC05, ST-SUP-RP01-LC23).
type WorkerConfig struct {
	Concurrency    int
	PollInterval   time.Duration
	AttemptTimeout time.Duration
	LeaseDuration  time.Duration
	RetryMin       time.Duration
	RetryMax       time.Duration
	// MaxAttempts is the attempts limit, 1 to 1000: a message whose attempts reach it is parked, unless its
	// destination must land (ST-SUP-RP01-LC12, ST-SUP-RP01-LC23). DefaultWorkerConfig gives DefaultMaxAttempts.
	MaxAttempts int64
	// LookupBound is the most status lookups of one message before it is parked (ST-SUP-RP01-LC11). Zero is
	// DefaultLookups, 10.
	LookupBound int
	// Meter gives the delivery delay, the oldest age and the park metric (ST-SUP-RP01-LC07, ST-SUP-RP01-LC12), such
	// as the MeterProvider of the otel runtime. Nil records no metric.
	Meter metric.MeterProvider
	// Logger gives the alert event of a parked message (ST-SUP-RP01-LC12). Nil emits no event.
	Logger otellog.LoggerProvider
	// Decider is the decision port that Resolve asks (ST-SUP-RP01-LC17). Nil refuses every resolution.
	Decider Decider
	// Auditor writes the audit row of a resolution (ST-SUP-RP01-LC13). Nil refuses every resolution.
	Auditor Auditor
	// Retention is how long a done message stays before the purge timer removes it, at least MinRetention
	// (ST-SUP-RP01-LC24). DefaultWorkerConfig gives DefaultRetention.
	Retention time.Duration
	// PurgeEvery is the period of the purge timer, 1 s to 1 h. DefaultWorkerConfig gives one minute.
	PurgeEvery time.Duration
	// Tenants is the tenant list that a destination registered with ActiveTenants checks, such as the tenant gate of
	// a service that declares its provisioning (ST-SUP-RC27-OC12). Nil checks no tenant.
	Tenants TenantList
	// Retired gives the retired tenants of the service, whose open messages nobody can work off: the gauge outbox.open
	// and the line worker.retiring count them apart. Nil: the service retires no tenant.
	Retired func(ctx context.Context) ([]string, error)
}

// MaxNotUnderstoodBound is the longest not-understood bound of a destination (ST-SUP-RP01-LC40).
const MaxNotUnderstoodBound = 7 * 24 * time.Hour

// DefaultRetention is the retention of a done message when the configuration does not change it.
const DefaultRetention = 7 * 24 * time.Hour

// DefaultMaxAttempts is the attempts limit when the configuration gives none.
const DefaultMaxAttempts = 25

// DefaultWorkerConfig returns the default limits.
func DefaultWorkerConfig() WorkerConfig {
	return WorkerConfig{
		Concurrency: 4, PollInterval: 250 * time.Millisecond,
		AttemptTimeout: 10 * time.Second, LeaseDuration: 30 * time.Second,
		RetryMin: time.Second, RetryMax: 5 * time.Minute,
		MaxAttempts: DefaultMaxAttempts, LookupBound: DefaultLookups,
		Retention: DefaultRetention, PurgeEvery: time.Minute,
	}
}

// WorkerStats are the counters of the worker. They hold no payload and no error text.
type WorkerStats struct {
	Delivered           uint64
	Retried             uint64
	DeliveryFailures    uint64
	DatabaseFailures    uint64
	LostLeases          uint64
	UnknownDestinations uint64
	// NotUnderstood counts the messages that a handler could not read and left for a newer release
	// (ST-SUP-RP01-LC40).
	NotUnderstood     uint64
	UnknownOutcomes   uint64
	Conflicts         uint64
	Lookups           uint64
	Parked            uint64
	StateHookFailures uint64
	DonePurged        uint64
	PurgeBatches      uint64
}

// Worker claims messages and takes each one's next step. It is a library value: the service builds it, registers
// its destinations and calls Run; it owns no main loop beyond Run.
type Worker struct {
	queue        *Queue
	config       WorkerConfig
	decider      Decider
	auditor      Auditor
	metrics      *metrics
	mu           sync.Mutex
	destinations map[string]Destination
	// resolvers are the subjects that resolve the parked messages that a done message frees, by destination
	// (SetResolver, ST-SUP-RP01-LC39).
	resolvers map[string]string
	purges    []Purger
	// reserved are the connections of the pool that others hold (Reserve).
	reserved int
	// wakes wakes the extra slots of each destination that has some. Run sets it before a slot starts.
	wakes map[string]chan struct{}
	// drainLines are the last lines of the destinations that retire. Only the purge timer uses them.
	drainLines map[string]drainLine
	running    atomic.Bool
	started    atomic.Bool
	stop       chan struct{}
	stopOnce   sync.Once
	drain      chan struct{}
	drainOnce  sync.Once
	finished   chan struct{}

	delivered           atomic.Uint64
	retried             atomic.Uint64
	deliveryFailures    atomic.Uint64
	databaseFailures    atomic.Uint64
	lostLeases          atomic.Uint64
	unknownDestinations atomic.Uint64
	notUnderstood       atomic.Uint64
	unknownOutcomes     atomic.Uint64
	conflicts           atomic.Uint64
	lookups             atomic.Uint64
	parked              atomic.Uint64
	freed               atomic.Uint64
	hookFailures        atomic.Uint64
	donePurged          atomic.Uint64
	purgeBatches        atomic.Uint64

	// now reads the local monotonic clock of the lease left, and deadline gives the context of each attempt and
	// status lookup, ended at its bound. NewWorker sets time.Now and context.WithTimeout. A test sets a clock that
	// it moves itself, so it proves the attempt deadline and the lease left of ST-SUP-RP01-LC02 with no wall-clock
	// limit.
	now      func() time.Time
	deadline func(parent context.Context, d time.Duration) (context.Context, context.CancelFunc)
}

// NewWorker builds a worker on queue with config. It refuses a limit outside its bounds, and a pool of the queue
// that holds fewer than Concurrency + 2 connections: each step in flight holds one connection for the transaction of
// its tenant, the claims need one, and the purge timer one. A pool with no limit is accepted.
func NewWorker(queue *Queue, config WorkerConfig) (*Worker, error) {
	if queue == nil || queue.db == nil {
		return nil, errors.New("outbox: the worker needs a queue")
	}
	if config.LookupBound == 0 {
		config.LookupBound = DefaultLookups
	}
	if config.Concurrency < 1 || config.Concurrency > MaxBatchSize ||
		config.PollInterval < 10*time.Millisecond || config.PollInterval > time.Minute ||
		config.AttemptTimeout < 10*time.Millisecond || config.AttemptTimeout > time.Minute ||
		config.LeaseDuration < config.AttemptTimeout+2*operationTimeout+time.Second || config.LeaseDuration > 5*time.Minute ||
		config.RetryMin < 10*time.Millisecond || config.RetryMax < config.RetryMin || config.RetryMax > 24*time.Hour ||
		config.MaxAttempts < 1 || config.MaxAttempts > 1000 || config.LookupBound < 1 || config.LookupBound > 1000 ||
		config.Retention < MinRetention || config.PurgeEvery < time.Second || config.PurgeEvery > time.Hour {
		return nil, errors.New("outbox: a worker limit is out of its bounds")
	}
	// Each step in flight holds one connection for its tenant transaction, and the claim and the purge timer need
	// one more each.
	if limit := queue.db.Stats().MaxOpenConnections; limit > 0 && limit < config.Concurrency+2 {
		return nil, fmt.Errorf("outbox: the pool holds at most %d connections; the worker needs Concurrency + 2 = %d",
			limit, config.Concurrency+2)
	}
	w := &Worker{queue: queue, config: config, decider: config.Decider, auditor: config.Auditor,
		destinations: map[string]Destination{}, stop: make(chan struct{}), drain: make(chan struct{}),
		finished: make(chan struct{}), now: time.Now, deadline: context.WithTimeout}
	m, err := newMetrics(config.Meter, config.Logger, w)
	if err != nil {
		return nil, err
	}
	w.metrics = m
	return w, nil
}

// Register registers one destination on the worker before Run (ST-SUP-RP01-LC14). It keeps a copy of d. It refuses
// a name that is not a label, a nil handler, a name registered already, a settle time with no lookup, and a status
// lookup without a positive settle time. A destination that is neither idempotent nor has a status lookup is
// accepted: its unknown outcomes are parked.
func (w *Worker) Register(d Destination) error {
	if !labelPattern.MatchString(d.Name) || d.Handler == nil {
		return errors.New("outbox: a destination needs a label name and a handler")
	}
	if d.Lookup != nil && d.SettleTime <= 0 {
		return fmt.Errorf("outbox: the status lookup of %s needs a positive settle time", d.Name)
	}
	if d.Lookup == nil && d.SettleTime != 0 {
		return fmt.Errorf("outbox: %s has a settle time and no status lookup", d.Name)
	}
	if d.SettleTime > time.Hour {
		return fmt.Errorf("outbox: the settle time of %s is longer than one hour", d.Name)
	}
	if d.NotUnderstoodBound < 0 || d.NotUnderstoodBound > MaxNotUnderstoodBound {
		return fmt.Errorf("outbox: the not-understood bound of %s is not from 0 to seven days", d.Name)
	}
	if d.Slots < 0 || d.Slots > MaxBatchSize {
		return fmt.Errorf("outbox: the slots of %s are not from 0 to %d", d.Name, MaxBatchSize)
	}
	if d.RetryMax != 0 && (d.RetryMax < 10*time.Millisecond || d.RetryMax > 24*time.Hour) {
		return fmt.Errorf("outbox: the longest wait of %s is not from 10 ms to 24 hours", d.Name)
	}
	if w.started.Load() {
		return errors.New("outbox: a destination is registered before Run")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.destinations[d.Name]; ok {
		return fmt.Errorf("outbox: %s is registered already", d.Name)
	}
	// Each destination has a claim slot of its own, and the slots stay within MaxBatchSize (ST-SUP-RP01-LC34).
	if len(w.destinations) >= MaxBatchSize {
		return fault.Declared("destinations", "outbox_worker", destinationsRemedy,
			fmt.Errorf("outbox: the worker holds at most %d destinations", MaxBatchSize))
	}
	w.destinations[d.Name] = d
	return nil
}

// destinationsRemedy is the remedy of a service with more destinations than a worker holds.
var destinationsRemedy = fmt.Sprintf("the outbox worker of a service holds at most %d destinations, with those that stego registers for the audit sink, the authorization relay and the after slots: declare fewer destinations of consuming workers and effects, run stego apply and build the service again", MaxBatchSize)

// Purger removes at most limit rows of a table that a component of the service keeps beside the queue, such as the
// refused records of a Kafka inbox, and gives how many it removed. The purge timer of the worker runs it.
type Purger func(ctx context.Context, limit int) (int64, error)

// AddPurge adds p to the purge timer before Run, so a table beside the queue is purged on the timer of the outbox
// (ST-SUP-RP01-LC36): at each PurgeEvery, after the done messages, the timer runs p in batches of MaxBatchSize until a
// batch is not full or 1000 batches ran. It refuses a nil purger and a call after Run started.
func (w *Worker) AddPurge(p Purger) error {
	if p == nil {
		return errors.New("outbox: AddPurge needs a purger")
	}
	if w.started.Load() {
		return errors.New("outbox: a purger is added before Run")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.purges = append(w.purges, p)
	return nil
}

// Reserve tells the worker before Run that others hold n connections of the pool of the queue at one time, such as the
// Kafka inboxes that write through the same pool, so the extra slots of a destination leave them free
// (ST-SUP-RP01-LC05). Each call adds to the count. It refuses a negative count and a call after Run started.
func (w *Worker) Reserve(n int) error {
	if n < 0 {
		return errors.New("outbox: Reserve needs a count that is not negative")
	}
	if w.started.Load() {
		return errors.New("outbox: connections are reserved before Run")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reserved += n
	return nil
}

// Slots gives the claim slots that Run starts with the present registrations and pool, each of which can hold one
// connection, and short, the slots that the destinations ask for (Destination.Slots) and that have no room in
// MaxBatchSize or in the pool.
func (w *Worker) Slots() (slots, short int) {
	own := w.slots()
	extra, short := w.extraSlots(own)
	return len(own) + len(extra), short
}

// Retention is the time that a done message stays in the queue before the purge timer removes it.
func (w *Worker) Retention() time.Duration { return w.config.Retention }

// Registration is what the worker holds for one destination.
type Registration struct {
	Name       string
	Idempotent bool
	MustLand   bool
	HasLookup  bool
	SettleTime time.Duration
}

// Failing names the first registered destination, in name order, whose Failing gives a failure class, with that
// class, such as "the destination kafka fails: broker-unavailable", or gives empty while none fails.
func (w *Worker) Failing() string {
	w.mu.Lock()
	names := make([]string, 0, len(w.destinations))
	failing := map[string]func() string{}
	for name, d := range w.destinations {
		if d.Failing != nil {
			names = append(names, name)
			failing[name] = d.Failing
		}
	}
	w.mu.Unlock()
	slices.Sort(names)
	for _, name := range names {
		if class := failing[name](); class != "" {
			return "the destination " + name + " fails: " + class
		}
	}
	return ""
}

// Registrations lists the registered destinations.
func (w *Worker) Registrations() []Registration {
	w.mu.Lock()
	defer w.mu.Unlock()
	var all []Registration
	for _, d := range w.destinations {
		all = append(all, Registration{Name: d.Name, Idempotent: d.Idempotent, MustLand: d.MustLand,
			HasLookup: d.Lookup != nil, SettleTime: d.SettleTime})
	}
	return all
}

// Stats returns the counters.
func (w *Worker) Stats() WorkerStats {
	return WorkerStats{
		Delivered: w.delivered.Load(), Retried: w.retried.Load(),
		DeliveryFailures: w.deliveryFailures.Load(), DatabaseFailures: w.databaseFailures.Load(),
		LostLeases: w.lostLeases.Load(), UnknownDestinations: w.unknownDestinations.Load(), NotUnderstood: w.notUnderstood.Load(),
		UnknownOutcomes: w.unknownOutcomes.Load(), Conflicts: w.conflicts.Load(), Lookups: w.lookups.Load(),
		Parked: w.parked.Load(), StateHookFailures: w.hookFailures.Load(), DonePurged: w.donePurged.Load(),
		PurgeBatches: w.purgeBatches.Load(),
	}
}

// Run claims and steps messages in the slots of each registered destination (ST-SUP-RP01-LC34), with at most
// Concurrency at one time or one for each destination when there are more, and the extra slots that a destination asks
// for and the pool has room for (Destination.Slots; ST-SUP-RP01-LC05), until StopClaiming or the
// end of ctx. Claims run on a claim context that StopClaiming ends; handlers and lookups run on a separate work
// context that only the end of ctx or the drain bound of Finish ends, so StopClaiming lets every claimed message
// finish its step (ST-SUP-RP09-LC06). Run waits for every step that started, and a step that completed is still
// recorded (ST-SUP-RP01-LC05). A handler that ignores its context can hold up the end; no goroutine is left behind
// to hide that. Run returns nil after StopClaiming, the cancellation of ctx when ctx ended, and an error on a second
// run.
func (w *Worker) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("outbox: the worker needs a context")
	}
	if !w.running.CompareAndSwap(false, true) {
		return errors.New("outbox: the worker is running already")
	}
	w.started.Store(true)
	defer close(w.finished)
	slots := w.slots()
	// Each slot in flight holds one connection for its tenant transaction, and the purge timer and the gauge one
	// more.
	if limit := w.queue.db.Stats().MaxOpenConnections; limit > 0 && limit < len(slots)+2 {
		return fmt.Errorf("outbox: the pool holds at most %d connections; the %d slots of the destinations need %d",
			limit, len(slots), len(slots)+2)
	}
	extra, _ := w.extraSlots(slots)
	w.wakes = map[string]chan struct{}{}
	for _, destination := range extra {
		w.wakes[destination] = make(chan struct{}, len(extra))
	}
	claimCtx, stopClaims := context.WithCancel(ctx)
	defer stopClaims()
	workCtx, stopWork := context.WithCancel(ctx)
	defer stopWork()
	go func() {
		select {
		case <-w.stop:
			stopClaims()
		case <-claimCtx.Done():
		}
	}()
	go func() {
		select {
		case <-w.drain:
			stopWork()
		case <-workCtx.Done():
		}
	}()
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		w.purgeTimer(claimCtx)
	}()
	// Each registered destination claims and delivers in slots of its own, a bulkhead: a destination whose attempts
	// are slow, refused or at their deadline holds only its own slots (ST-SUP-RP01-LC34).
	given := map[string]int{}
	for i, slot := range append(slots[:len(slots):len(slots)], extra...) {
		var woken <-chan struct{}
		if i >= len(slots) {
			woken = w.wakes[slot]
		}
		// The second slot of a destination that asks for it passes over the messages that yield.
		given[slot]++
		ahead := given[slot] == 2 && w.destinations[slot].Ahead
		workers.Add(1)
		go func() {
			defer workers.Done()
			w.runOne(claimCtx, workCtx, slot, ahead, woken)
		}()
	}
	workers.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// StopClaiming stops new claims; Run then returns once the claimed messages are finished. It is the stop step of
// the worker mode's shutdown (ST-SUP-RP09-LC06). It does not cancel a handler that runs.
func (w *Worker) StopClaiming() { w.stopOnce.Do(func() { close(w.stop) }) }

// Finish waits until Run returned. It is the finish step of the worker mode's shutdown, and the end of ctx is its
// drain bound: then Finish cancels the work context of the running handlers, waits a short time for Run to record
// their results, and returns the end of ctx. Finish also waits for a Run that has not started yet, so call it only
// for a worker whose Run is started.
func (w *Worker) Finish(ctx context.Context) error {
	select {
	case <-w.finished:
		return nil
	case <-ctx.Done():
	}
	w.drainOnce.Do(func() { close(w.drain) })
	timer := time.NewTimer(operationTimeout + time.Second)
	defer timer.Stop()
	select {
	case <-w.finished:
	case <-timer.C:
	}
	return ctx.Err()
}

// slots gives the destination of each claim slot of Run (ST-SUP-RP01-LC34): Concurrency slots, or one for each
// registered destination when there are more destinations, shared out in the order of the names, so each
// destination has at least one slot of its own and the slots of all destinations stay within the checked limit
// MaxBatchSize that Register keeps (ST-SUP-RP01-LC05). A message of a destination with no registration is never
// claimed, so it stays queued (ST-SUP-RP01-LC03).
func (w *Worker) slots() []string {
	w.mu.Lock()
	names := make([]string, 0, len(w.destinations))
	for name := range w.destinations {
		names = append(names, name)
	}
	w.mu.Unlock()
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	total := max(w.config.Concurrency, len(names))
	slots := make([]string, 0, total)
	for i := 0; i < total; i++ {
		slots = append(slots, names[i%len(names)])
	}
	return slots
}

// extraSlots gives the destination of each extra slot of Run beside own, the slots of slots, and the slots asked for
// that have no room. The destinations that ask for more than their own slots (Destination.Slots) get one more each in
// turn, in the order of the names, while the slots stay within MaxBatchSize and leave free, of the connections of the
// pool, the reserved ones and the two of the claims and the purge timer. So no extra slot makes the pool larger or
// takes a connection that another part needs (ST-SUP-RP01-LC05), and none takes a slot of another destination
// (ST-SUP-RP01-LC34).
func (w *Worker) extraSlots(own []string) (extra []string, short int) {
	wanted := map[string]int{}
	w.mu.Lock()
	for name, d := range w.destinations {
		wanted[name] = d.Slots
	}
	room := MaxBatchSize - len(own)
	if limit := w.queue.db.Stats().MaxOpenConnections; limit > 0 {
		room = min(room, limit-2-w.reserved-len(own))
	}
	w.mu.Unlock()
	for _, name := range own {
		wanted[name]--
	}
	var names []string
	for name, n := range wanted {
		if n > 0 {
			names = append(names, name)
			short += n
		}
	}
	sort.Strings(names)
	for len(extra) < room && short > 0 {
		for _, name := range names {
			if wanted[name] > 0 && len(extra) < room {
				extra = append(extra, name)
				wanted[name]--
				short--
			}
		}
	}
	return extra, short
}

// wake wakes one extra slot of destination that sleeps, if there is one, after a claim gave a message, so more
// messages can be due.
func (w *Worker) wake(destination string) {
	select {
	case w.wakes[destination] <- struct{}{}:
	default:
	}
}

// runOne claims and steps the messages of destination in one slot until claimCtx ends; with ahead, the slot takes a
// message that yields only when there is no other (Destination.Ahead). A slot of its own, with a nil
// woken, polls the queue each PollInterval while no message is due. An extra slot sleeps until woken gives it a turn,
// claims until no message is due, and sleeps again, so it makes no claim while the destination is idle.
func (w *Worker) runOne(claimCtx, workCtx context.Context, destination string, ahead bool, woken <-chan struct{}) {
	var databaseAttempts int64
	asleep := woken != nil
	for w.claiming(claimCtx) {
		if asleep {
			select {
			case <-claimCtx.Done():
				return
			case <-woken:
				asleep = false
				continue
			}
		}
		n, err := w.cycleOf(claimCtx, workCtx, destination, ahead)
		if err != nil {
			if claimCtx.Err() != nil {
				return
			}
			w.databaseFailures.Add(1)
			if databaseAttempts < 63 {
				databaseAttempts++
			}
			delay := jitterBackoff(w.config.PollInterval, max(5*time.Second, w.config.PollInterval), databaseAttempts)
			if !waitWorker(claimCtx, delay) {
				return
			}
			continue
		}
		databaseAttempts = 0
		if n == 0 && woken != nil {
			asleep = true
			continue
		}
		if n == 0 && !waitWorker(claimCtx, w.config.PollInterval) {
			return
		}
	}
}

// claiming reports whether a new claim may start: StopClaiming was not called and claimCtx did not end. It reads the
// stop channel itself, so no claim starts after StopClaiming returned, also before the goroutine of Run ends
// claimCtx. A claim that started before StopClaiming completes, and its message takes its step.
func (w *Worker) claiming(claimCtx context.Context) bool {
	select {
	case <-w.stop:
		return false
	default:
		return claimCtx.Err() == nil
	}
}

// purgeTimer moves the expired leases of every destination to outcome unknown and purges done messages every
// PurgeEvery until ctx ends (ST-SUP-RP01-LC24).
func (w *Worker) purgeTimer(ctx context.Context) {
	ticker := time.NewTicker(w.config.PurgeEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// The expired leases of every destination, also of one that this worker does not register, move to
			// outcome unknown, so a message of a destination that a release dropped does not stay dispatching
			// (security review of PR #411, L1).
			if _, err := w.queue.expireLeases(ctx); err != nil && ctx.Err() == nil {
				w.databaseFailures.Add(1)
			}
			if _, _, err := w.purgeTick(ctx); err != nil && ctx.Err() == nil {
				w.databaseFailures.Add(1)
			}
			if err := w.purgeAdded(ctx); err != nil && ctx.Err() == nil {
				w.databaseFailures.Add(1)
			}
			if err := w.logDrain(ctx); err != nil && ctx.Err() == nil {
				w.databaseFailures.Add(1)
			}
		}
	}
}

// purgeAdded runs each purger that AddPurge added, in batches of MaxBatchSize, until a batch is not full or 1000
// batches ran. A failed purger does not stop the others; it returns the first error.
func (w *Worker) purgeAdded(ctx context.Context) error {
	w.mu.Lock()
	purges := slices.Clone(w.purges)
	w.mu.Unlock()
	var first error
	for _, p := range purges {
		for batch := 1; batch <= 1000; batch++ {
			n, err := p(ctx, MaxBatchSize)
			if err != nil {
				if first == nil {
					first = err
				}
				break
			}
			if n < MaxBatchSize {
				break
			}
		}
	}
	return first
}

// purgeTick removes the done messages older than the retention, in batches of MaxBatchSize through the relay
// function purge_done, until a batch is not full or 1000 batches ran. It returns how many it removed and how many
// batches ran.
func (w *Worker) purgeTick(ctx context.Context) (int64, int, error) {
	var removed int64
	for batch := 1; batch <= 1000; batch++ {
		n, err := w.queue.purgeDone(ctx, MaxBatchSize, w.config.Retention)
		if err != nil {
			return removed, batch, err
		}
		removed += n
		w.donePurged.Add(uint64(n))
		w.purgeBatches.Add(1)
		if n < MaxBatchSize {
			return removed, batch, nil
		}
	}
	return removed, 1000, nil
}

// cycle claims at most one message on claimCtx and takes its next step on workCtx. It claims only when this worker
// can deliver, so a waiting batch never spends its lease before its step starts.
func (w *Worker) cycle(claimCtx, workCtx context.Context) (int, error) {
	return w.cycleOf(claimCtx, workCtx, "", false)
}

// cycleOf is cycle for the messages of destination only, or for every destination when it is empty. With ahead it
// takes a message that yields only when there is no other.
func (w *Worker) cycleOf(claimCtx, workCtx context.Context, destination string, ahead bool) (int, error) {
	deliveries, err := w.queue.claim(claimCtx, destination, ahead, 1, w.config.LeaseDuration)
	if err == nil && ahead && len(deliveries) == 0 {
		deliveries, err = w.queue.claim(claimCtx, destination, false, 1, w.config.LeaseDuration)
	}
	if err != nil {
		return 0, err
	}
	if len(deliveries) > 0 {
		w.wake(destination)
	}
	for _, d := range deliveries {
		w.step(workCtx, d)
	}
	return len(deliveries), nil
}

// Purge removes at most limit parked messages that were parked before olderThan (ST-SUP-RP01-LC16). It never removes
// a message that left outcome unknown or reconciling, a message of a destination registered as must land, or of a
// destination this worker has no registration for, until a person resolves it; and it never removes a discarded
// message.
func (w *Worker) Purge(ctx context.Context, limit int, olderThan time.Duration) (int64, error) {
	w.mu.Lock()
	var purgeable []string
	for name, d := range w.destinations {
		if !d.MustLand {
			purgeable = append(purgeable, name)
		}
	}
	w.mu.Unlock()
	return w.queue.purge(ctx, limit, olderThan, purgeable)
}

// retryDelay is the wait of a message of the destination reg after the attempt number attempts: RetryMin that doubles
// at each attempt up to the longest wait of the destination, of which a random part of at most half is taken off.
func (w *Worker) retryDelay(reg Destination, attempts int64) time.Duration {
	longest := w.config.RetryMax
	if reg.RetryMax > 0 {
		longest = min(longest, reg.RetryMax)
	}
	return jitterBackoff(w.config.RetryMin, longest, attempts)
}

// unknownDelay is the wait of a message whose destination this worker has no registration for. It stays queued
// (ST-SUP-RP01-LC03); another worker of a newer release may hold the registration.
func (w *Worker) unknownDelay() time.Duration {
	return jitterBackoff(w.config.RetryMin, w.config.RetryMax, 4)
}

func jitterBackoff(minimum, maximum time.Duration, attempts int64) time.Duration {
	delay := minimum
	for i := int64(1); i < attempts && delay < maximum; i++ {
		if delay > maximum/2 {
			delay = maximum
			break
		}
		delay *= 2
	}
	if delay > maximum {
		delay = maximum
	}
	// The jitter spreads the retries after a shared outage.
	half := delay / 2
	return half + time.Duration(rand.Int64N(int64(delay-half)+1))
}

func waitWorker(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// metrics are the instruments of ST-SUP-RP01-LC07 and ST-SUP-RP01-LC12.
type metrics struct {
	delay metric.Float64Histogram
	parks metric.Int64Counter
	lefts metric.Int64Counter
	// held is the time of the last line outbox.not_understood of each destination, which rate-limits the line.
	heldMu  sync.Mutex
	held    map[string]time.Time
	hooks   metric.Int64Counter
	freed   metric.Int64Counter
	frees   metric.Int64Counter
	logger  otellog.Logger
	gauge   metric.Registration
	open    metric.Registration
	enabled bool
}

const instrumentation = "github.com/910-software-solutions/stego/registry/runtime/outbox"

func newMetrics(provider metric.MeterProvider, logs otellog.LoggerProvider, w *Worker) (*metrics, error) {
	m := &metrics{}
	if logs != nil {
		m.logger = logs.Logger(instrumentation)
	}
	if provider == nil {
		return m, nil
	}
	meter := provider.Meter(instrumentation)
	var err error
	m.delay, err = meter.Float64Histogram("outbox.delivery.delay", metric.WithUnit("s"),
		metric.WithDescription("The time from the enqueue of a message in the caller's transaction to done."))
	if err != nil {
		return nil, err
	}
	m.parks, err = meter.Int64Counter("outbox.parked",
		metric.WithDescription("The messages parked, by destination and the state they left."))
	if err != nil {
		return nil, err
	}
	m.lefts, err = meter.Int64Counter("outbox.not_understood",
		metric.WithDescription("The messages that a handler could not read and left in pending for a worker of a newer release, by destination."))
	if err != nil {
		return nil, err
	}
	m.hooks, err = meter.Int64Counter("outbox.hook.failures",
		metric.WithDescription("The state hook calls that failed or panicked, by destination."))
	if err != nil {
		return nil, err
	}
	m.freed, err = meter.Int64Counter("outbox.parked.freed",
		metric.WithDescription("The messages parked as poison that went back to pending after an earlier message of their key was done, by destination."))
	if err != nil {
		return nil, err
	}
	m.frees, err = meter.Int64Counter("outbox.parked.free_failures",
		metric.WithDescription("The done messages whose free of the parked messages of their key failed, such as at the audit write, and rolled back, by destination."))
	if err != nil {
		return nil, err
	}
	oldest, err := meter.Float64ObservableGauge("outbox.oldest.age", metric.WithUnit("s"),
		metric.WithDescription("The age of the oldest message of each destination that is not done."))
	if err != nil {
		return nil, err
	}
	m.gauge, err = meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ages, err := w.oldestAges(ctx)
		if err != nil {
			return err
		}
		for destination, age := range ages {
			o.ObserveFloat64(oldest, age, metric.WithAttributes(attribute.String("destination", destination)))
		}
		return nil
	}, oldest)
	if err != nil {
		return nil, err
	}
	if m.open, err = openGauge(meter, w); err != nil {
		return nil, err
	}
	m.enabled = true
	return m, nil
}

// delivered records the delivery delay of one message that reached done, labelled by its destination only.
func (m *metrics) delivered(ctx context.Context, destination string, delay time.Duration) {
	if m == nil || !m.enabled {
		return
	}
	m.delay.Record(ctx, delay.Seconds(), metric.WithAttributes(attribute.String("destination", destination)))
}

// left counts one message that a handler could not read and left in pending, labelled by its destination only
// (ST-SUP-RP01-LC40). The alert is the park at the bound.
func (m *metrics) left(ctx context.Context, destination string) {
	if m == nil || !m.enabled {
		return
	}
	m.lefts.Add(ctx, 1, metric.WithAttributes(attribute.String("destination", destination)))
}

// HeldLogEvery is the least time between two lines outbox.not_understood of one destination.
const HeldLogEvery = time.Minute

// heldFirst writes the WARN line outbox.not_understood of a message that a handler could not read and that the worker
// holds for the first time: it names the destination and the failure code, a short label, and no value of the
// message. It writes at most one line each HeldLogEvery for each destination, on the clock now.
func (m *metrics) heldFirst(ctx context.Context, destination, failureCode string, now time.Time) {
	if m == nil || m.logger == nil {
		return
	}
	m.heldMu.Lock()
	last, seen := m.held[destination]
	if seen && now.Sub(last) < HeldLogEvery {
		m.heldMu.Unlock()
		return
	}
	if m.held == nil {
		m.held = map[string]time.Time{}
	}
	m.held[destination] = now
	m.heldMu.Unlock()
	var record otellog.Record
	record.SetEventName("outbox.not_understood")
	record.SetSeverity(otellog.SeverityWarn)
	record.SetSeverityText("WARN")
	record.SetBody(attribute.StringValue("an outbox message waits for a worker of a newer release that can read it"))
	record.AddAttributes(attribute.String("destination", destination))
	if labelPattern.MatchString(failureCode) {
		record.AddAttributes(attribute.String("failure_code", failureCode))
	}
	m.logger.Emit(ctx, record)
}

// parked raises the one alert event and metric of a parked message, which name the destination, the state the
// message left and the fixed cause class of the park; the event also names the failure code, a short label that
// holds no error text and no value of the message (ST-SUP-RP01-LC12).
func (m *metrics) parked(ctx context.Context, destination string, from State, cause, failureCode string) {
	if m == nil {
		return
	}
	if m.enabled {
		m.parks.Add(ctx, 1, metric.WithAttributes(attribute.String("destination", destination),
			attribute.String("state", string(from)), attribute.String("cause", cause)))
	}
	if m.logger != nil {
		var record otellog.Record
		record.SetEventName("outbox.parked")
		record.SetSeverity(otellog.SeverityWarn)
		record.SetSeverityText("WARN")
		record.SetBody(attribute.StringValue("an outbox message is parked and waits for a person"))
		record.AddAttributes(attribute.String("destination", destination), attribute.String("state", string(from)),
			attribute.String("cause", cause))
		if labelPattern.MatchString(failureCode) {
			record.AddAttributes(attribute.String("failure_code", failureCode))
		}
		m.logger.Emit(ctx, record)
	}
}

// freedSuccessor counts and logs one parked message that went back to pending after an earlier message of its key was
// done, with the destination and the message ID and no payload (ST-SUP-RP01-LC39).
func (m *metrics) freedSuccessor(ctx context.Context, destination string, id uuid.UUID) {
	if m == nil {
		return
	}
	if m.enabled {
		m.freed.Add(ctx, 1, metric.WithAttributes(attribute.String("destination", destination)))
	}
	if m.logger != nil {
		var record otellog.Record
		record.SetEventName("outbox.parked.freed")
		record.SetSeverity(otellog.SeverityInfo)
		record.SetSeverityText("INFO")
		record.SetBody(attribute.StringValue("a parked message goes back to pending, because an earlier message of its key is done"))
		record.AddAttributes(attribute.String("destination", destination), attribute.String("message_id", id.String()))
		m.logger.Emit(ctx, record)
	}
}

// freeFailed raises the alert event and metric of a done message whose free of the parked messages of its key failed,
// such as at the write of an audit row, so the done rolled back and the key waits (ST-SUP-RP01-LC39; security review of
// PR #457, I1). They name the destination only.
func (m *metrics) freeFailed(ctx context.Context, destination string) {
	if m == nil {
		return
	}
	if m.enabled {
		m.frees.Add(ctx, 1, metric.WithAttributes(attribute.String("destination", destination)))
	}
	if m.logger != nil {
		var record otellog.Record
		record.SetEventName("outbox.parked.free_failed")
		record.SetSeverity(otellog.SeverityError)
		record.SetSeverityText("ERROR")
		record.SetBody(attribute.StringValue("a done message could not free the parked messages of its key, so its done was rolled back"))
		record.AddAttributes(attribute.String("destination", destination))
		m.logger.Emit(ctx, record)
	}
}

// hookFailed raises the alert event and metric of a state hook that failed, which name the destination.
func (m *metrics) hookFailed(ctx context.Context, destination string) {
	if m == nil {
		return
	}
	if m.enabled {
		m.hooks.Add(ctx, 1, metric.WithAttributes(attribute.String("destination", destination)))
	}
	if m.logger != nil {
		var record otellog.Record
		record.SetEventName("outbox.hook_failed")
		record.SetSeverity(otellog.SeverityError)
		record.SetSeverityText("ERROR")
		record.SetBody(attribute.StringValue("an outbox state hook failed, so the state change was rolled back"))
		record.AddAttributes(attribute.String("destination", destination))
		m.logger.Emit(ctx, record)
	}
}

// OldestAge gives the age of the oldest message of destination that is not done, or zero when it has none
// (ST-SUP-RP01-LC29). It reads through the same relay function as the gauge outbox.oldest.age (ST-SUP-RP01-LC07), so
// a caller such as the relay's watch reads it with no metric pipeline. A read that fails gives an error, never zero.
func (w *Worker) OldestAge(ctx context.Context, destination string) (time.Duration, error) {
	ages, err := w.oldestAges(ctx)
	if err != nil {
		return 0, fmt.Errorf("outbox: read the oldest age of %q: %w", destination, err)
	}
	return time.Duration(ages[destination] * float64(time.Second)), nil
}

// oldestAges reads the age of the oldest message of each destination that is not done, and gives 0 for each
// registered destination with no such message (ST-SUP-RP01-LC07). A discarded message is not waiting, so it does
// not count.
func (w *Worker) oldestAges(ctx context.Context) (map[string]float64, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	ages := map[string]float64{}
	w.mu.Lock()
	for name := range w.destinations {
		ages[name] = 0
	}
	w.mu.Unlock()
	// The relay function oldest reads every tenant's messages (ST-SUP-RP01-LC19).
	rows, err := w.queue.db.QueryContext(ctx, `SELECT * FROM stego_outbox.oldest($1::timestamptz)`, w.queue.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var destination string
		var age float64
		if err := rows.Scan(&destination, &age); err != nil {
			return nil, err
		}
		ages[destination] = age
	}
	return ages, rows.Err()
}
