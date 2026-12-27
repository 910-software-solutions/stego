package probe

import (
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/registry/runtime/internal/logline"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// format is the console form of declared observations.
type format uint8

const (
	formatOff format = iota
	formatJSON
	formatLogfmt
)

// consoleSink writes one line for each record to standard output through its bounded queue. It starts no
// OpenTelemetry provider and opens no connection (ST-SUP-RP12-LC18). The built-in service and worker events are
// on it in every setting, as one JSON line (ST-SUP-RP12-LC22); declared observations and the schema backfill
// observations only when STEGO_PROBE_CONSOLE turns it on (ST-SUP-RP12-LC16). The event request.over_limit is on it as
// a worker event is.
type consoleSink struct {
	queue    *queue
	builtins *queue
	mu       sync.Mutex
	out      io.Writer
	format   format
	service  string
	instance string
	line     []byte
	// now is the clock of the rate limit of the built-in events, and windows the window of each event name and
	// budget, both under mu.
	now     func() time.Time
	windows map[budget]*window
	// level is the lowest severity of a built-in worker event that the console writes, from STEGO_LOG_LEVEL; the zero
	// value writes each (decision on ST-SUP-Q210).
	level Severity
	// stopWatch ends the goroutine of watch, and watched is closed when it ended; both nil with no watch.
	stopWatch, watched chan struct{}
	unwatchOnce        sync.Once
}

// watch closes the windows of the rate limit that ended at each tick of ticks, so the count line of the dropped
// lines of a window comes at the end of its window also when no later line of its event name comes (walkthrough 25,
// L-2). stop is called when the watch ends, such as the Stop of the ticker. The watch ends at drain or unwatch.
func (s *consoleSink) watch(ticks <-chan time.Time, stop func()) {
	s.stopWatch, s.watched, s.unwatchOnce = make(chan struct{}), make(chan struct{}), sync.Once{}
	go func() {
		defer close(s.watched)
		if stop != nil {
			defer stop()
		}
		for {
			select {
			case <-ticks:
				s.mu.Lock()
				if err := s.closeWindows(false); err != nil {
					s.builtins.failed.Add(1)
				}
				s.mu.Unlock()
			case <-s.stopWatch:
				return
			}
		}
	}()
}

// stopWatching tells the watch to end, once; it does not wait.
func (s *consoleSink) stopWatching() {
	if s.stopWatch != nil {
		s.unwatchOnce.Do(func() { close(s.stopWatch) })
	}
}

// unwatched waits until the goroutine of the watch ended, or until ctx ends, and tells whether it ended. The
// goroutine can wait in a write of a count line on a blocked standard output, so the wait is bounded by ctx, the
// shutdown limit (ST-SUP-RP12-LC12; security review of PR #496, M1).
func (s *consoleSink) unwatched(ctx context.Context) bool {
	if s.watched == nil {
		return true
	}
	select {
	case <-s.watched:
		return true
	case <-ctx.Done():
		return false
	}
}

// unwatch ends the watch and waits for its goroutine until ctx ends.
func (s *consoleSink) unwatch(ctx context.Context) bool {
	s.stopWatching()
	return s.unwatched(ctx)
}

// budget is the key of one rate limit of the built-in events: the event name, and whether it is of severity ERROR,
// which has a budget of its own, as on the console of the log provider (otel.ConsoleLimit).
type budget struct {
	event  string
	errors bool
}

// window is the rate limit of one budget: when its window started, the lines written in it and the lines dropped.
type window struct {
	start   time.Time
	written int
	dropped uint64
}

// limitedNames is the most budgets that the rate limit follows at one time; the built-in event names are fixed, so
// it is only a bound.
const limitedNames = 64

// droppedMessage is the message of the line that counts the dropped lines of one built-in event name.
const droppedMessage = "the console dropped lines of this event name in the last window of its rate limit"

func newConsoleSink(out io.Writer, f format, service, instance string) *consoleSink {
	s := &consoleSink{out: out, format: f, service: service, instance: instance, now: time.Now, windows: map[budget]*window{}}
	s.queue = newQueue(s.write)
	s.builtins = newBoundedQueue(BuiltinQueueLimit, s.write)
	return s
}

// BuiltinQueueLimit is the most built-in service and worker events that the console holds in their own queue, so
// a full queue of declared observations never drops one (ST-SUP-RP12-LC22).
const BuiltinQueueLimit = 64

// BuiltinReserve is the places of the queue of the built-in events that an INFO worker event does not take, so a
// burst of runs that commit never drops a worker.run.failed or a service event.
const BuiltinReserve = 16

// send queues the record when the console takes it: a built-in service event, and a built-in worker event of the
// level of the console or higher, in its own queue.
func (s *consoleSink) send(r *record) {
	switch {
	case r.obs.class == serviceClass:
		s.builtins.put(r)
	case r.obs.class == workerClass:
		switch {
		case r.obs.severity < s.level:
		case r.obs.severity < Warn:
			// An INFO worker event, such as worker.run.completed of each run that commits, never takes the last
			// BuiltinReserve places, which stay for worker.run.failed and the service events (security review of
			// PR #492, L1).
			s.builtins.putBelow(r, BuiltinReserve)
		default:
			s.builtins.put(r)
		}
	case r.obs.class == requestClass:
		// The event has a bound of its own (overLimits) and never takes the last places of the queue; the counter goes
		// to no line, because a flood of requests would write one for each (ST-SUP-RP12-LC24).
		if r.obs.kind == Event && r.obs.severity >= s.level {
			s.builtins.putBelow(r, BuiltinReserve)
		}
	case s.formatOf(r) != formatOff:
		s.queue.put(r)
	}
}

func (s *consoleSink) dropped() uint64 { return s.queue.dropped.Load() + s.builtins.dropped.Load() }
func (s *consoleSink) failed() uint64  { return s.queue.failed.Load() + s.builtins.failed.Load() }

// drain writes what both queues hold, then the line of telemetry.runtime.stopped, all until ctx ends. It tells
// whether it wrote everything.
func (s *consoleSink) drain(ctx context.Context, stopped *record) bool {
	// The watch ends on each path of drain, also when a queue does not drain in time, so its ticker does not
	// outlive the stop (security review of PR #496, L1).
	s.stopWatching()
	ok := s.queue.drain(ctx)
	if !s.builtins.drain(ctx) {
		ok = false
	}
	if !ok || !s.unwatched(ctx) {
		return false
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Each window ends at the stop: the count lines of the dropped built-in events come before the last line.
		s.mu.Lock()
		err := s.closeWindows(true)
		s.mu.Unlock()
		if err != nil {
			s.builtins.failed.Add(1)
		}
		if !safeWrite(s.write, stopped) {
			s.builtins.failed.Add(1)
		}
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *consoleSink) formatOf(r *record) format {
	switch r.obs.class {
	case serviceClass, workerClass, requestClass:
		return formatJSON
	}
	return s.format
}

// limited tells whether the rate limit holds the line of a record: a built-in worker event of severity WARN or
// higher, such as worker.run.failed, which a failing worker sends for each run (walkthrough 9). A built-in service
// event is always written (ST-SUP-RP12-LC22), and a counter and a declared observation are not held.
func limited(r *record) bool {
	return r.obs.class == workerClass && r.obs.kind == Event && r.obs.severity >= Warn
}

// admit closes the windows that ended and tells whether the line of r is within the rate limit of its event name and
// budget: at most otel.ConsoleLimit lines in one otel.ConsoleWindow, for the WARN lines and for the ERROR lines each.
// A line over it is counted, and the window writes the count when it ends.
func (s *consoleSink) admit(r *record) (bool, error) {
	err := s.closeWindows(false)
	if !limited(r) {
		return true, err
	}
	key := budget{event: r.obs.signal, errors: r.obs.severity >= Error}
	w := s.windows[key]
	if w == nil {
		if len(s.windows) >= limitedNames {
			return false, err
		}
		w = &window{start: s.now()}
		s.windows[key] = w
	}
	if w.written >= otel.ConsoleLimit {
		w.dropped++
		return false, err
	}
	w.written++
	return true, err
}

// closeWindows ends each window that ended by the clock, or each window when all is true, and writes one line with
// the count of the dropped lines for each that dropped lines, in the order of the event names, the WARN budget first.
func (s *consoleSink) closeWindows(all bool) error {
	if len(s.windows) == 0 {
		return nil
	}
	now := s.now()
	var ended []budget
	for key, w := range s.windows {
		if all || now.Sub(w.start) >= otel.ConsoleWindow {
			ended = append(ended, key)
		}
	}
	slices.SortFunc(ended, func(a, b budget) int {
		if c := strings.Compare(a.event, b.event); c != 0 {
			return c
		}
		switch {
		case a.errors == b.errors:
			return 0
		case a.errors:
			return 1
		}
		return -1
	})
	var failed error
	for _, key := range ended {
		if dropped := s.windows[key].dropped; dropped > 0 {
			severity := Warn
			if key.errors {
				severity = Error
			}
			s.line = s.droppedLine(s.line[:0], now, key.event, severity, dropped)
			if _, err := s.out.Write(s.line); err != nil {
				failed = err
			}
		}
		delete(s.windows, key)
	}
	return failed
}

// droppedLine is the JSON line of the lines of one built-in event name and budget that the rate limit dropped in one
// window, in the form of internal/logline: the severity of the budget, the event name, the message and the count
// stego.dropped.
func (s *consoleSink) droppedLine(b []byte, at time.Time, event string, severity Severity, dropped uint64) []byte {
	b = logline.AppendHead(b, logline.Head{Time: at, Severity: severity.String(), Service: s.service, Instance: s.instance,
		Event: event, Message: droppedMessage})
	b = logline.AppendKey(b, 0, "dropped")
	b = strconv.AppendUint(b, dropped, 10)
	return logline.AppendEnd(b, 1)
}

// write writes the line of one record in one write call, within the rate limit of the built-in events. The two
// queues share the buffer and the writer.
func (s *consoleSink) write(r *record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := s.admit(r)
	if !ok {
		return err
	}
	if s.formatOf(r) == formatLogfmt {
		s.line = s.logfmt(s.line[:0], r)
	} else {
		s.line = s.json(s.line[:0], r)
	}
	if _, werr := s.out.Write(s.line); werr != nil {
		return werr
	}
	return err
}

// consoleAttr is one attribute of the line of a record, with its key on the line.
type consoleAttr struct {
	key   string
	text  string
	value *Value
	raw   []byte
}

// attrs gives the attributes of the line of a record, in their order (walkthrough 25, L-1): stego.outcome, the
// histogram or count value stego.value, of a declared observation stego.tenant, stego.principal and
// stego.operation, and the fields: of a built-in observation each as stego.<name>, such as stego.worker, and of a
// declared observation each as stego.field.<name>, so no declared field takes a key of the runtime.
func (s *consoleSink) attrs(r *record) []consoleAttr {
	var out []consoleAttr
	if r.outcome != "" {
		out = append(out, consoleAttr{key: "stego.outcome", text: r.outcome})
	}
	if text, ok := consoleValue(r); ok {
		out = append(out, consoleAttr{key: "stego.value", raw: text})
	}
	if r.obs.class.correlated() {
		out = append(out, consoleAttr{key: "stego.tenant", text: r.tenant}, consoleAttr{key: "stego.principal", text: r.principal},
			consoleAttr{key: "stego.operation", text: r.operation})
	}
	for i, f := range r.obs.fields {
		key := "stego." + f.name
		if r.obs.class == declared {
			key = "stego.field." + f.name
		}
		out = append(out, consoleAttr{key: key, value: &r.values[i]})
	}
	return out
}

// head is the start of the line of a record: the timestamp, the severity, the service name, the instance identity,
// the event name, the message and the trace and span of the record.
func (s *consoleSink) head(r *record) logline.Head {
	h := logline.Head{Time: r.time, Severity: r.obs.severity.String(), Service: s.service, Instance: s.instance,
		Event: r.obs.signal, Message: r.obs.message}
	if h.Message == "" {
		h.Message = r.obs.signal
	}
	if r.spanCtx.IsValid() {
		h.TraceID, h.SpanID = r.spanCtx.TraceID().String(), r.spanCtx.SpanID().String()
	}
	return h
}

// json is the JSON line of a record in the form of internal/logline (ST-SUP-RP12-LC07, ST-SUP-RP12-LC22; walkthrough
// 25, L-1). A built-in line carries no tenant, principal or operation (ST-SUP-RP12-LC22), but that of
// request.over_limit (ST-SUP-RP12-LC24).
func (s *consoleSink) json(b []byte, r *record) []byte {
	b = logline.AppendHead(b, s.head(r))
	attrs := s.attrs(r)
	for i, a := range attrs {
		b = logline.AppendKey(b, i, a.key)
		switch {
		case a.raw != nil:
			b = append(b, a.raw...)
		case a.value != nil:
			b = appendJSONValue(b, *a.value)
		default:
			b = logline.AppendText(b, a.text)
		}
	}
	return logline.AppendEnd(b, len(attrs))
}

// logfmt is the logfmt line of a record, with the keys of the JSON line and each attribute under its key.
func (s *consoleSink) logfmt(b []byte, r *record) []byte {
	pair := func(b []byte, key, value string) []byte {
		if len(b) > 0 {
			b = append(b, ' ')
		}
		b = append(b, key...)
		b = append(b, '=')
		return appendLogfmtValue(b, value)
	}
	h := s.head(r)
	b = pair(b, "timestamp", h.Time.UTC().Format(time.RFC3339Nano))
	b = pair(b, "severity", h.Severity)
	b = pair(b, "service.name", h.Service)
	b = pair(b, "service.instance.id", h.Instance)
	b = pair(b, "event.name", h.Event)
	b = pair(b, "message", h.Message)
	if h.TraceID != "" {
		b = pair(b, "trace_id", h.TraceID)
		b = pair(b, "span_id", h.SpanID)
	}
	for _, a := range s.attrs(r) {
		switch {
		case a.raw != nil:
			b = pair(b, a.key, string(a.raw))
		case a.value != nil:
			b = pair(b, a.key, a.value.String())
		default:
			b = pair(b, a.key, a.text)
		}
	}
	return append(b, '\n')
}

// consoleValue is the histogram value of a record, or the count that a built-in backfill counter adds.
func consoleValue(r *record) ([]byte, bool) {
	switch {
	case r.hasNumber:
		return strconv.AppendFloat(nil, r.number, 'g', -1, 64), true
	case r.obs.class == backfillClass && r.obs.kind == Counter:
		return strconv.AppendInt(nil, r.count, 10), true
	}
	return nil, false
}

func appendJSONValue(b []byte, v Value) []byte {
	switch v.kind {
	case integerValue, measureValue:
		return strconv.AppendInt(b, v.number, 10)
	case boolValue:
		return strconv.AppendBool(b, v.flag)
	}
	return appendJSONString(b, v.text)
}

// appendJSONString appends text as a JSON string (logline.AppendText).
func appendJSONString(b []byte, text string) []byte { return logline.AppendText(b, text) }

// appendLogfmtValue appends a logfmt value, quoted when it is empty or holds a space, a quote, an equals sign or a
// control character.
func appendLogfmtValue(b []byte, value string) []byte {
	plain := value != ""
	for i := 0; i < len(value) && plain; i++ {
		c := value[i]
		if c <= ' ' || c == '"' || c == '=' || c == '\\' || c == 0x7f || c >= utf8.RuneSelf {
			plain = false
		}
	}
	if plain {
		return append(b, value...)
	}
	return appendJSONString(b, value)
}
