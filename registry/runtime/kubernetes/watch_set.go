package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

var ErrWatchSetContract = errors.New("invalid Kubernetes watch set")

// CollectionScope binds a namespaced collection to an identity verified by
// the caller, such as the namespace UID. A changed identity starts a new watch.
type CollectionScope struct {
	Collection Collection
	Identity   string
}
type ScopedChange struct {
	Scope  CollectionScope
	Change Change
	Err    error
}
type CollectionObserver interface {
	Observe(context.Context, Collection, func(Change) error) error
	WatchLimit() int
}
type WatchSetOptions struct{ MaxCollections, MaxObjects, MaxBytes int }

// WatchSet manages assigned namespace watches. The caller must use a dedicated
// observer and submit only complete, authorized assignments through Replace.
// Run calls the consumer serially. RESET and REMOVED require it to discard the
// scope's old objects. Only REPLACE supplies a complete baseline for that scope.
// A stopped provider watch emits RESET with Err. The next Replace can retry it
// after a fresh assignment check. This type does not own a polling schedule.
type WatchSet struct {
	source  CollectionObserver
	limits  WatchSetOptions
	mu      sync.Mutex
	session *watchSetSession
	started chan struct{}
}
type watchSetSession struct {
	ctx     context.Context
	changes chan watchSetRequest
}
type watchSetRequest struct {
	ctx    context.Context
	scopes []CollectionScope
	ack    chan error
}
type collectionWatch struct {
	scope     CollectionScope
	namespace string
	cancel    context.CancelFunc
	done      chan struct{}
	failed    bool
	sizes     map[string]int
	bytes     int
	ready     bool
}
type collectionEvent struct {
	watch  *collectionWatch
	change Change
	ack    chan error
}
type collectionResult struct {
	watch *collectionWatch
	err   error
}

func watchSetError(message string) error { return fmt.Errorf("%w: %s", ErrWatchSetContract, message) }
func NewWatchSet(source CollectionObserver, options WatchSetOptions) (*WatchSet, error) {
	if source == nil || source.WatchLimit() < 1 || source.WatchLimit() > 128 {
		return nil, watchSetError("observer capacity must be one through 128")
	}
	if options.MaxCollections == 0 {
		options.MaxCollections = source.WatchLimit()
	}
	if options.MaxObjects == 0 {
		options.MaxObjects = MaxObservedObjects
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = MaxObservedBytes
	}
	if options.MaxCollections < 1 || options.MaxCollections > source.WatchLimit() || options.MaxObjects < 1 || options.MaxObjects > MaxObservedObjects || options.MaxBytes < 1 || options.MaxBytes > MaxObservedBytes {
		return nil, watchSetError("limits exceed observer capacity")
	}
	return &WatchSet{source: source, limits: options, started: make(chan struct{})}, nil
}

var collectionPart = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func scopeNamespace(scope CollectionScope) (string, error) {
	path := scope.Collection.Path
	if len(path) > 1024 || len(scope.Identity) == 0 || len(scope.Identity) > 256 || !utf8.ValidString(scope.Identity) || strings.ContainsAny(scope.Identity, "\x00\r\n") || len(scope.Collection.LabelSelector) > 4096 {
		return "", watchSetError("invalid collection or identity")
	}
	parts := strings.Split(path, "/")
	start := 0
	if len(parts) == 6 && parts[0] == "" && parts[1] == "api" {
		start = 2
	}
	if len(parts) == 7 && parts[0] == "" && parts[1] == "apis" {
		if len(parts[2]) > 253 {
			return "", watchSetError("invalid API group")
		}
		for _, label := range strings.Split(parts[2], ".") {
			if len(label) > 63 || !collectionPart.MatchString(label) {
				return "", watchSetError("invalid API group")
			}
		}
		start = 3
	}
	if start == 0 || !collectionPart.MatchString(parts[start]) || len(parts[start]) > 63 || parts[start+1] != "namespaces" || len(parts[start+2]) > 63 || !collectionPart.MatchString(parts[start+2]) || len(parts[start+3]) > 63 || !collectionPart.MatchString(parts[start+3]) {
		return "", watchSetError("a namespaced collection path is required")
	}
	return parts[start+2], nil
}

// Replace validates the whole assignment before changing any watch. It can
// wait for Run to start. Cancellation can follow a completed local replacement.
// Do not call Replace from the consumer: Run must receive its command.
func (s *WatchSet) Replace(ctx context.Context, scopes []CollectionScope) error {
	if s == nil || ctx == nil {
		return watchSetError("watch set and context are required")
	}
	if len(scopes) > s.limits.MaxCollections {
		return watchSetError("collection limit exceeded")
	}
	copyScopes := append([]CollectionScope(nil), scopes...)
	seen := map[string]bool{}
	for _, scope := range copyScopes {
		if _, err := scopeNamespace(scope); err != nil {
			return err
		}
		if seen[scope.Collection.Path] {
			return watchSetError("duplicate collection path")
		}
		seen[scope.Collection.Path] = true
	}
	sort.Slice(copyScopes, func(i, j int) bool { return copyScopes[i].Collection.Path < copyScopes[j].Collection.Path })
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		session, started := s.session, s.started
		s.mu.Unlock()
		if session == nil {
			select {
			case <-started:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		request := watchSetRequest{ctx: ctx, scopes: copyScopes, ack: make(chan error, 1)}
		select {
		case session.changes <- request:
		case <-ctx.Done():
			return ctx.Err()
		case <-session.ctx.Done():
			return session.ctx.Err()
		}
		select {
		case err := <-request.ack:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-session.ctx.Done():
			select {
			case err := <-request.ack:
				return err
			default:
				return session.ctx.Err()
			}
		}
	}
}

func (s *WatchSet) Run(parent context.Context, consume func(ScopedChange) error) error {
	if s == nil || parent == nil || consume == nil {
		return watchSetError("watch set, context, and consumer are required")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	session := &watchSetSession{ctx: ctx, changes: make(chan watchSetRequest)}
	s.mu.Lock()
	if s.session != nil {
		s.mu.Unlock()
		return watchSetError("watch set is already running")
	}
	s.session = session
	close(s.started)
	s.mu.Unlock()
	active := map[string]*collectionWatch{}
	defer func() {
		cancel()
		for _, watch := range active {
			watch.cancel()
		}
		for _, watch := range active {
			<-watch.done
		}
		s.mu.Lock()
		s.session = nil
		s.started = make(chan struct{})
		s.mu.Unlock()
	}()
	events := make(chan collectionEvent)
	results := make(chan collectionResult)
	// At most one complete list is in flight. Other watches can still deliver
	// bounded frames. A repeated RESET releases the previous failed list's slot.
	baseline := make(chan struct{}, 1)
	start := func(scope CollectionScope) {
		child, stop := context.WithCancel(ctx)
		ns, _ := scopeNamespace(scope)
		watch := &collectionWatch{scope: scope, namespace: ns, cancel: stop, done: make(chan struct{}), sizes: map[string]int{}}
		active[scope.Collection.Path] = watch
		go func() {
			defer close(watch.done)
			held := false
			release := func() {
				if held {
					<-baseline
					held = false
				}
			}
			defer release()
			err := s.source.Observe(child, scope.Collection, func(change Change) error {
				if change.Type == "RESET" {
					release()
					select {
					case baseline <- struct{}{}:
						held = true
					case <-child.Done():
						return child.Err()
					}
				}
				if change.Type == "REPLACE" && !held {
					return watchSetError("replacement has no reset")
				}
				event := collectionEvent{watch: watch, change: change, ack: make(chan error, 1)}
				select {
				case events <- event:
				case <-child.Done():
					return child.Err()
				}
				select {
				case err := <-event.ack:
					if change.Type == "REPLACE" {
						release()
					}
					return err
				case <-child.Done():
					return child.Err()
				}
			})
			release()
			if err == nil {
				err = errors.New("Kubernetes collection watch stopped")
			}
			select {
			case results <- collectionResult{watch: watch, err: err}:
			case <-child.Done():
			}
		}()
	}
	totalObjects, totalBytes := 0, 0
	reset := func(watch *collectionWatch) {
		totalObjects -= len(watch.sizes)
		totalBytes -= watch.bytes
		clear(watch.sizes)
		watch.bytes = 0
		watch.ready = false
	}
	emit := func(watch *collectionWatch, change Change, err error) error {
		return consume(ScopedChange{Scope: watch.scope, Change: change, Err: err})
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case request := <-session.changes:
			if err := request.ctx.Err(); err != nil {
				request.ack <- err
				continue
			}
			desired := map[string]CollectionScope{}
			for _, scope := range request.scopes {
				desired[scope.Collection.Path] = scope
			}
			remove := []string{}
			for path, watch := range active {
				scope, found := desired[path]
				if !found || scope != watch.scope || watch.failed {
					remove = append(remove, path)
				}
			}
			sort.Strings(remove)
			for _, path := range remove {
				watch := active[path]
				delete(active, path)
				watch.cancel()
				<-watch.done
				reset(watch)
				if err := emit(watch, Change{Type: "REMOVED"}, nil); err != nil {
					request.ack <- err
					return err
				}
			}
			for _, scope := range request.scopes {
				if active[scope.Collection.Path] == nil {
					start(scope)
				}
			}
			request.ack <- nil
		case result := <-results:
			watch := result.watch
			if active[watch.scope.Collection.Path] != watch {
				continue
			}
			if errors.Is(result.err, ErrWatchSetContract) {
				return result.err
			}
			watch.cancel()
			<-watch.done
			watch.failed = true
			reset(watch)
			if err := emit(watch, Change{Type: "RESET"}, result.err); err != nil {
				return err
			}
		case event := <-events:
			watch := event.watch
			if active[watch.scope.Collection.Path] != watch {
				event.ack <- context.Canceled
				continue
			}
			oldCount, oldBytes := len(watch.sizes), watch.bytes
			err := watch.account(event.change, s.limits, totalObjects-oldCount, totalBytes-oldBytes)
			if err == nil {
				totalObjects += len(watch.sizes) - oldCount
				totalBytes += watch.bytes - oldBytes
				err = emit(watch, event.change, nil)
			}
			event.ack <- err
			if err != nil {
				return err
			}
		}
	}
}

func (w *collectionWatch) account(change Change, limits WatchSetOptions, otherObjects, otherBytes int) error {
	switch change.Type {
	case "RESET":
		clear(w.sizes)
		w.bytes = 0
		w.ready = false
		return nil
	case "REPLACE":
		sizes := map[string]int{}
		size := 0
		for _, object := range change.Objects {
			uid, bytes, err := w.objectSize(object)
			if err != nil {
				return err
			}
			if _, exists := sizes[uid]; exists {
				return watchSetError("duplicate object UID")
			}
			sizes[uid] = bytes
			size += bytes
			if len(sizes)+otherObjects > limits.MaxObjects || size+otherBytes > limits.MaxBytes {
				return watchSetError("aggregate object limit exceeded")
			}
		}
		w.sizes = sizes
		w.bytes = size
		w.ready = true
		return nil
	case "ADDED", "MODIFIED", "DELETED":
		if !w.ready {
			return watchSetError("event arrived before a complete baseline")
		}
		uid, size, err := w.objectSize(change.Object)
		if err != nil {
			return err
		}
		old, exists := w.sizes[uid]
		if change.Type == "DELETED" {
			delete(w.sizes, uid)
			w.bytes -= old
			return nil
		}
		count := len(w.sizes)
		if !exists {
			count++
		}
		if count+otherObjects > limits.MaxObjects || w.bytes-old+size+otherBytes > limits.MaxBytes {
			return watchSetError("aggregate object limit exceeded")
		}
		w.sizes[uid] = size
		w.bytes += size - old
		return nil
	default:
		return watchSetError("unknown collection change")
	}
}
func (w *collectionWatch) objectSize(object Object) (string, int, error) {
	uid := String(object, "metadata", "uid")
	if uid == "" || String(object, "metadata", "resourceVersion") == "" || String(object, "metadata", "namespace") != w.namespace {
		return "", 0, watchSetError("object has no matching namespace identity")
	}
	encoded, err := json.Marshal(object)
	if err != nil {
		return "", 0, watchSetError("object is not valid JSON")
	}
	return uid, len(encoded), nil
}
