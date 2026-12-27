package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

const RequestTimeout = 10 * time.Second
const MaxRequestBytes = 64 << 10
const MaxResponseBytes = 8 << 20

// maxCalls and maxStreams are the calls and the streams that a process handles at one time, callWait the longest wait of
// a call of a tenant that holds few for one of them, and streamsKept the default number of streams that a tenant with no
// other one beside it leaves free (ST-SUP-RC07-OC22).
const (
	maxCalls    = 128
	maxStreams  = 32
	callWait    = 2 * time.Second
	streamsKept = maxStreams / 8
)

// StreamsKeptSetting is the number of streams that a process keeps for a tenant that comes while another one holds the
// rest, from 0 to a quarter of all streams.
const StreamsKeptSetting = "STEGO_GRPC_STREAMS_KEPT"

func keptStreams() (int, error) {
	raw := os.Getenv(StreamsKeptSetting)
	if raw == "" {
		return streamsKept, nil
	}
	kept, err := strconv.Atoi(raw)
	if err != nil || kept < 0 || kept > maxStreams/4 || strconv.Itoa(kept) != raw {
		return 0, fmt.Errorf("invalid %s", StreamsKeptSetting)
	}
	return kept, nil
}

// ResourceVersion reads a canonical, positive revision precondition. Applications
// must enforce it in the transaction that checks access and changes the row.
func ResourceVersion(ctx context.Context) (int64, bool, error) {
	if ctx == nil {
		return 0, false, status.Error(codes.InvalidArgument, "RPC context is required")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("if-resource-version")
	if len(values) == 0 {
		return 0, false, nil
	}
	if len(values) != 1 || len(values[0]) > 19 {
		return 0, true, status.Error(codes.InvalidArgument, "invalid resource version")
	}
	version, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil || version < 1 || strconv.FormatInt(version, 10) != values[0] {
		return 0, true, status.Error(codes.InvalidArgument, "invalid resource version")
	}
	return version, true, nil
}

// SetResourceVersion attaches the revision of a returned resource. Call it once
// after the authorized read, before returning a successful unary response.
func SetResourceVersion(ctx context.Context, version int64) error {
	if ctx == nil || version < 1 {
		return status.Error(codes.Internal, "resource response requires a context and positive revision")
	}
	return grpc.SetHeader(ctx, metadata.Pairs("resource-version", strconv.FormatInt(version, 10)))
}

// RetainedResourceRead reads the optional recovery mode. The application must
// authorize it before reading retained state. Ordinary reads remain live-only.
func RetainedResourceRead(ctx context.Context) (bool, error) {
	if ctx == nil {
		return false, status.Error(codes.InvalidArgument, "RPC context is required")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("resource-read-mode")
	if len(values) == 0 {
		return false, nil
	}
	if len(values) != 1 || values[0] != "retained-v1" {
		return false, status.Error(codes.InvalidArgument, "invalid resource read mode")
	}
	return true, nil
}

// SetResourceState attaches the revision and deletion state from one authorized
// read. Call it once for a successful unary response, instead of SetResourceVersion.
func SetResourceState(ctx context.Context, version int64, deleted bool) error {
	if ctx == nil || version < 1 {
		return status.Error(codes.Internal, "resource response requires a context and positive revision")
	}
	return grpc.SetHeader(ctx, metadata.Pairs("resource-version", strconv.FormatInt(version, 10), "resource-deleted", strconv.FormatBool(deleted)))
}

// SetCleanupObservations sends recorded cleanup state from the same authorized
// read as SetResourceState. The application must authorize each cleanup writer.
func SetCleanupObservations(ctx context.Context, states map[string]bool) error {
	if ctx == nil || states == nil || len(states) > 32 {
		return status.Error(codes.Internal, "invalid cleanup response")
	}
	for owner := range states {
		if !cleanupOwnerName(owner) {
			return status.Error(codes.Internal, "invalid cleanup response")
		}
	}
	encoded, err := json.Marshal(states)
	if err != nil || len(encoded) > 4096 {
		return status.Error(codes.Internal, "invalid cleanup response")
	}
	return grpc.SetHeader(ctx, metadata.Pairs("resource-cleanup", string(encoded)))
}
func cleanupOwnerName(owner string) bool {
	if len(owner) < 1 || len(owner) > 63 || owner[0] < 'a' || owner[0] > 'z' {
		return false
	}
	for _, c := range owner {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

type Authenticate func(context.Context, string) (context.Context, error)

// IdentityInfo reads only claims that Authenticate has verified.
type Options struct {
	IdentityInfo func(context.Context) (string, time.Time)
	// Tenant gives the tenant of the identity that Authenticate verified. With it, the calls and the streams of one
	// tenant leave places for those of the others (ST-SUP-RC07-OC22). Nil is for a service of one tenant.
	Tenant func(context.Context) string
	// TraceRPC observes a registered call before authentication. It must preserve
	// cancellation and return a completion function that does not block.
	TraceRPC func(context.Context, string) (context.Context, func(error))
	// Deprecated gives, for each full method of an earlier major version of the API, the values of the header
	// metadata deprecation and sunset, which each answer of the method has, a refusal too (ST-SUP-RP34). They have the
	// form of the HTTP headers of RFC 9745 and RFC 8594, as gRPC has no form of its own.
	Deprecated map[string][2]string
}

// announce sets the header metadata of a method of an earlier version of the API.
func (o Options) announce(method string, set func(metadata.MD) error) {
	if ends, old := o.Deprecated[method]; old {
		_ = set(metadata.Pairs("deprecation", ends[0], "sunset", ends[1]))
	}
}

type Runtime struct {
	server          *grpc.Server
	listener        net.Listener
	mu              sync.Mutex
	started, closed bool
	closeOnce       sync.Once
	cancelStreams   context.CancelFunc
	resources       *resourceRegistrar
}

// Addr returns the bound listener address, including an allocated port.
func (r *Runtime) Addr() net.Addr { return r.listener.Addr() }

// New requires TLS and a verified identity for all application methods.
func New(authenticate Authenticate, register func(grpc.ServiceRegistrar) error, options ...Options) (*Runtime, error) {
	if authenticate == nil || register == nil || len(options) > 1 {
		return nil, errors.New("gRPC requires authentication and registration")
	}
	var info func(context.Context) (string, time.Time)
	var traceRPC func(context.Context, string) (context.Context, func(error))
	var versions Options
	var tenantOf func(context.Context) string
	if len(options) == 1 {
		tenantOf = options[0].Tenant
		info = options[0].IdentityInfo
		traceRPC = options[0].TraceRPC
		versions = options[0]
	}
	streamTimeout, err := durationSetting("STEGO_GRPC_STREAM_TIMEOUT", 5*time.Minute, 30*time.Minute)
	if err != nil {
		return nil, err
	}
	sendTimeout, err := durationSetting("STEGO_GRPC_STREAM_IO_TIMEOUT", RequestTimeout, RequestTimeout)
	if err != nil {
		return nil, err
	}
	kept, err := keptStreams()
	if err != nil {
		return nil, err
	}
	cert, err := readTLSFile(os.Getenv("STEGO_GRPC_TLS_CERT"))
	if err != nil {
		return nil, err
	}
	key, err := readTLSFile(os.Getenv("STEGO_GRPC_TLS_KEY"))
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid gRPC TLS key pair")
	}
	lifetime, cancelStreams := context.WithCancel(context.Background())
	tracker := &trackingListener{connections: map[string]*trackedConnection{}}
	// The slots share the calls and the streams that the server handles among the tenants of the verified calls: a call
	// holds a slot while it waits in the line of its tenant for the database, so without them one tenant fills the server
	// (security review of 01a2b7e1, M1; ST-SUP-RC07-OC22). Calls end soon, so a tenant that is alone gets each of them, and
	// the next tenant waits a moment. Streams stay for minutes, so some are kept for the next tenant.
	var unarySlots, streamSlots *limit.Slots
	if tenantOf == nil {
		tenantOf = func(context.Context) string { return "" }
	} else {
		unarySlots, streamSlots = limit.NewSlots(maxCalls, 0, callWait), limit.NewSlots(maxStreams, kept, 0)
	}
	// The permits bound the calls and the streams of the process, also those before the verification and those that wait
	// for a slot.
	unaryPermits := make(chan struct{}, maxCalls+unarySlots.Room())
	streamPermits := make(chan struct{}, maxStreams)
	var streamMu sync.Mutex
	identities := map[string]int{}
	verify := func(ctx context.Context) (context.Context, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "authentication is required")
		}
		values := md.Get("authorization")
		if len(values) != 1 || len(values[0]) > 16400 {
			return nil, status.Error(codes.Unauthenticated, "authentication is required")
		}
		fields := strings.Fields(values[0])
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			return nil, status.Error(codes.Unauthenticated, "authentication is required")
		}
		verified, err := authenticate(ctx, fields[1])
		// A refusal of the rate limits keeps its status and its details, such as the time to wait: a client that got
		// UNAUTHENTICATED would sign in again and again (ST-SUP-RC07-OC21).
		switch status.Code(err) {
		case codes.PermissionDenied, codes.InvalidArgument, codes.Internal, codes.Unavailable, codes.ResourceExhausted:
			return nil, err
		}
		if err != nil || verified == nil {
			return nil, status.Error(codes.Unauthenticated, "invalid access token")
		}
		return verified, nil
	}
	server := grpc.NewServer(
		grpc.StatsHandler(tracker),
		grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})),
		grpc.MaxRecvMsgSize(MaxRequestBytes), grpc.MaxSendMsgSize(MaxResponseBytes), grpc.MaxHeaderListSize(32<<10), grpc.MaxConcurrentStreams(64), grpc.ConnectionTimeout(5*time.Second),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 60 * time.Second, Time: 2 * time.Hour, Timeout: 20 * time.Second}),
		grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, call *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (result any, err error) {
			versions.announce(call.FullMethod, func(md metadata.MD) error { return grpc.SetHeader(ctx, md) })
			if traceRPC != nil {
				var finish func(error)
				ctx, finish = traceRPC(ctx, call.FullMethod)
				defer func() { finish(err) }()
			}
			select {
			case unaryPermits <- struct{}{}:
			default:
				return nil, status.Error(codes.ResourceExhausted, "request capacity exceeded")
			}
			ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
			defer cancel()
			defer func() { <-unaryPermits }()
			defer func() {
				if recover() != nil {
					result = nil
					err = status.Error(codes.Internal, "request failed")
				}
			}()
			verified, err := verify(ctx)
			if err != nil {
				return nil, err
			}
			give, ok := unarySlots.Take(verified, tenantOf(verified))
			if !ok {
				return nil, status.Error(codes.ResourceExhausted, "tenant request capacity exceeded")
			}
			defer give()
			result, err = handler(verified, req)
			if verified.Err() != nil {
				return nil, status.FromContextError(verified.Err()).Err()
			}
			if err != nil && status.Code(err) == codes.Unknown {
				return nil, status.Error(codes.Internal, "request failed")
			}
			return result, err
		}),
		grpc.ChainStreamInterceptor(func(srv any, stream grpc.ServerStream, call *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
			versions.announce(call.FullMethod, stream.SetHeader)
			if traceRPC != nil {
				ctx, finish := traceRPC(stream.Context(), call.FullMethod)
				stream = &traceStream{ServerStream: stream, ctx: ctx}
				defer func() { finish(err) }()
			}
			select {
			case streamPermits <- struct{}{}:
			default:
				return status.Error(codes.ResourceExhausted, "stream capacity exceeded")
			}
			transferred := false
			defer func() {
				if !transferred {
					<-streamPermits
				}
				if recover() != nil {
					err = status.Error(codes.Internal, "request failed")
				}
			}()
			bounded, stop := context.WithTimeout(stream.Context(), streamTimeout)
			defer stop()
			stopShutdown := context.AfterFunc(lifetime, stop)
			defer stopShutdown()
			verified, err := verify(bounded)
			if err != nil {
				stop()
				return err
			}
			if info == nil {
				stop()
				return status.Error(codes.Unauthenticated, "stream identity expiry is required")
			}
			identity, expiry := info(verified)
			if identity == "" || len(identity) > 4096 || !time.Now().Before(expiry) {
				stop()
				return status.Error(codes.Unauthenticated, "stream identity is expired or invalid")
			}
			verified, expire := context.WithDeadline(verified, expiry)
			defer expire()
			verified, cancel := context.WithCancelCause(verified)
			defer cancel(context.Canceled)
			streamMu.Lock()
			if identities[identity] >= 4 {
				streamMu.Unlock()
				cancel(context.Canceled)
				expire()
				stop()
				return status.Error(codes.ResourceExhausted, "identity stream capacity exceeded")
			}
			give, ok := streamSlots.Take(verified, tenantOf(verified))
			if !ok {
				streamMu.Unlock()
				cancel(context.Canceled)
				expire()
				stop()
				return status.Error(codes.ResourceExhausted, "tenant stream capacity exceeded")
			}
			identities[identity]++
			streamMu.Unlock()
			release := func() {
				give()
				streamMu.Lock()
				identities[identity]--
				if identities[identity] == 0 {
					delete(identities, identity)
				}
				streamMu.Unlock()
				<-streamPermits
			}
			result := make(chan error, 1)
			transferred = true
			// The interceptor bounds the stream lifetime. I/O deadlines also close
			// stalled connections. Capacity remains reserved until application code exits.
			go func() {
				defer release()
				var resultErr error
				defer func() {
					if recover() != nil {
						resultErr = status.Error(codes.Internal, "request failed")
					}
					result <- resultErr
				}()
				tracked, _ := stream.Context().Value(connectionKey{}).(*trackedConnection)
				resultErr = handler(srv, &verifiedStream{ServerStream: stream, ctx: verified, cancel: cancel, ioTimeout: sendTimeout, connection: tracked})
			}()
			select {
			case err = <-result:
				if verified.Err() == nil {
					if err != nil && status.Code(err) == codes.Unknown {
						return status.Error(codes.Internal, "request failed")
					}
					return err
				}
			case <-verified.Done():
			}
			if !time.Now().Before(expiry) {
				return status.Error(codes.Unauthenticated, "access token expired")
			}
			return status.FromContextError(context.Cause(verified)).Err()
		}),
	)
	resources := &resourceRegistrar{ServiceRegistrar: server}
	complete := false
	defer func() {
		if !complete {
			cancelStreams()
			server.Stop()
			resources.close()
		}
	}()
	if err := register(resources); err != nil {
		return nil, err
	}
	resources.seal()
	address := os.Getenv("STEGO_GRPC_ADDR")
	if address == "" {
		address = "127.0.0.1:9090"
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("gRPC listener: %w", err)
	}
	tracker.Listener = listener
	complete = true
	return &Runtime{server: server, listener: tracker, cancelStreams: cancelStreams, resources: resources}, nil
}

func durationSetting(name string, fallback, maximum time.Duration) (time.Duration, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < time.Second || value > maximum {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return value, nil
}

type traceStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *traceStream) Context() context.Context { return s.ctx }

type verifiedStream struct {
	grpc.ServerStream
	ctx        context.Context
	cancel     context.CancelCauseFunc
	ioTimeout  time.Duration
	connection *trackedConnection
}

func (s *verifiedStream) Context() context.Context { return s.ctx }
func (s *verifiedStream) operation(call func() error) error {
	if s.ctx.Err() != nil {
		return status.FromContextError(context.Cause(s.ctx)).Err()
	}
	result := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			if recover() != nil {
				err = status.Error(codes.Internal, "stream I/O failed")
			}
			result <- err
		}()
		err = call()
	}()
	timer := time.NewTimer(s.ioTimeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-s.ctx.Done():
		if s.ServerStream.Context().Err() == nil {
			s.abort()
		}
		return status.FromContextError(context.Cause(s.ctx)).Err()
	case <-timer.C:
		s.cancel(context.DeadlineExceeded)
		s.abort()
		return status.Error(codes.DeadlineExceeded, "stream I/O deadline exceeded")
	}
}
func (s *verifiedStream) abort() {
	if s.connection != nil {
		_ = s.connection.Close()
	}
}
func (s *verifiedStream) SendMsg(value any) error {
	return s.operation(func() error { return s.ServerStream.SendMsg(value) })
}
func (s *verifiedStream) RecvMsg(value any) error {
	return s.operation(func() error { return s.ServerStream.RecvMsg(value) })
}
func (s *verifiedStream) SendHeader(header metadata.MD) error {
	return s.operation(func() error { return s.ServerStream.SendHeader(header) })
}

func readTLSFile(name string) ([]byte, error) {
	if name == "" {
		return nil, errors.New("gRPC TLS certificate and key are required")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, errors.New("cannot read gRPC TLS configuration")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("gRPC TLS input must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		return nil, errors.New("gRPC TLS input exceeds its limit")
	}
	return data, nil
}

func (r *Runtime) Run(ctx context.Context) error {
	r.mu.Lock()
	if r.started || r.closed {
		r.mu.Unlock()
		return errors.New("gRPC runtime cannot run twice or after close")
	}
	r.started = true
	r.mu.Unlock()
	defer r.Close()
	done := make(chan error, 1)
	go func() { done <- r.server.Serve(r.listener) }()
	slog.Info("gRPC server started", "event.name", "service.listening", "server", "grpc", "address", r.listener.Addr().String())
	select {
	case err := <-done:
		if ctx.Err() != nil || errors.Is(err, grpc.ErrServerStopped) {
			return nil
		}
		return fmt.Errorf("gRPC serve: %w", err)
	case <-ctx.Done():
		r.cancelStreams()
		stopped := make(chan struct{})
		go func() { r.server.GracefulStop(); close(stopped) }()
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		select {
		case <-stopped:
		case <-timer.C:
			r.server.Stop()
			<-stopped
		}
		<-done
		return nil
	}
}
func (r *Runtime) Close() {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		r.cancelStreams()
		r.server.Stop()
		_ = r.listener.Close()
		r.resources.close()
	})
}

// A stream I/O deadline closes its connection. This also releases queued HTTP/2
// data when the peer stops reading. Other calls on that connection must retry.
const MaxConnections = 128

type connectionKey struct{}
type trackingListener struct {
	net.Listener
	mu          sync.Mutex
	connections map[string]*trackedConnection
}
type trackedConnection struct {
	net.Conn
	owner *trackingListener
	key   string
	once  sync.Once
}

func (t *trackingListener) Accept() (net.Conn, error) {
	for {
		conn, err := t.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := conn.RemoteAddr().String() + "/" + conn.LocalAddr().String()
		t.mu.Lock()
		if len(t.connections) >= MaxConnections {
			t.mu.Unlock()
			_ = conn.Close()
			continue
		}
		tracked := &trackedConnection{Conn: conn, owner: t, key: key}
		t.connections[key] = tracked
		t.mu.Unlock()
		return tracked, nil
	}
}
func (c *trackedConnection) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		c.owner.mu.Lock()
		if c.owner.connections[c.key] == c {
			delete(c.owner.connections, c.key)
		}
		c.owner.mu.Unlock()
	})
	return err
}
func (t *trackingListener) TagConn(ctx context.Context, info *stats.ConnTagInfo) context.Context {
	key := info.RemoteAddr.String() + "/" + info.LocalAddr.String()
	t.mu.Lock()
	conn := t.connections[key]
	t.mu.Unlock()
	return context.WithValue(ctx, connectionKey{}, conn)
}
func (t *trackingListener) HandleConn(context.Context, stats.ConnStats) {}
func (t *trackingListener) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}
func (t *trackingListener) HandleRPC(context.Context, stats.RPCStats) {}

// PrepareRegistrar runs preparation once per RPC after the runtime's verification
// and admission checks. It copies descriptors and leaves shared input unchanged.
// The callback must honor its bounded context and return safe application errors.
func PrepareRegistrar(registrar grpc.ServiceRegistrar, prepare func(context.Context) error) (grpc.ServiceRegistrar, error) {
	if registrar == nil || prepare == nil {
		return nil, errors.New("gRPC preparation requires registration and a callback")
	}
	return &preparedRegistrar{registrar: registrar, prepare: prepare}, nil
}

type preparedRegistrar struct {
	registrar grpc.ServiceRegistrar
	prepare   func(context.Context) error
}

func (p *preparedRegistrar) run(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if err := p.prepare(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	return nil
}
func (p *preparedRegistrar) RegisterService(desc *grpc.ServiceDesc, implementation any) {
	copied := *desc
	copied.Methods = append([]grpc.MethodDesc(nil), desc.Methods...)
	copied.Streams = append([]grpc.StreamDesc(nil), desc.Streams...)
	for i, method := range copied.Methods {
		original := method.Handler
		copied.Methods[i].Handler = func(srv any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			return original(srv, ctx, decode, func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				call := func(ctx context.Context, request any) (any, error) {
					if err := p.run(ctx); err != nil {
						return nil, err
					}
					return handler(ctx, request)
				}
				if interceptor != nil {
					return interceptor(ctx, request, info, call)
				}
				return call(ctx, request)
			})
		}
	}
	for i, stream := range copied.Streams {
		original := stream.Handler
		copied.Streams[i].Handler = func(srv any, stream grpc.ServerStream) error {
			if err := p.run(stream.Context()); err != nil {
				return err
			}
			return original(srv, stream)
		}
	}
	p.registrar.RegisterService(&copied, implementation)
}

// OnClose transfers a resource to the runtime during service registration.
// Cleanup runs once, in reverse order, after stop or failed startup.
// The caller must close the resource if registration returns an error.
func OnClose(registrar grpc.ServiceRegistrar, cleanup func()) error {
	if cleanup == nil {
		return errors.New("gRPC cleanup callback is required")
	}
	for {
		if prepared, ok := registrar.(*preparedRegistrar); ok {
			registrar = prepared.registrar
			continue
		}
		break
	}
	managed, ok := registrar.(*resourceRegistrar)
	if !ok {
		return errors.New("gRPC registrar does not own resources")
	}
	managed.mu.Lock()
	defer managed.mu.Unlock()
	if managed.sealed || len(managed.callbacks) >= 128 {
		return errors.New("gRPC resource registration is closed or full")
	}
	managed.callbacks = append(managed.callbacks, cleanup)
	return nil
}

type resourceRegistrar struct {
	grpc.ServiceRegistrar
	mu        sync.Mutex
	callbacks []func()
	sealed    bool
}

func (r *resourceRegistrar) seal() { r.mu.Lock(); r.sealed = true; r.mu.Unlock() }
func (r *resourceRegistrar) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	callbacks := r.callbacks
	r.callbacks = nil
	r.sealed = true
	r.mu.Unlock()
	for n := len(callbacks) - 1; n >= 0; n-- {
		func() {
			defer func() {
				if recover() != nil {
					slog.Error("gRPC resource cleanup failed")
				}
			}()
			callbacks[n]()
		}()
	}
}
