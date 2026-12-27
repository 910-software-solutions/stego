package transport

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type tenantKey struct{}
type personKey struct{}

// tenantServer runs a transport whose calls and streams of a busy tenant stay until free ends. The token of a call is
// <tenant>/<person>, and a tenant whose name begins with busy is busy. entered counts the calls and streams of busy tenants that reached their handler.
func tenantServer(t *testing.T, roots *x509.CertPool, shared bool) (dial func() *grpc.ClientConn, entered *atomic.Int64, free context.CancelFunc) {
	t.Helper()
	t.Setenv("STEGO_GRPC_ADDR", "127.0.0.1:0")
	held, free := context.WithCancel(context.Background())
	entered = &atomic.Int64{}
	stay := func(ctx context.Context) {
		if tenant, _ := ctx.Value(tenantKey{}).(string); strings.HasPrefix(tenant, "busy") {
			entered.Add(1)
			<-held.Done()
		}
	}
	service := &grpc.ServiceDesc{ServiceName: "test.v1.Tenants", HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Get", Handler: func(_ any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			request := &emptypb.Empty{}
			if err := decode(request); err != nil {
				return nil, err
			}
			return interceptor(ctx, request, &grpc.UnaryServerInfo{FullMethod: "/test.v1.Tenants/Get"}, func(ctx context.Context, _ any) (any, error) {
				stay(ctx)
				return &emptypb.Empty{}, nil
			})
		}}},
		Streams: []grpc.StreamDesc{{StreamName: "Watch", ServerStreams: true, Handler: func(_ any, s grpc.ServerStream) error {
			stay(s.Context())
			return s.SendMsg(&emptypb.Empty{})
		}}}}
	options := Options{IdentityInfo: func(ctx context.Context) (string, time.Time) {
		person, _ := ctx.Value(personKey{}).(string)
		return person, time.Now().Add(time.Hour)
	}}
	if shared {
		options.Tenant = func(ctx context.Context) string { tenant, _ := ctx.Value(tenantKey{}).(string); return tenant }
	}
	r, err := New(func(ctx context.Context, token string) (context.Context, error) {
		tenant, _, _ := strings.Cut(token, "/")
		return context.WithValue(context.WithValue(ctx, tenantKey{}, tenant), personKey{}, token), nil
	}, func(registrar grpc.ServiceRegistrar) error {
		registrar.RegisterService(service, struct{}{})
		return nil
	}, options)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- r.Run(ctx) }()
	t.Cleanup(func() { free(); stop(); <-served })
	return func() *grpc.ClientConn {
		c, err := grpc.NewClient(r.Addr().String(), grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(roots, "")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}, entered, free
}

func TestTenantsShareTheTransport(t *testing.T) {
	roots, cert, key := certificate(t)
	t.Setenv("STEGO_GRPC_TLS_CERT", cert)
	t.Setenv("STEGO_GRPC_TLS_KEY", key)
	as := func(token string) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		t.Cleanup(cancel)
		return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	get := func(c *grpc.ClientConn, token string) error {
		return c.Invoke(as(token), "/test.v1.Tenants/Get", &emptypb.Empty{}, &emptypb.Empty{})
	}
	watch := func(c *grpc.ClientConn, token string) error {
		s, err := c.NewStream(as(token), &grpc.StreamDesc{ServerStreams: true}, "/test.v1.Tenants/Watch")
		if err != nil {
			return err
		}
		_ = s.SendMsg(&emptypb.Empty{})
		_ = s.CloseSend()
		return s.RecvMsg(&emptypb.Empty{})
	}
	// busy sends n calls of a busy tenant at one time, over connections of 32 calls, as persons of 4 calls each. It
	// gives how many reached the handler and how many were refused, once each of them did one of the two.
	busy := func(t *testing.T, dial func() *grpc.ClientConn, entered *atomic.Int64, tenant string, n int, send func(*grpc.ClientConn, string) error) (int, int, *sync.WaitGroup) {
		t.Helper()
		var refused atomic.Int64
		before := entered.Load()
		var wg sync.WaitGroup
		var c *grpc.ClientConn
		for i := range n {
			if i%32 == 0 {
				c = dial()
			}
			conn := c
			wg.Go(func() {
				if err := send(conn, tenant+"/p"+string(rune('A'+i/4))); err != nil {
					if status.Code(err) != codes.ResourceExhausted {
						t.Errorf("a call of the busy tenant gave %v", err)
					}
					refused.Add(1)
				}
			})
		}
		for deadline := time.Now().Add(8 * time.Second); entered.Load()-before+refused.Load() < int64(n); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d calls reached the handler and %d were refused, want %d in all", entered.Load()-before, refused.Load(), n)
			}
		}
		return int(entered.Load() - before), int(refused.Load()), &wg
	}
	for _, c := range []struct {
		id, what string
		n, most  int
		send     func(*grpc.ClientConn, string) error
	}{
		{"ST-SUP-RC07-OC22-T01 A tenant with a call in each place it can get leaves places for the calls of another tenant", "calls", 128, 96, get},
		{"ST-SUP-RC07-OC22-T02 A tenant with a stream in each place it can get leaves places for the streams of another tenant", "streams", 32, 24, watch},
	} {
		t.Run(c.id, func(t *testing.T) {
			dial, entered, free := tenantServer(t, roots, true)
			quiet := dial()
			// The quiet tenant was here a moment ago, so the busy one is not alone.
			if err := c.send(quiet, "quiet/one"); err != nil {
				t.Fatal(err)
			}
			held, refused, done := busy(t, dial, entered, "busy", c.n, c.send)
			defer func() { free(); done.Wait() }()
			if held != c.most || refused != c.n-c.most {
				t.Errorf("the busy tenant holds %d %s and %d were refused, want %d and %d", held, c.what, refused, c.most, c.n-c.most)
			}
			for i := range 20 {
				if err := c.send(quiet, "quiet/one"); err != nil {
					t.Fatalf("call %d of the quiet tenant gave %v", i, err)
				}
			}
			// The places come back: after its calls end, the busy tenant gets one again.
			free()
			done.Wait()
			if err := c.send(quiet, "busy/pA"); err != nil {
				t.Errorf("a call of the busy tenant after the others ended gave %v", err)
			}
		})
	}
	t.Run("ST-SUP-RC07-OC22-T06 Three tenants with a stream in each place they can get leave places for the streams of the tenants after them", func(t *testing.T) {
		dial, entered, free := tenantServer(t, roots, true)
		var done []*sync.WaitGroup
		defer func() {
			free()
			for _, d := range done {
				d.Wait()
			}
		}()
		if err := watch(dial(), "quiet/one"); err != nil {
			t.Fatal(err)
		}
		for i, want := range []int{24, 4, 1} {
			held, _, d := busy(t, dial, entered, fmt.Sprint("busy", i), 32, watch)
			done = append(done, d)
			if held != want {
				t.Errorf("tenant %d holds %d streams, want %d", i, held, want)
			}
		}
		c := dial()
		for i := range 20 {
			if err := watch(c, fmt.Sprintf("quiet%d/one", i)); err != nil {
				t.Fatalf("a stream of the quiet tenant %d gave %v", i, err)
			}
		}
	})
	t.Run("ST-SUP-RC07-OC22-T07 A tenant that is alone gets each call and all streams but the kept ones, and the next tenant gets the first call that comes free", func(t *testing.T) {
		dial, entered, free := tenantServer(t, roots, true)
		held, refused, done := busy(t, dial, entered, "busy", 128, get)
		if held != 128 || refused != 0 {
			t.Errorf("a tenant alone holds %d calls and %d were refused, want 128 and none", held, refused)
		}
		c, start := dial(), time.Now()
		if err := get(c, "quiet/one"); status.Code(err) != codes.ResourceExhausted || time.Since(start) < callWait {
			t.Errorf("a call of the next tenant with no free place gave %v after %s, want RESOURCE_EXHAUSTED after %s", err, time.Since(start), callWait)
		}
		// A call of the large tenant does not wait.
		if err := c.Invoke(as("busy/pZ"), "/test.v1.Tenants/Get", &emptypb.Empty{}, &emptypb.Empty{}); status.Convert(err).Message() != "tenant request capacity exceeded" {
			t.Errorf("one more call of the large tenant gave %v", err)
		}
		answers := make(chan error, 1)
		go func() { answers <- get(c, "quiet/one") }()
		time.Sleep(100 * time.Millisecond)
		free()
		if err := <-answers; err != nil {
			t.Errorf("a call of the next tenant that waited for a free place gave %v", err)
		}
		done.Wait()
	})
	t.Run("ST-SUP-RC07-OC22-T08 The deployment sets how many streams stay free beside a tenant that is alone, from 0 to 8", func(t *testing.T) {
		for value, want := range map[string]int{"": 28, "0": 32, "8": 24} {
			t.Setenv(StreamsKeptSetting, value)
			dial, entered, free := tenantServer(t, roots, true)
			held, _, done := busy(t, dial, entered, "busy", 32, watch)
			if held != want {
				t.Errorf("with the value %q a tenant alone holds %d streams, want %d", value, held, want)
			}
			free()
			done.Wait()
		}
		for _, value := range []string{"-1", "9", "+1", "04", "4.0", " 4", "all"} {
			t.Setenv(StreamsKeptSetting, value)
			if _, err := keptStreams(); err == nil || err.Error() != "invalid "+StreamsKeptSetting {
				t.Errorf("the value %q gave %v", value, err)
			}
		}
	})
	t.Run("ST-SUP-RC07-OC22-T03 With no tenant function, as in a service of one tenant, each place serves the one tenant", func(t *testing.T) {
		dial, entered, free := tenantServer(t, roots, false)
		held, refused, done := busy(t, dial, entered, "busy", 128, get)
		if held != 128 || refused != 0 {
			t.Errorf("the one tenant holds %d calls and %d were refused, want 128 and none", held, refused)
		}
		free()
		done.Wait()
	})
}
