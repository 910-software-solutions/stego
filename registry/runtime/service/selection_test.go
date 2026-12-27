package service

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/910-software-solutions/stego/registry/runtime/grpc/transport"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// echoService answers a unary call and a stream with an empty message, and counts the calls that reach it.
func echoService(reached *int) *grpc.ServiceDesc {
	return &grpc.ServiceDesc{ServiceName: "stego.test.Echo", HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Call", Handler: func(_ any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			in := new(emptypb.Empty)
			if err := decode(in); err != nil {
				return nil, err
			}
			return interceptor(ctx, in, &grpc.UnaryServerInfo{FullMethod: "/stego.test.Echo/Call"}, func(context.Context, any) (any, error) {
				*reached++
				return new(emptypb.Empty), nil
			})
		}}},
		Streams: []grpc.StreamDesc{{StreamName: "Watch", ServerStreams: true, Handler: func(_ any, stream grpc.ServerStream) error {
			if err := stream.RecvMsg(new(emptypb.Empty)); err != nil {
				return err
			}
			*reached++
			return stream.SendMsg(new(emptypb.Empty))
		}}}}
}

func TestCallTenant(t *testing.T) {
	s := newMemberService(t)
	s.member(t, "t1", "ann")
	s.member(t, "t2", "bob")
	// The certificate of the gRPC server.
	web := httptest.NewTLSServer(http.NotFoundHandler())
	pair := web.TLS.Certificates[0]
	web.Close()
	private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEGO_GRPC_TLS_CERT", writeFile(t, "tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})))
	t.Setenv("STEGO_GRPC_TLS_KEY", writeFile(t, "tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})))
	t.Setenv("STEGO_GRPC_ADDR", "127.0.0.1:0")
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)

	t.Run("ST-SUP-RC27-OC11-T15 A gRPC call and a stream that do not name one tenant of their caller are refused before any handler", func(t *testing.T) {
		reached := 0
		text := map[codes.Code]string{codes.PermissionDenied: "tenant.not_provisioned", codes.InvalidArgument: "tenant.required"}
		cases := []struct {
			name   string
			values []string
			code   codes.Code
		}{
			{"a tenant of the caller", []string{"t1"}, codes.OK},
			{"no tenant", nil, codes.InvalidArgument},
			{"the tenant of another person", []string{"t2"}, codes.PermissionDenied},
			{"a tenant that does not exist", []string{"t9"}, codes.PermissionDenied},
			{"the tenant in another case", []string{"T1"}, codes.PermissionDenied},
			{"two tenants in one value", []string{"t1,t2"}, codes.PermissionDenied},
			{"the tenant twice", []string{"t1", "t1"}, codes.InvalidArgument},
			{"the own and another tenant", []string{"t1", "t2"}, codes.InvalidArgument},
			{"an empty value", []string{""}, codes.InvalidArgument},
		}
		runtime, err := transport.New(func(ctx context.Context, token string) (context.Context, error) {
			return s.Authenticate(ctx, "Bearer "+token)
		}, func(server grpc.ServiceRegistrar) error {
			server.RegisterService(echoService(&reached), nil)
			return nil
		},
			transport.Options{IdentityInfo: func(context.Context) (string, time.Time) { return "u-1", time.Now().Add(time.Minute) }})
		if err != nil {
			t.Fatal(err)
		}
		run, stop := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- runtime.Run(run) }()
		t.Cleanup(func() { stop(); <-done })
		conn, err := grpc.NewClient(runtime.Addr().String(), grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(roots, "example.com")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		for _, call := range cases {
			ctx := metadata.AppendToOutgoingContext(t.Context(), "authorization", s.token(t, "ann"))
			for _, value := range call.values {
				ctx = metadata.AppendToOutgoingContext(ctx, tenant.MetadataKey, value)
			}
			for kind, send := range map[string]func() error{
				"call": func() error { return conn.Invoke(ctx, "/stego.test.Echo/Call", new(emptypb.Empty), new(emptypb.Empty)) },
				"stream": func() error {
					stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/stego.test.Echo/Watch")
					if err != nil {
						return err
					}
					if err := stream.SendMsg(new(emptypb.Empty)); err != nil {
						return err
					}
					_ = stream.CloseSend()
					return stream.RecvMsg(new(emptypb.Empty))
				},
			} {
				reached = 0
				err := send()
				if call.code == codes.OK {
					if err != nil || reached != 1 {
						t.Errorf("%s, %s: %v, want the answer of the handler", kind, call.name, err)
					}
				} else if status.Code(err) != call.code || status.Convert(err).Message() != text[call.code] || reached != 0 {
					t.Errorf("%s, %s: %v and %d calls of the handler, want %s %s", kind, call.name, err, reached, call.code, text[call.code])
				}
			}
		}
	})
}
