package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// certificate writes a certificate of 127.0.0.1 and its key, and gives the pool that trusts it.
func certificate(t *testing.T) (*x509.CertPool, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, file := filepath.Join(t.TempDir(), "tls.crt"), filepath.Join(t.TempDir(), "tls.key")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(cert, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(encoded)
	return roots, cert, file
}

func TestRefusedByLimit(t *testing.T) {
	t.Run("ST-SUP-RC07-OC21-T01 A call and a stream over a limit keep RESOURCE_EXHAUSTED, the code and the time to wait", func(t *testing.T) {
		roots, cert, key := certificate(t)
		t.Setenv("STEGO_GRPC_TLS_CERT", cert)
		t.Setenv("STEGO_GRPC_TLS_KEY", key)
		t.Setenv("STEGO_GRPC_ADDR", "127.0.0.1:0")
		reached := false
		service := &grpc.ServiceDesc{ServiceName: "test.v1.Limits", HandlerType: (*any)(nil),
			Methods: []grpc.MethodDesc{{MethodName: "Get", Handler: func(_ any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				request := &emptypb.Empty{}
				if err := decode(request); err != nil {
					return nil, err
				}
				return interceptor(ctx, request, &grpc.UnaryServerInfo{FullMethod: "/test.v1.Limits/Get"}, func(context.Context, any) (any, error) {
					reached = true
					return &emptypb.Empty{}, nil
				})
			}}},
			Streams: []grpc.StreamDesc{{StreamName: "Watch", ServerStreams: true, Handler: func(any, grpc.ServerStream) error { reached = true; return nil }}}}
		r, err := New(func(context.Context, string) (context.Context, error) {
			limited, err := status.New(codes.ResourceExhausted, "rate.caller_limited").WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(7 * time.Second)})
			if err != nil {
				t.Error(err)
			}
			return nil, limited.Err()
		}, func(registrar grpc.ServiceRegistrar) error {
			registrar.RegisterService(service, struct{}{})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		served := make(chan error, 1)
		go func() { served <- r.Run(ctx) }()
		t.Cleanup(func() { stop(); <-served })
		client, err := grpc.NewClient(r.Addr().String(), grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(roots, "")))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		call, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer token"), 5*time.Second)
		defer cancel()
		unary := client.Invoke(call, "/test.v1.Limits/Get", &emptypb.Empty{}, &emptypb.Empty{})
		stream, err := client.NewStream(call, &grpc.StreamDesc{ServerStreams: true}, "/test.v1.Limits/Watch")
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.SendMsg(&emptypb.Empty{})
		_ = stream.CloseSend()
		for name, err := range map[string]error{"the call": unary, "the stream": stream.RecvMsg(&emptypb.Empty{})} {
			s := status.Convert(err)
			if s.Code() != codes.ResourceExhausted || s.Message() != "rate.caller_limited" || len(s.Details()) != 1 {
				t.Fatalf("%s gave %v", name, err)
			}
			if retry, ok := s.Details()[0].(*errdetails.RetryInfo); !ok || retry.RetryDelay.AsDuration() != 7*time.Second {
				t.Errorf("%s gave the detail %v, want 7 s", name, s.Details()[0])
			}
		}
		if reached {
			t.Error("a refused call reached its handler")
		}
	})
}
