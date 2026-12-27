package service

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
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

func TestClaimSelection(t *testing.T) {
	const issuer = "https://issuer.example"
	endpoint, spiceKey := startSpiceDB(t)
	spice := SpiceDB{Endpoint: endpoint, Key: spiceKey, InsecureLoopback: true}
	signing := authntest.NewKey(t, "k1")
	f := newFixture(t)
	if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", f.database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec("INSERT INTO stego_tenants (tenant_id) VALUES ('t1'), ('t2')"); err != nil {
		t.Fatal(err)
	}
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

	token := func(claim string) string {
		claims := authntest.Claims(issuer, "todo", "u-1", time.Now())
		claims["tenant"] = claim
		return "Bearer " + authntest.Mint(t, authntest.Header("k1"), claims, signing)
	}
	provisioning := &Provisioning{ResourceType: "service", Provision: "provision", Retire: "retire",
		ProvisionRoute: "POST /api/v1/stego/tenants", RetireRoute: "POST /api/v1/stego/tenants/{tenantId}/retire"}
	for _, c := range []struct {
		name string
		p    *Provisioning
	}{{"with a tenant list", provisioning}, {"with no tenant list", nil}} {
		declared := parts(nil, new(int))
		declared.Provisioning, declared.Workers.TenantSchema, declared.ProblemType = c.p, "public", "https://errors.example/todo/"
		svc, err := New(context.Background(), Settings{DatabaseURL: f.runtimeURL(), Issuer: issuer, Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice, CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		// The values of the header or the metadata key, and whether the request of a token of t1 is served. A header value
		// with a space at an end is not here: the HTTP parser takes the space off.
		cases := []struct {
			name   string
			values []string
			served bool
		}{
			{"no tenant", nil, true},
			{"the tenant of the token", []string{"t1"}, true},
			{"another tenant of the list", []string{"t2"}, false},
			{"a tenant that does not exist", []string{"t9"}, false},
			{"the tenant of the token in another case", []string{"T1"}, false},
			{"the tenant of the token twice", []string{"t1", "t1"}, false},
			{"the own and another tenant", []string{"t1", "t2"}, false},
			{"two tenants in one value", []string{"t1,t2"}, false},
			{"an empty value", []string{""}, false},
			{"a value of no tenant ID", []string{"t\x7f1"}, false},
		}

		t.Run("ST-SUP-RC27-OC11-T14 A request that names another tenant than the one of its claim is refused before any handler: "+c.name, func(t *testing.T) {
			reached := 0
			router := http.NewServeMux()
			router.HandleFunc("POST /api/v1/orders", func(w http.ResponseWriter, _ *http.Request) {
				reached++
				w.WriteHeader(http.StatusCreated)
			})
			router.HandleFunc("POST /api/v1/stego/tenants", func(http.ResponseWriter, *http.Request) {})
			handler := svc.RoutedMiddleware(router, router)
			send := func(path, authorization string, values []string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, path, nil)
				r.Header.Set("Authorization", authorization)
				for _, value := range values {
					r.Header.Add(tenant.Header, value)
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			refusal := ""
			for _, call := range cases {
				reached = 0
				w := send("/api/v1/orders", token("t1"), call.values)
				if call.served {
					if w.Code != http.StatusCreated || reached != 1 {
						t.Errorf("%s: %d %s, want the answer of the handler", call.name, w.Code, w.Body)
					}
					continue
				}
				if refusal == "" {
					refusal = w.Body.String()
				}
				// One answer, which names no tenant and does not tell whether one exists.
				if w.Code != http.StatusForbidden || reached != 0 || w.Body.String() != refusal || !strings.Contains(refusal, `"code":"tenant.not_provisioned"`) ||
					!strings.Contains(refusal, "https://errors.example/todo/tenant-not-provisioned") || w.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("%s: %d %s and %d calls of the handler, want the one 403", call.name, w.Code, w.Body, reached)
				}
			}
			if w := send("/api/v1/none", token("t1"), []string{"t2"}); w.Code != http.StatusNotFound {
				t.Errorf("a path of no route answered %d %s, want 404", w.Code, w.Body)
			}
			if w := send("/api/v1/orders", "Bearer none", []string{"t2"}); w.Code != http.StatusUnauthorized {
				t.Errorf("a token that is not valid answered %d, want 401", w.Code)
			}
			if c.p != nil {
				// A route of the operator has no tenant, so the header changes nothing there.
				if w := send("/api/v1/stego/tenants", token("t1"), []string{"t2"}); w.Code != http.StatusOK {
					t.Errorf("an exempt route answered %d %s", w.Code, w.Body)
				}
			}
		})
		t.Run("ST-SUP-RC27-OC11-T15 A gRPC call and a stream that name another tenant than the one of their claim are refused before any handler: "+c.name, func(t *testing.T) {
			reached := 0
			runtime, err := transport.New(func(ctx context.Context, token string) (context.Context, error) {
				return svc.Authenticate(ctx, "Bearer "+token)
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
				if strings.Contains(call.name, "no tenant ID") {
					continue // The gRPC client refuses to send this value.
				}
				ctx := metadata.AppendToOutgoingContext(t.Context(), "authorization", token("t1"))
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
					if call.served {
						if err != nil || reached != 1 {
							t.Errorf("%s, %s: %v, want the answer of the handler", kind, call.name, err)
						}
					} else if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "tenant.not_provisioned" || reached != 0 {
						t.Errorf("%s, %s: %v and %d calls of the handler, want PERMISSION_DENIED tenant.not_provisioned", kind, call.name, err, reached)
					}
				}
			}
		})
	}
}
