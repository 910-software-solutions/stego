package servicecheck

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// The methods of the SpiceDB API that a list calls: the resource search of a small collection and the batch
// evaluation of a large one.
const (
	searchMethod = "/authzed.api.v1.PermissionsService/LookupResources"
	batchMethod  = "/authzed.api.v1.PermissionsService/CheckBulkPermissions"
)

// rawCodec passes the bytes of each message through the proxy as they are.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) { return *(v.(*[]byte)), nil }
func (rawCodec) Unmarshal(data []byte, v any) error {
	*(v.(*[]byte)) = append([]byte(nil), data...)
	return nil
}
func (rawCodec) Name() string { return "proto" }

// calls is a gRPC proxy in front of the local SpiceDB server, which the service reaches SpiceDB through. It forwards
// each call as it is and counts the calls of each method.
type calls struct {
	addr  string
	mu    sync.Mutex
	count map[string]int
}

// startCalls starts the proxy to the SpiceDB server at target, and stops it when the test ends.
func startCalls(t *testing.T, target string) *calls {
	backend, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(t, err)
	t.Cleanup(func() { backend.Close() })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	c := &calls{addr: listener.Addr().String(), count: map[string]int{}}
	server := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}), grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		c.mu.Lock()
		c.count[method]++
		c.mu.Unlock()
		incoming, _ := metadata.FromIncomingContext(stream.Context())
		ctx := metadata.NewOutgoingContext(stream.Context(), metadata.MD{"authorization": incoming.Get("authorization")})
		client, err := backend.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method, grpc.ForceCodec(rawCodec{}))
		if err != nil {
			return err
		}
		go func() {
			for {
				var message []byte
				if err := stream.RecvMsg(&message); err != nil {
					_ = client.CloseSend()
					return
				}
				if err := client.SendMsg(&message); err != nil {
					return
				}
			}
		}()
		for first := true; ; first = false {
			var message []byte
			if err := client.RecvMsg(&message); err != nil {
				stream.SetTrailer(client.Trailer())
				if err == io.EOF {
					return nil
				}
				return err
			}
			if first {
				if header, err := client.Header(); err == nil {
					_ = stream.SendHeader(header)
				}
			}
			if err := stream.SendMsg(&message); err != nil {
				return err
			}
		}
	}))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return c
}

// during gives the calls of the search and the batch method that fn makes through the proxy.
func (c *calls) during(fn func()) (search, batch int) {
	c.mu.Lock()
	s0, b0 := c.count[searchMethod], c.count[batchMethod]
	c.mu.Unlock()
	fn()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count[searchMethod] - s0, c.count[batchMethod] - b0
}

// page is one page of a list answer.
type page struct {
	Items []map[string]any `json:"items"`
	Next  string           `json:"next"`
}

// walk lists path as the caller page by page, with pageSize rows a page, to its end, and gives the pages.
func (s *service) walk(c caller, path string, pageSize int) []page {
	t := s.t
	t.Helper()
	var pages []page
	next := fmt.Sprintf("%s?pageSize=%d", path, pageSize)
	for len(pages) < 20 {
		r := s.send(c, http.MethodGet, next, "", "")
		if r.status != http.StatusOK {
			t.Fatalf("the list %s gave %s, want 200", next, r)
		}
		var p page
		if err := json.Unmarshal(r.body, &p); err != nil {
			t.Fatalf("the list answer %s is not a page: %v", r.body, err)
		}
		pages = append(pages, p)
		if p.Next == "" {
			return pages
		}
		// next is the cursor of the next page.
		next = fmt.Sprintf("%s?pageSize=%d&cursor=%s", path, pageSize, url.QueryEscape(p.Next))
	}
	t.Fatalf("the list %s did not end in 20 pages", path)
	return nil
}

// create creates one row of the collection as the caller, makes the caller its owner in SpiceDB, and gives its id.
func (s *service) create(c caller, collection, resourceType, body string) string {
	t := s.t
	t.Helper()
	r := s.send(c, http.MethodPost, "/"+collection, "", body)
	if r.status != http.StatusCreated {
		t.Fatalf("the create on %s gave %s, want 201", collection, r)
	}
	id := r.member(t, "id")
	s.relate(c, resourceType, id, "owner")
	return id
}

// member gives a string member of the answer, a JSON object.
func (r reply) member(t *testing.T, name string) string {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(r.body, &document); err != nil {
		t.Fatalf("the answer %s is not a JSON object: %v", r.body, err)
	}
	value, _ := document[name].(string)
	return value
}

func TestList(t *testing.T) {
	proxy := startCalls(t, os.Getenv("STEGO_TEST_SPICEDB"))
	s := startWith(t, proxy.addr)
	u1 := s.as("u1", "tenant-list")
	for i := range 6 {
		s.create(u1, "todos", "todo", fmt.Sprintf(`{"title":"todo %d"}`, i))
	}
	// The notes make the small collection of T04 hold rows that u2 may not see. ST-SUP-RC29-OC04-T01, the calls of
	// a small list, waits on ST-SUP-Q282: the ordered list of a small entity also decides each chunk of the searched
	// rows with a batch evaluation.
	for i := range 3 {
		s.create(u1, "notes", "note", fmt.Sprintf(`{"body":"note %d"}`, i))
	}
	t.Run("ST-SUP-RC29-OC04-T02 A large collection pages the database and evaluates one batch per page", func(t *testing.T) {
		var pages []page
		search, batch := proxy.during(func() { pages = s.walk(u1, "/todos", 2) })
		rows := 0
		for _, p := range pages {
			rows += len(p.Items)
		}
		if rows != 6 || len(pages) < 3 {
			t.Fatalf("the walk of todos gave %d rows in %d pages, want 6 rows in at least 3 pages", rows, len(pages))
		}
		if search != 0 || batch != len(pages) {
			t.Fatalf("the walk of %d pages of a large collection made %d resource searches and %d batch evaluations, want 0 and %d", len(pages), search, batch, len(pages))
		}
	})
	t.Run("ST-SUP-RC29-OC04-T04 An empty filtered list answers 200 with an empty list", func(t *testing.T) {
		// u2 of the same tenant holds no relation to any row, so the provider denies every resource.
		u2 := s.as("u2", "tenant-list")
		for _, collection := range []string{"/notes", "/todos"} {
			r := s.send(u2, http.MethodGet, collection, "", "")
			if r.status != http.StatusOK {
				t.Fatalf("the list of %s with every row denied gave %s, want 200", collection, r)
			}
			var p page
			if err := json.Unmarshal(r.body, &p); err != nil {
				t.Fatalf("the answer %s is not a page: %v", r.body, err)
			}
			if p.Items == nil || len(p.Items) != 0 {
				t.Fatalf("the list of %s with every row denied gave the items %s, want an empty list", collection, r.body)
			}
		}
	})
}
