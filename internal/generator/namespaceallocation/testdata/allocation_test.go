package allocation

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	kube "github.com/910-software-solutions/stego/registry/runtime/kubernetes"
)

type api struct {
	mu                    sync.Mutex
	objects               map[string]kube.Object
	writes                []string
	requests              int
	failQuota             bool
	failNetwork           bool
	failNetworkRead       bool
	failNetworkList       bool
	failAccountRead       bool
	failAccountReadPrefix string
	mutateNetwork         func(kube.Object)
	incomplete            bool
	networkList           func(kube.Object)
	networkPatch          func(kube.Object, kube.Object) int
	// respond can answer a request with a status before the fixture does; 0 lets the fixture answer.
	respond func(*http.Request) int
	// answerCreate can give the answer to a create (POST) of the collection path after the fixture stored body;
	// nil keeps the stored object as the answer.
	answerCreate func(path string, body kube.Object) kube.Object
}

func fixture(t *testing.T) (*Allocator, *api) {
	t.Helper()
	state := &api{objects: map[string]kube.Object{}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.requests++
		if state.respond != nil {
			if status := state.respond(r); status != 0 {
				w.WriteHeader(status)
				return
			}
		}
		if r.Header.Get("Authorization") != "Bearer one" {
			t.Error("missing token")
		}

		if r.Method == "GET" && r.URL.Query().Get("limit") != "" {
			if state.failNetworkList && strings.HasSuffix(r.URL.Path, "/networkpolicies") {
				w.WriteHeader(403)
				return
			}
			entries := []kube.Object{}
			for key, object := range state.objects {
				if !strings.HasPrefix(key, r.URL.Path+"/") || strings.Contains(strings.TrimPrefix(key, r.URL.Path+"/"), "/") {
					continue
				}
				match := true
				for _, label := range strings.Split(r.URL.Query().Get("labelSelector"), ",") {
					if label == "" {
						continue
					}
					key, value, ok := strings.Cut(label, "=")
					if !ok || kube.String(object, "metadata", "labels", key) != value {
						match = false
					}
				}
				if match {
					entry := kube.Object{}
					for key, value := range object {
						if key != "apiVersion" && key != "kind" {
							entry[key] = value
						}
					}
					entries = append(entries, entry)
				}
			}
			sort.Slice(entries, func(i, j int) bool {
				return kube.String(entries[i], "metadata", "name") < kube.String(entries[j], "metadata", "name")
			})
			meta := kube.Object{"resourceVersion": "1"}
			if state.incomplete {
				meta["continue"] = "more"
			}
			page := kube.Object{"apiVersion": "v1", "kind": "List", "metadata": meta, "items": entries}
			if strings.HasSuffix(r.URL.Path, "/networkpolicies") {
				if r.URL.RawQuery != "limit=2" {
					t.Error("network snapshot must be bounded and unfiltered")
				}
				if state.networkList != nil {
					// Change this response, not the stored object used by the next GET.
					encoded, err := json.Marshal(entries)
					if err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					var snapshot []kube.Object
					if err = json.Unmarshal(encoded, &snapshot); err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					page["items"] = snapshot
					state.networkList(page)
				}
			}
			_ = json.NewEncoder(w).Encode(page)
			return
		}
		current, exists := state.objects[r.URL.Path]
		if r.Method == "GET" {
			if (state.failAccountRead || (state.failAccountReadPrefix != "" && strings.HasPrefix(r.URL.Path, state.failAccountReadPrefix))) && strings.Contains(r.URL.Path, "/serviceaccounts/") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if state.failNetworkRead && strings.Contains(r.URL.Path, "/networkpolicies/") {
				w.WriteHeader(403)
				return
			}
			if !exists {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(current)
			return
		}
		state.writes = append(state.writes, r.Method+" "+r.URL.Path)
		var body kube.Object
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid write")
			w.WriteHeader(400)
			return
		}
		switch r.Method {
		case "POST":
			if r.URL.Query().Get("fieldValidation") != "Strict" {
				t.Error("missing strict validation")
			}
			if (state.failQuota && strings.HasSuffix(r.URL.Path, "/resourcequotas")) || (state.failNetwork && strings.HasSuffix(r.URL.Path, "/networkpolicies")) {
				w.WriteHeader(403)
				return
			}
			name := kube.String(body, "metadata", "name")
			key := r.URL.Path + "/" + name
			if _, ok := state.objects[key]; ok {
				w.WriteHeader(409)
				return
			}
			meta := body["metadata"].(map[string]any)
			meta["uid"] = fmt.Sprintf("uid-%d", len(state.writes))
			meta["resourceVersion"] = "1"
			if state.mutateNetwork != nil && strings.HasSuffix(r.URL.Path, "/networkpolicies") {
				state.mutateNetwork(body)
			}
			state.objects[key] = body
			if state.answerCreate != nil {
				if answer := state.answerCreate(r.URL.Path, body); answer != nil {
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(answer)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(body)
		case "PATCH":
			if strings.Contains(r.URL.Path, "/networkpolicies/") && state.networkPatch != nil {
				if status := state.networkPatch(current, body); status != 0 {
					w.WriteHeader(status)
					return
				}
			}
			if !exists || kube.String(body, "metadata", "uid") != kube.String(current, "metadata", "uid") || kube.String(body, "metadata", "resourceVersion") != kube.String(current, "metadata", "resourceVersion") {
				w.WriteHeader(409)
				return
			}
			meta := current["metadata"].(map[string]any)
			for _, field := range []string{"labels", "annotations"} {
				if values, ok := kube.Nested(body, "metadata", field).(map[string]any); ok {
					old, ok := meta[field].(map[string]any)
					if !ok {
						old = map[string]any{}
						meta[field] = old
					}
					for key, value := range values {
						old[key] = value
					}
				}
			}
			if strings.Contains(r.URL.Path, "/networkpolicies/") {
				if r.URL.Query().Get("fieldValidation") != "Strict" {
					t.Error("network patch requires strict validation")
				}
				if r.Header.Get("Content-Type") != "application/merge-patch+json" {
					t.Error("network patch must use merge semantics")
				}
				if patch, ok := body["spec"].(map[string]any); ok {
					mergeNetworkFields(current["spec"].(map[string]any), patch)
				}
				var version int
				fmt.Sscan(kube.String(current, "metadata", "resourceVersion"), &version)
				meta["resourceVersion"] = fmt.Sprint(version + 1)
			}
			_ = json.NewEncoder(w).Encode(current)
		case "DELETE":
			if !exists {
				w.WriteHeader(404)
				return
			}
			if kube.String(body, "preconditions", "uid") != kube.String(current, "metadata", "uid") || kube.String(body, "preconditions", "resourceVersion") != "1" {
				t.Error("missing delete precondition")
				w.WriteHeader(409)
				return
			}
			// The allocation policy blocks other actors from updating a live
			// namespace's bindings. The garbage collector cannot clear this
			// finalizer. This behavior was reproduced against Kubernetes.
			if strings.Contains(r.URL.Path, "/rolebindings/") && kube.String(body, "propagationPolicy") == "Foreground" {
				meta := current["metadata"].(map[string]any)
				meta["deletionTimestamp"] = "2026-09-14T00:00:00Z"
				meta["finalizers"] = []any{"foregroundDeletion"}
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(current)
				return
			}
			if kube.String(body, "propagationPolicy") == "Background" {
				meta := current["metadata"].(map[string]any)
				remaining := []any{}
				if values, ok := meta["finalizers"].([]any); ok {
					for _, value := range values {
						if value != "foregroundDeletion" {
							remaining = append(remaining, value)
						}
					}
				}
				if len(remaining) > 0 {
					meta["finalizers"] = remaining
					meta["deletionTimestamp"] = "2026-09-14T00:00:00Z"
					w.WriteHeader(http.StatusAccepted)
					_ = json.NewEncoder(w).Encode(current)
					return
				}
			}
			delete(state.objects, r.URL.Path)
			_ = json.NewEncoder(w).Encode(kube.Object{"kind": "Status"})
		default:
			t.Error("unexpected mutation")
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	ca, token := filepath.Join(dir, "ca"), filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := kube.New(kube.Options{ServerURL: server.URL, CAFile: ca, TokenFile: token})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	allocator, err := New(client, "control")
	if err != nil {
		t.Fatal(err)
	}
	return allocator, state
}
func TestAllocationLifecycle(t *testing.T) {
	a, s := fixture(t)
	ctx := context.Background()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if len(s.writes) != 5 || s.writes[0] != "POST /api/v1/namespaces" || s.writes[1] != "POST /api/v1/namespaces/tenant-12345678/resourcequotas" {
		t.Fatal("permissions preceded limits")
	}
	if !strings.HasSuffix(s.writes[2], "/rolebindings") || !strings.HasSuffix(s.writes[4], "/clusterrolebindings") {
		t.Fatal("proof must precede cluster access")
	}
	namespace := s.objects["/api/v1/namespaces/tenant-12345678"]
	if kube.String(namespace, "metadata", "labels", "pod-security.kubernetes.io/enforce") != "restricted" {
		t.Fatal("weak Pod security")
	}
	count := len(s.writes)
	s.mu.Unlock()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if len(s.writes) != count {
		t.Fatal("converged resources changed")
	}
	s.mu.Unlock()
	if ready, err := a.Delete(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil || ready {
		t.Fatalf("submitted binding delete is not complete: %v", err)
	}
	s.mu.Lock()
	if _, ok := s.objects["/api/v1/namespaces/tenant-12345678"]; !ok {
		t.Fatal("namespace removed before cluster binding")
	}
	s.mu.Unlock()
	if ready, err := a.Delete(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil || ready {
		t.Fatalf("submitted namespace delete is not complete: %v", err)
	}
	if ready, err := a.Delete(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil || !ready {
		t.Fatalf("deletion did not converge: %v", err)
	}
}
func TestAllocationRejectsInvalidRequestsBeforeIO(t *testing.T) {
	a, s := fixture(t)
	for _, request := range [][3]string{{"unknown", "tenant-12345678", "owner"}, {"tenant", "foreign-12345678", "owner"}, {"tenant", "tenant-short", "owner"}, {"tenant", "tenant-12345678", "bad/owner"}, {"tenant", "tenant-12345678", ""}, {"tenant", "tenant-1234567-", "owner"}} {
		if err := a.Ensure(context.Background(), request[0], request[1], request[2]); err == nil {
			t.Fatal("invalid ensure accepted")
		}
		if _, err := a.Delete(context.Background(), request[0], request[1], request[2]); err == nil {
			t.Fatal("invalid delete accepted")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requests != 0 {
		t.Fatal("invalid request reached API")
	}
}
func TestAllocationRefusesForeignOwner(t *testing.T) {
	a, s := fixture(t)
	ctx := context.Background()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	count := len(s.writes)
	s.mu.Unlock()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-2"); err == nil {
		t.Fatal("foreign namespace adopted")
	}
	if _, err := a.Delete(ctx, "tenant", "tenant-12345678", "owner-2"); err == nil {
		t.Fatal("foreign namespace deleted")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.writes) != count {
		t.Fatal("foreign request made a write")
	}
}
func TestAllocationQuotaFailureDoesNotGrantAccess(t *testing.T) {
	a, s := fixture(t)
	s.mu.Lock()
	s.failQuota = true
	s.mu.Unlock()
	if err := a.Ensure(context.Background(), "tenant", "tenant-12345678", "owner-1"); err == nil {
		t.Fatal("quota failure ignored")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, write := range s.writes {
		if strings.Contains(write, "rolebindings") {
			t.Fatal("access granted without quota")
		}
	}
}
func TestAllocationCleansBindingsAfterNamespaceLoss(t *testing.T) {
	a, s := fixture(t)
	ctx := context.Background()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	delete(s.objects, "/api/v1/namespaces/tenant-12345678")
	s.mu.Unlock()
	if ready, err := a.Delete(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil || ready {
		t.Fatalf("binding not observed before completion: %v", err)
	}
	if ready, err := a.Delete(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil || !ready {
		t.Fatalf("orphan binding not removed: %v", err)
	}
}

// The cluster job has one CPU, bounded memory, and a projected allocator token.
// This test creates no Pod in an allocated namespace.
func TestClusterAllocationLifecycle(t *testing.T) {
	if os.Getenv("STEGO_ALLOCATION_LIVE") != "1" {
		t.Skip("cluster allocation check is disabled")
	}
	control := os.Getenv("STEGO_ALLOCATION_NAMESPACE")
	suffix := os.Getenv("STEGO_ALLOCATION_SUFFIX")
	if len(suffix) != 8 || !dnsLabel.MatchString(suffix) {
		t.Fatal("invalid cluster check suffix")
	}
	client, err := kube.New(kube.Options{ServerURL: "https://kubernetes.default.svc:443", CAFile: "/var/run/stego-kubernetes/ca.crt", TokenFile: "/var/run/stego-kubernetes/token"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	a, err := New(client, control)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	name, owner := "tenant-"+suffix, "owner-"+suffix
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 60*time.Second)
		defer stop()
		for cleanup.Err() == nil {
			done, err := a.Delete(cleanup, "tenant", name, owner)
			if err != nil {
				t.Errorf("cluster cleanup: %v", err)
				return
			}
			if done {
				return
			}
			select {
			case <-cleanup.Done():
			case <-time.After(time.Second):
			}
		}
		t.Error("cluster cleanup did not finish")
	}()
	for i := 0; i < 2; i++ {
		if err := a.Ensure(ctx, "tenant", name, owner); err != nil {
			t.Fatalf("ensure %d: %v", i, err)
		}
	}
	if err := a.Ensure(ctx, "tenant", name, "foreign-owner"); err == nil {
		t.Fatal("foreign owner accepted")
	}
	// Apply the next profile with cluster access removed. Cleanup must not
	// depend on the removed binding still being in the declaration.
	a.config.Profiles[0].Bindings = a.config.Profiles[0].Bindings[:1]
	for {
		err := a.Ensure(ctx, "tenant", name, owner)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrPending) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("binding cleanup timed out")
		case <-time.After(time.Second):
		}
	}
	if _, code, err := client.Request(ctx, http.MethodGet, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"+control+".widget-queue."+name+".1", nil); err != nil || code != 404 {
		t.Fatalf("removed binding still exists: %v", err)
	}
	current, code, err := client.Request(ctx, http.MethodGet, "/api/v1/namespaces/"+name, nil)
	if err != nil || code != 200 || kube.String(current, "metadata", "labels", MarkerLabel) != a.Marker() {
		t.Fatalf("allocated namespace is not observed: %v", err)
	}
	if _, _, err := client.Request(ctx, http.MethodGet, "/api/v1/namespaces/"+name+"/secrets", nil); err == nil {
		t.Fatal("allocator can read workload Secrets")
	}
	for ctx.Err() == nil {
		done, err := a.Delete(ctx, "tenant", name, owner)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	t.Fatal("allocation cleanup timed out")
}

func TestAllocationRemovesOldBindingsAfterRegeneration(t *testing.T) {
	a, s := fixture(t)
	ctx := context.Background()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	// The next declaration removes cluster access and changes the data worker.
	a.config.Profiles[0].Bindings = a.config.Profiles[0].Bindings[:1]
	a.config.Profiles[0].Bindings[0].ServiceAccount = "replacement"
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); !errors.Is(err, ErrPending) {
		t.Fatalf("binding removal must be observed: %v", err)
	}
	// The changed binding is written again: Ensure is pending once more.
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); !errors.Is(err, ErrPending) {
		t.Fatalf("a binding written again must be observed: %v", err)
	}
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for path, object := range s.objects {
		if strings.Contains(path, "/clusterrolebindings/") {
			t.Fatal("removed cluster binding survived regeneration")
		}
		if strings.HasSuffix(path, "-0") {
			subjects := object["subjects"].([]any)
			if subjects[0].(map[string]any)["name"] != "replacement" {
				t.Fatal("old data subject survived regeneration")
			}
		}
	}
}

func TestAllocationRecoversForegroundBindingDeletion(t *testing.T) {
	for _, mode := range []string{"changed", "same", "proof"} {
		t.Run(mode, func(t *testing.T) {
			a, s := fixture(t)
			ctx := context.Background()
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
				t.Fatal(err)
			}
			suffix := "0"
			if mode == "proof" {
				suffix = "proof"
			}
			path := "/apis/rbac.authorization.k8s.io/v1/namespaces/tenant-12345678/rolebindings/stego-" + a.marker + "-" + suffix
			s.mu.Lock()
			oldUID := kube.String(s.objects[path], "metadata", "uid")
			expectedSubject := s.objects[path]["subjects"].([]any)[0].(map[string]any)["name"]
			meta := s.objects[path]["metadata"].(map[string]any)
			meta["deletionTimestamp"] = "2026-09-14T00:00:00Z"
			meta["finalizers"] = []any{"foregroundDeletion"}
			s.mu.Unlock()
			if mode == "changed" {
				a.config.Profiles[0].Bindings[0].ServiceAccount = "replacement"
				expectedSubject = "replacement"
			}
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); !errors.Is(err, ErrPending) {
				t.Fatal("binding removal must be observed", err)
			}
			// A binding written again into a namespace that existed before the
			// call is pending once more, the proof binding too (ST-SUP-Q228 (b)).
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); !errors.Is(err, ErrPending) {
				t.Fatal("a binding written again must be observed", err)
			}
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
				t.Fatal("foreground binding did not recover", err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if kube.String(s.objects[path], "metadata", "uid") == oldUID || kube.String(s.objects[path], "metadata", "deletionTimestamp") != "" {
				t.Fatal("old binding still exists")
			}
			if subjects := s.objects[path]["subjects"].([]any); subjects[0].(map[string]any)["name"] != expectedSubject {
				t.Fatal("replacement binding missing")
			}
		})
	}
}

func TestAllocationPreservesCustomBindingFinalizer(t *testing.T) {
	for _, foreground := range []bool{false, true} {
		t.Run(fmt.Sprint(foreground), func(t *testing.T) {
			a, s := fixture(t)
			ctx := context.Background()
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
				t.Fatal(err)
			}
			path := "/apis/rbac.authorization.k8s.io/v1/namespaces/tenant-12345678/rolebindings/stego-" + a.marker + "-0"
			s.mu.Lock()
			meta := s.objects[path]["metadata"].(map[string]any)
			meta["deletionTimestamp"] = "2026-09-14T00:00:00Z"
			meta["finalizers"] = []any{"example.test/cleanup"}
			if foreground {
				meta["finalizers"] = []any{"foregroundDeletion", "example.test/cleanup"}
			}
			before := len(s.writes)
			s.mu.Unlock()
			a.config.Profiles[0].Bindings[0].ServiceAccount = "replacement"
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); !errors.Is(err, ErrPending) {
				t.Fatal("custom cleanup must remain pending", err)
			}
			if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); !errors.Is(err, ErrPending) {
				t.Fatal("custom cleanup must remain pending on another pass", err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if foreground {
				before++
			}
			if len(s.writes) != before {
				t.Fatal("allocator tried to bypass custom cleanup")
			}
			if values := kube.Nested(s.objects[path], "metadata", "finalizers").([]any); len(values) != 1 || values[0] != "example.test/cleanup" {
				t.Fatal("custom finalizer changed")
			}
		})
	}
}
func TestAllocationDoesNotPruneAnIncompleteSnapshot(t *testing.T) {
	a, s := fixture(t)
	ctx := context.Background()
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.incomplete = true
	count := len(s.writes)
	s.mu.Unlock()
	a.config.Profiles[0].Bindings = a.config.Profiles[0].Bindings[:1]
	if err := a.Ensure(ctx, "tenant", "tenant-12345678", "owner-1"); err == nil {
		t.Fatal("incomplete snapshot accepted")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.writes) != count {
		t.Fatal("incomplete snapshot caused a write")
	}
}

func TestNamespaceIdentityIsSealedWithoutSecretAccess(t *testing.T) {
	a, s := fixture(t)
	ctx := context.Background()
	name := "tenant-12345678"
	if err := a.RequireNamespace(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
		t.Fatal("missing allocation was not pending", err)
	}
	if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
		t.Fatal(err)
	}
	if err := a.RequireNamespace(ctx, "tenant", name, "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	ns := s.objects["/api/v1/namespaces/"+name]
	record := kube.Object{"apiVersion": "v1", "kind": "ConfigMap", "immutable": true, "metadata": map[string]any{"name": "key-identity", "uid": "record", "resourceVersion": "1", "labels": kube.Nested(ns, "metadata", "labels")}, "data": map[string]any{"linked_id": "gateway-1", "fingerprint": "gateway-1:public-hash"}}
	s.objects["/api/v1/namespaces/"+name+"/configmaps/key-identity"] = record
	s.mu.Unlock()
	if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if kube.String(ns, "metadata", "annotations", "example.test/fingerprint") != "gateway-1:public-hash" {
		t.Fatal("identity was not sealed")
	}
	count := len(s.writes)
	record["data"].(map[string]any)["fingerprint"] = "replacement"
	s.mu.Unlock()
	if err := a.Ensure(ctx, "tenant", name, "owner-1"); err == nil {
		t.Fatal("sealed identity changed")
	}
	s.mu.Lock()
	if len(s.writes) != count {
		t.Fatal("conflicting record caused a write")
	}
	delete(s.objects, "/api/v1/namespaces/"+name+"/configmaps/key-identity")
	s.mu.Unlock()
	if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if kube.String(ns, "metadata", "annotations", "example.test/fingerprint") != "gateway-1:public-hash" {
		t.Fatal("lost record removed the seal")
	}
}

func TestExternalSubjectNamespace(t *testing.T) {
	a, s := fixture(t)
	b := &a.config.Profiles[0].Bindings[0]
	b.Namespace = "external"
	b.ExternalNamespace = "operator-system"
	if err := a.Ensure(context.Background(), "tenant", "tenant-12345678", "owner-1"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	object := s.objects["/apis/rbac.authorization.k8s.io/v1/namespaces/tenant-12345678/rolebindings/stego-"+a.marker+"-0"]
	subjects, ok := object["subjects"].([]any)
	if !ok || len(subjects) != 1 {
		t.Fatal("subject missing")
	}
	subject := subjects[0].(map[string]any)
	if kube.String(subject, "namespace") != "operator-system" || kube.String(subject, "name") != "widget-data" {
		t.Fatal("external subject was rebound to control or allocated namespace")
	}
}

// mergeNetworkFields follows JSON Merge Patch deletion and replacement rules.
func mergeNetworkFields(current, patch map[string]any) {
	for key, value := range patch {
		if value == nil {
			delete(current, key)
			continue
		}
		if fields, ok := value.(map[string]any); ok {
			target, ok := current[key].(map[string]any)
			if !ok {
				target = map[string]any{}
				current[key] = target
			}
			mergeNetworkFields(target, fields)
		} else {
			current[key] = value
		}
	}
}

func TestAllocationEnsureWritesTheDeclaredProfile(t *testing.T) {
	t.Run("ST-SUP-RC26-OC01-T01 Ensure for a declared profile writes that profile's namespace, quota, accounts, bindings and network rules", func(t *testing.T) {
		a, s := fixture(t)
		// The declaration of allocationContext, with two managed accounts and one network rule added in the configuration.
		a.config.Profiles[0].ServiceAccounts = []string{"gateway", "reader"}
		a.config.Profiles[0].NetworkIsolation = true
		a.config.Profiles[0].NetworkPeers = []networkPeer{{Direction: "ingress", Namespace: "control", PodLabel: "app", PodValue: "widget", Protocol: "TCP", Port: 8443}}
		p := a.config.Profiles[0]
		const name = "tenant-12345678"
		if err := a.Ensure(context.Background(), "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		namespace, ok := s.objects["/api/v1/namespaces/"+name]
		if !ok || !strings.HasPrefix(kube.String(namespace, "metadata", "name"), "tenant-") {
			t.Fatal("no namespace with the profile prefix")
		}
		if kube.String(namespace, "metadata", "labels", "example.test/owner") != "owner-1" || kube.String(namespace, "metadata", "labels", ProfileLabel) != "tenant" {
			t.Fatal("namespace lacks the owner or the profile")
		}
		quota := s.objects["/api/v1/namespaces/"+name+"/resourcequotas/stego-allocation"]
		hard, _ := kube.Nested(quota, "spec", "hard").(map[string]any)
		want := map[string]string{"pods": "1", "limits.cpu": "1", "limits.memory": "256Mi", "limits.ephemeral-storage": "128Mi", "requests.storage": "1Gi"}
		if len(hard) != len(want) {
			t.Fatalf("quota %v, want %v", hard, want)
		}
		for key, value := range want {
			if hard[key] != value {
				t.Fatalf("quota %v, want %v", hard, want)
			}
		}
		for _, alias := range []string{"gateway", "reader"} {
			account := s.objects["/api/v1/namespaces/"+name+"/serviceaccounts/"+a.serviceAccountName(p, "owner-1", alias)]
			if account == nil || account["automountServiceAccountToken"] != false {
				t.Fatalf("managed account %s missing or mounts its token", alias)
			}
		}
		subject := func(binding kube.Object) (string, string, string) {
			subjects, _ := binding["subjects"].([]any)
			if len(subjects) != 1 {
				return "", "", ""
			}
			entry, _ := subjects[0].(map[string]any)
			return kube.String(binding, "roleRef", "name"), kube.String(entry, "name"), kube.String(entry, "namespace")
		}
		data := s.objects["/apis/rbac.authorization.k8s.io/v1/namespaces/"+name+"/rolebindings/stego-"+a.marker+"-0"]
		if role, account, ns := subject(data); role != "control.widget-queue.data" || account != "widget-data" || ns != "control" {
			t.Fatalf("data binding is %s to %s/%s", role, ns, account)
		}
		review := s.objects["/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/control.widget-queue."+name+".1"]
		if role, account, ns := subject(review); role != "control.widget-queue.review" || account != a.serviceAccountName(p, "owner-1", "gateway") || ns != name {
			t.Fatalf("review binding is %s to %s/%s", role, ns, account)
		}
		policy := s.objects["/apis/networking.k8s.io/v1/namespaces/"+name+"/networkpolicies/stego-allocation"]
		ingress, _ := kube.Nested(policy, "spec", "ingress").([]any)
		if len(ingress) != 1 {
			t.Fatalf("network rules %v", kube.Nested(policy, "spec"))
		}
		rule, _ := ingress[0].(map[string]any)
		from, _ := rule["from"].([]any)
		ports, _ := rule["ports"].([]any)
		if len(from) != 1 || len(ports) != 1 {
			t.Fatalf("network rule %v", rule)
		}
		target, _ := from[0].(map[string]any)
		port, _ := ports[0].(map[string]any)
		if kube.String(target, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "control" || kube.String(target, "podSelector", "matchLabels", "app") != "widget" || port["protocol"] != "TCP" || fmt.Sprint(port["port"]) != "8443" {
			t.Fatalf("network rule %v", rule)
		}
	})
}

// seedNamespace puts a live namespace with these labels in the fake API, as another writer would leave it.
func seedNamespace(s *api, name string, labels map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects["/api/v1/namespaces/"+name] = kube.Object{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": name, "uid": "uid-seed", "resourceVersion": "1", "labels": labels}}
}

func TestAllocationNamespaceOwnership(t *testing.T) {
	const name = "tenant-12345678"
	t.Run("ST-SUP-RC26-OC02-T01 Every namespace the allocator writes carries its owner and the installation marker", func(t *testing.T) {
		a, s := fixture(t)
		batch := a.config.Profiles[0]
		batch.Name, batch.Prefix = "batch", "batch-"
		a.config.Profiles = append(a.config.Profiles, batch)
		want := map[string]string{"tenant-12345678": "owner-1", "tenant-87654321": "owner-2", "batch-12345678": "owner-1", "batch-87654321": "owner-2"}
		for namespace, owner := range want {
			if err := a.Ensure(context.Background(), strings.TrimSuffix(strings.SplitAfter(namespace, "-")[0], "-"), namespace, owner); err != nil {
				t.Fatal(namespace, err)
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		seen := 0
		for key, object := range s.objects {
			namespace := strings.TrimPrefix(key, "/api/v1/namespaces/")
			if namespace == key || strings.Contains(namespace, "/") {
				continue
			}
			seen++
			if owner, ok := want[namespace]; !ok || kube.String(object, "metadata", "labels", "example.test/owner") != owner {
				t.Errorf("namespace %s has owner %q", namespace, kube.String(object, "metadata", "labels", "example.test/owner"))
			}
			if a.Marker() == "" || kube.String(object, "metadata", "labels", MarkerLabel) != a.Marker() {
				t.Errorf("namespace %s has marker %q, want %q", namespace, kube.String(object, "metadata", "labels", MarkerLabel), a.Marker())
			}
		}
		if seen != len(want) {
			t.Fatalf("%d namespaces, want %d", seen, len(want))
		}
	})
	t.Run("ST-SUP-RC26-OC02-T02 A write to a namespace of another owner is refused", func(t *testing.T) {
		a, s := fixture(t)
		seedNamespace(s, name, map[string]any{MarkerLabel: a.Marker(), ProfileLabel: "tenant", "example.test/owner": "owner-a", "app.kubernetes.io/managed-by": "widget"})
		err := a.Ensure(context.Background(), "tenant", name, "owner-b")
		if err == nil || !strings.Contains(err.Error(), "different owner") {
			t.Fatalf("Ensure for another owner: %v", err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.writes) != 0 {
			t.Fatalf("writes %v", s.writes)
		}
	})
	t.Run("ST-SUP-RC26-OC02-T03 A deletion of a namespace of another owner is refused", func(t *testing.T) {
		a, s := fixture(t)
		seedNamespace(s, name, map[string]any{MarkerLabel: a.Marker(), ProfileLabel: "tenant", "example.test/owner": "owner-a", "app.kubernetes.io/managed-by": "widget"})
		if _, err := a.Delete(context.Background(), "tenant", name, "owner-b"); err == nil {
			t.Fatal("deletion for another owner accepted")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, write := range s.writes {
			if strings.HasPrefix(write, "DELETE ") {
				t.Fatalf("delete request %s", write)
			}
		}
		if _, ok := s.objects["/api/v1/namespaces/"+name]; !ok {
			t.Fatal("namespace removed")
		}
	})
	t.Run("ST-SUP-RC26-OC02-T04 A namespace of the same name under another owner is an error, never a success", func(t *testing.T) {
		a, s := fixture(t)
		seedNamespace(s, name, map[string]any{"example.test/owner": "owner-a"})
		if err := a.Ensure(context.Background(), "tenant", name, "owner-b"); err == nil || errors.Is(err, ErrPending) {
			t.Fatalf("Ensure: %v", err)
		}
		if err := a.RequireNamespace(context.Background(), "tenant", name, "owner-b"); err == nil || errors.Is(err, ErrPending) {
			t.Fatalf("RequireNamespace: %v", err)
		}
	})
}

func TestAllocationPendingUntilComplete(t *testing.T) {
	const name = "tenant-12345678"
	namespacePath := "/api/v1/namespaces/" + name
	t.Run("ST-SUP-RC26-OC03-T01 An allocation whose namespace is absent or being deleted is pending", func(t *testing.T) {
		a, s := fixture(t)
		if err := a.RequireNamespace(context.Background(), "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("absent namespace: %v", err)
		}
		if err := a.Ensure(context.Background(), "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		s.objects[namespacePath]["metadata"].(map[string]any)["deletionTimestamp"] = "2026-11-28T00:00:00Z"
		s.mu.Unlock()
		if err := a.RequireNamespace(context.Background(), "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("deleting namespace: %v", err)
		}
	})
	t.Run("ST-SUP-RC26-OC03-T02 An allocation whose binding is absent or being deleted is pending", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		p := a.config.Profiles[0]
		collection, binding := a.bindingObject(p, name, 0, kube.Owner{p.OwnerLabel: "owner-1"})
		path := collection + "/" + kube.String(binding, "metadata", "name")
		s.mu.Lock()
		if s.objects[path] == nil {
			s.mu.Unlock()
			t.Fatal("the first binding is missing after Ensure:", path)
		}
		s.objects[path]["metadata"].(map[string]any)["deletionTimestamp"] = "2026-11-28T00:00:00Z"
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("binding being deleted: %v", err)
		}
		s.mu.Lock()
		delete(s.objects, path)
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("binding absent: %v", err)
		}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatalf("every binding present: %v", err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !kube.Contains(s.objects[path], binding) || kube.String(s.objects[path], "metadata", "deletionTimestamp") != "" {
			t.Fatal("the binding is not present and active after the pending calls")
		}
		proofPath := "/apis/rbac.authorization.k8s.io/v1/namespaces/" + name + "/rolebindings/stego-" + a.marker + "-proof"
		if s.objects[proofPath] == nil {
			t.Fatal("the proof binding is missing after Ensure:", proofPath)
		}
		// ST-SUP-Q228 (b): the proof binding and a declared binding are both absent.
		delete(s.objects, path)
		delete(s.objects, proofPath)
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			s.mu.Lock()
			t.Fatalf("proof and binding absent from an existing namespace: %v", err)
		}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			s.mu.Lock()
			t.Fatalf("every binding present again: %v", err)
		}
		s.mu.Lock()
		if s.objects[path] == nil || s.objects[proofPath] == nil {
			t.Fatal("the bindings are not written again")
		}
		// Only the proof binding is absent.
		delete(s.objects, proofPath)
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			s.mu.Lock()
			t.Fatalf("proof binding absent from an existing namespace: %v", err)
		}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			s.mu.Lock()
			t.Fatalf("proof binding present again: %v", err)
		}
		s.mu.Lock()
	})
	t.Run("ST-SUP-RC26-OC03-T02 An interrupted first allocation is pending once", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		// Keep only the namespace: the first call stopped after the namespace write.
		s.mu.Lock()
		for path := range s.objects {
			if strings.Contains(path, "/rolebindings/") || strings.HasPrefix(path, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/") {
				delete(s.objects, path)
			}
		}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("every binding absent from an existing namespace: %v", err)
		}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatalf("every binding present: %v", err)
		}
	})
	t.Run("ST-SUP-Q228 (c) A concurrent call for the same name gives a binding written again as pending", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		p := a.config.Profiles[0]
		collection, binding := a.bindingObject(p, name, 0, kube.Owner{p.OwnerLabel: "owner-1"})
		path := collection + "/" + kube.String(binding, "metadata", "name")
		// sec-45 L1: this call read the namespace as absent before another call
		// for the same name created it with its bindings, and then the bindings
		// were removed. The create of this call then finds the namespace.
		s.mu.Lock()
		for key := range s.objects {
			if strings.Contains(key, "/rolebindings/") || strings.HasPrefix(key, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/") {
				delete(s.objects, key)
			}
		}
		hidden := false
		s.respond = func(r *http.Request) int {
			if r.Method == http.MethodGet && r.URL.Path == namespacePath && !hidden {
				hidden = true
				return http.StatusNotFound
			}
			return 0
		}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("bindings written again after another call created the namespace: %v", err)
		}
		s.mu.Lock()
		if !hidden || s.objects[path] == nil {
			s.mu.Unlock()
			t.Fatal("the namespace read was not answered as absent, or the binding is not written again")
		}
		s.respond = nil
		// The namespace is absent, but a binding of an earlier call is there:
		// the create of this call is no first allocation either.
		delete(s.objects, namespacePath)
		delete(s.objects, path)
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("binding written again next to a binding of an earlier call: %v", err)
		}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatalf("every binding present: %v", err)
		}
		// sec-48 L-c (L1d): the namespace and every declared binding are absent, and only the proof binding of an
		// earlier call is there: the create of this call is no first allocation.
		proofPath := "/apis/rbac.authorization.k8s.io/v1/namespaces/" + name + "/rolebindings/stego-" + a.marker + "-proof"
		s.mu.Lock()
		if s.objects[proofPath] == nil || len(p.Bindings) == 0 {
			s.mu.Unlock()
			t.Fatal("the proof binding or a declared binding is missing:", proofPath, len(p.Bindings))
		}
		delete(s.objects, namespacePath)
		for i := range p.Bindings {
			declared, object := a.bindingObject(p, name, i, kube.Owner{p.OwnerLabel: "owner-1"})
			delete(s.objects, declared+"/"+kube.String(object, "metadata", "name"))
		}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); !errors.Is(err, ErrPending) {
			t.Fatalf("bindings written again next to the proof binding of an earlier call: %v", err)
		}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatalf("every binding present again: %v", err)
		}
		// sec-48 L-c (L1e): the create answer is a namespace with the labels of another owner; Ensure stops there
		// and writes nothing into it.
		c, cs := fixture(t)
		cs.mu.Lock()
		cs.answerCreate = func(path string, body kube.Object) kube.Object {
			if path != "/api/v1/namespaces" {
				return nil
			}
			encoded, _ := json.Marshal(body)
			var answer kube.Object
			if json.Unmarshal(encoded, &answer) != nil {
				return nil
			}
			answer["metadata"].(map[string]any)["labels"].(map[string]any)[p.OwnerLabel] = "owner-2"
			return answer
		}
		cs.mu.Unlock()
		if err := c.Ensure(ctx, "tenant", name, "owner-1"); err == nil || !strings.Contains(err.Error(), "different object") {
			t.Fatalf("a create answer with the labels of another owner: %v", err)
		}
		cs.mu.Lock()
		if last := cs.writes[len(cs.writes)-1]; last != "POST /api/v1/namespaces" {
			cs.mu.Unlock()
			t.Fatalf("Ensure wrote %q after a create answer of another owner", last)
		}
		cs.mu.Unlock()
		// A first allocation, with no binding there, is not pending.
		b, _ := fixture(t)
		if err := b.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatalf("first allocation: %v", err)
		}
	})
	t.Run("ST-SUP-RC26-OC03-T04 A worker checks an allocation's identity without a write", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		a.config.Profiles[0].ServiceAccounts = []string{"gateway"}
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		writes := len(s.writes)
		uid := kube.String(s.objects[namespacePath], "metadata", "uid")
		s.mu.Unlock()
		if err := a.RequireNamespace(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		if got, err := a.NamespaceUID(ctx, "tenant", name, "owner-1"); err != nil || uid == "" || got != uid {
			t.Fatalf("NamespaceUID %q, %v, want %q", got, err, uid)
		}
		if got, err := a.RequireServiceAccount(ctx, "tenant", name, "owner-1", "gateway"); err != nil || got != a.serviceAccountName(a.config.Profiles[0], "owner-1", "gateway") {
			t.Fatalf("RequireServiceAccount %q, %v", got, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.writes) != writes {
			t.Fatalf("checks wrote %v", s.writes[writes:])
		}
	})
}

func TestAllocationIdentitySeal(t *testing.T) {
	t.Run("ST-SUP-RC26-OC04-T01 Identity labels and annotations are copied once from the consumer's record", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		const name = "tenant-12345678"
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		namespace := s.objects["/api/v1/namespaces/"+name]
		s.objects["/api/v1/namespaces/"+name+"/configmaps/key-identity"] = kube.Object{"apiVersion": "v1", "kind": "ConfigMap", "immutable": true, "metadata": map[string]any{"name": "key-identity", "uid": "record", "resourceVersion": "1", "labels": kube.Nested(namespace, "metadata", "labels")}, "data": map[string]any{"linked_id": "consumer-7", "fingerprint": "consumer-7:public-hash"}}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		if kube.String(namespace, "metadata", "labels", "example.test/linked-id") != "consumer-7" || kube.String(namespace, "metadata", "annotations", "example.test/fingerprint") != "consumer-7:public-hash" {
			s.mu.Unlock()
			t.Fatalf("namespace metadata %v", namespace["metadata"])
		}
		patches := 0
		for _, write := range s.writes {
			if write == "PATCH /api/v1/namespaces/"+name {
				patches++
			}
		}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		again := 0
		for _, write := range s.writes {
			if write == "PATCH /api/v1/namespaces/"+name {
				again++
			}
		}
		if patches != 1 || again != 1 {
			t.Fatalf("identity copied %d times, then %d times, want once", patches, again)
		}
	})
	t.Run("ST-SUP-RC26-OC04-T02 A later identity value that differs is an error, never an overwrite", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		const name = "tenant-12345678"
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		record := "/api/v1/namespaces/" + name + "/configmaps/key-identity"
		s.mu.Lock()
		namespace := s.objects["/api/v1/namespaces/"+name]
		s.objects[record] = kube.Object{"apiVersion": "v1", "kind": "ConfigMap", "immutable": true, "metadata": map[string]any{"name": "key-identity", "uid": "record", "resourceVersion": "1", "labels": kube.Nested(namespace, "metadata", "labels")}, "data": map[string]any{"linked_id": "consumer-7", "fingerprint": "consumer-7:public-hash"}}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		for _, change := range []struct{ field, value, group, key, want string }{
			{"linked_id", "consumer-8", "labels", "example.test/linked-id", "consumer-7"},
			{"fingerprint", "consumer-7:other-hash", "annotations", "example.test/fingerprint", "consumer-7:public-hash"},
		} {
			s.mu.Lock()
			data := map[string]any{"linked_id": "consumer-7", "fingerprint": "consumer-7:public-hash"}
			data[change.field] = change.value
			s.objects[record] = kube.Object{"apiVersion": "v1", "kind": "ConfigMap", "immutable": true, "metadata": map[string]any{"name": "key-identity", "uid": "record-2", "resourceVersion": "2", "labels": kube.Nested(namespace, "metadata", "labels")}, "data": data}
			writes := len(s.writes)
			s.mu.Unlock()
			err := a.Ensure(ctx, "tenant", name, "owner-1")
			if err == nil || errors.Is(err, ErrPending) || !strings.Contains(err.Error(), change.key) {
				t.Fatalf("changed %s: err %v, want an error that names %s", change.field, err, change.key)
			}
			s.mu.Lock()
			current := s.objects["/api/v1/namespaces/"+name]
			got := kube.String(current, "metadata", change.group, change.key)
			for _, write := range s.writes[writes:] {
				if strings.Contains(write, "/api/v1/namespaces/"+name) && !strings.Contains(write, "/api/v1/namespaces/"+name+"/") {
					s.mu.Unlock()
					t.Fatalf("changed %s: namespace written again: %s", change.field, write)
				}
			}
			s.mu.Unlock()
			if got != change.want {
				t.Fatalf("changed %s: %s %s = %q, want %q", change.field, change.group, change.key, got, change.want)
			}
		}
	})
}

// deleteAll calls Delete until it is done, at most limit times.
func deleteAll(t *testing.T, a *Allocator, name, owner string, limit int) {
	t.Helper()
	for i := 0; i < limit; i++ {
		done, err := a.Delete(context.Background(), "tenant", name, owner)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			return
		}
	}
	t.Fatalf("Delete not done after %d calls", limit)
}

func TestAllocationRelease(t *testing.T) {
	const name = "tenant-12345678"
	namespacePath := "/api/v1/namespaces/" + name
	t.Run("ST-SUP-RC26-OC06-T01 Release removes the cluster role bindings before the namespace", func(t *testing.T) {
		a, s := fixture(t)
		if err := a.Ensure(context.Background(), "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		before := len(s.writes)
		bindings := 0
		for path := range s.objects {
			if strings.HasPrefix(path, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/") {
				bindings++
			}
		}
		s.mu.Unlock()
		if bindings == 0 {
			t.Fatal("the fixture allocation has no ClusterRoleBinding")
		}
		deleteAll(t, a, name, "owner-1", 4)
		s.mu.Lock()
		defer s.mu.Unlock()
		namespaceAt, deleted := -1, 0
		for i, write := range s.writes[before:] {
			switch {
			case write == "DELETE "+namespacePath:
				namespaceAt = i
			case strings.HasPrefix(write, "DELETE /apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"):
				deleted++
				if namespaceAt >= 0 {
					t.Fatalf("%s after the namespace delete", write)
				}
			}
		}
		if namespaceAt < 0 || deleted != bindings {
			t.Fatalf("namespace delete at %d, %d of %d ClusterRoleBinding deletes: %v", namespaceAt, deleted, bindings, s.writes[before:])
		}
	})
	t.Run("ST-SUP-RC26-OC06-T02 Release is pending while a cluster role binding is still present", func(t *testing.T) {
		a, s := fixture(t)
		if err := a.Ensure(context.Background(), "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		kept := 0
		for path, object := range s.objects {
			if strings.HasPrefix(path, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/") && kept == 0 {
				object["metadata"].(map[string]any)["finalizers"] = []any{"example.test/cleanup"}
				kept++
			}
		}
		before := len(s.writes)
		s.mu.Unlock()
		if kept != 1 {
			t.Fatal("the fixture allocation has no ClusterRoleBinding")
		}
		for i := 0; i < 3; i++ {
			done, err := a.Delete(context.Background(), "tenant", name, "owner-1")
			if err != nil || done {
				t.Fatalf("Delete %d: done %v, err %v, want pending with no error", i, done, err)
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, write := range s.writes[before:] {
			if write == "DELETE "+namespacePath {
				t.Fatal("namespace deleted while a ClusterRoleBinding is present")
			}
		}
		if s.objects[namespacePath] == nil {
			t.Fatal("namespace gone while a ClusterRoleBinding is present")
		}
	})
	t.Run("ST-SUP-RC26-OC06-T03 Release deletes the namespace only as its owner", func(t *testing.T) {
		a, s := fixture(t)
		if err := a.Ensure(context.Background(), "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		before := len(s.writes)
		s.mu.Unlock()
		for i := 0; i < 2; i++ {
			if done, err := a.Delete(context.Background(), "tenant", name, "owner-2"); err == nil || done {
				t.Fatalf("Delete as another owner: done %v, err %v, want an error", done, err)
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.writes) != before || s.objects[namespacePath] == nil {
			t.Fatalf("Delete as another owner wrote %v", s.writes[before:])
		}
	})
	t.Run("ST-SUP-RC26-OC06-T04 Cleanup is complete only when the namespace is gone", func(t *testing.T) {
		a, s := fixture(t)
		ctx := context.Background()
		if err := a.Ensure(ctx, "tenant", name, "owner-1"); err != nil {
			t.Fatal(err)
		}
		deleteAll(t, a, name, "owner-1", 4)
		if gone, err := a.NamespaceGone(ctx, "tenant", name, "owner-1"); err != nil || !gone {
			t.Fatalf("NamespaceGone after release: %v %v", gone, err)
		}
		// The fake API does not cascade: remove what Kubernetes removes with the namespace.
		s.mu.Lock()
		for path := range s.objects {
			if strings.Contains(path, "/namespaces/"+name+"/") {
				delete(s.objects, path)
			}
		}
		s.mu.Unlock()
		if err := a.Ensure(ctx, "tenant", name, "owner-2"); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		before := len(s.writes)
		s.mu.Unlock()
		if gone, err := a.NamespaceGone(ctx, "tenant", name, "owner-1"); gone || err == nil || !strings.Contains(err.Error(), "different identity") {
			t.Fatalf("NamespaceGone with another owner's namespace: %v %v, want false and an error that names the different identity", gone, err)
		}
		if done, err := a.Delete(ctx, "tenant", name, "owner-1"); done || err == nil || !strings.Contains(err.Error(), "different owner") {
			t.Fatalf("Delete with another owner's namespace: %v %v, want false and an error that names the different owner", done, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.writes) != before {
			t.Fatalf("writes after the namespace changed owner: %v", s.writes[before:])
		}
	})
}
