package check

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"example.com/shop/out/commands"
	shop "example.com/shop/out/grpcapi/pb/shop/v1"
)

// TestGRPCGuests runs the service with guests over gRPC. The service runs with no relay, so the check writes the share and
// its tuple, which an acceptance writes in one transaction.
func TestGRPCGuests(t *testing.T) {
	s := start(t)
	owner := s.as("u-"+uuid.NewString()[:8], "t-"+uuid.NewString()[:8])
	s.provisioned(owner)
	shared, hidden := s.order(owner, "a1", true), s.order(owner, "b2", true)
	guest := s.as("u-"+uuid.NewString()[:8], owner.tenant.ID())
	resourceID, err := authz.ResourceID(owner.tenant, shared)
	must(t, err)
	partner := func(operation v1.RelationshipUpdate_Operation) {
		t.Helper()
		_, err := v1.NewPermissionsServiceClient(s.spice).WriteRelationships(s.ctx, &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{Operation: operation,
			Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "order", ObjectId: resourceID}, Relation: "partner",
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: authz.GuestType, ObjectId: guest.subject}}}}}})
		must(t, err)
	}
	_, err = s.admin.Exec(`INSERT INTO stego_shares (tenant_id, entity, row_id, person, relation, member, invitation_id) VALUES ($1, 'Order', $2, $3, 'partner', false, gen_random_uuid())`,
		owner.tenant.ID(), shared, "user:"+guest.subject)
	must(t, err)
	partner(v1.RelationshipUpdate_OPERATION_TOUCH)

	// The calls of the guest: s.rpc would make them a member.
	call := func(tenantID, key string) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
		pairs := []string{"authorization", "Bearer " + guest.token, tenant.MetadataKey, tenantID}
		if key != "" {
			pairs = append(pairs, "idempotency-key", `"`+key+`"`)
		}
		return metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...)), cancel
	}
	read := func(tenantID, order string) (*shop.OrderSummary, error) {
		ctx, cancel := call(tenantID, "")
		defer cancel()
		return s.shop.GetOrderSummary(ctx, &shop.GetOrderSummaryRequest{OrderId: order})
	}
	note := func(order, key string) error {
		ctx, cancel := call(owner.tenant.ID(), key)
		defer cancel()
		_, err := s.shop.AddNote(ctx, &commands.AddNoteRequest{OrderId: order, Text: "of the guest"})
		return err
	}
	watch := func() (ids []string, err error) {
		ctx, cancel := call(owner.tenant.ID(), "")
		defer cancel()
		stream, err := s.shop.WatchOrders(ctx, &shop.WatchOrdersRequest{})
		for err == nil {
			var message *shop.OrderSummary
			if message, err = stream.Recv(); err == nil {
				ids = append(ids, message.GetId())
			}
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return ids, err
	}
	notes := func() int {
		return count(t, s.admin, "SELECT count(*) FROM notes WHERE text = 'of the guest'")
	}

	t.Run("ST-SUP-RP04-LC23-T16 Over gRPC a guest reads the shared row, streams it alone and writes under it, gets the same answer for a hidden and for a missing row, and nothing after the end", func(t *testing.T) {
		s.t = t
		// The tuple of the share goes to SpiceDB with no relay, so the service knows no position to wait for, and for a short
		// time SpiceDB may answer at a revision from before it or after it. The guest has the row when each read and each
		// stream of two seconds gives it.
		since := time.Now()
		for deadline := since.Add(30 * time.Second); time.Since(since) < 2*time.Second; time.Sleep(100 * time.Millisecond) {
			got, err := read(owner.tenant.ID(), shared)
			ids, streamed := watch()
			if err != nil || got.GetSku() != "a1" || streamed != nil || len(ids) != 1 {
				since = time.Now()
			}
			if time.Now().After(deadline) {
				t.Fatalf("the guest reads %v, %v, and streams %v, %v", got, err, ids, streamed)
			}
		}
		key := "k-" + uuid.NewString()
		if err := note(shared, key); err != nil || notes() != 1 {
			t.Errorf("the note of the guest gave %v and %d notes", err, notes())
		}
		if ids, err := watch(); err != nil || len(ids) != 1 || ids[0] != shared {
			t.Errorf("the stream gave %v, %v, want the shared order", ids, err)
		}
		missing := uuid.NewString()
		_, ofHidden := read(owner.tenant.ID(), hidden)
		_, ofMissing := read(owner.tenant.ID(), missing)
		wantCode(t, ofHidden, codes.NotFound, "the read of a hidden order")
		if ofHidden.Error() != ofMissing.Error() {
			t.Errorf("a hidden order gives %v, and a missing one %v", ofHidden, ofMissing)
		}
		ofHidden, ofMissing = note(hidden, "k-"+uuid.NewString()), note(missing, "k-"+uuid.NewString())
		wantCode(t, ofHidden, codes.NotFound, "a note on a hidden order")
		if ofHidden.Error() != ofMissing.Error() || notes() != 1 {
			t.Errorf("a note on a hidden order gives %v, and on a missing one %v, with %d notes", ofHidden, ofMissing, notes())
		}
		ctx, cancel := call(owner.tenant.ID(), "k-"+uuid.NewString())
		_, err := s.shop.PlaceOrder(ctx, &commands.PlaceOrderRequest{Sku: "g0", Qty: 1, Email: "g0@example.com", NoteOn: shared, Note: "of the guest"})
		cancel()
		wantCode(t, err, codes.NotFound, "the command of the whole tenant")

		// The choice of the tenant closes it for the guest as the end does, and opens it again with the same share.
		closed := func(what string) {
			t.Helper()
			for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
				_, err := read(owner.tenant.ID(), shared)
				if status.Code(err) == codes.PermissionDenied && status.Convert(err).Message() == "tenant.not_provisioned" {
					return
				}
				if err == nil {
					t.Errorf("after %s the guest reads the order", what)
				}
				if time.Now().After(deadline) {
					t.Fatalf("after %s the read gives %v", what, err)
				}
			}
		}
		_, err = s.admin.Exec("UPDATE stego_guest_choices SET allowed = false")
		must(t, err)
		if ids, _ := watch(); len(ids) != 0 {
			t.Errorf("right after the change the stream sent %v", ids)
		}
		closed("the change of the choice")
		_, err = s.admin.Exec("UPDATE stego_guest_choices SET allowed = true")
		must(t, err)
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if ids, err := watch(); err == nil && len(ids) == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the guest does not come back")
			}
		}

		// The end, as the route of it writes it, closes the tenant for the guest: no call reaches a handler, and the key of
		// before gives no answer.
		_, err = s.admin.Exec("DELETE FROM stego_shares")
		must(t, err)
		partner(v1.RelationshipUpdate_OPERATION_DELETE)
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			_, err := read(owner.tenant.ID(), shared)
			if status.Code(err) == codes.PermissionDenied && status.Convert(err).Message() == "tenant.not_provisioned" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after the end the read gives %v", err)
			}
		}
		wantCode(t, note(shared, key), codes.PermissionDenied, "the command of before, sent again")
		ids, err := watch()
		wantCode(t, err, codes.PermissionDenied, "the stream after the end")
		if len(ids) != 0 {
			t.Errorf("the stream after the end sent %v", ids)
		}
		request, err := http.NewRequest(http.MethodGet, s.base+"/api/shop/v1/orders/"+shared+"/summary", nil)
		must(t, err)
		request.Header.Set("Authorization", "Bearer "+guest.token)
		request.Header.Set(tenant.Header, owner.tenant.ID())
		response, err := http.DefaultClient.Do(request)
		must(t, err)
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Errorf("after the end HTTP answers %d, want 403 as gRPC does", response.StatusCode)
		}
	})
}
