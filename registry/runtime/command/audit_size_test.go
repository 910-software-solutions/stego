package command

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

func TestAuditSize(t *testing.T) {
	e := newEnv(t)
	cmd := e.command("keep-customer", nil, e.customerE)
	// The sequence counts each statement that writes a row, also in a transaction that rolls back.
	e.exec(`CREATE SEQUENCE customer_writes`)
	e.exec(`CREATE FUNCTION count_customer_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM nextval('public.customer_writes'); RETURN NEW; END $$`)
	e.exec(`CREATE TRIGGER count_writes BEFORE INSERT OR UPDATE ON customers FOR EACH ROW EXECUTE FUNCTION count_customer_write()`)
	writes := func() int {
		return e.count(`SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM customer_writes`)
	}
	fills := 0
	// Each request has an ID of its own, as in a service: a read is refused after a Record of the same request.
	request := func() Request {
		r := e.request("t1", u7(t), "", `{}`)
		r.RequestID = NewID()
		return r
	}
	create := func(id, name, email string) error {
		_, err := e.runOn(e.rt, cmd, request(), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			fills++
			_, err := repo(t, h, e.customerE).Create(ctx, customer{ID: id, Name: name, Email: email})
			return idempotency.Response{Status: http.StatusCreated}, err
		})
		return err
	}
	update := func(id, name string) error {
		_, err := e.runOn(e.rt, cmd, request(), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			fills++
			r := repo(t, h, e.customerE)
			c, err := r.GetForUpdate(ctx, id)
			if err != nil {
				return idempotency.Response{}, err
			}
			v := c.Value()
			v.Name = name
			_, err = r.Update(ctx, c, v)
			return idempotency.Response{Status: http.StatusOK}, err
		})
		return err
	}
	text := func(n int) string { return strings.Repeat("a", n) }

	t.Run("ST-SUP-RP05-LC14-T04 A change that its audit record cannot hold is refused with 413, the limit and the field before the row is written", func(t *testing.T) {
		for _, c := range []struct {
			id, name, email string
		}{{"fits", text(510_000), "a@mark.example"}, {"personal", "Ann", text(600_000)}} {
			if err := create(c.id, c.name, c.email); err != nil {
				t.Fatalf("the create of %s gave %v", c.id, err)
			}
		}
		if err := create("small", text(340_000), "a@mark.example"); err != nil {
			t.Fatal(err)
		}
		if err := update("small", strings.Repeat("b", 340_000)); err != nil {
			t.Fatalf("the update that fits gave %v", err)
		}
		before, events := writes(), e.count("SELECT count(*) FROM "+audit.RecordSchema+"."+audit.EventsTable+" WHERE action = 'keep-customer'")
		if before != 4 {
			t.Fatalf("%d writes of a row, want 4", before)
		}
		fills = 0
		for name, err := range map[string]error{
			"a create":                       create("large", text(530_000), "a@mark.example"),
			"a create of characters escaped": create("large", strings.Repeat("\x01", 100_000), "a@mark.example"),
			"an update":                      update("small", text(400_000)),
		} {
			o := OutcomeOf(err)
			if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrInternal) || o != (Outcome{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Audit: audit.OutcomeFailed, Field: "name", Reason: ReasonTooLarge}) {
				t.Fatalf("%s gave %v and %+v", name, err, o)
			}
			if !strings.Contains(o.Reason, "1048576 bytes") || len(err.Error()) > 300 {
				t.Errorf("%s names no limit, or a value: %d bytes of text", name, len(err.Error()))
			}
			s := status.Convert(o.RPCStatus())
			if s.Code() != codes.InvalidArgument || s.Message() != "too_large" || len(s.Details()) != 1 {
				t.Fatalf("%s gave %v over gRPC", name, s)
			}
			if v := s.Details()[0].(*errdetails.BadRequest).GetFieldViolations(); len(v) != 1 || v[0].GetField() != "name" || v[0].GetDescription() != ReasonTooLarge {
				t.Errorf("%s gave the details %v", name, v)
			}
			w := httptest.NewRecorder()
			e.rt.writeFieldProblem(w, o.Status, "", o.AnswerCode(), o.Field)
			if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "1048576 bytes") || !strings.Contains(w.Body.String(), `"name"`) {
				t.Errorf("%s gave %d %s over HTTP", name, w.Code, w.Body)
			}
		}
		if n := writes(); n != before || fills != 3 {
			t.Errorf("%d statements wrote a row and the fill ran %d times, want 0 and 3", n-before, fills)
		}
		if n := e.count("SELECT count(*) FROM " + audit.RecordSchema + "." + audit.EventsTable + " WHERE action = 'keep-customer'"); n != events {
			t.Errorf("%d audit events more", n-events)
		}
		// A field whose type changed has a column with another name; the answer names the field.
		spec := e.customerE.spec
		spec.State = func(v customer) map[string]any {
			return map[string]any{"id": v.ID, "name_string": v.Name, "email": v.Email}
		}
		spec.Constraints = map[string]string{"name_string": "name"}
		retyped, err := NewEntity(spec)
		if err != nil {
			t.Fatal(err)
		}
		rt := e.runtime(func(c *Config) { c.Entities, c.Ring = []Declared{retyped}, vaultRing(t, "1 "+throwawayKey(t)) })
		_, err = e.runOn(rt, e.command("keep-retyped", nil, retyped), request(), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			_, err := repo(t, h, retyped).Create(ctx, customer{ID: "large", Name: text(530_000), Email: "a@mark.example"})
			return idempotency.Response{Status: http.StatusCreated}, err
		})
		if o := OutcomeOf(err); o.Status != http.StatusRequestEntityTooLarge || o.Field != "name" {
			t.Errorf("a create with a large value of a field whose type changed gave %v and the field %q, want 413 and name", err, o.Field)
		}
	})
}
