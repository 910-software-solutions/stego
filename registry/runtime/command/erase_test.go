package command

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"google.golang.org/grpc/metadata"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"
)

// eraser is the command test env with a runtime that has a key ring and a problem base, as each service with a pii
// field has.
type eraser struct {
	*env
	ring *sealed.Ring
	rt   *Runtime
	n    int
}

func newEraser(t *testing.T) *eraser {
	t.Helper()
	e := &eraser{env: newEnv(t), ring: vaultRing(t, "1 "+throwawayKey(t))}
	e.rt = e.env.runtime(func(c *Config) { c.Ring, c.ProblemBase = e.ring, "https://problems.example/" })
	return e
}

// send runs the command with the key as user:u-7 of t1.
func (e *eraser) send(cmd *Command[testProbe], key string, fill func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error)) (Result, error) {
	return e.runOn(e.rt, cmd, e.request("t1", u7(e.t), key, `{}`), fill)
}

// must is send for a command that succeeds.
func (e *eraser) must(cmd *Command[testProbe], key string, fill func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error)) Result {
	e.t.Helper()
	res, err := e.send(cmd, key, fill)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *eraser) seedCustomers(t *testing.T, n int, prefix string) []string {
	t.Helper()
	e.exec(fmt.Sprintf(`INSERT INTO customers (tenant_id, id, name, email) SELECT 't1', '%s-' || i, 'Ann', '%s' || i || '@mark.example' FROM generate_series(1, %d) AS i`, prefix, prefix, n))
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%d", prefix, i+1)
	}
	return ids
}

// entries counts the entries of the key.
func (e *eraser) entries(key string) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM stego.idempotency_rows WHERE key = $1`, key)
}

// answers opens each completed stored answer and gives its status and body by key.
func (e *eraser) answers() map[string]idempotency.Response {
	e.t.Helper()
	rows, err := e.admin.QueryContext(e.ctx, `SELECT tenant_id, principal_id, key, response_code, response_body FROM stego.idempotency_keys WHERE status = 'completed'`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]idempotency.Response{}
	for rows.Next() {
		var tenantID, principal, key string
		var code int
		var body []byte
		if err := rows.Scan(&tenantID, &principal, &key, &code, &body); err != nil {
			e.t.Fatal(err)
		}
		plain, err := answerSealer{ring: e.ring}.OpenAnswer(tenantID, idempotency.BodyColumn, idempotency.AnswerRow(principal, key), body)
		if err != nil {
			e.t.Fatalf("the answer of %s does not open: %v", key, err)
		}
		out[tenantID+"/"+key] = idempotency.Response{Status: code, Body: plain}
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// closed fails when the result is not the replay of a closed answer.
func closed(t *testing.T, name string, res Result, err error) {
	t.Helper()
	const want = `{"type":"https://problems.example/idempotency-answer-erased","title":"the request ran, and its answer is no longer kept","status":410}`
	if err != nil || !res.Replayed || res.Response.Status != http.StatusGone || string(res.Response.Body) != want ||
		res.Response.Header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("%s: a retry gave %v, %d %s, replayed %t; want the 410 of an erased answer", name, err, res.Response.Status, res.Response.Body, res.Replayed)
	}
}

func jsonAnswer(format string, args ...any) idempotency.Response {
	return idempotency.Response{Status: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: fmt.Appendf(nil, format, args...)}
}

// never is the fill of a retry, which must not run.
func never(t *testing.T) func(context.Context, *Handle[testProbe]) (idempotency.Response, error) {
	return func(context.Context, *Handle[testProbe]) (idempotency.Response, error) {
		t.Error("the retry ran the fill")
		return idempotency.Response{}, errors.New("ran again")
	}
}

func TestEraseAnswers(t *testing.T) {
	e := newEraser(t)
	keep := e.command("keep-customer", nil, e.customerE, e.chargeE, e.orders)
	remove := e.command("remove-customer", nil, e.customerE)
	erase := func(id string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
		return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			r := repo(t, h, e.customerE)
			c, err := r.GetForDelete(ctx, id)
			if err != nil {
				return idempotency.Response{}, err
			}
			return idempotency.Response{Status: http.StatusNoContent}, r.Delete(ctx, c)
		}
	}
	create := func(id, email string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
		return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			c, err := repo(t, h, e.customerE).Create(ctx, customer{ID: id, Name: "Ann", Email: email})
			if err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"email":%q}`, c.Value().Email), nil
		}
	}

	t.Run("ST-SUP-RP07-LC14-T01 A retry after a delete of the row gets 410, with no value and no new row", func(t *testing.T) {
		e.must(keep, "k-create", create("c1", "ann@mark.example"))
		e.must(keep, "k-patch", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			r := repo(t, h, e.customerE)
			c, err := r.GetForUpdate(ctx, "c1")
			if err != nil {
				return idempotency.Response{}, err
			}
			v := c.Value()
			v.Name = "Anna"
			if c, err = r.Update(ctx, c, v); err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"email":%q}`, c.Value().Email), nil
		})
		e.must(keep, "k-two", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			c, err := repo(t, h, e.customerE).GetForUpdate(ctx, "c1")
			if err != nil {
				return idempotency.Response{}, err
			}
			ch, err := repo(t, h, e.chargeE).Create(ctx, charge{ID: "ch1", Amount: 5, CardLast4: "4242"})
			if err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"email":%q,"card":%q}`, c.Value().Email, ch.Value().CardLast4), nil
		})
		res, err := e.send(keep, "k-create", never(t))
		if err != nil || !res.Replayed || res.Response.Status != 200 || !strings.Contains(string(res.Response.Body), "ann@mark.example") {
			t.Fatalf("a retry before the delete gave %v and %s", err, res.Response.Body)
		}
		before := e.count(`SELECT count(*) FROM stego.idempotency_keys k WHERE key IN ('k-create','k-patch','k-two') AND fingerprint LIKE 's1:%' AND expires_at > now() + interval '23 hours'`)
		e.must(remove, "k-delete", erase("c1"))
		for _, key := range []string{"k-create", "k-patch", "k-two"} {
			res, err := e.send(keep, key, never(t))
			closed(t, key, res, err)
			if e.entries(key) != 0 {
				t.Errorf("the entries of %s are left", key)
			}
		}
		if after := e.count(`SELECT count(*) FROM stego.idempotency_keys k WHERE key IN ('k-create','k-patch','k-two') AND fingerprint LIKE 's1:%' AND expires_at > now() + interval '23 hours'`); before != 3 || after != 3 {
			t.Errorf("%d keys before and %d after hold their fingerprint and expiry, want 3", before, after)
		}
		if n := e.count(`SELECT count(*) FROM customers WHERE id = 'c1'`); n != 0 {
			t.Errorf("%d rows of the customer after the retries, want none", n)
		}
		// The retry of the delete itself gets its own answer: it has no body.
		res, err = e.send(remove, "k-delete", never(t))
		if err != nil || !res.Replayed || res.Response.Status != http.StatusNoContent || len(res.Response.Body) != 0 {
			t.Errorf("a retry of the delete gave %v, %d %s", err, res.Response.Status, res.Response.Body)
		}
		// Another fingerprint with the same key is still refused as reused.
		res, err = e.runOn(e.rt, keep, e.request("t1", u7(t), "k-create", `{"other":1}`), never(t))
		if err != nil || res.Problem != idempotency.ProblemReused {
			t.Errorf("another request with the key gave %v and %q", err, res.Problem)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T02 Up to 100 rows of an entity get an entry each, more get one for every row, and a delete of any one closes both", func(t *testing.T) {
		ids := e.seedCustomers(t, 101, "many")
		load := func(n int) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				var last string
				for _, id := range ids[:n] {
					c, err := repo(t, h, e.customerE).Get(ctx, id)
					if err != nil {
						return idempotency.Response{}, err
					}
					last = c.Value().Email
				}
				return jsonAnswer(`{"last":%q}`, last), nil
			}
		}
		e.must(keep, "k-100", load(100))
		e.must(keep, "k-101", load(101))
		if a, b := e.entries("k-100"), e.entries("k-101"); a != 100 || b != 1 {
			t.Fatalf("100 rows wrote %d entries and 101 wrote %d, want 100 and 1", a, b)
		}
		e.must(remove, "k-del-50", erase(ids[49]))
		for _, key := range []string{"k-100", "k-101"} {
			res, err := e.send(keep, key, never(t))
			closed(t, key, res, err)
		}
		if a, b := e.entries("k-100"), e.entries("k-101"); a != 0 || b != 0 {
			t.Errorf("%d and %d entries are left", a, b)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T03 A command with an empty answer writes no entry, and its retry still gets that answer after the delete", func(t *testing.T) {
		for i, body := range []string{"", "{}", " {} "} {
			id, key := fmt.Sprintf("empty-%d", i), fmt.Sprintf("k-empty-%d", i)
			e.must(keep, key, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				_, err := repo(t, h, e.customerE).Create(ctx, customer{ID: id, Name: "Ann", Email: "e@mark.example"})
				return idempotency.Response{Status: 200, Body: []byte(body)}, err
			})
			if n := e.entries(key); n != 0 {
				t.Errorf("the answer %q wrote %d entries", body, n)
			}
			e.must(remove, key+"-del", erase(id))
			res, err := e.send(keep, key, never(t))
			if err != nil || !res.Replayed || res.Response.Status != 200 || string(res.Response.Body) != body {
				t.Errorf("a retry of the answer %q gave %v, %d %s", body, err, res.Response.Status, res.Response.Body)
			}
		}
	})

	t.Run("ST-SUP-RP07-LC14-T04 A command that deletes a row and answers with its value answers once and stores the closed answer", func(t *testing.T) {
		ids := e.seedCustomers(t, 1, "own")
		res := e.must(remove, "k-own", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			r := repo(t, h, e.customerE)
			c, err := r.GetForDelete(ctx, ids[0])
			if err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"email":%q}`, c.Value().Email), r.Delete(ctx, c)
		})
		if res.Response.Status != 200 || !strings.Contains(string(res.Response.Body), "own1@mark.example") {
			t.Errorf("the first answer is %d %s", res.Response.Status, res.Response.Body)
		}
		if n := e.entries("k-own"); n != 0 {
			t.Errorf("%d entries, want none", n)
		}
		again, err := e.send(remove, "k-own", never(t))
		closed(t, "the delete with a value", again, err)
	})

	t.Run("ST-SUP-RP07-LC14-T05 A patch and a delete at one time leave no stored answer with the value in 100 rounds", func(t *testing.T) {
		for round := range 100 {
			id := fmt.Sprintf("race-%d", round)
			e.exec(`INSERT INTO customers (tenant_id, id, name, email) VALUES ('t1', '` + id + `', 'Ann', '` + id + `@race.example')`)
			var wg sync.WaitGroup
			wg.Add(2)
			var deleted error
			go func() {
				defer wg.Done()
				_, _ = e.send(keep, "k-"+id, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
					r := repo(t, h, e.customerE)
					c, err := r.GetForUpdate(ctx, id)
					if err != nil {
						return idempotency.Response{}, err
					}
					v := c.Value()
					v.Name = "Anna"
					if c, err = r.Update(ctx, c, v); err != nil {
						return idempotency.Response{}, err
					}
					return jsonAnswer(`{"email":%q}`, c.Value().Email), nil
				})
			}()
			go func() {
				defer wg.Done()
				_, deleted = e.send(remove, "k-del-"+id, erase(id))
			}()
			wg.Wait()
			if deleted != nil {
				// The delete met the write of the patch: the row is there with a new version, so the client sends the
				// delete again.
				if !errors.Is(deleted, ErrConflict) {
					t.Fatal(deleted)
				}
				e.must(remove, "k-del2-"+id, erase(id))
			}
		}
		for key, answer := range e.answers() {
			if strings.Contains(string(answer.Body), "@race.example") {
				t.Errorf("the stored answer of %s holds %s", key, answer.Body)
			}
		}
	})

	t.Run("ST-SUP-RP07-LC14-T06 A command that reads a row with no lock and a delete of the row store no value whichever commits first, and none waits for ever", func(t *testing.T) {
		read := func(id string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				c, err := repo(t, h, e.customerE).Get(ctx, id)
				if err != nil {
					return idempotency.Response{}, err
				}
				return jsonAnswer(`{"email":%q}`, c.Value().Email), nil
			}
		}
		runtime := func() *Runtime {
			return e.env.runtime(func(c *Config) { c.Ring, c.ProblemBase = e.ring, "https://problems.example/" })
		}
		// The whole delete runs before the fill, and between the fill and the lock of the reader.
		for _, step := range []string{"wrapper", "answer rows"} {
			id := e.seedCustomers(t, 1, "stop-"+strings.ReplaceAll(step, " ", ""))[0]
			reader, ran := runtime(), false
			reader.step = func(name string, _ *sql.Tx) {
				if name == step && !ran {
					ran = true
					if _, err := e.send(remove, "k-del-"+id, erase(id)); err != nil {
						t.Errorf("the delete before %s: %v", step, err)
					}
				}
			}
			_, err := e.runOn(reader, keep, e.request("t1", u7(t), "k-"+id, `{}`), read(id))
			if !ran {
				t.Fatalf("the step %s did not run", step)
			}
			if step == "wrapper" {
				if !errors.Is(err, ErrNotFound) {
					t.Errorf("a read after the delete gave %v", err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("the read around the delete at %s: %v", step, err)
			}
			res, err := e.send(keep, "k-"+id, never(t))
			closed(t, "the delete at "+step, res, err)
		}

		// The reader checked its row and holds the lock shared, so the delete waits for its commit and then closes the
		// answer.
		id := e.seedCustomers(t, 1, "held")[0]
		reader, deleted := runtime(), make(chan error, 1)
		reader.beforeCommit = func(context.Context, *sql.Tx) error {
			go func() {
				_, err := e.send(remove, "k-del-"+id, erase(id))
				deleted <- err
			}()
			e.waitLockWaits(1)
			return nil
		}
		if _, err := e.runOn(reader, keep, e.request("t1", u7(t), "k-"+id, `{}`), read(id)); err != nil {
			t.Fatal(err)
		}
		if err := <-deleted; err != nil {
			t.Fatal(err)
		}
		res, err := e.send(keep, "k-"+id, never(t))
		closed(t, "a delete that waited for the reader", res, err)

		// The other order: the delete holds the lock alone and has not committed, and the reader waits for it.
		id = e.seedCustomers(t, 1, "wait")[0]
		deleting, release := make(chan struct{}), make(chan struct{})
		slow := runtime()
		slow.step = func(name string, _ *sql.Tx) {
			if name == "record" {
				close(deleting)
				<-release
			}
		}
		done := make(chan error, 2)
		readDone := make(chan struct{})
		loaded := make(chan struct{})
		go func() {
			_, err := e.send(keep, "k-"+id, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				answer, err := read(id)(ctx, h)
				close(loaded)
				<-deleting
				return answer, err
			})
			close(readDone)
			done <- err
		}()
		<-loaded
		go func() {
			_, err := e.runOn(slow, remove, e.request("t1", u7(t), "k-del-"+id, `{}`), erase(id))
			done <- err
		}()
		<-deleting
		e.waitLockWaits(1)
		select {
		case <-readDone:
			t.Error("the reader did not wait for the delete")
		default:
		}
		close(release)
		for range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("a command waits without end")
			}
		}
		res, err = e.send(keep, "k-"+id, never(t))
		closed(t, "the reader that waited", res, err)

		// A read of the row again after a change of it in between can hold the old value: the answer is closed.
		id = e.seedCustomers(t, 1, "twice")[0]
		e.must(keep, "k-twice", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			answer, err := read(id)(ctx, h)
			if err != nil {
				return idempotency.Response{}, err
			}
			e.exec(`UPDATE customers SET email = '', version = version + 1 WHERE id = '` + id + `'`)
			_, err = repo(t, h, e.customerE).GetForUpdate(ctx, id)
			return answer, err
		})
		res, err = e.send(keep, "k-twice", never(t))
		closed(t, "a row that changed between two reads", res, err)
	})

	t.Run("ST-SUP-RP07-LC14-T07 An update that empties a pii field closes the answers of the row, and one that changes the value does not", func(t *testing.T) {
		id := e.seedCustomers(t, 1, "blank")[0]
		change := func(email string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				r := repo(t, h, e.customerE)
				c, err := r.GetForUpdate(ctx, id)
				if err != nil {
					return idempotency.Response{}, err
				}
				old := c.Value()
				v := old
				v.Email = email
				if _, err = r.Update(ctx, c, v); err != nil {
					return idempotency.Response{}, err
				}
				return jsonAnswer(`{"was":%q}`, old.Email), nil
			}
		}
		e.must(keep, "k-blank-1", change("new@mark.example"))
		e.must(keep, "k-blank-2", change("newer@mark.example"))
		if res, err := e.send(keep, "k-blank-1", never(t)); err != nil || res.Response.Status != 200 {
			t.Errorf("an update that changes the value closed the answer before it: %v, %d", err, res.Response.Status)
		}
		e.must(keep, "k-blank-3", change(""))
		for _, key := range []string{"k-blank-1", "k-blank-2", "k-blank-3"} {
			res, err := e.send(keep, key, never(t))
			closed(t, key, res, err)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T08 A delete changes no answer of another tenant, of another entity with the same ID or of another row", func(t *testing.T) {
		e.exec(`INSERT INTO customers (tenant_id, id, name, email) VALUES ('t1', 'same', 'Ann', 'same1@mark.example'), ('t2', 'same', 'Bob', 'same2@mark.example'), ('t1', 'other', 'Cat', 'other@mark.example')`,
			`INSERT INTO charges (tenant_id, id, amount, card_last4) VALUES ('t1', 'same', 1, '1111')`)
		load := func(id string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				c, err := repo(t, h, e.customerE).GetForUpdate(ctx, id)
				if err != nil {
					return idempotency.Response{}, err
				}
				return jsonAnswer(`{"email":%q}`, c.Value().Email), nil
			}
		}
		e.must(keep, "k-other", load("other"))
		if _, err := e.runOn(e.rt, keep, e.request("t2", u7(t), "k-same", `{}`), load("same")); err != nil {
			t.Fatal(err)
		}
		e.must(keep, "k-charge", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			c, err := repo(t, h, e.chargeE).GetForUpdate(ctx, "same")
			if err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"card":%q}`, c.Value().CardLast4), nil
		})
		e.must(remove, "k-del-same", erase("same"))
		answers := e.answers()
		for key, want := range map[string]string{"t1/k-other": "other@mark.example", "t2/k-same": "same2@mark.example", "t1/k-charge": "1111"} {
			if a := answers[key]; a.Status != 200 || !strings.Contains(string(a.Body), want) {
				t.Errorf("the answer of %s is %d %s", key, a.Status, a.Body)
			}
		}
	})

	t.Run("ST-SUP-RP07-LC14-T09 A write of a collection keeps one entry for its row, none for the parent that it reads, and takes no lock of the tenant", func(t *testing.T) {
		e.seedCustomers(t, 1, "parent")
		pay := e.command("create", func(s *CommandSpec[testProbe]) { s.AnswerHolds = e.chargeE }, e.chargeE, e.customerE)
		e.statements.reset()
		observed := e.env.runtime(func(c *Config) { c.Ring = e.ring })
		if _, err := e.runOn(observed, pay, e.request("t1", u7(t), "k-collection", `{}`), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			if _, err := repo(t, h, e.customerE).Get(ctx, "parent-1"); err != nil {
				return idempotency.Response{}, err
			}
			c, err := repo(t, h, e.chargeE).Create(ctx, charge{ID: "ch-col", Amount: 1, CardLast4: "9999"})
			if err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"card":%q}`, c.Value().CardLast4), nil
		}); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM stego.idempotency_rows WHERE key = 'k-collection' AND resource_type = 'charge' AND row_id = 'ch-col'`); n != 1 || e.entries("k-collection") != 1 {
			t.Errorf("%d entries for the charge of %d, want 1 of 1", n, e.entries("k-collection"))
		}
		for _, statement := range e.statements.all() {
			if strings.Contains(statement, "advisory_xact_lock") && strings.Contains(statement, idempotency.RowsTable) {
				t.Errorf("the write takes the lock of the tenant: %s", statement)
			}
		}
	})

	t.Run("ST-SUP-RP07-LC14-T14 A write of a collection that empties a pii field closes the answers before it and keeps its own, which a delete closes", func(t *testing.T) {
		id := e.seedCustomers(t, 1, "cleared")[0]
		patch := e.command("patch", func(s *CommandSpec[testProbe]) { s.AnswerHolds = e.customerE }, e.customerE)
		change := func(email string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				r := repo(t, h, e.customerE)
				c, err := r.GetForUpdate(ctx, id)
				if err != nil {
					return idempotency.Response{}, err
				}
				v := c.Value()
				v.Email = email
				after, err := r.Update(ctx, c, v)
				if err != nil {
					return idempotency.Response{}, err
				}
				return jsonAnswer(`{"name":%q,"email":%q}`, after.Value().Name, after.Value().Email), nil
			}
		}
		e.must(patch, "k-cleared-1", change("set@mark.example"))
		first := e.must(patch, "k-cleared-2", change(""))
		res, err := e.send(patch, "k-cleared-1", never(t))
		closed(t, "k-cleared-1", res, err)
		res, err = e.send(patch, "k-cleared-2", never(t))
		if err != nil || !res.Replayed || res.Response.Status != 200 || !bytes.Equal(res.Response.Body, first.Response.Body) {
			t.Errorf("the retry of the write that emptied the field gave %d %s (%v), want its own answer", res.Response.Status, res.Response.Body, err)
		}
		if n := e.entries("k-cleared-2"); n != 1 {
			t.Errorf("%d entries for the answer, want 1", n)
		}
		e.must(remove, "k-cleared-delete", erase(id))
		res, err = e.send(patch, "k-cleared-2", never(t))
		closed(t, "k-cleared-2", res, err)
		// A write of a collection that deletes a row keeps no answer with the value of the row.
		id = e.seedCustomers(t, 1, "gone")[0]
		e.must(patch, "k-gone", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			if _, err := erase(id)(ctx, h); err != nil {
				return idempotency.Response{}, err
			}
			return jsonAnswer(`{"email":%q}`, "gone1@mark.example"), nil
		})
		res, err = e.send(patch, "k-gone", never(t))
		closed(t, "k-gone", res, err)
	})

	t.Run("ST-SUP-RP07-LC14-T10 NewEntity refuses an entity with a pii field and no statement Unchanged", func(t *testing.T) {
		s := e.customerE.spec
		s.Unchanged = ""
		if _, err := NewEntity(s); err == nil || !strings.Contains(err.Error(), "Unchanged") {
			t.Errorf("an entity with a pii field and no Unchanged gave %v", err)
		}
		readOnly := EntitySpec[customer]{Name: "Customer", ReadOnly: true, PII: true, Select: s.Select, Scan: s.Scan, Clone: s.Clone, ValidID: s.ValidID}
		if _, err := NewEntity(readOnly); err == nil || !strings.Contains(err.Error(), "Unchanged") {
			t.Errorf("a read-only entity with a pii field and no Unchanged gave %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC62-T01 When the answers cannot be closed, the delete fails and the row, the answers and the entries stay", func(t *testing.T) {
		e.must(keep, "k-fail", create("fail-1", "fail@mark.example"))
		e.exec(`REVOKE UPDATE ON stego.idempotency_keys FROM `+e.roles[0], `GRANT UPDATE (status, response_code, response_headers) ON stego.idempotency_keys TO `+e.roles[0])
		_, err := e.runOn(e.rt, remove, func() Request { r := e.request("t1", u7(t), "", `{}`); return r }(), erase("fail-1"))
		e.exec(`GRANT UPDATE ON stego.idempotency_keys TO ` + e.roles[0])
		if !errors.Is(err, ErrInternal) {
			t.Errorf("the delete gave %v, want an internal error", err)
		}
		if n := e.count(`SELECT count(*) FROM customers WHERE id = 'fail-1'`); n != 1 || e.entries("k-fail") != 1 {
			t.Errorf("%d rows and %d entries are left, want 1 and 1", n, e.entries("k-fail"))
		}
		if res, err := e.send(keep, "k-fail", never(t)); err != nil || res.Response.Status != 200 {
			t.Errorf("the answer after the failed delete is %v, %d", err, res.Response.Status)
		}
		// The same command with no key, which has no answer of its own, closes them once it can.
		if _, err := e.runOn(e.rt, remove, e.request("t1", u7(t), "", `{}`), erase("fail-1")); err != nil {
			t.Fatal(err)
		}
		res, err := e.send(keep, "k-fail", never(t))
		closed(t, "a delete by a command with no key", res, err)
	})

	t.Run("ST-SUP-RP10-LC62-T02 A delete by a worker closes the stored answers as a command does", func(t *testing.T) {
		e.must(keep, "k-worker", create("worker-1", "worker@mark.example"))
		w := e.worker("forget", "forget", nil, e.customerE)
		if err := RunWorker(e.ctx, e.rt, w, tick, mustTenant(t, "t1"), nil, func(ctx context.Context, _ time.Time, h *Handle[testProbe]) error {
			_, err := erase("worker-1")(ctx, h)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		res, err := e.send(keep, "k-worker", never(t))
		closed(t, "the delete by a worker", res, err)
	})
}

func TestServeErasedAnswer(t *testing.T) {
	t.Run("ST-SUP-RP07-LC03-T07 Serve and ServeRPC answer a retry of a closed answer with 410 and FailedPrecondition, and run no handler", func(t *testing.T) {
		e := newEraser(t)
		calls := 0
		spec := ServeSpec[*structpb.Struct, *structpb.Struct, testProbe]{
			Command: e.command("keep", nil, e.customerE), ResourceType: "customer", SubjectType: "user", Status: http.StatusCreated,
			NewRequest:  func() *structpb.Struct { return &structpb.Struct{} },
			NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
			Resource:    func(*structpb.Struct) string { return "" },
			Fill: func(ctx context.Context, r *structpb.Struct, h *Handle[testProbe]) (*structpb.Struct, error) {
				calls++
				c, err := repo(t, h, e.customerE).Create(ctx, customer{ID: r.GetFields()["id"].GetStringValue(), Name: "Ann", Email: "ann@serve.example"})
				if err != nil {
					return nil, err
				}
				return structpb.NewStruct(map[string]any{"email": c.Value().Email})
			},
			KeyRequired: true,
		}
		handler, err := Serve(e.rt, spec)
		if err != nil {
			t.Fatal(err)
		}
		rpc, err := ServeRPC(e.rt, spec)
		if err != nil {
			t.Fatal(err)
		}
		key := authntest.NewKey(t, "k1")
		set, err := authn.ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS",
			Keys: set, Accounts: accounttest.Source(t)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(verifier.Stop)
		claims := authntest.Claims("https://issuer.example", "orders", "u-7", time.Now())
		token := authntest.Mint(t, authntest.Header("k1"), claims, key)
		post := func() *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "/commands/keep", strings.NewReader(`{"id":"serve-1"}`))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set(idempotency.KeyHeader, `"k-serve"`)
			w := httptest.NewRecorder()
			verifier.Middleware(tenanttest.Handler(t, "user", "t1", handler)).ServeHTTP(w, r)
			return w
		}
		call := func() error {
			var err error
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			verifier.Middleware(tenanttest.Handler(t, "user", "t1", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				message, _ := structpb.NewStruct(map[string]any{"id": "serve-2"})
				_, err = rpc(metadata.NewIncomingContext(r.Context(), metadata.Pairs(RPCKeyMetadata, `"k-rpc"`)), message)
			}))).ServeHTTP(httptest.NewRecorder(), r)
			return err
		}
		if w := post(); w.Code != http.StatusCreated {
			t.Fatalf("the create gave %d %s", w.Code, w.Body)
		}
		if err := call(); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"serve-1", "serve-2"} {
			e.must(e.command("drop", nil, e.customerE), "k-drop-"+id, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				r := repo(t, h, e.customerE)
				c, err := r.GetForDelete(ctx, id)
				if err != nil {
					return idempotency.Response{}, err
				}
				return idempotency.Response{Status: 200}, r.Delete(ctx, c)
			})
		}
		w := post()
		if w.Code != http.StatusGone || w.Header().Get("Content-Type") != "application/problem+json" || w.Header().Get(idempotency.ReplayedHeader) != "true" ||
			w.Header().Get(idempotency.KeptHeader) != "1" || !bytes.Contains(w.Body.Bytes(), []byte(`"type":"https://problems.example/idempotency-answer-erased"`)) ||
			bytes.Contains(w.Body.Bytes(), []byte("serve.example")) {
			t.Errorf("the retry over HTTP gave %d %v %s", w.Code, w.Header(), w.Body)
		}
		if s := status.Convert(call()); s.Code() != codes.FailedPrecondition || s.Message() != idempotency.ProblemErased {
			t.Errorf("the retry over gRPC gave %s %s", s.Code(), s.Message())
		}
		if calls != 2 {
			t.Errorf("the fill ran %d times, want 2", calls)
		}
	})
}

// slotRequest is the request of an after slot, as the generated handler stages it.
type slotRequest struct {
	Entity          string
	PersistedFields map[string]string
}

func TestPrivateEffects(t *testing.T) {
	e := newEraser(t)
	const destination, mark = "after-slots", "ann@slot.example"
	private := func(s *CommandSpec[testProbe]) {
		s.Destinations = []Destination{{Name: destination, Idempotent: true, MustLand: true, Private: true, Effects: []string{"customers.after_create", "customers.after_delete"}},
			{Name: "billing", Idempotent: true, Effects: billingEffects}}
	}
	keep, remove := e.command("keep-customer", private, e.customerE), e.command("remove-customer", private, e.customerE)
	request := slotRequest{Entity: "Customer", PersistedFields: map[string]string{"email": mark}}
	plain, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	create := func(rt *Runtime, id string) error {
		_, err := e.runOn(rt, keep, e.request("t1", u7(t), "k-"+id, `{}`), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			c, err := repo(t, h, e.customerE).Create(ctx, customer{ID: id, Name: "Ann", Email: mark})
			if err != nil {
				return idempotency.Response{}, err
			}
			return idempotency.Response{Status: http.StatusCreated}, h.Effects().Stage(ctx, destination, "customers.after_create", c, plain)
		})
		return err
	}
	erase := func(id string) func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
		return func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			r := repo(t, h, e.customerE)
			c, err := r.GetForDelete(ctx, id)
			if err != nil {
				return idempotency.Response{}, err
			}
			if err := h.Effects().Stage(ctx, destination, "customers.after_delete", c, []byte(`{"Entity":"Customer"}`)); err != nil {
				return idempotency.Response{}, err
			}
			return idempotency.Response{Status: http.StatusNoContent}, r.Delete(ctx, c)
		}
	}
	// delivery gives the message of the kind for the customer as a worker gets it, and its state.
	delivery := func(t *testing.T, id, kind string) (outbox.Delivery, string) {
		t.Helper()
		d := outbox.Delivery{Tenant: mustTenant(t, "t1")}
		var state string
		var payload []byte
		if err := e.admin.QueryRowContext(e.ctx, `SELECT id, payload, state FROM stego_outbox.messages WHERE resource_key = $1 AND kind = $2`,
			"customer:"+id, kind).Scan(&d.ID, &payload, &state); err != nil {
			t.Fatal(err)
		}
		d.Payload = payload
		return d, state
	}

	t.Run("ST-SUP-RP10-LC62-T03 A private message is sealed at its own place, holds no value, opens for its delivery only, and fails to decode in a worker that cannot open it", func(t *testing.T) {
		for _, id := range []string{"seal-1", "seal-2"} {
			if err := create(e.rt, id); err != nil {
				t.Fatal(err)
			}
		}
		d, _ := delivery(t, "seal-1", "customers.after_create")
		other, _ := delivery(t, "seal-2", "customers.after_create")
		if n := e.count(`SELECT count(*) FROM stego_outbox.messages AS m WHERE destination = 'after-slots' AND NOT private OR m::text LIKE '%slot.example%' OR convert_from(payload, 'UTF8') LIKE '%slot.example%'`); n != 0 {
			t.Errorf("%d messages hold the value or are not private", n)
		}
		opened, err := e.rt.OpenPrivate(d)
		if err != nil || !bytes.Equal(opened, plain) {
			t.Errorf("the message opened to %s: %v", opened, err)
		}
		moved := d
		moved.ID = other.ID
		if _, err := e.rt.OpenPrivate(moved); !errors.Is(err, sealed.ErrOpen) {
			t.Errorf("the payload opened at the place of another message: %v", err)
		}
		moved = d
		moved.Tenant = mustTenant(t, "t2")
		if _, err := e.rt.OpenPrivate(moved); !errors.Is(err, sealed.ErrOpen) {
			t.Errorf("the payload opened in another tenant: %v", err)
		}
		// A worker of an earlier release decodes the payload as the request: it must fail, so the message stays.
		var old slotRequest
		if err := json.Unmarshal(d.Payload, &old); err == nil {
			t.Errorf("a worker that does not open the payload decodes it as the request %+v", old)
		}
		// A message that such a release enqueued is not sealed and runs as it is.
		earlier := outbox.Delivery{Tenant: d.Tenant}
		earlier.Payload = plain
		if got, err := e.rt.OpenPrivate(earlier); err != nil || !bytes.Equal(got, plain) {
			t.Errorf("the message of an earlier release gave %s: %v", got, err)
		}
	})
	t.Run("ST-SUP-RP10-LC62-T04 A delete empties the waiting and parked private messages of its row and keeps its own, and a message that is not private stays", func(t *testing.T) {
		for _, id := range []string{"gone-1", "gone-2", "gone-3"} {
			if err := create(e.rt, id); err != nil {
				t.Fatal(err)
			}
		}
		e.exec(`UPDATE stego_outbox.messages SET state = 'parked', parked_from = 'dispatching', parked_at = now() WHERE resource_key = 'customer:gone-2'`,
			`UPDATE stego_outbox.messages SET state = 'dispatching', lease_token = gen_random_uuid(), lease_until = now() + interval '1 minute' WHERE resource_key = 'customer:gone-3'`)
		e.must(keep, "k-bill", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			c, err := repo(t, h, e.customerE).GetForUpdate(ctx, "gone-1")
			if err != nil {
				return idempotency.Response{}, err
			}
			return idempotency.Response{Status: 200}, h.Effects().Stage(ctx, "billing", billingEffects[0], c, []byte(`{"open":true}`))
		})
		for id, want := range map[string][2]string{"gone-1": {"discarded", "{}"}, "gone-2": {"discarded", "{}"}, "gone-3": {"dispatching", ""}} {
			before, _ := delivery(t, id, "customers.after_create")
			if want[1] == "" {
				want[1] = string(before.Payload)
			}
			e.must(remove, "k-del-"+id, erase(id))
			if d, state := delivery(t, id, "customers.after_create"); state != want[0] || string(d.Payload) != want[1] {
				t.Errorf("after the delete the message of %s is %s with %s, want %s with %s", id, state, d.Payload, want[0], want[1])
			}
			d, state := delivery(t, id, "customers.after_delete")
			if opened, err := e.rt.OpenPrivate(d); err != nil || state != "pending" || string(opened) != `{"Entity":"Customer"}` {
				t.Errorf("the message of the delete itself of %s is %s with %s: %v", id, state, opened, err)
			}
		}
		if d, state := delivery(t, "gone-1", billingEffects[0]); state != "pending" || string(d.Payload) != `{"open":true}` {
			t.Errorf("the message that is not private is %s with %s", state, d.Payload)
		}
	})
	t.Run("ST-SUP-RP10-LC62-T05 When the messages cannot be emptied, the delete fails and changes nothing", func(t *testing.T) {
		if err := create(e.rt, "stay-1"); err != nil {
			t.Fatal(err)
		}
		before, _ := delivery(t, "stay-1", "customers.after_create")
		e.exec(`REVOKE EXECUTE ON FUNCTION stego_outbox.empty_private(text) FROM ` + e.roles[0])
		_, err := e.send(remove, "k-stay", erase("stay-1"))
		e.exec(`GRANT EXECUTE ON FUNCTION stego_outbox.empty_private(text) TO ` + e.roles[0])
		if !errors.Is(err, ErrInternal) {
			t.Errorf("the delete gave %v, want an internal error", err)
		}
		if d, state := delivery(t, "stay-1", "customers.after_create"); state != "pending" || !bytes.Equal(d.Payload, before.Payload) {
			t.Errorf("the failed delete left the message %s with %s", state, d.Payload)
		}
		if n := e.count(`SELECT count(*) FROM customers WHERE id = 'stay-1'`); n != 1 {
			t.Errorf("%d rows after the failed delete, want 1", n)
		}
	})
	t.Run("ST-SUP-RP10-LC62-T06 A runtime with no key ring stages no private message and writes nothing", func(t *testing.T) {
		if err := create(e.env.runtime(nil), "bare-1"); !errors.Is(err, ErrInternal) {
			t.Errorf("the create gave %v, want an internal error", err)
		}
		if n := e.count(`SELECT (SELECT count(*) FROM customers WHERE id = 'bare-1') + (SELECT count(*) FROM stego_outbox.messages WHERE resource_key = 'customer:bare-1')`); n != 0 {
			t.Errorf("%d rows and messages, want none", n)
		}
		d, _ := delivery(t, "seal-1", "customers.after_create")
		if _, err := e.env.runtime(nil).OpenPrivate(d); err == nil {
			t.Error("a runtime with no key ring opened a private message")
		}
	})
}
