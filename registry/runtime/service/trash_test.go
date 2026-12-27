package service

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
)

// ticket is a row of public.orders that can go to the trash.
type ticket struct{ ID, Status string }

// ticketDDL gives public.orders the columns of the trash, and a table whose rows refer to an order.
const ticketDDL = ordersDDL + `
ALTER TABLE public.orders ADD COLUMN IF NOT EXISTS trashed_at timestamptz, ADD COLUMN IF NOT EXISTS trashed_by text;
CREATE TABLE IF NOT EXISTS public.order_uses (tenant_id text NOT NULL, order_id text NOT NULL, FOREIGN KEY (tenant_id, order_id) REFERENCES public.orders (tenant_id, id));`

func ticketEntity(t *testing.T) *command.Entity[ticket] {
	t.Helper()
	const columns = "id, status, version, authz_token, trashed_at"
	row := "SELECT " + columns + " FROM public.orders WHERE tenant_id = $1 AND id = $2"
	change := "UPDATE public.orders SET %s, version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND trashed_at IS %s RETURNING version, trashed_at"
	e, err := command.NewEntity(command.EntitySpec[ticket]{
		Name: "Order", ResourceType: "order", ReadPermission: "view", ListPermission: "view",
		Select: row, SelectForUpdate: row + " FOR NO KEY UPDATE", SelectForDelete: row + " FOR UPDATE",
		Insert: "INSERT INTO public.orders (tenant_id, id, status) VALUES ($1, $2, $3) RETURNING " + columns,
		Update: "UPDATE public.orders SET status = $5, version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND $4::text = id RETURNING " + columns,
		Delete: "DELETE FROM public.orders WHERE tenant_id = $1 AND id = $2 AND version = $3",
		Scan: func(s command.Scanner) (ticket, command.Meta, error) {
			var v ticket
			var m command.Meta
			var trashed sql.NullTime
			err := s.Scan(&v.ID, &v.Status, &m.Version, &m.Token, &trashed)
			m.ID, m.Marks.Trashed = v.ID, trashed.Time
			return v, m, err
		},
		Values:     func(v ticket) []any { return []any{v.ID, v.Status} },
		State:      func(v ticket) map[string]any { return map[string]any{"id": v.ID, "status": v.Status} },
		KeyChanged: func(a, b ticket) bool { return false }, OnlyUnique: func(a, b ticket) bool { return a == b },
		Clone: func(v ticket) ticket { return v }, ValidID: func(id string) bool { return id != "" }, Relations: []string{"owner"},
		Marks: &command.Marks{Of: "SELECT id, NULL::text, false, trashed_at, NULL::timestamptz FROM public.orders WHERE tenant_id = $1 AND id = ANY($2::text[])",
			Trash: &command.Trash{KeepFor: 24 * time.Hour, Mark: command.Mark{Not: " AND trashed_at IS NULL", Proved: true,
				Set: fmt.Sprintf(change, "trashed_at = now(), trashed_by = $4", "NULL"), Clear: fmt.Sprintf(change, "trashed_at = NULL, trashed_by = NULL", "NOT NULL")},
				Due: `SELECT id, trashed_at, trashed_by FROM public.orders WHERE tenant_id = $1 AND trashed_at <= $2 AND ($4::timestamptz IS NULL OR (trashed_at, id) > ($4, $5::text))
 ORDER BY trashed_at, id LIMIT $3`}}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestTrash(t *testing.T) {
	t.Run("ST-SUP-RP10-LC76-T05 The controller mode deletes the rows whose time in the trash has ended, and its health names the entity of one that stays more than 24 hours past its end", func(t *testing.T) {
		if TrashPurgeInterval > time.Hour {
			t.Errorf("a row that stays is tried again after %s, want at least once an hour", TrashPurgeInterval)
		}
		ctx := context.Background()
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		m := f.migration(nil)
		m.Ledger = func(ctx context.Context, conn *sql.Conn) error {
			_, err := conn.ExecContext(ctx, ticketDDL)
			return err
		}
		if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, m); err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			"INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1')",
			`INSERT INTO public.orders (tenant_id, id, status, trashed_at, trashed_by) VALUES ('t1', 'live', 'open', NULL, NULL), ('t1', 'young', 'open', now() - interval '23 hours', 'u-7'),
				('t1', 'due', 'open', now() - interval '25 hours', 'u-7'), ('t1', 'used', 'open', now() - interval '49 hours', 'u-7')`,
			"INSERT INTO public.order_uses (tenant_id, order_id) VALUES ('t1', 'used')",
		} {
			if _, err := f.admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		orders := ticketEntity(t)
		p := parts([]command.Declared{orders}, nil)
		p.Workers = workerParts(&recordingSink{}, &deliveries{})
		p.Workers.AuditJobs = nil
		svc, err := New(ctx, settings, p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		// A service whose rows stay in the trash has no such job.
		if job, err := svc.trashJob(); job != nil || err != nil {
			t.Fatalf("a service with no time gives the job %v and %v", job, err)
		}
		svc.parts.Trash = []command.TrashPurge{{Entity: orders}}
		workers, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.Controller}, LeaseSettings: lease.Settings{}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = workers.Shutdown(ctx) })
		rows := func() string {
			var ids sql.NullString
			if err := f.admin.QueryRowContext(ctx, `SELECT string_agg(id, ' ' ORDER BY id) FROM public.orders`).Scan(&ids); err != nil {
				return err.Error()
			}
			return ids.String
		}
		eventually(t, "the controller deleted the due row", func() bool { return rows() == "live used young" })
		eventually(t, "the health names the entity of the late row", func() bool {
			healthy, reason := workers.Periodic().Health()
			return healthy && strings.Contains(reason, "the periodic job trash-purge is degraded: a row of Order is in the trash more than 24 hours after its end")
		})
		if stats, _ := workers.Periodic().Stats(command.TrashPurgeWorker); stats.Failures != 0 {
			t.Errorf("the job failed %d times", stats.Failures)
		}
		// Once nothing refers to the row, the next run takes it and the signal ends.
		if _, err := f.admin.ExecContext(ctx, `DELETE FROM public.order_uses`); err != nil {
			t.Fatal(err)
		}
		job, err := svc.trashJob()
		if err != nil {
			t.Fatal(err)
		}
		if err := job.Run(ctx, nil); err != nil || rows() != "live young" || job.Degraded() != "" {
			t.Errorf("the next run gave %v, the rows %q and the reason %q", err, rows(), job.Degraded())
		}
	})
}
