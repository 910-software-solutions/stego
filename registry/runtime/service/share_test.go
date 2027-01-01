package service

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/query"
)

// busyPlaces refuses each call.
type busyPlaces struct{}

func (busyPlaces) Take(context.Context, string) (func(), error) { return nil, limit.ErrBusy }

func TestSharedPool(t *testing.T) {
	t.Run("ST-SUP-RP10-LC68-T05 The number of a tenant is from 1 to the size of the pool, and another value stops the start with the name of the setting only", func(t *testing.T) {
		for _, c := range []struct{ size, per, want int }{{16, 0, 12}, {4, 0, 3}, {3, 0, 2}, {2, 0, 1}, {1, 0, 0}, {17, 0, 12}, {1024, 0, 768}, {16, 5, 5}, {16, 1, 1}, {16, 16, 0}, {1, 1, 0}} {
			share, err := sharedPool(c.size, c.per)
			if err != nil {
				t.Fatalf("a pool of %d with the number %d gave %v", c.size, c.per, err)
			}
			if (share == nil) != (c.want == 0) {
				t.Fatalf("a pool of %d with the number %d gave the share %v", c.size, c.per, share)
			}
			if share == nil {
				continue
			}
			// Another tenant is here, and one tenant takes places until it waits.
			give, err := share.Take(context.Background(), "t2")
			if err != nil {
				t.Fatal(err)
			}
			give()
			held := 0
			for ; held <= c.size; held++ {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
				_, err := share.Take(ctx, "t1")
				cancel()
				if err != nil {
					break
				}
			}
			if held != c.want {
				t.Errorf("a pool of %d with the number %d lets one tenant hold %d, want %d", c.size, c.per, held, c.want)
			}
		}
		refused := func(err error, value string) {
			t.Helper()
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != TenantConnectionsSetting || setting.Component != "postgres-adapter" ||
				strings.Contains(err.Error(), value) {
				t.Errorf("the value %q gave %v, want a fault of the setting without its value", value, err)
			}
		}
		_, err := sharedPool(16, 17)
		refused(err, "17")
		for _, value := range []string{"0", "-3", "+4", "04", "4.5", "seven", "99999999999999999999"} {
			t.Setenv(TenantConnectionsSetting, value)
			_, err := tenantConnections()
			refused(err, value)
		}
		t.Setenv(TenantConnectionsSetting, "")
		if _, err := tenantConnections(); err == nil {
			t.Error("an empty value passed")
		}
		t.Setenv(TenantConnectionsSetting, "7")
		if n, err := tenantConnections(); n != 7 || err != nil {
			t.Errorf("the value 7 gave %d, %v", n, err)
		}
	})

	t.Run("ST-SUP-RP10-LC68-T07 A refused call logs one line at a bounded rate, with no tenant", func(t *testing.T) {
		logs, _ := startCaptured(t, func() {
			places := &loggedPlaces{places: busyPlaces{}, log: authz.NewCauseLog(nil)}
			for range 3 {
				if _, err := places.Take(context.Background(), "tenant-secret"); !errors.Is(err, limit.ErrBusy) {
					t.Errorf("the call gave %v", err)
				}
			}
		})
		if strings.Count(logs, ShareBusyEvent) != 1 || strings.Contains(logs, "tenant-secret") || !strings.Contains(logs, `"level":"`+slog.LevelWarn.String()) ||
			!strings.Contains(logs, otel.SlogEventKey) {
			t.Errorf("three refused calls logged %q, want one warn line with no tenant", logs)
		}
	})
}

func TestNewShare(t *testing.T) {
	t.Run("ST-SUP-RP10-LC68-T06 The commands and the queries of a pooled service share one pool, and a service of one tenant shares nothing", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
			t.Fatal(err)
		}
		relate(t, f, endpoint, key, "service", "todo-svc", "operator", "user:u-7")
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), TenantConnections: 1}
		for _, single := range []bool{false, true} {
			orders := orderEntity(t)
			p := parts([]command.Declared{orders}, nil)
			p.SingleTenant = single
			config := p.TenantConfig
			p.TenantConfig = func(dsn string) (pgconn.Config, error) {
				c, err := config(dsn)
				c.Pool.MaxOpen = 4
				return c, err
			}
			svc, err := New(context.Background(), settings, p)
			if err != nil {
				t.Fatal(err)
			}
			q, err := query.NewQuery("wait")
			if err != nil {
				t.Fatal(err)
			}
			cmd, err := command.NewCommand(command.CommandSpec[struct{}]{Name: "create-order", Writes: []command.Declared{orders},
				Probe: func(*probe.Probe) struct{} { return struct{}{} }, Permission: "create_order",
				Resource: &command.Resource{Type: "service", Service: "todo-svc"}})
			if err != nil {
				t.Fatal(err)
			}
			// While the tenant t2 is active and a query of the tenant t1 holds the one place of t1, a command of t1 waits in
			// the line of t1.
			tn, subject := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
			other := query.Bound[struct{}]{Tenant: mustTenant(t, "t2"), Principal: subject, Call: svc.Probes().Bind(context.Background(), "t2", subject.Subject().String(), q.Name()),
				Probe: func(*probe.Probe) struct{} { return struct{}{} }}
			if _, err := query.Run(context.Background(), svc.Queries(), q, other, struct{}{}, func(context.Context, struct{}, *query.Handle[struct{}]) (struct{}, error) {
				return struct{}{}, nil
			}); err != nil {
				t.Fatal(err)
			}
			b := query.Bound[struct{}]{Tenant: tn, Principal: subject, Call: svc.Probes().Bind(context.Background(), "t1", subject.Subject().String(), q.Name()),
				Probe: func(*probe.Probe) struct{} { return struct{}{} }}
			if _, err := query.Run(context.Background(), svc.Queries(), q, b, struct{}{}, func(context.Context, struct{}, *query.Handle[struct{}]) (struct{}, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer cancel()
				fingerprint, err := idempotency.Fingerprint("POST", "/orders", []byte(`{}`))
				if err != nil {
					t.Fatal(err)
				}
				_, err = command.Run(ctx, svc.Commands(), cmd, command.Request{Tenant: tn, Principal: subject, Key: "k-" + strconv.FormatBool(single), Fingerprint: fingerprint, Body: []byte(`{}`)},
					func([]byte) (struct{}, error) { return struct{}{}, nil },
					func(context.Context, struct{}, *command.Handle[struct{}]) (idempotency.Response, error) {
						return idempotency.Response{Status: 200, Body: []byte(`{}`)}, nil
					})
				if (err == nil) != single {
					t.Errorf("with one tenant %t, the command beside the query of its tenant gave %v", single, err)
				}
				return struct{}{}, nil
			}); err != nil {
				t.Fatal(err)
			}
			_ = svc.Close()
		}
		// A number over the size of the pool stops the start at the stage of the setting.
		settings.TenantConnections = 5
		p := parts(nil, nil)
		config := p.TenantConfig
		p.TenantConfig = func(dsn string) (pgconn.Config, error) {
			c, err := config(dsn)
			c.Pool.MaxOpen = 4
			return c, err
		}
		if _, err := New(context.Background(), settings, p); StartStage(err) != "service.start.setting.postgres-adapter."+TenantConnectionsSetting {
			t.Errorf("a number over the size of the pool gave %v at the stage %q", err, StartStage(err))
		}
	})
}
