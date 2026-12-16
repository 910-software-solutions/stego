package tenant

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"testing"
)

// countingConnector counts each connect and refuses it, so a test sees that no statement reached a database.
type countingConnector struct{ connects *atomic.Int64 }

func (c countingConnector) Connect(context.Context) (driver.Conn, error) {
	c.connects.Add(1)
	return nil, errors.New("no database")
}
func (countingConnector) Driver() driver.Driver { return nil }

// TestIsolationConfig proves the refusals of the isolation suite that its move into the runtime library added with
// IsolationConfig (01a27760-0cb1): the suite that the tenancy component emitted had its roles and its tenant column as
// constants of the service, so no config could leave one out. The cases of a database run in the generated service
// (internal/generator/tenancy/testdata/tenancy_test.go, ST-SUP-RC27-OC08-T01 to T06).
func TestIsolationConfig(t *testing.T) {
	t.Run("ST-SUP-RC27-OC08-T07 The isolation suite of the runtime library refuses an incomplete config before any statement and quotes each name as one identifier", func(t *testing.T) {
		var connects atomic.Int64
		db := sql.OpenDB(countingConnector{connects: &connects})
		defer db.Close()
		complete := IsolationConfig{RuntimeRole: "svc_runtime", OwnerRole: "svc_owner", Tables: []string{"orders"}, TenantColumn: "tenant_id"}
		for name, cfg := range map[string]IsolationConfig{
			"the zero value":       {},
			"no runtime role":      {OwnerRole: complete.OwnerRole, Tables: complete.Tables, TenantColumn: complete.TenantColumn},
			"no owner role":        {RuntimeRole: complete.RuntimeRole, Tables: complete.Tables, TenantColumn: complete.TenantColumn},
			"no tenant column":     {RuntimeRole: complete.RuntimeRole, OwnerRole: complete.OwnerRole, Tables: complete.Tables},
			"the zero value again": {Tables: []string{"orders", "widgets"}},
		} {
			report, err := Isolation(context.Background(), db, cfg)
			if !errors.Is(err, ErrIsolationRole) || errors.Is(err, ErrIsolation) || len(report.Tables) != 0 || report.SessionUser != "" {
				t.Errorf("%s: the suite gave %v and the report %+v, want the refusal ErrIsolationRole before a table", name, err, report)
			}
		}
		if _, err := Isolation(context.Background(), nil, complete); !errors.Is(err, ErrIsolationRole) {
			t.Errorf("a nil database gave %v, want ErrIsolationRole", err)
		}
		if n := connects.Load(); n != 0 {
			t.Errorf("an incomplete config reached the database %d times, want none", n)
		}
		// A complete config reaches the database: the refused connect is the error of the role read.
		if _, err := Isolation(context.Background(), db, complete); err == nil || errors.Is(err, ErrIsolationRole) || connects.Load() == 0 {
			t.Errorf("a complete config gave %v after %d connects, want the error of the role read", err, connects.Load())
		}
		for name, want := range map[string]string{"orders": `"orders"`, `a"b`: `"a""b"`, `"`: `""""`, "Mixed Case": `"Mixed Case"`} {
			if got := isolationIdentifier(name); got != want {
				t.Errorf("isolationIdentifier(%q) = %s, want %s", name, got, want)
			}
		}
	})
}
