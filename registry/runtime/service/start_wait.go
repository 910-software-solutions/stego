package service

import (
	"context"
	"errors"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/health"
)

// NewWaiting is New for a process that waits for the parts that are away: while the database, SpiceDB, the key
// document or the migration Job of the release is away, it tries again without end (health.Await), and gives the
// service once each part answers. Each other error, such as a refused setting or a wrong password, it gives at once.
// workers are the connection settings of the worker mode; for each connection string that they hold, NewWaiting also
// waits until that login reaches the database, so a process of the worker mode serves nothing and is not ready while
// the worker database is away. The end of ctx gives health.ErrStopped.
//
// New stays one straight build, and a try that fails closes all that it opened. After a failed try NewWaiting asks
// the part that was away alone (ask) and builds the service again only when that part answers. So an outage of
// SpiceDB costs the database no check of the schema and no release report for each try, and an outage of the database
// asks nothing of the sign-in provider.
func NewWaiting(ctx context.Context, s Settings, p Parts, workers WorkerSettings) (*Service, error) {
	var last error
	named := "" // the migration or the table that the log names, so a wait of hours names it once
	svc, err := health.Await(ctx, StartStage, func(svc *Service) { _ = svc.Close() }, func(ctx context.Context) (*Service, error) {
		if last != nil {
			if err := ask(ctx, s, p, last); err != nil {
				// New names a refused migration in the log. After an outage of the database only ask meets it.
				if refused := refusedMigration(err); refused != "" && refused != named {
					named = refused
					logRefusedMigration(ctx, err)
				}
				last = err
				return nil, err
			}
			health.Progress(ctx)
		}
		svc, err := New(ctx, s, p)
		if refused := refusedMigration(err); refused != "" {
			named = refused
		}
		last = err
		return svc, err
	})
	if err != nil {
		return nil, err
	}
	for _, pool := range []struct {
		dsn    string
		login  databaseLogin
		claims bool
	}{{workers.WorkerDatabaseURL, workerLogin, true}, {workers.RelayDatabaseURL, relayLogin, false}} {
		if pool.dsn == "" {
			continue
		}
		db, err := svc.openPool(ctx, pool.dsn, pool.login, pool.claims)
		if err != nil {
			_ = svc.Close()
			return nil, err
		}
		// Start opens the pools that the workers keep.
		_ = db.Close()
	}
	return svc, nil
}

// refusedMigration gives the migration or the table of a refusal of the migration ledger, or an empty text.
func refusedMigration(err error) string {
	var refused *migrationError
	if !errors.As(err, &refused) {
		return ""
	}
	return refused.migration + " " + refused.table
}

// ask asks the part that the error of the last try names, with the step of New that asks it, and gives nil when it
// answers within ReachTimeout, so a part that drops each packet is asked again soon. It writes nothing and keeps
// nothing open.
func ask(ctx context.Context, s Settings, p Parts, last error) error {
	ctx, cancel := context.WithTimeout(ctx, ReachTimeout)
	defer cancel()
	var spice *spiceDBError
	switch {
	case errors.As(last, &spice):
		conn, err := dialAndReach(ctx, s.SpiceDB)
		if conn != nil {
			_ = conn.Close()
		}
		return err
	case errors.Is(last, authn.ErrKeys):
		// The line of the wait tells that the providers are away, at most once a minute, so loadKeys is quiet.
		keys, err := loadKeys(ctx, s, func(string, time.Duration) {}, true)
		keys.stop()
		return err
	}
	pools, err := p.TenantConfig(s.DatabaseURL)
	if err != nil {
		return &databaseError{err: err, settings: true}
	}
	db, err := openDatabase(ctx, pools)
	if err != nil {
		return &databaseError{err: err}
	}
	defer db.Close()
	return checkMigrations(ctx, db, p)
}

// checkRelay builds the relay of the worker mode, whose check writes one marker to SpiceDB, and waits while SpiceDB
// or the relay database is away. Its error names SpiceDB and the setting at fault when SpiceDB refused the write.
func checkRelay(ctx context.Context, build func(context.Context) (*authz.Relay, error)) (*authz.Relay, error) {
	return health.Await(ctx, StartStage, func(*authz.Relay) {}, func(ctx context.Context) (*authz.Relay, error) {
		relay, err := build(ctx)
		if errors.Is(err, authz.ErrProvider) {
			return nil, &spiceDBError{err: err}
		}
		return relay, databaseFault(err)
	})
}
