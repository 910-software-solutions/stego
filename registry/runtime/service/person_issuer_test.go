package service

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// TestPersonIssuer proves that a start whose person issuer is not the one of the database is refused until the
// deployment states what the change means (ST-SUP-RP14-LC17), on a database that the migration job made.
func TestPersonIssuer(t *testing.T) {
	const first, second, third = "https://idm.example/client/1", "https://idm.example/client/2", "https://sso.example/client/3"
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	ctx := context.Background()
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	settings := Settings{DatabaseURL: f.runtimeURL(), Audience: "todo", AuthComponent: "oidc-auth", SpiceDB: spice,
		KeysFile:  writeFile(t, "keys.json", authntest.Document(authntest.NewKey(t, "k1").JWK())),
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
	// start runs New for the issuer with the statement known and the value replaces, closes the service, and gives the
	// refusal and the log.
	start := func(issuer string, known authn.KnownAs, replaces string) (string, error) {
		s := settings
		s.Issuer, s.KnownAs, s.Replaces = issuer, known, replaces
		var err error
		logs, _ := startCaptured(t, func() {
			var svc *Service
			if svc, err = New(ctx, s, parts(nil, nil)); err == nil {
				_ = svc.Close()
			}
		})
		return logs, err
	}
	// row gives the person issuer of the database and the count of its rows.
	row := func() (string, int) {
		t.Helper()
		var issuer string
		var rows int
		if err := f.admin.QueryRowContext(ctx, `SELECT coalesce(min(issuer), ''), count(*) FROM public.stego_person_issuer`).Scan(&issuer, &rows); err != nil {
			t.Fatal(err)
		}
		return issuer, rows
	}
	holds := func(what, want string) {
		t.Helper()
		if issuer, rows := row(); issuer != want || rows != 1 {
			t.Errorf("after %s the database holds %d rows with the person issuer %q, want one with %q", what, rows, issuer, want)
		}
	}
	refused := func(what, logs string, err error) {
		t.Helper()
		var setting *SettingError
		if !errors.As(err, &setting) || StartStage(err) != "service.start.setting.oidc-auth."+IssuerSetting {
			t.Fatalf("%s gave %v at the stage %q, want a refusal of %s of oidc-auth", what, err, StartStage(err), IssuerSetting)
		}
		for _, want := range []string{KnownAsSetting, ReplacesSetting} {
			if !strings.Contains(setting.FaultRemedy(), want) {
				t.Errorf("%s: the remedy does not name %s: %s", what, want, setting.FaultRemedy())
			}
		}
		if text := err.Error() + setting.FaultRemedy() + logs; strings.Contains(text, ".example") {
			t.Errorf("%s: the refusal or the log holds an issuer:\n%s", what, text)
		}
	}

	t.Run("ST-SUP-RP14-LC17-T06 A database that the migration job of the release has not run on refuses the start as a pending migration", func(t *testing.T) {
		if _, err := start(first, authn.KnownAs{}, ""); !errors.Is(err, ErrMigrationPending) || StartStage(err) != "service.start.migration" {
			t.Fatalf("the start gave %v at the stage %q, want a pending migration", err, StartStage(err))
		}
	})
	if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}

	t.Run("ST-SUP-RP14-LC17-T04 Twenty first starts at one time write one row, and each start of another issuer is refused", func(t *testing.T) {
		db, err := pgconn.Open(ctx, pgconn.Config{DSN: f.runtimeURL(), InsecureLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var wg sync.WaitGroup
		begin, results := make(chan struct{}), make([]error, 20)
		issuer := func(i int) string { return []string{first, second}[i%2] }
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-begin
				results[i] = tenant.HoldPersonIssuer(ctx, db, "public", issuer(i), "")
			}()
		}
		close(begin)
		wg.Wait()
		held, rows := row()
		if rows != 1 || held != first && held != second {
			t.Fatalf("the database holds %d rows with the person issuer %q, want one row of a start", rows, held)
		}
		for i, err := range results {
			if issuer(i) == held && err != nil || issuer(i) != held && !errors.Is(err, tenant.ErrPersonIssuer) {
				t.Errorf("the start %d of %s gave %v, and the row holds %s", i, issuer(i), err, held)
			}
		}
		if _, err := f.admin.ExecContext(ctx, `DELETE FROM public.stego_person_issuer`); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ST-SUP-RP14-LC17-T01 A changed issuer refuses the start with the two ways out and changes no row", func(t *testing.T) {
		for range 2 {
			if _, err := start(first, authn.KnownAs{}, ""); err != nil {
				t.Fatalf("a start of the first issuer: %v", err)
			}
		}
		holds("two starts of the first issuer", first)
		logs, err := start(second, authn.KnownAs{}, "")
		refused("a start of another issuer", logs, err)
		logs, err = start(second, authn.KnownAs{}, third)
		refused("a start that replaces an issuer that the database does not hold", logs, err)
		logs, err = start(second, authn.KnownAs{Issuer: third, For: second}, "")
		refused("a start with another known-as issuer", logs, err)
		holds("the refused starts", first)
		if _, err := start(first, authn.KnownAs{}, ""); err != nil {
			t.Errorf("a start of the first issuer after the refused ones: %v", err)
		}
	})

	t.Run("ST-SUP-RP14-LC17-T02 A new issuer with the first one as its known-as issuer starts, and the row stays", func(t *testing.T) {
		for _, issuer := range []string{second, third, first} {
			if _, err := start(issuer, authn.KnownAs{Issuer: first, For: issuer}, ""); err != nil {
				t.Errorf("a start of %s that is known as the first: %v", issuer, err)
			}
		}
		holds("the starts with the pair", first)
	})

	t.Run("ST-SUP-RP14-LC17-T03 A start that replaces the issuer of the database starts, and the issuer before is then refused", func(t *testing.T) {
		for range 2 {
			if _, err := start(second, authn.KnownAs{}, first); err != nil {
				t.Fatalf("a start that replaces the first issuer: %v", err)
			}
		}
		holds("the start that replaces the first issuer", second)
		logs, err := start(first, authn.KnownAs{}, "")
		refused("a start of the replaced issuer", logs, err)
		// The setting that stays after its release replaces nothing more.
		logs, err = start(third, authn.KnownAs{}, first)
		refused("a third issuer beside the setting of the release before", logs, err)
		holds("the refused starts", second)
	})

	t.Run("ST-SUP-RP14-LC17-T05 The runtime role reads the row and writes it only through the function", func(t *testing.T) {
		db, err := sql.Open("pgx", f.runtimeURL())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var issuer string
		if err := db.QueryRowContext(ctx, `SELECT issuer FROM public.stego_person_issuer`).Scan(&issuer); err != nil || issuer != second {
			t.Errorf("the runtime role read %q, %v, want %q", issuer, err, second)
		}
		for _, statement := range []string{
			`INSERT INTO public.stego_person_issuer (issuer) VALUES ('` + third + `')`,
			`UPDATE public.stego_person_issuer SET issuer = '` + third + `'`,
			`DELETE FROM public.stego_person_issuer`,
			`TRUNCATE public.stego_person_issuer`,
		} {
			if _, err := db.ExecContext(ctx, statement); err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("the runtime role ran %.6s and got %v, want 42501", statement, err)
			}
		}
		// A table that the caller makes does not stand in for the table of the function, and another role calls nothing.
		if _, err := db.ExecContext(ctx, `SET search_path = pg_temp, public; CREATE TEMP TABLE stego_person_issuer (only_row boolean, issuer text);
INSERT INTO pg_temp.stego_person_issuer VALUES (true, '`+third+`')`); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT public.stego_hold_person_issuer($1, '')`, third).Scan(&issuer); err != nil || issuer != second {
			t.Errorf("the function beside a table of the caller gave %q, %v, want %q", issuer, err, second)
		}
		var open bool
		if err := f.admin.QueryRowContext(ctx, `SELECT has_function_privilege($1, 'public.stego_hold_person_issuer(text, text)', 'EXECUTE')`, f.worker).Scan(&open); err != nil || open {
			t.Errorf("the worker role may call the function: %t, %v", open, err)
		}
		holds("the writes of the runtime role", second)
	})
}
