package pgadapter

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ErrForeignTables is the refusal of a database that holds tables which this release did not make.
var ErrForeignTables = errors.New("the database holds tables of the declaration that its ledger does not record, or a ledger that is not the history of this release; the migration job writes nothing (ST-SUP-Q91)")

// ForeignLedger gives the refusal of the ledger check of the migration job of a ledger that is not the history of
// this release: text names the ledger row, the migration and the remedy, and no part of a body, so the migration job
// logs it (Refusal). It matches ErrForeignTables. The failure record of the process names its fault class, the
// ledger and its remedy (FaultClass, FaultObject, FaultRemedy), fixed texts with no name of a row.
func ForeignLedger(text, remedy string) error { return &foreignLedger{text: text, remedy: remedy} }

// foreignLedger is the refusal of ForeignLedger.
type foreignLedger struct{ text, remedy string }

func (r *foreignLedger) Error() string        { return ErrForeignTables.Error() + ": " + r.text }
func (r *foreignLedger) Refusal() string      { return r.text }
func (r *foreignLedger) Is(target error) bool { return target == ErrForeignTables }
func (r *foreignLedger) FaultClass() string   { return "migration_ledger.history" }
func (r *foreignLedger) FaultObject() string  { return "stego_schema.migrations" }
func (r *foreignLedger) FaultRemedy() string  { return r.remedy }

// RuntimeSchemaRow is the name of the row of the migration ledger which tells that the tables of the runtime are in the
// schema stego (ST-SUP-RP14-LC29). It is no migration: the migration job of the runtime library writes it, and each
// reader of the ledger leaves it out. A release before the schema stego takes it for a migration of a later release and
// refuses the database. It sorts after each name of a migration, so that release says so.
const RuntimeSchemaRow = "tables_in_stego"

// CheckTables reads, in tx, whether the database holds the migration ledger stego_schema.migrations. With a ledger
// it gives true, and the caller checks the ledger. With none it gives false, and refuses the database with
// ErrForeignTables alone when its schema public holds a table of tables, the tables of the declaration, which this
// release did not make (ST-SUP-Q91). It writes nothing. The migration job calls it in a read-only transaction before
// its first write (ST-SUP-RC01-OC41).
func CheckTables(ctx context.Context, tx *sql.Tx, tables []string) (bool, error) {
	var ledger bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('stego_schema.migrations') IS NOT NULL").Scan(&ledger); err != nil {
		return false, err
	}
	if ledger {
		return true, nil
	}
	var found int64
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public' AND tablename = ANY(pg_catalog.string_to_array($1, ','))",
		strings.Join(tables, ",")).Scan(&found); err != nil {
		return false, err
	}
	if found > 0 {
		return false, ErrForeignTables
	}
	return false, nil
}
