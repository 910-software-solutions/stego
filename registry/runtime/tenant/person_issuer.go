package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// PersonIssuerTable is the table of the person issuer row, in the schema of the tenant list, and PersonIssuerFunction
// the function that writes it.
const (
	PersonIssuerTable    = "stego_person_issuer"
	PersonIssuerFunction = "stego_hold_person_issuer"
)

// personIssuerText creates the table of the person issuer row, at most one row, and the function that writes it. The
// runtime role can only read the table; it writes the row only through the function, which runs as the owner, inserts
// the row when it is absent and replaces it only for a caller that gives the value that it holds, so a start that does
// not know of a change of the issuer cannot make one (ST-SUP-RP14-LC17). The function has the fixed search_path
// pg_catalog, pg_temp and names its table with its schema. The text runs again with no error on a database that it
// made.
const personIssuerText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_person_issuer (
	only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
	issuer text NOT NULL CHECK (issuer <> ''),
	written_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON {{schema}}.stego_person_issuer FROM PUBLIC;
GRANT SELECT ON {{schema}}.stego_person_issuer TO {{runtime_role}};

CREATE OR REPLACE FUNCTION {{schema}}.stego_hold_person_issuer(p_issuer text, p_replaces text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_held text;
BEGIN
	SELECT issuer INTO v_held FROM {{schema}}.stego_person_issuer WHERE only_row;
	IF v_held IS NULL THEN
		INSERT INTO {{schema}}.stego_person_issuer (issuer) VALUES (p_issuer) ON CONFLICT (only_row) DO NOTHING;
	ELSIF v_held <> p_issuer AND v_held = p_replaces THEN
		UPDATE {{schema}}.stego_person_issuer SET issuer = p_issuer, written_at = pg_catalog.now()
			WHERE only_row AND issuer = p_replaces;
	ELSE
		RETURN v_held;
	END IF;
	-- Another start can have written the row first, so the answer is what the row holds now.
	SELECT issuer INTO v_held FROM {{schema}}.stego_person_issuer WHERE only_row;
	RETURN v_held;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.stego_hold_person_issuer(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_hold_person_issuer(text, text) TO {{runtime_role}};
`

// PersonIssuerMigration returns the SQL text that creates the table of the person issuer row and its write function in
// schema, for the migration job to run as the owner role in its tables step. The runtime role may read the table and
// call the function only.
func PersonIssuerMigration(schema, runtimeRole string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(personIssuerText, schemaPlaceholder, quotedSchema)
	return strings.ReplaceAll(text, runtimeRolePlaceholder, quotedRole), nil
}

// ErrPersonIssuer is the error of HoldPersonIssuer and of CheckPersonIssuer on a database whose row holds another person issuer: the persons
// of its grants, tenants and audit rows have the IDs of that one.
var ErrPersonIssuer = errors.New("tenant: the database holds the persons of another issuer")

// ErrNoPersonIssuer is the error of HoldPersonIssuer and of CheckPersonIssuer on a database that has not the table or the function yet: the
// migration job of the release has not run on it.
var ErrNoPersonIssuer = errors.New("tenant: the database has no person issuer row, which the migration job of this release makes")

// HoldPersonIssuer gives issuer, the person issuer of a start, to the row of schema, as the runtime role
// (ST-SUP-RP14-LC17). It writes the row when it is absent, and replaces it when replaces is not empty and is the value
// that it holds. It returns ErrPersonIssuer when the row then holds another issuer than issuer. No error holds an
// issuer.
func HoldPersonIssuer(ctx context.Context, db *sql.DB, schema, issuer, replaces string) error {
	if db == nil {
		return errors.New("tenant: no database")
	}
	if issuer == "" {
		return errors.New("tenant: no person issuer")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	// Under READ COMMITTED each statement of the function sees the row that another start committed while the insert
	// waited for it.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("tenant: hold the person issuer: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var held string
	if err := tx.QueryRowContext(ctx, "SELECT "+quotedSchema+"."+PersonIssuerFunction+"($1, $2)", issuer, replaces).Scan(&held); err != nil {
		var state interface{ SQLState() string }
		if errors.As(err, &state) && (state.SQLState() == "42883" || state.SQLState() == "42P01") {
			return ErrNoPersonIssuer
		}
		return fmt.Errorf("tenant: hold the person issuer: %w", err)
	}
	if held != issuer {
		return ErrPersonIssuer
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("tenant: hold the person issuer: %w", err)
	}
	return nil
}

// CheckPersonIssuer reads the person issuer row of schema and writes nothing, for the first steps of a start
// (ST-SUP-RP14-LC17) and for the migration job, which gives its connection as the owner role (ST-SUP-RP14-LC18). It
// returns ErrPersonIssuer when the row holds another issuer than issuer and replaces is not that value, and
// ErrNoPersonIssuer when the database has no such table. A table with no row passes, because no start has recorded its
// issuer yet. No error holds an issuer.
func CheckPersonIssuer(ctx context.Context, db interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, schema, issuer, replaces string) error {
	if issuer == "" {
		return errors.New("tenant: no person issuer")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	var held string
	err = db.QueryRowContext(ctx, "SELECT issuer FROM "+quotedSchema+"."+PersonIssuerTable+" WHERE only_row").Scan(&held)
	var state interface{ SQLState() string }
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case errors.As(err, &state) && state.SQLState() == "42P01":
		return ErrNoPersonIssuer
	case err != nil:
		return fmt.Errorf("tenant: read the person issuer: %w", err)
	case held != issuer && held != replaces:
		return ErrPersonIssuer
	}
	return nil
}
