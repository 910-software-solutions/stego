// Package accounttest gives the tests of a service people with accounts, with no database. It is for test files only.

package accounttest

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// SignIn gives the ID that Source gives to the sign-in itself, as ID gives its account.
func SignIn(issuer, subject string) string { return ID("sign-in "+issuer, subject) }

// ID gives the account that Source gives to the sign-in of issuer and subject: always the same one for one sign-in, and
// another one for each other sign-in.
func ID(issuer, subject string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d:%s%s", len(issuer), issuer, subject))
	sum[6], sum[8] = sum[6]&0x0f|0x80, sum[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

type source struct{}

// Source gives the accounts for authn.Settings.Accounts of a verifier in a test: each sign-in has the account ID.
func Source(tb testing.TB) authn.Accounts {
	tb.Helper()
	return source{}
}

func (source) With(_ context.Context, identity authn.Identity) (authn.Identity, error) {
	issuer, subject := identity.Issuer(), identity.UserID()
	return identity.WithAccount(seal.NewAccount(issuer, subject, ID(issuer, subject), SignIn(issuer, subject)))
}

// Verified gives the identity that verifier puts in the context of a request with token, which has its account.
func Verified(tb testing.TB, verifier *authn.Verifier, token string) (authn.Identity, error) {
	tb.Helper()
	ctx, err := verifier.Authenticate(context.Background(), "Bearer "+token)
	if err != nil {
		return authn.Identity{}, err
	}
	identity, _ := authn.FromContext(ctx)
	return identity, nil
}

// Fixed gives the SQL text that makes the accounts of schema those of Source in a test database, to run after
// account.Migration as the owner of the functions: an account that Ensure then makes for a sign-in has the ID of ID. So a
// test can name a person before the service knows them.
func Fixed(schema string) string {
	return strings.ReplaceAll(`CREATE FUNCTION {{schema}}.accounttest_id(p_issuer text, p_subject text) RETURNS uuid LANGUAGE sql IMMUTABLE AS $$
	SELECT pg_catalog.encode(pg_catalog.substring(pg_catalog.set_byte(pg_catalog.set_byte(h.b, 6, (pg_catalog.get_byte(h.b, 6) & 15) | 128),
		8, (pg_catalog.get_byte(h.b, 8) & 63) | 128), 1, 16), 'hex')::uuid
	FROM (SELECT pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 'UTF8')) AS b) AS h
$$;
CREATE OR REPLACE FUNCTION {{schema}}.stego_ensure_account(p_issuer text, p_subject text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_account uuid := {{schema}}.accounttest_id(p_issuer, p_subject);
BEGIN
	INSERT INTO {{schema}}.stego_accounts (account_id) VALUES (v_account) ON CONFLICT DO NOTHING;
	INSERT INTO {{schema}}.stego_sign_ins (issuer, subject, sign_in_id, account_id)
	VALUES (p_issuer, p_subject, {{schema}}.accounttest_id('sign-in ' || p_issuer, p_subject), v_account) ON CONFLICT DO NOTHING;
	RETURN v_account;
END
$$;
`, "{{schema}}", `"`+strings.ReplaceAll(schema, `"`, `""`)+`"`)
}

// Give writes the account of ID and the sign-in of each identity into schema, as db, which may write the tables that
// account.Migration makes. So a test can give a person a membership or a grant before the first call of a real service.
func Give(tb testing.TB, db *sql.DB, schema string, identities ...authn.Identity) {
	tb.Helper()
	prefix := `"` + strings.ReplaceAll(schema, `"`, `""`) + `".`
	for _, identity := range identities {
		issuer, subject := identity.Issuer(), identity.UserID()
		if _, err := db.Exec("INSERT INTO "+prefix+"stego_accounts (account_id) VALUES ($1) ON CONFLICT DO NOTHING", ID(issuer, subject)); err != nil {
			tb.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO "+prefix+"stego_sign_ins (issuer, subject, sign_in_id, account_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
			issuer, subject, SignIn(issuer, subject), ID(issuer, subject)); err != nil {
			tb.Fatal(err)
		}
		var held string
		if err := db.QueryRow("SELECT account_id FROM "+prefix+"stego_sign_ins WHERE issuer = $1 AND subject = $2", issuer, subject).Scan(&held); err != nil {
			tb.Fatal(err)
		}
		if held != ID(issuer, subject) {
			tb.Fatal("accounttest: the service made another account for the sign-in before the test gave it one")
		}
	}
}
