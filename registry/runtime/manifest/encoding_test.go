package manifest

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

func TestEncoding(t *testing.T) {
	t.Run("ST-SUP-RP15-LC01-T23 Check and CheckCatalog refuse a database whose server encoding is not UTF8 and name the encoding", func(t *testing.T) {
		ctx := context.Background()
		// The database of the manifest, which pgtest makes with the encoding of the server (UTF8), passes.
		_, reader := database(t)
		if err := Check(ctx, reader, want()); err != nil {
			t.Fatalf("Check refused the UTF8 database of the manifest: %v", err)
		}
		// A database of the encoding SQL_ASCII, as a development stack that initdb made with no locale has
		// (erp-demo#133).
		server := pgtest.DSN(t)
		admin, err := sql.Open("pgx", server)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Close() })
		name := "manifest_ascii_" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
		if _, err := admin.Exec("CREATE DATABASE " + name + " ENCODING 'SQL_ASCII' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)") })
		u, err := url.Parse(server)
		if err != nil {
			t.Fatal(err)
		}
		u.Path = "/" + name
		ascii, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ascii.Close() })
		// The fault of the issue: the upper bound of a prefix match is a character that the encoding cannot hold.
		var bound string
		if err := ascii.QueryRow("SELECT pg_catalog.chr(1114111)").Scan(&bound); err == nil || !strings.Contains(err.Error(), "too large for encoding") {
			t.Fatalf("chr(1114111) on the SQL_ASCII database gave %v, want the error of the issue", err)
		}
		if _, err := ascii.Exec(strings.Replace(schema, "CREATE ROLE manifest_reader_%s LOGIN PASSWORD 'manifest-reader' NOSUPERUSER NOBYPASSRLS;", "", 1)); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name  string
			check func() error
		}{
			{"Check", func() error { return Check(ctx, ascii, want()) }},
			{"CheckCatalog", func() error { return CheckCatalog(ctx, ascii, want(), Job{}) }},
		} {
			err := c.check()
			var mismatch *Mismatch
			if !errors.Is(err, ErrEncoding) || errors.As(err, &mismatch) {
				t.Fatalf("%s of the SQL_ASCII database gave %v, want ErrEncoding and no fault of the manifest", c.name, err)
			}
			for _, want := range []string{"UTF8", "SQL_ASCII", "ENCODING 'UTF8' TEMPLATE template0"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal of %s does not say %q: %v", c.name, want, err)
				}
			}
		}
	})
}
