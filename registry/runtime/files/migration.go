package files

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// Schema is the schema of the tables of the store, and Table and KeyColumn the table of the records and its column of
// the sealed keys, which the re-seal job of the service moves to a new key of the ring.
const (
	Schema    = "stego_files"
	Table     = "stego_files.files"
	KeyColumn = "file_key"
)

// rolePattern is a lower-case SQL name of at most 63 characters, which needs no quotes.
var rolePattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// tables are the tables of the store with their columns in order.
var tables = []string{"files", "chunks", "usage"}

// Migration gives the DDL text of the store for the roles that read and write files: the runtime role, and the worker
// role of a service whose workers write an entity with a file (ST-SUP-RP31-LC02). The owner of the tables applies it in
// one transaction, and again with no error on a database that it made. Each table is owned by a tenant, with forced
// row-level security and the tenant policy (ST-STD-TXN-R01). No role gets a right to change a piece. A record
// cannot go while a piece of it is there, through the foreign key, so Delete removes both in one statement.
func Migration(roles ...string) (string, error) {
	if len(roles) == 0 {
		return "", fmt.Errorf("files: the migration needs a role")
	}
	for _, role := range roles {
		if !rolePattern.MatchString(role) {
			return "", fmt.Errorf("files: %q is not a role name the migration accepts", role)
		}
	}
	var b strings.Builder
	b.WriteString(migration)
	for _, c := range added {
		b.WriteString(catalogfirst.Unless(catalogfirst.Column(catalogfirst.Text(Table), c.Name), "ALTER TABLE "+Table+" ADD COLUMN IF NOT EXISTS "+c.Name+" "+c.Type+";"))
	}
	for _, name := range tables {
		relation := catalogfirst.Text(Schema + "." + name)
		b.WriteString(catalogfirst.Unless(catalogfirst.RowSecurity(relation),
			"ALTER TABLE stego_files."+name+" ENABLE ROW LEVEL SECURITY;\nALTER TABLE stego_files."+name+" FORCE ROW LEVEL SECURITY;"))
		policy := name + "_tenant"
		b.WriteString(catalogfirst.Unless(catalogfirst.Policy{Relation: relation, Name: policy, Command: catalogfirst.EveryCommand,
			Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm}.Holds(),
			"DROP POLICY IF EXISTS "+policy+" ON stego_files."+name+";\nCREATE POLICY "+policy+" ON stego_files."+name+
				"\n\tUSING (tenant_id = pg_catalog.current_setting('app.tenant', true))\n\tWITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));"))
	}
	for _, role := range roles {
		b.WriteString("GRANT USAGE ON SCHEMA stego_files TO " + role + ";\n")
		for _, name := range tables {
			b.WriteString("GRANT " + strings.Join(grants[name], ", ") + " ON stego_files." + name + " TO " + role + ";\n")
		}
	}
	return b.String(), nil
}

// added are the columns that a release after the first one gave the records. row_gone_at is when the cleaning first saw
// that the row of the file is gone. parts are the names of the objects of a large file, in their order, and next_parts those
// that a move of it wrote; form_state holds the numbers of the check of its form between two requests. scan is the mark of
// the scan of the file, which an earlier version of a field has only here.
var added = []manifest.Column{{Name: "row_gone_at", Type: "timestamp with time zone"}, {Name: "parts", Type: "text[]"}, {Name: "next_parts", Type: "text[]"}, {Name: "form_state", Type: "bytea"}, {Name: "scan", Type: "text"}}

// grants are the rights of each role on each table.
var grants = map[string][]string{
	"files":  {"SELECT", "INSERT", "UPDATE", "DELETE"},
	"chunks": {"SELECT", "INSERT", "DELETE"},
	"usage":  {"SELECT", "INSERT", "UPDATE"},
}

// The bytes of a deleted file stay in the files of the database until a vacuum, so the tables that hold them, and the
// tables of their large values, wait for few dead rows.
const vacuumSettings = `autovacuum_vacuum_threshold = 1, autovacuum_vacuum_scale_factor = 0.01, toast.autovacuum_vacuum_threshold = 1, toast.autovacuum_vacuum_scale_factor = 0.01`

// migration makes the tables. In a record, entity_id and field_id are the permanent IDs of the entity and the field in the
// declaration, never a name that can change, store and object say where a reader finds the pieces, and next_store and
// next_object where a move writes a copy of them. resumable keeps an upload for ResumableFor after its last piece.
// received and sum_state say how far a resumable upload came: the state of a SHA-256 can hold up to 63 bytes of the
// file in clear, so it is written only after a full piece, whose end is also the end of a block. emptied tells that
// the bytes of a refused file are gone and are not in the space of the tenant any more, while its record stays. A
// version of a field has one file from the moment that its upload ended, also while it is checked (files_ready).
const migration = `CREATE SCHEMA IF NOT EXISTS stego_files;
CREATE TABLE IF NOT EXISTS stego_files.files (
	tenant_id text NOT NULL,
	id uuid NOT NULL,
	entity_id text NOT NULL,
	row_id text NOT NULL,
	field_id text NOT NULL,
	version integer NOT NULL,
	state text NOT NULL,
	store text NOT NULL,
	object text,
	next_store text,
	next_object text,
	bytes bigint NOT NULL,
	media_type text NOT NULL,
	sha256 text,
	file_key bytea NOT NULL,
	piece_bytes integer NOT NULL,
	resumable boolean NOT NULL DEFAULT false,
	received bigint NOT NULL DEFAULT 0,
	sum_state bytea,
	emptied boolean NOT NULL DEFAULT false,
	created_at timestamp with time zone NOT NULL DEFAULT pg_catalog.clock_timestamp(),
	touched_at timestamp with time zone NOT NULL DEFAULT pg_catalog.clock_timestamp(),
	CONSTRAINT files_pkey PRIMARY KEY (tenant_id, id),
	CONSTRAINT files_version_check CHECK (version >= 1),
	CONSTRAINT files_bytes_check CHECK (bytes >= 0),
	CONSTRAINT files_state_check CHECK (state = 'staged' OR (state IN ('checking', 'ready', 'refused') AND sha256 IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS stego_files.chunks (
	tenant_id text NOT NULL,
	file_id uuid NOT NULL,
	number integer NOT NULL,
	sealed bytea STORAGE EXTERNAL NOT NULL,
	CONSTRAINT chunks_pkey PRIMARY KEY (tenant_id, file_id, number),
	CONSTRAINT chunks_number_check CHECK (number >= 0),
	CONSTRAINT chunks_file_fkey FOREIGN KEY (tenant_id, file_id) REFERENCES stego_files.files (tenant_id, id)
) WITH (` + vacuumSettings + `);
CREATE TABLE IF NOT EXISTS stego_files.usage (
	tenant_id text NOT NULL,
	bytes bigint NOT NULL,
	limit_bytes bigint,
	CONSTRAINT usage_pkey PRIMARY KEY (tenant_id),
	CONSTRAINT usage_bytes_check CHECK (bytes >= 0)
);
DO $catalog$ BEGIN
IF pg_catalog.to_regclass('stego_files.files_ready') IS NULL THEN
	CREATE UNIQUE INDEX IF NOT EXISTS files_ready ON stego_files.files (tenant_id, entity_id, row_id, field_id, version) WHERE state <> 'staged';
END IF;
IF pg_catalog.to_regclass('stego_files.files_staged') IS NULL THEN
	CREATE INDEX IF NOT EXISTS files_staged ON stego_files.files (tenant_id, touched_at) WHERE state = 'staged';
END IF;
END $catalog$;
`

// Manifest gives what the store needs of the database that Migration makes for the same roles (ST-SUP-RP15-LC01): the
// three tables with their columns, keys and checks, their row-level security, and exactly the grants of the roles.
func Manifest(roles ...string) (manifest.Manifest, error) {
	if _, err := Migration(roles...); err != nil {
		return manifest.Manifest{}, err
	}
	const wall = catalogfirst.TenantForm
	table := func(name string, columns []manifest.Column, constraints []manifest.Constraint, indexes []manifest.Index) manifest.Table {
		t := manifest.Table{Schema: Schema, Name: name, Columns: columns, Constraints: constraints, Indexes: indexes, RowSecurity: true, CheckGrants: true,
			Policies: []manifest.Policy{{Name: name + "_tenant", Command: catalogfirst.EveryCommand, Using: wall, WithCheck: wall}}}
		for _, role := range roles {
			t.Grants = append(t.Grants, manifest.Grant{Role: role, Privileges: grants[name]})
		}
		return t
	}
	text := func(names ...string) (out []manifest.Column) {
		for _, n := range names {
			out = append(out, manifest.Column{Name: n, Type: "text", NotNull: true})
		}
		return out
	}
	const now = "timestamp with time zone"
	files := append(text("tenant_id", "entity_id", "row_id", "field_id", "state", "store", "media_type"),
		manifest.Column{Name: "id", Type: "uuid", NotNull: true}, manifest.Column{Name: "version", Type: "integer", NotNull: true},
		manifest.Column{Name: "bytes", Type: "bigint", NotNull: true}, manifest.Column{Name: "sha256", Type: "text"}, manifest.Column{Name: "object", Type: "text"},
		manifest.Column{Name: "next_store", Type: "text"}, manifest.Column{Name: "next_object", Type: "text"},
		manifest.Column{Name: "resumable", Type: "boolean", NotNull: true, Default: "false"}, manifest.Column{Name: "received", Type: "bigint", NotNull: true, Default: "0"},
		manifest.Column{Name: "sum_state", Type: "bytea"}, manifest.Column{Name: "emptied", Type: "boolean", NotNull: true, Default: "false"},
		manifest.Column{Name: "file_key", Type: "bytea", NotNull: true}, manifest.Column{Name: "piece_bytes", Type: "integer", NotNull: true},
		manifest.Column{Name: "created_at", Type: now, NotNull: true, Default: "clock_timestamp()"},
		manifest.Column{Name: "touched_at", Type: now, NotNull: true, Default: "clock_timestamp()"})
	files = append(files, added...)
	return manifest.Manifest{
		Schemas: []manifest.Schema{{Name: Schema, Usage: roles}},
		Tables: []manifest.Table{
			table("files", files, []manifest.Constraint{
				{Name: "files_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id, id)"},
				{Name: "files_version_check", Kind: manifest.KindCheck, Definition: "CHECK ((version >= 1))"},
				{Name: "files_bytes_check", Kind: manifest.KindCheck, Definition: "CHECK ((bytes >= 0))"},
				{Name: "files_state_check", Kind: manifest.KindCheck, Definition: "CHECK (((state = 'staged'::text) OR ((state = ANY (ARRAY['checking'::text, 'ready'::text, 'refused'::text])) AND (sha256 IS NOT NULL))))"},
			}, []manifest.Index{{Name: "files_pkey", Columns: []string{"tenant_id", "id"}},
				{Name: "files_ready", Columns: []string{"tenant_id", "entity_id", "row_id", "field_id", "version"}, Predicate: "(state <> 'staged'::text)"},
				// The lookup index of the cleaning.
				{Name: "files_staged", Columns: []string{"tenant_id", "touched_at"}, Predicate: "(state = 'staged'::text)", Lookup: true}}),
			table("chunks", append(text("tenant_id"), manifest.Column{Name: "file_id", Type: "uuid", NotNull: true},
				manifest.Column{Name: "number", Type: "integer", NotNull: true}, manifest.Column{Name: "sealed", Type: "bytea", NotNull: true}), []manifest.Constraint{
				{Name: "chunks_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id, file_id, number)"},
				{Name: "chunks_number_check", Kind: manifest.KindCheck, Definition: "CHECK ((number >= 0))"},
				{Name: "chunks_file_fkey", Kind: manifest.KindForeignKey, Definition: "FOREIGN KEY (tenant_id, file_id) REFERENCES stego_files.files(tenant_id, id)"},
			}, []manifest.Index{{Name: "chunks_pkey", Columns: []string{"tenant_id", "file_id", "number"}}}),
			table("usage", append(text("tenant_id"), manifest.Column{Name: "bytes", Type: "bigint", NotNull: true},
				manifest.Column{Name: "limit_bytes", Type: "bigint"}), []manifest.Constraint{
				{Name: "usage_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id)"},
				{Name: "usage_bytes_check", Kind: manifest.KindCheck, Definition: "CHECK ((bytes >= 0))"},
			}, []manifest.Index{{Name: "usage_pkey", Columns: []string{"tenant_id"}}}),
		},
	}, nil
}
