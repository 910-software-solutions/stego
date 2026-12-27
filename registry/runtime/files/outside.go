package files

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// Outside is a store outside the database, such as one bucket of an object store (ST-SUP-RP31-LC04). It holds sealed
// pieces and never opens one. The package objectstore gives the one of an S3-compatible store.
type Outside interface {
	// Name is the name of the store in the settings and in the health signals. No record holds it: the mark of the store
	// holds its permanent ID.
	Name() string
	// Put writes a new object of exactly size bytes, whole or not at all.
	Put(ctx context.Context, name string, size int64, body io.Reader) error
	// Get gives an object of size bytes from offset to its end.
	Get(ctx context.Context, name string, offset, size int64) (io.ReadCloser, error)
	// Remove removes an object. One that is not there is no error.
	Remove(ctx context.Context, name string) error
	// List gives the next objects after the name after, in the order of their names, and whether there are more.
	List(ctx context.Context, prefix, after string) ([]Listed, bool, error)
	// ReadMark and WriteMark read and write the mark of the owner; a write fails with ErrChanged when the mark is not
	// the one with the tag, or is there when the tag is empty.
	ReadMark(ctx context.Context, name string) (data []byte, tag string, err error)
	WriteMark(ctx context.Context, name string, data []byte, tag string) error
	// Check reads the settings of the store and gives an *UnsafeError for one that must not hold a file.
	Check(ctx context.Context) (BucketState, error)
	// Close ends each open request.
	Close()
}

// OutsideConfig names one bucket and how the service reaches it.
type OutsideConfig struct {
	// Name is the name of the store in a health signal: lower-case letters, digits and hyphens. When it is empty, it comes
	// from the URL. No record holds it.
	Name string
	// URL is the HTTPS address of the bucket itself, with the bucket in the host name or as the path.
	URL string
	// Region is the region of the signature, such as eu-west-1.
	Region string
	// CredentialFile is a private file of one line, <access key ID>:<secret access key>. It is read for each request, so
	// a new key needs no restart.
	CredentialFile string
	// CAFile is a file of the certificate authorities to trust in place of those of the system, or empty.
	CAFile string
}

// Listed is one object of a list: its name and the time of its last change.
type Listed struct {
	Name    string
	Changed time.Time
}

// BucketState is what Check read: whether the store keeps old versions, and after how many days a rule ends them.
type BucketState struct {
	Versions       bool
	OldVersionDays int
}

// ObjectPrefix begins the name of each object of a file, and MarkName is the object with the mark of the owner.
const (
	ObjectPrefix = "files/"
	MarkName     = "stego-owner"
)

var (
	// ErrNoObject is the error of an object that is not in the store.
	ErrNoObject = errors.New("files: the store has no such object")
	// ErrChanged is the error of a write of the mark over another one than the writer read.
	ErrChanged = errors.New("files: another service changed the mark of the store")
	// ErrObject is the class of an object that has another size or other bytes than were written.
	ErrObject = errors.New("files: the object in the store is not the one that was written")
	// ErrLost is the error of a file whose record names an object that is not in its store, such as after a restore of
	// the database to a time before the delete of the object: the answer is 410.
	ErrLost = errors.New("files: the bytes of the file are not in its store any more")
	// ErrUnreachable is the class of a read that the store outside the database did not answer whole: the answer is 503.
	ErrUnreachable = errors.New("files: the store outside the database does not answer")
	// ErrWaiting is the refusal of a new file while the files that wait for the move out of the database are over the
	// limit (ST-SUP-RP31-LC04): the answer is 503.
	ErrWaiting = errors.New("files: too many bytes wait for the move out of the database")
)

// UnsafeError is the refusal of a store that would keep the bytes of a deleted file with no end, or that would remove a
// file that is there (ST-SUP-RP31-LC03). A service does not start with it.
type UnsafeError struct{ Store, Reason string }

func (e *UnsafeError) Error() string {
	return "files: the store " + e.Store + " cannot hold files: " + e.Reason
}

// newObject gives the random name of a new object, which tells no tenant, no row and no file.
func newObject() string {
	id := uuid.New()
	return ObjectPrefix + hex.EncodeToString(id[:])
}

// sealedSize is the size of the object of a file of size bytes: its sealed pieces one after the other.
func sealedSize(size int64) int64 { return size + int64(pieces(size))*int64(pieceOverhead) }

// sealedPiece is the size of each sealed piece but the last, so the piece number begins at number*sealedPiece.
const sealedPiece = PieceBytes + pieceOverhead

// InTx runs fn in one short transaction of the tenant of a file.
type InTx func(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error

// InDatabase tells whether the file is in the database now, so that a transaction that is open can read a piece of it.
func (r *Reader) InDatabase() bool { return r.where == InDatabase }

// Read reads and opens the piece number of the file, from 0, wherever its record says that it is. It takes a short
// transaction from in for a piece in the database, and holds none while it reads another store. When the file moves
// between two pieces, it goes on in the new store with the same bytes (ST-SUP-RP31-LC04). It fails with ErrNotFound
// when the file went, with ErrLost when its object is gone, and with ErrOpen for a piece that does not open.
func (r *Reader) Read(ctx context.Context, in InTx, number int) ([]byte, error) {
	// A file moves once between two reads of its record in practice; the bound stops a file that moves without end.
	for range 4 {
		var piece []byte
		var err error
		if r.where == InDatabase {
			err = in(ctx, func(ctx context.Context, tx Tx) error {
				var err error
				piece, err = r.Piece(ctx, tx, number)
				return err
			})
		} else {
			piece, err = r.fetch(ctx, number)
		}
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrNoObject) {
			return piece, err
		}
		was, object, parts := r.where, r.object, r.parts
		if err := in(ctx, func(ctx context.Context, tx Tx) error { return r.locate(ctx, tx) }); err != nil {
			return nil, err
		}
		if r.where == was && r.object == object && slices.Equal(r.parts, parts) {
			return nil, ErrLost
		}
	}
	return nil, ErrLost
}

// objectOf gives the name and the size of the object that holds the piece number, and the place of the piece in it.
func (r *Reader) objectOf(number int) (name string, size, offset int64) {
	if len(r.parts) == 0 {
		return r.object, sealedSize(r.file.bytes), int64(number) * sealedPiece
	}
	_, size = group(r.file.bytes, number/groupPieces)
	return r.parts[number/groupPieces], size, int64(number%groupPieces) * sealedPiece
}

// fetch reads the piece number from the object of the file that holds it. It goes on in the open answer when the piece is
// the next one, and asks for the object from the piece on when it is not. An open answer can end before its time, such as
// when the client of a long download is slow. Then fetch asks one time again, from the piece on.
func (r *Reader) fetch(ctx context.Context, number int) ([]byte, error) {
	if number < 0 || number >= r.Pieces() {
		return nil, fmt.Errorf("files: the file has no piece %d", number)
	}
	if r.outside == nil {
		var err error
		if r.outside, err = r.store.at(ctx, r.where); err != nil {
			return nil, err
		}
	}
	name, size, offset := r.objectOf(number)
	stored := make([]byte, min(sealedPiece, size-offset))
	for {
		again := r.body != nil && r.next == number && offset > 0
		if !again {
			_ = r.drop()
			body, err := r.outside.Get(ctx, name, offset, size)
			if lost(r.outside, err) {
				return nil, err
			}
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
			}
			r.body, r.next = body, number
		}
		_, err := io.ReadFull(r.body, stored)
		if err == nil {
			r.next++
			return r.open(stored, number)
		}
		_ = r.drop()
		if !again || ctx.Err() != nil {
			return nil, fmt.Errorf("%w: the read of an object stopped: %w", ErrUnreachable, err)
		}
	}
}

// tables of a service with a store outside the database.
const outsideMigration = `CREATE TABLE IF NOT EXISTS stego_files.objects (
	name text PRIMARY KEY,
	store text NOT NULL,
	dropped boolean NOT NULL DEFAULT false,
	file_id uuid,
	lost_at timestamp with time zone
);
DO $catalog$ BEGIN
IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = 'stego_files.objects'::pg_catalog.regclass AND a.attname = 'lost_at' AND NOT a.attisdropped) THEN
	ALTER TABLE stego_files.objects ADD COLUMN IF NOT EXISTS file_id uuid, ADD COLUMN IF NOT EXISTS lost_at timestamp with time zone;
END IF;
END $catalog$;
CREATE TABLE IF NOT EXISTS stego_files.stores (
	store text PRIMARY KEY,
	installation uuid,
	beat uuid,
	next_beat uuid,
	cluster text,
	started timestamp with time zone,
	armed_at timestamp with time zone,
	beat_at timestamp with time zone,
	swept_at timestamp with time zone,
	waiting bigint NOT NULL DEFAULT 0
);
REVOKE ALL ON TABLE stego_files.objects, stego_files.stores FROM PUBLIC;
DO $catalog$ BEGIN
IF pg_catalog.to_regclass('stego_files.files_moving') IS NULL THEN
	CREATE INDEX IF NOT EXISTS files_moving ON stego_files.files (tenant_id, bytes, id) WHERE store = 'database' AND state <> 'staged';
END IF;
IF pg_catalog.to_regclass('stego_files.files_outside') IS NULL THEN
	CREATE INDEX IF NOT EXISTS files_outside ON stego_files.files (tenant_id, bytes, id) WHERE store <> 'database';
END IF;
IF pg_catalog.to_regclass('stego_files.objects_file') IS NULL THEN
	CREATE INDEX IF NOT EXISTS objects_file ON stego_files.objects (store, file_id) WHERE file_id IS NOT NULL AND NOT dropped;
END IF;
IF pg_catalog.to_regclass('stego_files.objects_dropped') IS NULL THEN
	CREATE INDEX IF NOT EXISTS objects_dropped ON stego_files.objects (store, name) WHERE dropped;
END IF;
END $catalog$;
CREATE OR REPLACE FUNCTION stego_files.cluster() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $stego$SELECT (SELECT s.system_identifier FROM pg_catalog.pg_control_system() s)::text || '/' || d.oid::text || '/' || 'stego_files.stores'::pg_catalog.regclass::pg_catalog.oid::text
	FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()$stego$;
CREATE OR REPLACE FUNCTION stego_files.object_add(p_name text, p_store text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$INSERT INTO stego_files.objects (name, store) VALUES (p_name, p_store)$stego$;
CREATE OR REPLACE FUNCTION stego_files.object_add_large(p_name text, p_store text, p_file uuid) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$INSERT INTO stego_files.objects (name, store, file_id) VALUES (p_name, p_store, p_file)$stego$;
CREATE OR REPLACE FUNCTION stego_files.objects_files(p_store text, p_after uuid) RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $stego$SELECT DISTINCT o.file_id FROM stego_files.objects o WHERE o.store = p_store AND o.file_id > p_after AND o.file_id IS NOT NULL AND NOT o.dropped ORDER BY o.file_id LIMIT 1000$stego$;
CREATE OR REPLACE FUNCTION stego_files.objects_lost(p_store text, p_files jsonb, p_lost jsonb, p_wait double precision) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$UPDATE stego_files.objects o SET lost_at = CASE WHEN f.lost THEN coalesce(o.lost_at, pg_catalog.clock_timestamp()) END,
	dropped = f.lost AND coalesce(o.lost_at <= pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => p_wait), false)
	FROM (SELECT n.id::uuid AS id, p_lost OPERATOR(pg_catalog.?) n.id AS lost FROM pg_catalog.jsonb_array_elements_text(p_files) AS n(id)) f
	WHERE o.store = p_store AND o.file_id = f.id AND NOT o.dropped AND (f.lost OR o.lost_at IS NOT NULL)$stego$;
CREATE OR REPLACE FUNCTION stego_files.object_gone(p_name text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$DELETE FROM stego_files.objects o WHERE o.name = p_name$stego$;
CREATE OR REPLACE FUNCTION stego_files.objects_unknown(p_store text, p_names jsonb) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $stego$SELECT n.name FROM pg_catalog.jsonb_array_elements_text(p_names) AS n(name) WHERE NOT EXISTS (SELECT 1 FROM stego_files.objects o WHERE o.name = n.name AND o.store = p_store)$stego$;
CREATE OR REPLACE FUNCTION stego_files.objects_dropped(p_store text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $stego$SELECT o.name FROM stego_files.objects o WHERE o.store = p_store AND o.dropped ORDER BY o.name LIMIT 1000$stego$;
CREATE OR REPLACE FUNCTION stego_files.objects_store(p_names jsonb) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $stego$SELECT o.store FROM pg_catalog.jsonb_array_elements_text(p_names) AS n(name) JOIN stego_files.objects o ON o.name = n.name LIMIT 1$stego$;
CREATE OR REPLACE FUNCTION stego_files.store_read(p_store text)
RETURNS TABLE (installation text, beat text, next_beat text, same_cluster boolean, same_start boolean, armed_for double precision, beat_age double precision, swept_age double precision, waiting bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $stego$SELECT s.installation::text, s.beat::text, s.next_beat::text, coalesce(s.cluster = stego_files.cluster(), false),
	coalesce(s.started = pg_catalog.pg_postmaster_start_time(), false),
	extract(epoch FROM pg_catalog.clock_timestamp() - s.armed_at)::double precision, extract(epoch FROM pg_catalog.clock_timestamp() - s.beat_at)::double precision,
	extract(epoch FROM pg_catalog.clock_timestamp() - s.swept_at)::double precision, s.waiting
	FROM stego_files.stores s WHERE s.store = p_store$stego$;
CREATE OR REPLACE FUNCTION stego_files.store_write(p_store text, p_step text, p_id uuid, p_beat uuid, p_waiting bigint) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$BEGIN
	IF p_step = 'claim' THEN
		INSERT INTO stego_files.stores AS s (store, installation, next_beat, cluster, started)
		VALUES (p_store, p_id, p_beat, stego_files.cluster(), pg_catalog.pg_postmaster_start_time())
		ON CONFLICT (store) DO UPDATE SET installation = excluded.installation, beat = NULL, next_beat = excluded.next_beat, cluster = excluded.cluster,
			started = excluded.started, armed_at = NULL, beat_at = NULL;
	ELSIF p_step = 'arm' THEN
		UPDATE stego_files.stores s SET started = pg_catalog.pg_postmaster_start_time(), armed_at = pg_catalog.clock_timestamp(), beat_at = NULL WHERE s.store = p_store;
	ELSIF p_step = 'next' THEN
		UPDATE stego_files.stores s SET next_beat = p_beat WHERE s.store = p_store;
	ELSIF p_step = 'beat' THEN
		UPDATE stego_files.stores s SET beat = p_beat, next_beat = NULL, armed_at = NULL, beat_at = pg_catalog.clock_timestamp() WHERE s.store = p_store;
	ELSIF p_step = 'lost' THEN
		UPDATE stego_files.stores s SET beat_at = NULL WHERE s.store = p_store;
	ELSIF p_step = 'swept' THEN
		UPDATE stego_files.stores s SET swept_at = pg_catalog.clock_timestamp() WHERE s.store = p_store;
	ELSIF p_step = 'waiting' THEN
		INSERT INTO stego_files.stores AS s (store, waiting) VALUES (p_store, p_waiting) ON CONFLICT (store) DO UPDATE SET waiting = excluded.waiting;
	ELSE
		RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'stego_files: no such step';
	END IF;
END$stego$;
REVOKE ALL ON FUNCTION stego_files.cluster(), stego_files.object_add(text, text), stego_files.object_add_large(text, text, uuid), stego_files.objects_files(text, uuid), stego_files.objects_lost(text, jsonb, jsonb, double precision), stego_files.object_gone(text), stego_files.objects_unknown(text, jsonb), stego_files.objects_dropped(text), stego_files.objects_store(jsonb),
	stego_files.store_read(text), stego_files.store_write(text, text, uuid, uuid, bigint) FROM PUBLIC;
`

// outsideFunctions are the functions of the owner by their signature, with their result, and whether the worker role of
// the outbox runs them too: it removes objects and does nothing else with a store.
var outsideFunctions = []struct {
	name, args, returns string
	volatility          string
	runtime, worker     bool
	invoker             bool
}{
	{name: "cluster", returns: "text", volatility: "s", invoker: true},
	{name: "object_add", args: "text, text", returns: "void", runtime: true},
	{name: "object_add_large", args: "text, text, uuid", returns: "void", runtime: true},
	{name: "objects_files", args: "text, uuid", returns: "SETOF uuid", volatility: "s", runtime: true},
	{name: "objects_lost", args: "text, jsonb, jsonb, double precision", returns: "void", runtime: true},
	{name: "object_gone", args: "text", returns: "void", runtime: true, worker: true},
	{name: "objects_unknown", args: "text, jsonb", returns: "SETOF text", volatility: "s", runtime: true},
	{name: "objects_dropped", args: "text", returns: "SETOF text", volatility: "s", runtime: true},
	{name: "objects_store", args: "jsonb", returns: "text", volatility: "s", runtime: true},
	{name: "store_read", args: "text", volatility: "s", runtime: true, worker: true,
		returns: "TABLE(installation text, beat text, next_beat text, same_cluster boolean, same_start boolean, armed_for double precision, beat_age double precision, swept_age double precision, waiting bigint)"},
	{name: "store_write", args: "text, text, uuid, uuid, bigint", returns: "void", runtime: true},
}

// OutsideMigration gives the DDL text that a service with a store outside the database needs after Migration. It makes
// two tables that hold no tenant data and no value of a file: the random names of the objects, each until its bytes are
// gone (dropped marks one whose record a drop of its field removed, and one of a large file has the random ID of the file,
// by which the job finds the objects that a release before them left), and one row for each
// store with the mark of the owner. No role has a right on them, as on the checkpoints of the runtime: the roles call
// functions of the owner that do one step each. workerRole is the role of the outbox worker, which removes objects, or
// empty. A service with no such store applies nothing of it.
func OutsideMigration(runtimeRole, workerRole string) (string, error) {
	roles := []string{runtimeRole}
	if workerRole != "" {
		roles = append(roles, workerRole)
	}
	if _, err := Migration(roles...); err != nil {
		return "", err
	}
	text := outsideMigration
	for _, f := range outsideFunctions {
		for _, role := range roles {
			if role == runtimeRole && f.runtime || role != runtimeRole && f.worker {
				text += "GRANT EXECUTE ON FUNCTION " + Schema + "." + f.name + "(" + f.args + ") TO " + role + ";\n"
			}
		}
	}
	if workerRole != "" {
		text += "GRANT USAGE ON SCHEMA " + Schema + " TO " + workerRole + ";\n"
	}
	return text, nil
}

// PlainMigration gives the DDL text for a service with files and with no store outside the database, or with no scan,
// after a release that had one: what ExtendManifest names goes. It fails, and the migration job with it, while the
// store outside still holds a file, because no release without that store can read it.
func PlainMigration(outside, scan bool) string {
	text := ""
	if !outside {
		text += `DO $plain$ DECLARE held boolean; BEGIN
IF pg_catalog.to_regclass('stego_files.objects') IS NOT NULL THEN
	EXECUTE 'SELECT EXISTS (SELECT 1 FROM stego_files.objects)' INTO held;
	IF held THEN
		RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'stego_files: the object storage still holds files',
			HINT = 'Deploy the release before with STEGO_FILES_HOME=database, wait until each file is back, and then drop object_storage from the declaration.';
	END IF;
	DROP FUNCTION IF EXISTS stego_files.object_add(text, text), stego_files.object_add_large(text, text, uuid), stego_files.objects_files(text, uuid), stego_files.objects_lost(text, jsonb, jsonb, double precision), stego_files.object_gone(text), stego_files.objects_unknown(text, jsonb), stego_files.objects_dropped(text), stego_files.objects_store(jsonb), stego_files.store_read(text), stego_files.store_write(text, text, uuid, uuid, bigint), stego_files.cluster();
	DROP INDEX IF EXISTS stego_files.files_moving, stego_files.files_outside;
	DROP TABLE IF EXISTS stego_files.objects, stego_files.stores;
END IF;
END $plain$;
`
	}
	if !scan {
		text += "DROP INDEX IF EXISTS stego_files.files_checking, stego_files.files_refused;\n"
	}
	return text
}

// ExtendManifest gives the manifest m of Manifest with the parts of a store outside the database, for the same roles as
// OutsideMigration, and those of a scan.
func ExtendManifest(m manifest.Manifest, outside, scan bool, runtimeRole, workerRole string) (manifest.Manifest, error) {
	at := slices.IndexFunc(m.Tables, func(t manifest.Table) bool { return t.Schema == Schema && t.Name == "files" })
	if at < 0 || len(m.Schemas) != 1 {
		return m, errors.New("files: the manifest to extend is not the one of the files")
	}
	index := func(name, predicate string, columns ...string) {
		m.Tables[at].Indexes = append(m.Tables[at].Indexes, manifest.Index{Name: name, Columns: columns, Predicate: predicate, Lookup: true})
	}
	if scan {
		index("files_checking", "(state = 'checking'::text)", "tenant_id", "touched_at", "id")
		index("files_refused", "((state = 'refused'::text) AND (NOT emptied))", "tenant_id", "touched_at")
	}
	if !outside {
		return m, nil
	}
	index("files_moving", "((store = 'database'::text) AND (state <> 'staged'::text))", "tenant_id", "bytes", "id")
	index("files_outside", "(store <> 'database'::text)", "tenant_id", "bytes", "id")
	if workerRole != "" && !slices.Contains(m.Schemas[0].Usage, workerRole) {
		m.Schemas[0].Usage = append(slices.Clone(m.Schemas[0].Usage), workerRole)
	}
	column := func(kind string, names ...string) (out []manifest.Column) {
		for _, name := range names {
			out = append(out, manifest.Column{Name: name, Type: kind})
		}
		return out
	}
	const at3 = "timestamp with time zone"
	stores := slices.Concat([]manifest.Column{{Name: "store", Type: "text", NotNull: true}, {Name: "waiting", Type: "bigint", NotNull: true, Default: "0"}},
		column("uuid", "installation", "beat", "next_beat"), column("text", "cluster"), column(at3, "started", "armed_at", "beat_at", "swept_at"))
	for _, t := range []manifest.Table{
		{Name: "objects", Columns: []manifest.Column{{Name: "name", Type: "text", NotNull: true}, {Name: "store", Type: "text", NotNull: true},
			{Name: "dropped", Type: "boolean", NotNull: true, Default: "false"}, {Name: "file_id", Type: "uuid"}, {Name: "lost_at", Type: at3}},
			Constraints: []manifest.Constraint{{Name: "objects_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (name)"}},
			Indexes: []manifest.Index{{Name: "objects_pkey", Columns: []string{"name"}},
				{Name: "objects_file", Columns: []string{"store", "file_id"}, Predicate: "((file_id IS NOT NULL) AND (NOT dropped))", Lookup: true},
				{Name: "objects_dropped", Columns: []string{"store", "name"}, Predicate: "dropped", Lookup: true}}},
		{Name: "stores", Columns: stores,
			Constraints: []manifest.Constraint{{Name: "stores_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (store)"}},
			Indexes:     []manifest.Index{{Name: "stores_pkey", Columns: []string{"store"}}}},
	} {
		// No role but the owner has a right on them.
		t.Schema, t.CheckGrants = Schema, true
		m.Tables = append(m.Tables, t)
	}
	for _, f := range outsideFunctions {
		_, after, found := strings.Cut(outsideMigration, "CREATE OR REPLACE FUNCTION "+Schema+"."+f.name+"(")
		declared, body, opened := strings.Cut(after, "AS $stego$")
		source, _, closed := strings.Cut(body, "$stego$")
		if !found || !opened || !closed {
			return m, fmt.Errorf("files: the migration has no function %s", f.name)
		}
		one := manifest.Function{Name: Schema + "." + f.name, Args: f.args, Returns: f.returns, Volatility: f.volatility, Source: source, SecurityDefiner: !f.invoker,
			Language: "sql", Config: []string{"search_path=pg_catalog, pg_temp"}}
		if strings.Contains(declared, "LANGUAGE plpgsql") {
			one.Language = "plpgsql"
		}
		if strings.Contains(declared, "SET lock_timeout") {
			one.Config = append(one.Config, "lock_timeout=1s")
		}
		if f.runtime {
			one.Execute = append(one.Execute, runtimeRole)
		}
		if f.worker && workerRole != "" {
			one.Execute = append(one.Execute, workerRole)
		}
		m.Functions = append(m.Functions, one)
	}
	return m, nil
}

// Full gives ErrWaiting while more bytes than limit wait in the database for the move, as the last run of the move
// counted them. The caller asks it before it takes a new file (ST-SUP-RP31-LC04).
func Full(ctx context.Context, tx Tx, limit int64) error {
	state, err := readState(ctx, tx, InDatabase)
	if err == nil && state.waiting > limit {
		return ErrWaiting
	}
	return err
}
