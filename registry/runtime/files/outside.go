package files

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/google/uuid"
)

// Outside is a store outside the database, such as one bucket of an object store (ST-SUP-RP31-LC04). It holds sealed
// pieces and never opens one. The package objectstore gives the one of an S3-compatible store.
type Outside interface {
	// Name is the name of the store in the record of a file.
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

// WithOutside gives the store that also reads the files in the stores outside, each by its name.
func (s *Store) WithOutside(outside ...Outside) (*Store, error) {
	out := &Store{ring: s.ring, outside: map[string]Outside{}}
	for _, o := range outside {
		if o.Name() == InDatabase || o.Name() == "" || out.outside[o.Name()] != nil {
			return nil, fmt.Errorf("files: %q is not the name of one more store", o.Name())
		}
		out.outside[o.Name()] = o
	}
	return out, nil
}

// Knows tells whether the store reads the files of the store outside with the name.
func (s *Store) Knows(name string) bool { return s.outside[name] != nil }

// InDatabase tells whether the file is in the database now, so that a transaction that is open can read a piece of it.
func (r *Reader) InDatabase() bool { return r.outside == nil }

// Read reads and opens the piece number of the file, from 0, wherever its record says that it is. It takes a short
// transaction from in for a piece in the database, and holds none while it reads another store. When the file moves
// between two pieces, it goes on in the new store with the same bytes (ST-SUP-RP31-LC04). It fails with ErrNotFound
// when the file went, with ErrLost when its object is gone, and with ErrOpen for a piece that does not open.
func (r *Reader) Read(ctx context.Context, in InTx, number int) ([]byte, error) {
	// A file moves once between two reads of its record in practice; the bound stops a file that moves without end.
	for range 4 {
		var piece []byte
		var err error
		if r.outside == nil {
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
		was, object := r.where, r.object
		if err := in(ctx, func(ctx context.Context, tx Tx) error { return r.locate(ctx, tx) }); err != nil {
			return nil, err
		}
		if r.where == was && r.object == object {
			return nil, ErrLost
		}
	}
	return nil, ErrLost
}

// fetch reads the piece number from the object of the file. It goes on in the open answer when the piece is the next
// one, and asks for the object from the piece on when it is not.
func (r *Reader) fetch(ctx context.Context, number int) ([]byte, error) {
	if number < 0 || number >= r.Pieces() {
		return nil, fmt.Errorf("files: the file has no piece %d", number)
	}
	if r.body == nil || r.next != number {
		_ = r.drop()
		body, err := r.outside.Get(ctx, r.object, int64(number)*sealedPiece, sealedSize(r.file.bytes))
		if errors.Is(err, ErrNoObject) {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
		}
		r.body, r.next = body, number
	}
	stored := make([]byte, min(sealedPiece, sealedSize(r.file.bytes)-int64(number)*sealedPiece))
	if _, err := io.ReadFull(r.body, stored); err != nil {
		_ = r.drop()
		return nil, fmt.Errorf("%w: the read of an object stopped: %w", ErrUnreachable, err)
	}
	r.next++
	return r.open(stored, number)
}

// tables of a service with a store outside the database.
const outsideMigration = `CREATE TABLE IF NOT EXISTS stego_files.objects (
	name text PRIMARY KEY,
	store text NOT NULL
);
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
END $catalog$;
CREATE OR REPLACE FUNCTION stego_files.cluster() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $stego$SELECT (SELECT s.system_identifier FROM pg_catalog.pg_control_system() s)::text || '/' || d.oid::text || '/' || 'stego_files.stores'::pg_catalog.regclass::pg_catalog.oid::text
	FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()$stego$;
CREATE OR REPLACE FUNCTION stego_files.object_add(p_name text, p_store text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$INSERT INTO stego_files.objects (name, store) VALUES (p_name, p_store)$stego$;
CREATE OR REPLACE FUNCTION stego_files.object_gone(p_name text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1s'
AS $stego$DELETE FROM stego_files.objects o WHERE o.name = p_name$stego$;
CREATE OR REPLACE FUNCTION stego_files.objects_unknown(p_store text, p_names text[]) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $stego$SELECT n.name FROM pg_catalog.unnest(p_names) AS n(name) WHERE NOT EXISTS (SELECT 1 FROM stego_files.objects o WHERE o.name = n.name AND o.store = p_store)$stego$;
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
REVOKE ALL ON FUNCTION stego_files.cluster(), stego_files.object_add(text, text), stego_files.object_gone(text), stego_files.objects_unknown(text, text[]),
	stego_files.store_read(text), stego_files.store_write(text, text, uuid, uuid, bigint) FROM PUBLIC;
`

// OutsideMigration gives the DDL text that a service with a store outside the database needs beside Migration, which
// its owner applies first, for the same roles. It makes two tables that hold no tenant data and no value of a file: the
// random names of the objects, and one row for each store with the mark of the owner. No role has a right on them, as
// on the checkpoints of the runtime: the roles call functions of the owner that do one step each. A service with no
// such store applies nothing of it.
func OutsideMigration(roles ...string) (string, error) {
	if _, err := Migration(roles...); err != nil {
		return "", err
	}
	text := outsideMigration
	for _, role := range roles {
		text += "GRANT EXECUTE ON FUNCTION stego_files.object_add(text, text), stego_files.object_gone(text), stego_files.objects_unknown(text, text[]), " +
			"stego_files.store_read(text), stego_files.store_write(text, text, uuid, uuid, bigint) TO " + role + ";\n"
	}
	return text, nil
}

// Full gives ErrWaiting while more bytes than limit wait in the database for the move to store, as the last run of the
// move counted them. The caller asks it before it takes a new file (ST-SUP-RP31-LC04).
func Full(ctx context.Context, tx Tx, store string, limit int64) error {
	state, err := readState(ctx, tx, store)
	if err == nil && state.waiting > limit {
		return ErrWaiting
	}
	return err
}

// storeNames gives the names of the stores outside, for a fixed order of the work.
func (s *Store) storeNames() []string {
	var out []string
	for name := range s.outside {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
