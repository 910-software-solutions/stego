package files

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// The limits of the store in the database of the service (ST-SUP-RC20-OC65): MaxFileBytes is the most bytes of one
// file, MaxOutsideBytes the most of a service whose files go to a store outside the database, SmallBytes the most of a file that is stored with its row in one step, and DefaultFileBytes and
// DefaultTenantBytes the limits of a declaration that states none.
const (
	MaxFileBytes       = 25 << 20
	MaxOutsideBytes    = 100 << 20
	SmallBytes         = 1 << 20
	DefaultFileBytes   = 10 << 20
	DefaultTenantBytes = 1 << 30
)

// InDatabase names the store of this package in the record of a file.
const InDatabase = "database"

var (
	// ErrNotFound is the error of a file that the tenant does not have, or that is not ready.
	ErrNotFound = errors.New("files: no such file")
	// ErrOtherStore is the error of a file that is in a store that this release does not know, such as after a
	// rollback: the file is there, so the answer is 503 and never 404.
	ErrOtherStore = errors.New("files: the file is in a store that this release does not know")
	// ErrIncomplete is the error of an upload that ends with another number of bytes than it began with.
	ErrIncomplete = errors.New("files: the upload has another number of bytes than it states")
	// ErrGone is the error of an upload whose record is not there any more, such as after the cleaning.
	ErrGone = errors.New("files: the upload is not there any more")
)

// SpaceError is the refusal of a file that the space of the tenant does not hold: the bytes that its files use and
// the limit (ST-SUP-RC20-OC65).
type SpaceError struct{ Used, Limit int64 }

func (e *SpaceError) Error() string {
	return fmt.Sprintf("files: the files of the tenant use %d of %d bytes, and the new file does not fit", e.Used, e.Limit)
}

// Tx is the part of the open transaction of a tenant that the store uses. *sql.Tx and tenant.Querier satisfy it.
type Tx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Outsides tells whether the store reads files outside the database.
func (s *Store) Outsides() bool { return len(s.outside) > 0 }

// Owner is the row and the field that a file belongs to, and the number of its version, from 1. EntityID and FieldID are
// the permanent IDs of the entity and of the field in the declaration, never a name that can change.
type Owner struct {
	EntityID, Row, FieldID string
	Version                int
}

// Store keeps files in the database of the service (ST-SUP-RP31-LC02), and reads those that a move took to a store
// outside it (WithOutside). It holds the key ring and no connection of the database.
type Store struct {
	ring    *sealed.Ring
	outside []*place
	readers atomic.Int64
}

// NewStore makes the store with the key ring of the service, which it needs.
func NewStore(ring *sealed.Ring) (*Store, error) {
	if ring == nil {
		return nil, errors.New("files: the store needs the key ring")
	}
	return &Store{ring: ring}, nil
}

// content is what a new file still has to store: the sealed key and pieces of a small file in memory, or nothing but
// the change of its record for an upload whose pieces are stored (staged). stated is the media type that its maker or
// its client states.
type content struct {
	tenant, stated string
	staged         bool
	key            []byte
	pieces         [][]byte
	// continued is the upload in more than one request that the file comes from, and last its last piece.
	continued *Continued
	last      []byte
	// formed tells of a large file that is a video in its form, and that no provider checks.
	formed bool
}

// ErrLarge is the error of a file in memory of more than SmallBytes.
var ErrLarge = errors.New("files: a file in memory holds more than 1 MiB")

// Prepare seals a small file in memory for the tenant, with no statement, so a caller does this work before it begins
// its transaction. Put then stores it. stated is the media type that the client or the maker of the file states; the
// media type of the file is the one that its first bytes show (Type), and Accepted checks it for a field.
func (s *Store) Prepare(tenant, stated string, data []byte) (File, error) {
	if len(data) > SmallBytes {
		return File{}, ErrLarge
	}
	if tenant == "" {
		return File{}, errors.New("files: a file needs its tenant")
	}
	sum := sha256.Sum256(data)
	f := File{id: uuid.NewString(), state: Ready, bytes: int64(len(data)), mediaType: Type(data[:min(len(data), SniffBytes)]), sha256: hex.EncodeToString(sum[:])}
	key, stored, err := newKey(s.ring, tenant, f.id)
	if err != nil {
		return File{}, err
	}
	c := &content{tenant: tenant, stated: stated, key: stored}
	for n, count := 0, pieces(f.bytes); n < count; n++ {
		end := min(len(data), (n+1)*PieceBytes)
		piece, err := key.seal(data[n*PieceBytes:end], n, n == count-1)
		if err != nil {
			return File{}, err
		}
		c.pieces = append(c.pieces, piece)
	}
	f.content = c
	return f, nil
}

// Accepted tells whether a field that declares the media types declared takes the new file: for a list, its first
// bytes show one of the types and its maker states the same one; for Any, each file (ST-DECL-INV116).
func (f File) Accepted(declared []string) bool {
	if len(declared) == 1 && declared[0] == Any {
		return true
	}
	return f.content != nil && f.mediaType != Binary && slices.Contains(declared, f.mediaType) && base(f.content.stated) == f.mediaType
}

// New is one new file with the row that it belongs to.
type New struct {
	Owner Owner
	File  File
}

// putBatch is the most pieces that one statement of Put writes: 4 MiB.
const putBatch = 16

const putFilesSQL = `INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, bytes, media_type, sha256, file_key, piece_bytes)
SELECT $1, f.id, f.entity_id, f.row_id, f.field_id, f.version, f.state, 'database', f.bytes, f.media_type, f.sha256, f.file_key, $10
FROM ROWS FROM (pg_catalog.unnest($2::uuid[]), pg_catalog.unnest($3::text[]), pg_catalog.unnest($4::text[]), pg_catalog.unnest($5::text[]),
	pg_catalog.unnest($6::integer[]), pg_catalog.unnest($7::bigint[]), pg_catalog.unnest($8::text[]), pg_catalog.unnest($9::text[]), pg_catalog.unnest($11::bytea[]),
	pg_catalog.unnest($12::text[])) AS f(id, entity_id, row_id, field_id, version, bytes, media_type, sha256, file_key, state)`

const putPiecesSQL = `INSERT INTO stego_files.chunks (tenant_id, file_id, number, sealed)
SELECT $1, c.file_id, c.number, c.sealed
FROM ROWS FROM (pg_catalog.unnest($2::uuid[]), pg_catalog.unnest($3::integer[]), pg_catalog.unnest($4::bytea[])) AS c(file_id, number, sealed)`

// Put stores new files, each in the state of its File, ready or checking, from the commit of the caller's transaction:
// the content of each file of Prepare, and the
// new state of the record of each upload that ended (Upload.Done), or ErrGone when the cleaning took it. It gives the
// bytes that the files of Prepare add to the space of the tenant; an upload took its space at its start. The caller
// takes that space with Reserve in the same transaction, as late as it can, because Reserve locks the space of the
// tenant until the end of the transaction.
func (s *Store) Put(ctx context.Context, tx Tx, tenant string, all []New) (int64, error) {
	var (
		ids, entities, rows, fields, types, sums, states []string
		versions                                         []int32
		sizes                                            []int64
		keys                                             [][]byte
		total                                            int64
	)
	for _, n := range all {
		if !n.File.IsNew() || n.File.content.tenant != tenant {
			return 0, errors.New("files: a file is not a new file of the tenant")
		}
		if err := n.Owner.check(); err != nil {
			return 0, err
		}
		if n.File.content.staged {
			if err := finish(ctx, tx, tenant, n); err != nil {
				return 0, err
			}
			continue
		}
		ids, entities, rows, fields = append(ids, n.File.id), append(entities, n.Owner.EntityID), append(rows, n.Owner.Row), append(fields, n.Owner.FieldID)
		versions, sizes = append(versions, int32(n.Owner.Version)), append(sizes, n.File.bytes)
		types, sums, keys, states = append(types, n.File.mediaType), append(sums, n.File.sha256), append(keys, n.File.content.key), append(states, n.File.state)
		total += n.File.bytes
	}
	if len(ids) == 0 {
		return 0, nil
	}
	if _, err := tx.ExecContext(ctx, putFilesSQL, tenant, ids, entities, rows, fields, versions, sizes, types, sums, PieceBytes, keys, states); err != nil {
		return 0, err
	}
	var (
		of      []string
		numbers []int32
		sealed  [][]byte
	)
	flush := func() error {
		if len(of) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, putPiecesSQL, tenant, of, numbers, sealed)
		of, numbers, sealed = nil, nil, nil
		return err
	}
	size := 0
	for _, n := range all {
		for k, piece := range n.File.content.pieces {
			of, numbers, sealed = append(of, n.File.id), append(numbers, int32(k)), append(sealed, piece)
			if size += len(piece); size >= putBatch*PieceBytes {
				if err := flush(); err != nil {
					return 0, err
				}
				size = 0
			}
		}
	}
	return total, flush()
}

func (o Owner) check() error {
	if o.EntityID == "" || o.Row == "" || o.FieldID == "" || o.Version < 1 {
		return errors.New("files: a file needs the entity, the row, the field and the version that it belongs to")
	}
	return nil
}

// Next gives the number of the next version of the file of a row and field, 1 for a row with none. The store knows each
// version, also when the row was last written by a release that does not know the numbers. The caller holds the row, or
// writes it at the version that it read, so of two writers of one number one fails.
func Next(ctx context.Context, tx Tx, tenant string, of Owner) (int, error) {
	var last int
	err := tx.QueryRowContext(ctx, `SELECT coalesce(pg_catalog.max(version), 0) FROM stego_files.files
WHERE tenant_id = $1 AND entity_id = $2 AND row_id = $3 AND field_id = $4 AND state <> 'staged'`, tenant, of.EntityID, of.Row, of.FieldID).Scan(&last)
	return last + 1, err
}

// Kept is one version of the file of a field that keeps its versions, with the time at which it came.
type Kept struct {
	File
	Created time.Time
}

const keptSQL = `SELECT id::text, state, bytes, media_type, sha256, coalesce(scan, ''), version, created_at FROM stego_files.files
WHERE tenant_id = $1 AND entity_id = $2 AND row_id = $3 AND field_id = $4 AND state <> 'staged' AND `

func (k *Kept) from(row interface{ Scan(...any) error }) error {
	return row.Scan(&k.id, &k.state, &k.bytes, &k.mediaType, &k.sha256, &k.scan, &k.version, &k.Created)
}

// Version gives the version that of names, also one that is checked or refused, or ErrNotFound. Its caller decided the
// read of the row before.
func Version(ctx context.Context, tx Tx, tenant string, of Owner) (File, error) {
	var k Kept
	err := k.from(tx.QueryRowContext(ctx, keptSQL+`version = $5`, tenant, of.EntityID, of.Row, of.FieldID, of.Version))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	return k.File, err
}

// Versions gives at most most versions of the file of a row and field, the last one first: those with a number below
// of.Version, or all of them when it is zero. Its caller decided the read of the row before.
func Versions(ctx context.Context, tx Tx, tenant string, of Owner, most int) ([]Kept, error) {
	rows, err := tx.QueryContext(ctx, keptSQL+`($5::integer = 0 OR version < $5) ORDER BY version DESC LIMIT $6`, tenant, of.EntityID, of.Row, of.FieldID, of.Version, most)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Kept
	for rows.Next() {
		var k Kept
		if err := k.from(rows); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

const reserveSQL = `INSERT INTO stego_files.usage AS u (tenant_id, bytes) VALUES ($1, $2)
ON CONFLICT (tenant_id) DO UPDATE SET bytes = u.bytes + excluded.bytes
WHERE u.bytes + excluded.bytes <= coalesce(u.limit_bytes, $3)
RETURNING bytes`

// Reserve takes bytes of the space of the tenant, whose limit is the limit of the service, or the tenant's own one when
// its row holds one. It gives a *SpaceError when they do not fit. It locks the space of the tenant until the end of the
// transaction, so a caller takes it after its other locks and just before the audit record.
func Reserve(ctx context.Context, tx Tx, tenant string, bytes, limit int64) error {
	if bytes == 0 {
		return nil
	}
	var used int64
	if bytes <= limit {
		err := tx.QueryRowContext(ctx, reserveSQL, tenant, bytes, limit).Scan(&used)
		if err == nil || !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	// The row of the space can hold a limit of the tenant that is larger than the limit of the service.
	err := tx.QueryRowContext(ctx, `UPDATE stego_files.usage AS u SET bytes = u.bytes + $2
WHERE u.tenant_id = $1 AND u.bytes + $2 <= coalesce(u.limit_bytes, $3) RETURNING bytes`, tenant, bytes, limit).Scan(&used)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	used, limit, err = Space(ctx, tx, tenant, limit)
	if err != nil {
		return err
	}
	return &SpaceError{Used: used, Limit: limit}
}

// Release gives bytes back to the space of the tenant, after a delete of files of that size.
func Release(ctx context.Context, tx Tx, tenant string, bytes int64) error {
	if bytes == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE stego_files.usage SET bytes = greatest(bytes - $2, 0) WHERE tenant_id = $1`, tenant, bytes)
	return err
}

// Space gives the bytes that the files of the tenant use, with those of uploads that did not end yet, and its limit:
// its own one, or limit.
func Space(ctx context.Context, tx Tx, tenant string, limit int64) (used, most int64, err error) {
	err = tx.QueryRowContext(ctx, `SELECT bytes, coalesce(limit_bytes, $2) FROM stego_files.usage WHERE tenant_id = $1`, tenant, limit).Scan(&used, &most)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, limit, nil
	}
	return used, most, err
}

// Upload is one upload of a file that is larger than SmallBytes, in one request. Its caller stores each piece in a
// short transaction of its own, so it holds no transaction while it waits for the client.
type Upload struct {
	id, tenant string
	size, sent int64
	next       int
	key        *fileKey
	sum        hash.Hash
	mediaType  string
}

// ID gives the ID of the file of the upload.
func (u *Upload) ID() string { return u.id }

// Stage writes the record of a new file of size bytes in the state staged and takes its space (ST-SUP-RP31-LC02): from
// its commit the pieces have a record that names them, and the cleaning finds a file whose upload stopped.
func (s *Store) Stage(ctx context.Context, tx Tx, tenant string, at Owner, mediaType string, size, limit int64) (*Upload, error) {
	if err := at.check(); err != nil {
		return nil, err
	}
	if size < 0 || tenant == "" || mediaType == "" {
		return nil, errors.New("files: an upload needs its tenant, its media type and its size")
	}
	u := &Upload{id: uuid.NewString(), tenant: tenant, size: size, sum: sha256.New(), mediaType: mediaType}
	key, stored, err := newKey(s.ring, tenant, u.id)
	if err != nil {
		return nil, err
	}
	u.key = key
	if _, err := tx.ExecContext(ctx, `INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, bytes, media_type, file_key, piece_bytes)
VALUES ($1, $2::uuid, $3, $4, $5, $6, 'staged', 'database', $7, $8, $9, $10)`,
		tenant, u.id, at.EntityID, at.Row, at.FieldID, at.Version, size, mediaType, stored, PieceBytes); err != nil {
		return nil, err
	}
	return u, Reserve(ctx, tx, tenant, size, limit)
}

// Append seals and stores the next piece: PieceBytes, or the rest for the last one. It fails with ErrGone when the
// cleaning took the record, and with ErrIncomplete for a piece of another size than the next one has.
func (u *Upload) Append(ctx context.Context, tx Tx, piece []byte) error {
	last := u.next == pieces(u.size)-1
	if want := min(int64(PieceBytes), u.size-u.sent); int64(len(piece)) != want || u.next >= pieces(u.size) {
		return ErrIncomplete
	}
	stored, err := u.key.seal(piece, u.next, last)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET touched_at = pg_catalog.clock_timestamp() WHERE tenant_id = $1 AND id = $2::uuid AND state = 'staged'`, u.tenant, u.id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrGone, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO stego_files.chunks (tenant_id, file_id, number, sealed) VALUES ($1, $2::uuid, $3, $4)`, u.tenant, u.id, u.next, stored); err != nil {
		return err
	}
	u.sum.Write(piece)
	u.sent += int64(len(piece))
	u.next++
	return nil
}

// Done gives the new file of an upload whose bytes are all stored, for the row, or ErrIncomplete.
func (u *Upload) Done() (File, error) {
	if u.sent != u.size || u.next != pieces(u.size) {
		return File{}, ErrIncomplete
	}
	return File{id: u.id, state: Ready, bytes: u.size, mediaType: u.mediaType, sha256: hex.EncodeToString(u.sum.Sum(nil)),
		content: &content{tenant: u.tenant, stated: u.mediaType, staged: true}}, nil
}

// Abandon removes the upload that no row took, with its pieces, and gives its space back. A file that a row took in the
// meantime stays: the caller calls it also after a commit whose outcome it does not know.
func (u *Upload) Abandon(ctx context.Context, tx Tx, leave LeaveTx) error {
	return abandon(ctx, tx, leave, `id = $2::uuid AND state = 'staged'`, u.tenant, u.id)
}

// finish gives the staged file the state of its File, ready or checking, in the transaction that sets it on its row. It fails with ErrGone when the
// record, or a piece of it, is not there, or when the record names another row or field than the one that takes it. The number of
// the version is the one that the row gives it now.
func finish(ctx context.Context, tx Tx, tenant string, n New) error {
	f := n.File
	if c := f.content.continued; c != nil {
		if err := c.end(ctx, tx, f.content.last); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE stego_files.files AS f SET state = $9, sha256 = $3, version = $8, scan = nullif($11, ''), touched_at = pg_catalog.clock_timestamp()
WHERE f.tenant_id = $1 AND f.id = $2::uuid AND f.state = 'staged' AND f.entity_id = $5 AND f.row_id = $6 AND f.field_id = $7
	AND CASE WHEN f.parts IS NULL THEN $4 = (SELECT pg_catalog.count(*) FROM stego_files.chunks AS c WHERE c.tenant_id = $1 AND c.file_id = $2::uuid)
		ELSE $10 = pg_catalog.cardinality(f.parts) AND f.next_object IS NULL END`, tenant, f.id, f.sha256, pieces(f.bytes), n.Owner.EntityID, n.Owner.Row, n.Owner.FieldID, n.Owner.Version, f.state, groups(f.bytes), f.scan)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrGone, err)
	}
	return nil
}

// Reader reads the pieces of one ready file. It holds the key of the file, and the open answer of a store outside the
// database, which Close ends; it holds no connection of the database.
type Reader struct {
	file  File
	of    Owner
	key   *fileKey
	store *Store
	// where and object are the ID of the store of the file and the name of its object there, and outside that store once a
	// piece was read from it.
	where, object string
	outside       Outside
	// parts are the names of the objects of a large file, in the place of object.
	parts []string
	// body is the open answer of the store outside, and next the piece that it gives next.
	body io.ReadCloser
	next int
	done sync.Once
}

// Open reads the record of the ready file id of the tenant. Its caller decided the read of the row before.
func (s *Store) Open(ctx context.Context, tx Tx, tenant, id string) (*Reader, error) {
	return s.openIn(ctx, tx, tenant, id, Ready)
}

// openIn reads the record of the file id while it is in the state.
func (s *Store) openIn(ctx context.Context, tx Tx, tenant, id, state string) (*Reader, error) {
	r := &Reader{file: File{id: id, state: state}, key: &fileKey{tenant: tenant, id: id}, store: s}
	if err := r.locate(ctx, tx); err != nil {
		return nil, err
	}
	s.readers.Add(1)
	return r, nil
}

// locate reads the record of the file: its store, and at the first time its key and what the row holds of it.
func (r *Reader) locate(ctx context.Context, tx Tx) error {
	_ = r.drop()
	var stored []byte
	var where string
	var object sql.NullString
	var parts []byte
	var size int
	err := tx.QueryRowContext(ctx, `SELECT store, object, pg_catalog.to_jsonb(parts), bytes, media_type, sha256, file_key, piece_bytes, entity_id, row_id, field_id, version FROM stego_files.files WHERE tenant_id = $1 AND id = $2::uuid AND state = $3`, r.key.tenant, r.key.id, r.file.state).
		Scan(&where, &object, &parts, &r.file.bytes, &r.file.mediaType, &r.file.sha256, &stored, &size, &r.of.EntityID, &r.of.Row, &r.of.FieldID, &r.of.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	r.parts = nil
	if parts != nil {
		if err := json.Unmarshal(parts, &r.parts); err != nil {
			return err
		}
	}
	if where != InDatabase && (!r.store.Outsides() || !object.Valid && len(r.parts) != groups(r.file.bytes)) || size != PieceBytes {
		return ErrOtherStore
	}
	// The store outside is found when a piece of it is read, because it can tell its ID only over the network.
	r.where, r.object, r.outside = where, object.String, nil
	if r.key.aead == nil {
		if r.key, err = openKey(r.store.ring, r.key.tenant, r.key.id, stored); err != nil {
			return err
		}
	}
	return nil
}

// File gives the file that the reader reads.
func (r *Reader) File() File { return r.file }

// Of gives the row, the field and the version that the record of the file names.
func (r *Reader) Of() Owner { return r.of }

// Close ends the reading. The caller defers it from Open on, so that a store that holds a connection for a reader gets
// it back on each way out. The store in the database holds nothing open.
func (r *Reader) Close() error {
	r.done.Do(func() { r.store.readers.Add(-1) })
	return r.drop()
}

// drop ends the open answer of a store outside the database.
func (r *Reader) drop() error {
	if r.body == nil {
		return nil
	}
	body := r.body
	r.body = nil
	return body.Close()
}

// Readers gives the number of readers that are open now.
func (s *Store) Readers() int64 { return s.readers.Load() }

// Pieces gives the number of pieces of the file.
func (r *Reader) Pieces() int { return pieces(r.file.bytes) }

// Piece reads and opens the piece number, from 0, of a file in the database; Read does so for a file in each store. It gives ErrNotFound when the file went in the meantime, and ErrOpen
// for a piece that does not open: the caller then ends the connection, so no client takes a part for the whole file
// (ST-SUP-RP31-LC01).
func (r *Reader) Piece(ctx context.Context, tx Tx, number int) ([]byte, error) {
	if number < 0 || number >= r.Pieces() {
		return nil, fmt.Errorf("files: the file has no piece %d", number)
	}
	var stored []byte
	err := tx.QueryRowContext(ctx, `SELECT sealed FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid AND number = $3`, r.key.tenant, r.key.id, number).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return r.open(stored, number)
}

// open opens the sealed piece number and checks its size.
func (r *Reader) open(stored []byte, number int) ([]byte, error) {
	last := number == r.Pieces()-1
	piece, err := r.key.open(stored, number, last)
	if err != nil {
		return nil, err
	}
	if want := min(int64(PieceBytes), r.file.bytes-int64(number)*PieceBytes); int64(len(piece)) != want {
		return nil, fmt.Errorf("%w: the piece %d of the file %s has another size", ErrOpen, number, r.key.id)
	}
	return piece, nil
}

// Object names what a deleted file leaves in a store outside the database: the name of the store and of the object.
type Object struct{ Store, Name string }

// Removed is what Delete removed: the bytes that it freed in the space of the tenant, and the objects in a store
// outside the database, those of a move that did not end too, whose bytes the caller must have removed after its
// commit (ST-SUP-RP31-LC03).
type Removed struct {
	Bytes   int64
	Outside []Object
}

// Delete removes the files ids of the tenant with their sealed keys and their pieces, and gives what it removed. The
// caller gives the bytes back with Release in the same transaction. An ID with no file is no error.
func Delete(ctx context.Context, tx Tx, tenant string, ids []string) (Removed, error) {
	if len(ids) == 0 {
		return Removed{}, nil
	}
	return remove(ctx, tx, `id = ANY($2::uuid[])`, tenant, ids)
}

// DeleteOf is Delete for each version of each file of the rows of the entity with the permanent ID entityID: a version
// that the row does not name any more goes with the row too (ST-SUP-RP31-LC03). An upload that did not end stays for its
// client or for the cleaning.
func DeleteOf(ctx context.Context, tx Tx, tenant, entityID string, rows []string) (Removed, error) {
	if len(rows) == 0 {
		return Removed{}, nil
	}
	return remove(ctx, tx, `entity_id = $3 AND row_id = ANY($2::text[]) AND state <> 'staged'`, tenant, rows, entityID)
}

// objectsOf gives the SQL expression of the objects that the records of the relation name, those of a move or an upload
// that did not end too, as a JSON list of Object, or NULL.
func objectsOf(relation string) string {
	return `(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('Store', o.store, 'Name', o.object)) FROM (
		SELECT store, object FROM ` + relation + ` UNION SELECT next_store, next_object FROM ` + relation + `
		UNION SELECT store, pg_catalog.unnest(parts) FROM ` + relation + ` UNION SELECT next_store, pg_catalog.unnest(next_parts) FROM ` + relation + `) AS o
	WHERE o.store <> 'database' AND o.object IS NOT NULL)`
}

func remove(ctx context.Context, tx Tx, which string, args ...any) (Removed, error) {
	var out Removed
	var outside []byte
	err := tx.QueryRowContext(ctx, `WITH gone AS (DELETE FROM stego_files.files WHERE tenant_id = $1 AND `+which+` RETURNING id, bytes, emptied, store, object, next_store, next_object, parts, next_parts),
pieces AS (DELETE FROM stego_files.chunks AS c USING gone WHERE c.tenant_id = $1 AND c.file_id = gone.id)
SELECT (SELECT coalesce(pg_catalog.sum(bytes) FILTER (WHERE NOT emptied), 0)::bigint FROM gone),
	`+objectsOf("gone"), args...).Scan(&out.Bytes, &outside)
	if err == nil && outside != nil {
		err = json.Unmarshal(outside, &out.Outside)
	}
	return out, err
}
