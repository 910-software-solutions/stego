package files

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// The limits of the store in the database of the service (ST-SUP-RC20-OC65): MaxFileBytes is the most bytes of one
// file, SmallBytes the most of a file that is stored with its row in one step, and DefaultFileBytes and
// DefaultTenantBytes the limits of a declaration that states none.
const (
	MaxFileBytes       = 25 << 20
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

// Owner is the row and the field that a file belongs to, and the number of its version, from 1.
type Owner struct {
	Entity, Row, Field string
	Version            int
}

// Store keeps files in the database of the service (ST-SUP-RP31-LC02). It holds the key ring and no connection.
type Store struct{ ring *sealed.Ring }

// NewStore makes the store with the key ring of the service, which it needs.
func NewStore(ring *sealed.Ring) (*Store, error) {
	if ring == nil {
		return nil, errors.New("files: the store needs the key ring")
	}
	return &Store{ring: ring}, nil
}

// content is the sealed content of a new small file.
type content struct {
	tenant string
	key    []byte
	pieces [][]byte
}

// Prepare seals a small file in memory for the tenant, with no statement, so a caller does this work before it begins
// its transaction. Put then stores it. The media type is one that Accept gave.
func (s *Store) Prepare(tenant, mediaType string, data []byte) (*File, error) {
	if len(data) > SmallBytes {
		return nil, fmt.Errorf("files: a file of %d bytes is not a small file", len(data))
	}
	if tenant == "" || mediaType == "" {
		return nil, errors.New("files: a file needs its tenant and its media type")
	}
	sum := sha256.Sum256(data)
	f := &File{ID: uuid.NewString(), State: Ready, Bytes: int64(len(data)), MediaType: mediaType, SHA256: hex.EncodeToString(sum[:])}
	key, stored, err := newKey(s.ring, tenant, f.ID)
	if err != nil {
		return nil, err
	}
	c := &content{tenant: tenant, key: stored}
	for n, count := 0, pieces(f.Bytes); n < count; n++ {
		end := min(len(data), (n+1)*PieceBytes)
		piece, err := key.seal(data[n*PieceBytes:end], n, n == count-1)
		if err != nil {
			return nil, err
		}
		c.pieces = append(c.pieces, piece)
	}
	f.content = c
	return f, nil
}

// New is one new file of Prepare with the row that it belongs to.
type New struct {
	Owner Owner
	File  *File
}

// putBatch is the most pieces that one statement of Put writes: 4 MiB.
const putBatch = 16

const putFilesSQL = `INSERT INTO stego_files.files (tenant_id, id, entity, row_id, field, version, state, store, bytes, media_type, sha256, file_key, piece_bytes)
SELECT $1, f.id, f.entity, f.row_id, f.field, f.version, 'ready', 'database', f.bytes, f.media_type, f.sha256, f.file_key, $10
FROM ROWS FROM (pg_catalog.unnest($2::uuid[]), pg_catalog.unnest($3::text[]), pg_catalog.unnest($4::text[]), pg_catalog.unnest($5::text[]),
	pg_catalog.unnest($6::integer[]), pg_catalog.unnest($7::bigint[]), pg_catalog.unnest($8::text[]), pg_catalog.unnest($9::text[]), pg_catalog.unnest($11::bytea[]))
	AS f(id, entity, row_id, field, version, bytes, media_type, sha256, file_key)`

const putPiecesSQL = `INSERT INTO stego_files.chunks (tenant_id, file_id, number, sealed)
SELECT $1, c.file_id, c.number, c.sealed
FROM ROWS FROM (pg_catalog.unnest($2::uuid[]), pg_catalog.unnest($3::integer[]), pg_catalog.unnest($4::bytea[])) AS c(file_id, number, sealed)`

// Put stores new files of Prepare, ready at the commit of the caller's transaction, and gives the bytes that they
// add to the space of the tenant. The caller takes that space with Reserve in the same transaction, as late as it can,
// because Reserve locks the space of the tenant until the end of the transaction. It gives each file back as stored,
// with no content.
func (s *Store) Put(ctx context.Context, tx Tx, tenant string, all []New) (int64, error) {
	if len(all) == 0 {
		return 0, nil
	}
	var (
		ids, entities, rows, fields, types, sums []string
		versions                                 []int32
		sizes                                    []int64
		keys                                     [][]byte
		total                                    int64
	)
	for _, n := range all {
		if !n.File.IsNew() || n.File.content.tenant != tenant {
			return 0, errors.New("files: a file is not a new file of the tenant")
		}
		if err := n.Owner.check(); err != nil {
			return 0, err
		}
		ids, entities, rows, fields = append(ids, n.File.ID), append(entities, n.Owner.Entity), append(rows, n.Owner.Row), append(fields, n.Owner.Field)
		versions, sizes = append(versions, int32(n.Owner.Version)), append(sizes, n.File.Bytes)
		types, sums, keys = append(types, n.File.MediaType), append(sums, n.File.SHA256), append(keys, n.File.content.key)
		total += n.File.Bytes
	}
	if _, err := tx.ExecContext(ctx, putFilesSQL, tenant, ids, entities, rows, fields, versions, sizes, types, sums, PieceBytes, keys); err != nil {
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
			of, numbers, sealed = append(of, n.File.ID), append(numbers, int32(k)), append(sealed, piece)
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

// Stored forgets the content of a new file after the commit that stored it.
func (f *File) Stored() *File {
	if f == nil {
		return nil
	}
	out := *f
	out.content = nil
	return &out
}

func (o Owner) check() error {
	if o.Entity == "" || o.Row == "" || o.Field == "" || o.Version < 1 {
		return errors.New("files: a file needs the entity, the row, the field and the version that it belongs to")
	}
	return nil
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO stego_files.files (tenant_id, id, entity, row_id, field, version, state, store, bytes, media_type, file_key, piece_bytes)
VALUES ($1, $2::uuid, $3, $4, $5, $6, 'staged', 'database', $7, $8, $9, $10)`,
		tenant, u.id, at.Entity, at.Row, at.Field, at.Version, size, mediaType, stored, PieceBytes); err != nil {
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

// Done gives the file of an upload whose bytes are all stored, for the row, or ErrIncomplete.
func (u *Upload) Done() (*File, error) {
	if u.sent != u.size || u.next != pieces(u.size) {
		return nil, ErrIncomplete
	}
	return &File{ID: u.id, State: Ready, Bytes: u.size, MediaType: u.mediaType, SHA256: hex.EncodeToString(u.sum.Sum(nil))}, nil
}

// Finish makes the staged file f of Done ready, in the transaction that sets it on its row. It fails with ErrGone when
// the record, or a piece of it, is not there.
func Finish(ctx context.Context, tx Tx, tenant string, f *File) error {
	result, err := tx.ExecContext(ctx, `UPDATE stego_files.files AS f SET state = 'ready', sha256 = $3, touched_at = pg_catalog.clock_timestamp()
WHERE f.tenant_id = $1 AND f.id = $2::uuid AND f.state = 'staged'
	AND $4 = (SELECT pg_catalog.count(*) FROM stego_files.chunks AS c WHERE c.tenant_id = $1 AND c.file_id = $2::uuid)`, tenant, f.ID, f.SHA256, pieces(f.Bytes))
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrGone, err)
	}
	return nil
}

// Reader reads the pieces of one ready file. It holds the key of the file and no connection.
type Reader struct {
	file File
	key  *fileKey
	size int
}

// Open reads the record of the ready file id of the tenant. Its caller decided the read of the row before.
func (s *Store) Open(ctx context.Context, tx Tx, tenant, id string) (*Reader, error) {
	r := &Reader{file: File{ID: id, State: Ready}}
	var stored []byte
	var where string
	err := tx.QueryRowContext(ctx, `SELECT store, bytes, media_type, sha256, file_key, piece_bytes FROM stego_files.files WHERE tenant_id = $1 AND id = $2::uuid AND state = 'ready'`, tenant, id).
		Scan(&where, &r.file.Bytes, &r.file.MediaType, &r.file.SHA256, &stored, &r.size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if where != InDatabase || r.size != PieceBytes {
		return nil, ErrOtherStore
	}
	if r.key, err = openKey(s.ring, tenant, id, stored); err != nil {
		return nil, err
	}
	return r, nil
}

// File gives the file that the reader reads.
func (r *Reader) File() File { return r.file }

// Pieces gives the number of pieces of the file.
func (r *Reader) Pieces() int { return pieces(r.file.Bytes) }

// Piece reads and opens the piece number, from 0. It gives ErrNotFound when the file went in the meantime, and ErrOpen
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
	last := number == r.Pieces()-1
	piece, err := r.key.open(stored, number, last)
	if err != nil {
		return nil, err
	}
	if want := min(int64(PieceBytes), r.file.Bytes-int64(number)*PieceBytes); int64(len(piece)) != want {
		return nil, fmt.Errorf("%w: the piece %d of the file %s has another size", ErrOpen, number, r.key.id)
	}
	return piece, nil
}

// Delete removes the files ids of the tenant with their keys and their pieces, and gives the bytes that it freed, which
// the caller gives back with Release in the same transaction (ST-SUP-RP31-LC03). An ID with no file is no error.
func Delete(ctx context.Context, tx Tx, tenant string, ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var freed int64
	err := tx.QueryRowContext(ctx, `WITH gone AS (DELETE FROM stego_files.files WHERE tenant_id = $1 AND id = ANY($2::uuid[]) RETURNING bytes),
pieces AS (DELETE FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = ANY($2::uuid[]))
SELECT coalesce(pg_catalog.sum(bytes), 0)::bigint FROM gone`, tenant, ids).Scan(&freed)
	return freed, err
}
