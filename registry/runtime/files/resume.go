package files

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"time"

	"github.com/google/uuid"
)

// OffsetError is the refusal of bytes of a continued upload that do not begin where its stored bytes end, or whose
// request is not the newest one of the upload any more.
type OffsetError struct{ Received int64 }

func (e *OffsetError) Error() string {
	return fmt.Sprintf("files: the stored bytes of the upload end at %d", e.Received)
}

// stagedState is the state of a record whose upload did not end.
const stagedState = "staged"

// ErrType is the error of an upload whose first bytes do not fit the media types of its field.
var ErrType = errors.New("files: the first bytes of the file do not fit the media types of the field")

// Continued is one upload that its client sends in more than one request (ST-SUP-RC20-OC67). Its record holds how many
// bytes are stored, so each request can come to another pod. A full piece is stored once. The bytes after the last full
// piece, and the whole last piece, are the tail: a piece of its own that the next bytes replace, sealed with a new
// random nonce, and that Put seals again as the last piece of the file. Only the newest request of an upload can store
// bytes: each Continue takes the turn from the one before it, whose client may be gone.
type Continued struct {
	id, tenant     string
	at             Owner
	size, received int64
	turn           time.Time
	key            *fileKey
	sum            hash.Hash
	tail           []byte
	// mediaType is the media type that the client stated until the first piece is there, and then the one that the first
	// bytes show; known tells which.
	mediaType, sha256 string
	known             bool
	state             string
	// large is set for a file of more than LargeBytes.
	large *large
}

// ID gives the ID of the file of the upload, Bytes its size, and Received how many of its bytes are stored.
func (c *Continued) ID() string      { return c.id }
func (c *Continued) Bytes() int64    { return c.size }
func (c *Continued) Received() int64 { return c.received }

// Owner gives the row and the field of the upload, and the number of its version: of the one that it began as, or that it
// became.
func (c *Continued) Owner() Owner { return c.at }

// Ended tells whether the upload became the file of its row.
func (c *Continued) Ended() bool { return c.state != stagedState }

// Room gives the most bytes that the next Append takes: those to the end of the piece, or of the file.
func (c *Continued) Room() int64 {
	return min(PieceBytes-int64(len(c.tail)), c.size-c.received)
}

// StageContinued writes the record of a new file of size bytes that its client sends in more than one request, and
// takes its space. An upload that the client could still continue for the same version of the same field ends with it: a
// client whose first answer was lost begins again, and the space is taken once. stated is the media type that the
// client states.
//
// leave queues the removal of the objects of an upload of before that was a large one. It is nil in a service with no
// store outside the database.
func (s *Store) StageContinued(ctx context.Context, tx Tx, tenant string, at Owner, stated string, size, limit int64, leave LeaveTx) (*Continued, error) {
	if err := at.check(); err != nil {
		return nil, err
	}
	if stated = base(stated); stated == "" {
		stated = Binary
	}
	if size < 0 || tenant == "" {
		return nil, errors.New("files: an upload needs its tenant and its size")
	}
	if err := replace(ctx, tx, tenant, at, leave); err != nil {
		return nil, err
	}
	c := &Continued{id: uuid.NewString(), tenant: tenant, at: at, size: size, sum: sha256.New(), mediaType: stated, state: stagedState}
	key, stored, err := newKey(s.ring, tenant, c.id)
	if err != nil {
		return nil, err
	}
	c.key = key
	if err := tx.QueryRowContext(ctx, `INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, bytes, media_type, file_key, piece_bytes, resumable)
VALUES ($1, $2::uuid, $3, $4, $5, $6, 'staged', 'database', $7, $8, $9, $10, true) RETURNING touched_at`,
		tenant, c.id, at.EntityID, at.Row, at.FieldID, at.Version, size, stated, stored, PieceBytes).Scan(&c.turn); err != nil {
		return nil, err
	}
	return c, Reserve(ctx, tx, tenant, size, limit)
}

// Continue reads the upload id of the field at, and takes the turn from an older request of the same upload, so the
// place that it tells the client stays true. It gives ErrNotFound for an upload that is not there, or not one of this
// field; the record tells the number of its version, and at does not. An upload that ended gives its state only.
func (s *Store) Continue(ctx context.Context, tx Tx, tenant string, at Owner, id string) (*Continued, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	c := &Continued{id: id, tenant: tenant, at: at, sum: sha256.New()}
	var stored, sum []byte
	var hashed sql.NullString
	var where string
	var parts sql.NullInt64
	var numbers []byte
	var pieceBytes int64
	// The turn moves the time of the last piece by the smallest step, so a client that only asks does not keep the upload.
	err := tx.QueryRowContext(ctx, `UPDATE stego_files.files SET touched_at = CASE WHEN state = 'staged' THEN touched_at + interval '1 microsecond' ELSE touched_at END
WHERE tenant_id = $1 AND id = $2::uuid AND entity_id = $3 AND row_id = $4 AND field_id = $5 AND resumable
RETURNING state, version, bytes, received, touched_at, media_type, sha256, file_key, sum_state, piece_bytes, store, pg_catalog.cardinality(parts), form_state`, tenant, id, at.EntityID, at.Row, at.FieldID).
		Scan(&c.state, &c.at.Version, &c.size, &c.received, &c.turn, &c.mediaType, &hashed, &stored, &sum, &pieceBytes, &where, &parts, &numbers)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.sha256 = hashed.String
	if c.Ended() {
		c.received = c.size
		return c, nil
	}
	if pieceBytes != PieceBytes {
		return nil, ErrOtherStore
	}
	if c.key, err = openKey(s.ring, tenant, id, stored); err != nil {
		return nil, err
	}
	if parts.Valid {
		c.large = &large{home: where, owner: s, parts: int(parts.Int64), numbers: numbers, kept: c.received - min(parts.Int64*GroupBytes, c.size)}
		switch {
		case c.large.parts == groups(c.size):
			c.known, c.large.final = true, sum
		case c.large.parts > 0:
			c.known = true
			err = c.sum.(encoding.BinaryUnmarshaler).UnmarshalBinary(sum)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the hash of the upload %s does not go on: %w", ErrOpen, id, err)
		}
		return c, nil
	}
	full := c.full()
	if full > 0 {
		c.known = true
		if err := c.sum.(encoding.BinaryUnmarshaler).UnmarshalBinary(sum); err != nil {
			return nil, fmt.Errorf("%w: the hash of the upload %s does not go on: %w", ErrOpen, id, err)
		}
	}
	if c.received > full*PieceBytes {
		if err := tx.QueryRowContext(ctx, `SELECT sealed FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid AND number = $3`, tenant, id, full).Scan(&stored); err != nil {
			return nil, fmt.Errorf("files: the tail of the upload %s: %w", id, err)
		}
		if c.tail, err = c.key.open(stored, int(full), false); err != nil {
			return nil, err
		}
		if int64(len(c.tail)) != c.received-full*PieceBytes {
			return nil, fmt.Errorf("%w: the tail of the upload %s has another size", ErrOpen, id)
		}
	}
	return c, nil
}

// full is the number of the pieces that are stored for good: each full one but the last piece of the file, which stays
// the tail until the upload ends.
func (c *Continued) full() int64 {
	return min(c.received/PieceBytes, int64(pieces(c.size)-1))
}

// Append seals and stores the next bytes of the client, at most Room of them, for a field that declares the media types
// declared. It fails with an OffsetError when a newer request took the turn, with ErrNotFound when the upload went, and
// with ErrType when the first piece does not fit the field. After an error the caller uses the value no more.
func (c *Continued) Append(ctx context.Context, tx Tx, declared []string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if int64(len(data)) > c.Room() || c.Ended() {
		return ErrIncomplete
	}
	number, had := c.full(), len(c.tail) > 0
	c.tail = append(c.tail, data...)
	c.received += int64(len(data))
	ends := c.full() > number
	var state []byte
	if ends {
		if err := c.check(declared); err != nil {
			return err
		}
		c.sum.Write(c.tail)
		var err error
		// The state of the hash holds no byte of the file here: a full piece ends a block of the hash.
		if state, err = c.sum.(encoding.BinaryMarshaler).MarshalBinary(); err != nil {
			return err
		}
	}
	stored, err := c.key.seal(c.tail, int(number), false)
	if err != nil {
		return err
	}
	err = tx.QueryRowContext(ctx, `UPDATE stego_files.files SET touched_at = greatest(pg_catalog.clock_timestamp(), touched_at + interval '1 microsecond'),
	received = $4, media_type = $5, sum_state = coalesce($6, sum_state)
WHERE tenant_id = $1 AND id = $2::uuid AND state = 'staged' AND touched_at = $3 RETURNING touched_at`, c.tenant, c.id, c.turn, c.received, c.mediaType, state).Scan(&c.turn)
	if errors.Is(err, sql.ErrNoRows) {
		return c.lost(ctx, tx)
	}
	if err != nil {
		return err
	}
	if had {
		if err := c.dropTail(ctx, tx, number); err != nil {
			return err
		}
	}
	if err := c.put(ctx, tx, number, stored); err != nil {
		return err
	}
	if ends {
		c.tail = nil
	}
	return nil
}

// check finds the media type of the file in its first bytes, one time.
func (c *Continued) check(declared []string) error {
	if c.known {
		return nil
	}
	found, ok := Accept(declared, c.mediaType, c.tail[:min(len(c.tail), SniffBytes)])
	if !ok {
		return ErrType
	}
	c.mediaType, c.known = found, true
	return nil
}

func (c *Continued) dropTail(ctx context.Context, tx Tx, number int64) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid AND number = $3`, c.tenant, c.id, number)
	return err
}

func (c *Continued) put(ctx context.Context, tx Tx, number int64, stored []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO stego_files.chunks (tenant_id, file_id, number, sealed) VALUES ($1, $2::uuid, $3, $4)`, c.tenant, c.id, number, stored)
	return err
}

// lost tells why the record did not take the bytes: it went, or a newer request has the turn.
func (c *Continued) lost(ctx context.Context, tx Tx) error {
	var received int64
	err := tx.QueryRowContext(ctx, `SELECT received FROM stego_files.files WHERE tenant_id = $1 AND id = $2::uuid`, c.tenant, c.id).Scan(&received)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return errors.Join(err, &OffsetError{Received: received})
}

// Done gives the new file of an upload whose bytes are all stored, for its row, or ErrIncomplete, or ErrType. Put
// seals its last piece as the last one. The upload stays as it is until then, so a client whose last answer was lost
// can ask for the end again.
func (c *Continued) Done(declared []string) (File, error) {
	if c.Ended() || c.received != c.size {
		return File{}, ErrIncomplete
	}
	if l := c.large; l != nil {
		if len(l.final) != sha256.Size {
			return File{}, ErrIncomplete
		}
		return File{id: c.id, state: Ready, bytes: c.size, mediaType: c.mediaType, sha256: hex.EncodeToString(l.final),
			content: &content{tenant: c.tenant, stated: c.mediaType, staged: true, continued: c, formed: l.numbers != nil}}, nil
	}
	if err := c.check(declared); err != nil {
		return File{}, err
	}
	last, err := c.key.seal(c.tail, pieces(c.size)-1, true)
	if err != nil {
		return File{}, err
	}
	c.sum.Write(c.tail)
	return File{id: c.id, state: Ready, bytes: c.size, mediaType: c.mediaType, sha256: hex.EncodeToString(c.sum.Sum(nil)),
		content: &content{tenant: c.tenant, stated: c.mediaType, staged: true, continued: c, last: last}}, nil
}

// end puts the last piece in the place of the tail, in the transaction that sets the file on its row.
func (c *Continued) end(ctx context.Context, tx Tx, last []byte) error {
	result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET sum_state = NULL, form_state = NULL, media_type = $3 WHERE tenant_id = $1 AND id = $2::uuid AND state = 'staged' AND received = bytes`, c.tenant, c.id, c.mediaType)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrGone, err)
	}
	if c.large != nil {
		return nil
	}
	number := int64(pieces(c.size) - 1)
	if err := c.dropTail(ctx, tx, number); err != nil {
		return err
	}
	return c.put(ctx, tx, number, last)
}

// Abandon removes the upload that no row took, with its pieces, and gives its space back. leave queues the removal of the
// objects of a large one.
func (c *Continued) Abandon(ctx context.Context, tx Tx, leave LeaveTx) error {
	return (&Upload{id: c.id, tenant: c.tenant}).Abandon(ctx, tx, leave)
}
