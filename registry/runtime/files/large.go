package files

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
)

// A file of more than LargeBytes never goes into the database (ST-SUP-RP31-LC07). Its sealed pieces go to the store outside
// while the client sends them, groupPieces of them in one object. The record holds the names of the objects in their order
// (parts). Each object has a random name of its own, which the record holds before the first byte of the object
// (next_object), and each request takes new names. So an object that an older request still writes is never one of the
// file. The bytes behind the last object, at most one group, wait in the database when a request ends.

// The sizes of a large file: LargeBytes is the most bytes of a file that goes through the database, MaxLargeBytes the most of
// each file, ScanBytes the most that a scan provider checks as a whole, and GroupBytes the bytes of one object before the
// seal, which an upload also holds in memory.
const (
	LargeBytes    = MaxOutsideBytes
	MaxLargeBytes = 5 << 30
	ScanBytes     = 2000 << 20
	groupPieces   = 32
	GroupBytes    = groupPieces * PieceBytes
)

// errNoStore is the error of a large file in a service with no store outside the database.
var errNoStore = errors.New("files: a large file needs a store outside the database")

// group gives the bytes of the object number of a file of size bytes, before and after the seal.
func group(size int64, number int) (plain, sealed int64) {
	plain = min(GroupBytes, size-int64(number)*GroupBytes)
	return plain, sealedSize(plain)
}

// groups gives the number of objects of a large file of size bytes.
func groups(size int64) int { return int((size + GroupBytes - 1) / GroupBytes) }

// Home is the store outside that takes the large files of the service, with its ID. Store.Home finds it before the
// transaction that needs it.
type Home struct{ id string }

// Home gives the store that takes a large file: the one in use, also while the other files go back into the database. It
// can ask the store, so its caller holds no transaction. It fails with ErrUnreachable when the store does not answer, and
// with a *NotHeldError for one with no mark yet.
func (s *Store) Home(ctx context.Context) (Home, error) {
	if len(s.outside) == 0 {
		return Home{}, errNoStore
	}
	id, err := s.outside[0].identify(ctx)
	if err != nil {
		return Home{}, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	if id == "" {
		return Home{}, &NotHeldError{Store: s.outside[0].Name(), Reason: "it has no mark of an owner yet", Waits: true}
	}
	return Home{id: id}, nil
}

// LeaveTx is Leave for the transaction that the command runtime gives this package.
type LeaveTx func(ctx context.Context, tx Tx, objects []Object) error

// Rules is what a write of a large file follows.
type Rules struct {
	// Declared are the media types of the field.
	Declared []string
	// Form is true for a file that is larger than the provider of its field takes: it must be a video in its form
	// (ST-SUP-RP31-LC08), and is then ready with the mark ScanTooLarge.
	Form bool
	// Leave queues the removal of objects in the transaction tx.
	Leave LeaveTx
}

// large is what a Continued of a large file holds more.
type large struct {
	home  string
	store Outside
	owner *Store
	parts int
	// next is the name of the object that this request writes next, or empty before it took one.
	next string
	// numbers are the stored numbers of the check of the form, and shape the check of this request.
	numbers []byte
	shape   *shape
	// final is the hash of the whole file, once its last object is stored.
	final []byte
	// buffer holds the bytes behind the last object, and kept how many of them the database holds. read tells that the
	// request read these.
	buffer []byte
	kept   int64
	read   bool
}

// Large tells whether the file of the upload is a large one, which goes on with Next, Store and Keep in place of Append.
func (c *Continued) Large() bool { return c.large != nil }

// StageLarge writes the record of a new large file of size bytes for the store home, and takes its space, as Stage and
// StageContinued do. resumable tells that the client can send it in more than one request; then an upload of before for
// the same version of the field ends, and leave takes its objects.
func (s *Store) StageLarge(ctx context.Context, tx Tx, tenant string, at Owner, stated string, size, limit int64, home Home, resumable bool,
	leave LeaveTx) (*Continued, error) {
	if err := at.check(); err != nil {
		return nil, err
	}
	if size < 1 || size > MaxLargeBytes || tenant == "" || home.id == "" || leave == nil {
		return nil, errors.New("files: a large upload needs its tenant, its size, its store and the queue of the removals")
	}
	if stated = base(stated); stated == "" {
		stated = Binary
	}
	if err := Holds(ctx, tx, home.id); err != nil {
		return nil, err
	}
	if resumable {
		if err := replace(ctx, tx, tenant, at, leave); err != nil {
			return nil, err
		}
	}
	c := &Continued{id: uuid.NewString(), tenant: tenant, at: at, size: size, sum: sha256.New(), mediaType: stated, state: stagedState,
		large: &large{home: home.id, owner: s, read: true}}
	key, stored, err := newKey(s.ring, tenant, c.id)
	if err != nil {
		return nil, err
	}
	c.key = key
	if err := tx.QueryRowContext(ctx, `INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, next_store, parts, bytes, media_type, file_key, piece_bytes, resumable)
VALUES ($1, $2::uuid, $3, $4, $5, $6, 'staged', $7, $7, '{}', $8, $9, $10, $11, $12) RETURNING touched_at`,
		tenant, c.id, at.EntityID, at.Row, at.FieldID, at.Version, home.id, size, stated, stored, PieceBytes, resumable).Scan(&c.turn); err != nil {
		return nil, err
	}
	return c, Reserve(ctx, tx, tenant, size, limit)
}

// replace removes the upload that the client could still continue for the same version of the same field, and gives its
// space back.
func replace(ctx context.Context, tx Tx, tenant string, at Owner, leave LeaveTx) error {
	return abandon(ctx, tx, leave, `entity_id = $2 AND row_id = $3 AND field_id = $4 AND version = $5 AND state = 'staged' AND resumable`, tenant, at.EntityID, at.Row, at.FieldID, at.Version)
}

// abandon removes the uploads that fit which, queues the removal of their objects, and gives their space back. args begin
// with the tenant.
func abandon(ctx context.Context, tx Tx, leave LeaveTx, which, tenant string, args ...any) error {
	gone, err := remove(ctx, tx, which, append([]any{tenant}, args...)...)
	if err != nil {
		return err
	}
	if len(gone.Outside) > 0 {
		if leave == nil {
			return errNoStore
		}
		if err := leave(ctx, tx, gone.Outside); err != nil {
			return err
		}
	}
	return Release(ctx, tx, tenant, gone.Bytes)
}

// UploadBytes gives the size of the file of the upload id of the field at, and does not take its turn. It gives
// ErrNotFound as Continue does.
func UploadBytes(ctx context.Context, tx Tx, tenant string, at Owner, id string) (int64, error) {
	if _, err := uuid.Parse(id); err != nil {
		return 0, ErrNotFound
	}
	var size int64
	err := tx.QueryRowContext(ctx, `SELECT bytes FROM stego_files.files WHERE tenant_id = $1 AND id = $2::uuid AND entity_id = $3 AND row_id = $4 AND field_id = $5 AND version = $6 AND resumable`,
		tenant, id, at.EntityID, at.Row, at.FieldID, at.Version).Scan(&size)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return size, err
}

// Next gives the place in memory for the next bytes of the client: those to the end of the object, or of the file. The
// first call reads the bytes that wait in the database.
func (c *Continued) Next(ctx context.Context, in InTx) ([]byte, error) {
	l := c.large
	if c.Ended() || c.received == c.size {
		return nil, ErrIncomplete
	}
	if !l.read {
		if err := in(ctx, func(ctx context.Context, tx Tx) error { return c.readKept(ctx, tx) }); err != nil {
			return nil, err
		}
		l.read = true
	}
	plain, _ := group(c.size, l.parts)
	if int64(cap(l.buffer)) < plain {
		l.buffer = append(make([]byte, 0, plain), l.buffer...)
	}
	return l.buffer[len(l.buffer):plain], nil
}

func (c *Continued) readKept(ctx context.Context, tx Tx) error {
	l := c.large
	if l.kept == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT number, sealed FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid ORDER BY number`, c.tenant, c.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	plain, _ := group(c.size, l.parts)
	l.buffer = make([]byte, 0, plain)
	for want := l.parts * groupPieces; rows.Next(); want++ {
		var number int
		var stored []byte
		if err := rows.Scan(&number, &stored); err != nil {
			return err
		}
		piece, err := c.key.open(stored, number, false)
		if err != nil {
			return err
		}
		if number != want || int64(len(l.buffer)+len(piece)) > plain {
			return fmt.Errorf("%w: the waiting bytes of the upload %s have another place", ErrOpen, c.id)
		}
		l.buffer = append(l.buffer, piece...)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if int64(len(l.buffer)) != l.kept {
		return fmt.Errorf("%w: the waiting bytes of the upload %s have another size", ErrOpen, c.id)
	}
	return nil
}

// Store takes the n bytes that the client put in the place of Next. When they fill an object, it checks them, writes the
// object, and moves the offset of the upload once the store has it. It fails as Append does, with ErrForm for a file that
// is no video in its form, with ErrUnreachable for a store that does not take the object, and with a *NotHeldError when
// this installation does not hold the store. After an error the caller uses the value no more; the client goes on from
// the last object.
func (c *Continued) Store(ctx context.Context, in InTx, n int, rules Rules) error {
	l := c.large
	l.buffer = l.buffer[:len(l.buffer)+n]
	c.received += int64(n)
	plain, sealed := group(c.size, l.parts)
	if int64(len(l.buffer)) < plain {
		return nil
	}
	state, numbers, err := c.checkGroup(rules)
	if err != nil {
		return err
	}
	if l.store == nil {
		if l.store, err = l.owner.at(ctx, l.home); err != nil {
			return err
		}
	}
	if l.next == "" {
		if err := in(ctx, func(ctx context.Context, tx Tx) error { return c.takeName(ctx, tx, rules) }); err != nil {
			return err
		}
	}
	if err := l.store.Put(ctx, l.next, sealed, &sealing{key: c.key, data: l.buffer, number: l.parts * groupPieces, last: pieces(c.size) - 1}); err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	if err := in(ctx, func(ctx context.Context, tx Tx) error { return c.moveOn(ctx, tx, state, numbers) }); err != nil {
		return err
	}
	l.parts++
	l.buffer, l.kept, l.numbers = l.buffer[:0], 0, numbers
	if l.parts == groups(c.size) {
		l.final = state
	}
	return nil
}

// checkGroup checks the bytes of the next object and gives the state of the hash and the numbers of the form after them.
func (c *Continued) checkGroup(rules Rules) (state, numbers []byte, err error) {
	l := c.large
	if !c.known {
		found, ok := Accept(rules.Declared, c.mediaType, l.buffer[:min(len(l.buffer), SniffBytes)])
		if !ok {
			return nil, nil, ErrType
		}
		c.mediaType, c.known = found, true
	}
	last := l.parts == groups(c.size)-1
	if rules.Form {
		if l.shape == nil {
			if l.shape, err = newShape(c.mediaType, c.size); err != nil {
				return nil, nil, err
			}
			if l.parts > 0 {
				if err := l.shape.resume(l.numbers, int64(l.parts)*GroupBytes); err != nil {
					return nil, nil, err
				}
			}
		}
		if err := l.shape.write(l.buffer); err != nil {
			return nil, nil, err
		}
		if last {
			if err := l.shape.end(); err != nil {
				return nil, nil, err
			}
		}
		if numbers, err = l.shape.state(); err != nil {
			return nil, nil, err
		}
	}
	c.sum.Write(l.buffer)
	// The end of an object is also the end of a block of the hash, so its state holds no byte of the file. The last object
	// can end in the middle of a block. Its state then holds up to 63 bytes, so the hash itself is stored in its place.
	if last {
		return c.sum.Sum(nil), numbers, nil
	}
	state, err = c.sum.(encoding.BinaryMarshaler).MarshalBinary()
	return state, numbers, err
}

// takeName writes the name of the next object into the record. The name that an older request took goes to the removals:
// that request may still write its object.
func (c *Continued) takeName(ctx context.Context, tx Tx, rules Rules) error {
	l := c.large
	if err := Holds(ctx, tx, l.home); err != nil {
		return err
	}
	next := newObject()
	var old sql.NullString
	var turn time.Time
	err := tx.QueryRowContext(ctx, `WITH was AS (
	SELECT id, next_object FROM stego_files.files WHERE tenant_id = $1 AND id = $2::uuid AND state = 'staged' AND touched_at = $3 FOR UPDATE
)
UPDATE stego_files.files AS f SET next_object = $4, touched_at = greatest(pg_catalog.clock_timestamp(), f.touched_at + interval '1 microsecond')
FROM was WHERE f.tenant_id = $1 AND f.id = was.id RETURNING f.touched_at, was.next_object`, c.tenant, c.id, c.turn, next).Scan(&turn, &old)
	if errors.Is(err, sql.ErrNoRows) {
		return c.lost(ctx, tx)
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT stego_files.object_add_large($1, $2, $3::uuid)`, next, l.home, c.id); err != nil {
		return err
	}
	c.turn, l.next = turn, next
	if !old.Valid {
		return nil
	}
	return rules.Leave(ctx, tx, []Object{{Store: l.home, Name: old.String}})
}

// moveOn adds the object that the store has to the record, moves the offset, and takes the name of the next object.
func (c *Continued) moveOn(ctx context.Context, tx Tx, state, numbers []byte) error {
	l := c.large
	if err := Holds(ctx, tx, l.home); err != nil {
		return err
	}
	next, home := newObject(), l.home
	if l.parts == groups(c.size)-1 {
		next, home = "", ""
	}
	err := tx.QueryRowContext(ctx, `UPDATE stego_files.files SET parts = pg_catalog.array_append(parts, next_object), next_object = nullif($5, ''), next_store = nullif($6, ''),
	received = $7, media_type = $8, sum_state = $9, form_state = $10, touched_at = greatest(pg_catalog.clock_timestamp(), touched_at + interval '1 microsecond')
WHERE tenant_id = $1 AND id = $2::uuid AND state = 'staged' AND touched_at = $3 AND next_object = $4 RETURNING touched_at`,
		c.tenant, c.id, c.turn, l.next, next, home, c.received, c.mediaType, state, numbers).Scan(&c.turn)
	if errors.Is(err, sql.ErrNoRows) {
		return c.lost(ctx, tx)
	}
	if err != nil {
		return err
	}
	if l.kept > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid`, c.tenant, c.id); err != nil {
			return err
		}
	}
	l.next = next
	if next == "" {
		return nil
	}
	_, err = tx.ExecContext(ctx, `SELECT stego_files.object_add_large($1, $2, $3::uuid)`, next, home, c.id)
	return err
}

// Keep stores the bytes that fill no object in the database, so that the client goes on behind them. The caller calls it
// at the end of a request, also of one whose client went away.
func (c *Continued) Keep(ctx context.Context, tx Tx) error {
	l := c.large
	if int64(len(l.buffer)) == l.kept {
		return nil
	}
	err := tx.QueryRowContext(ctx, `UPDATE stego_files.files SET touched_at = greatest(pg_catalog.clock_timestamp(), touched_at + interval '1 microsecond'), received = $4
WHERE tenant_id = $1 AND id = $2::uuid AND state = 'staged' AND touched_at = $3 RETURNING touched_at`, c.tenant, c.id, c.turn, c.received).Scan(&c.turn)
	if errors.Is(err, sql.ErrNoRows) {
		return c.lost(ctx, tx)
	}
	if err != nil {
		return err
	}
	// The full pieces that the database holds stay. The one behind them was not full, and gets more bytes.
	from := int(l.kept / PieceBytes)
	if l.kept%PieceBytes > 0 {
		if err := c.dropTail(ctx, tx, int64(l.parts*groupPieces+from)); err != nil {
			return err
		}
	}
	for ; from*PieceBytes < len(l.buffer); from++ {
		number := l.parts*groupPieces + from
		stored, err := c.key.seal(l.buffer[from*PieceBytes:min(len(l.buffer), (from+1)*PieceBytes)], number, false)
		if err != nil {
			return err
		}
		if err := c.put(ctx, tx, int64(number), stored); err != nil {
			return err
		}
	}
	l.kept = int64(len(l.buffer))
	return nil
}

// sealing gives the sealed pieces of one object one after the other, and holds one of them at a time.
type sealing struct {
	key          *fileKey
	data         []byte
	number, last int
	rest         []byte
}

func (s *sealing) Read(out []byte) (int, error) {
	if len(s.rest) == 0 {
		if len(s.data) == 0 {
			return 0, io.EOF
		}
		piece := s.data[:min(len(s.data), PieceBytes)]
		stored, err := s.key.seal(piece, s.number, s.number == s.last)
		if err != nil {
			return 0, err
		}
		s.rest, s.data, s.number = stored, s.data[len(piece):], s.number+1
	}
	n := copy(out, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}
