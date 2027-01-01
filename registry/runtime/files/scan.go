package files

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// The times of a scan (ST-SUP-RP31-LC06): KeepRefused is how long the bytes of a refused file stay when the declaration
// states no other time, which is at most MaxKeepRefused, and CheckLate the wait for an answer that the health signal
// shows.
const (
	KeepRefused    = 24 * time.Hour
	MaxKeepRefused = 30 * 24 * time.Hour
	CheckLate      = time.Hour
)

// ErrScanner is the class of a scan with no answer: the provider is not there, or did not end in its time. The file
// stays in Checking.
var ErrScanner = errors.New("files: the scan has no answer")

// Verdict is the answer of a scan. Name is the name that the provider gives to what it found, for the log only.
type Verdict struct {
	Refused bool
	Name    string
}

// Scanner is a provider that a field declares for the scan of its files. It gets the bytes from the service, because a
// store outside the database holds sealed ones.
type Scanner interface {
	// Name names the provider in the declaration, and MaxBytes is the most bytes of a file that it checks whole.
	Name() string
	MaxBytes() int64
	// Scan checks the size bytes of body. It gives an error of the class ErrScanner for each case but an answer.
	Scan(ctx context.Context, size int64, body io.Reader) (Verdict, error)
	// Check gives an error of the class ErrScanner while the provider does not answer, and another one that tells why
	// its answers are weak, such as old signatures.
	Check(ctx context.Context) error
}

// Waiting is one file in the state Checking, and how long it waits.
type Waiting struct {
	ID       string
	Owner    Owner
	Bytes    int64
	Waited   time.Duration
	position time.Time
}

// ScanMigration gives the DDL text that a service with a scan needs beside Migration, which its owner applies first:
// an index for the files that wait for an answer and one for the refused files whose bytes are still there.
func ScanMigration() string {
	return `DO $catalog$ BEGIN
IF pg_catalog.to_regclass('stego_files.files_checking') IS NULL THEN
	CREATE INDEX IF NOT EXISTS files_checking ON stego_files.files (tenant_id, touched_at, id) WHERE state = 'checking';
END IF;
IF pg_catalog.to_regclass('stego_files.files_refused') IS NULL THEN
	CREATE INDEX IF NOT EXISTS files_refused ON stego_files.files (tenant_id, touched_at) WHERE state = 'refused' AND NOT emptied;
END IF;
END $catalog$;
`
}

// ListChecking gives at most limit files of the tenant that wait for an answer, the oldest first, after the last one
// of the list before, or from the first one for nil.
func ListChecking(ctx context.Context, tx Tx, tenant string, after *Waiting, limit int) ([]Waiting, error) {
	from, id := time.Time{}, "00000000-0000-0000-0000-000000000000"
	if after != nil {
		from, id = after.position, after.ID
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, entity_id, row_id, field_id, version, bytes, touched_at, extract(epoch FROM pg_catalog.clock_timestamp() - touched_at)::double precision
FROM stego_files.files WHERE tenant_id = $1 AND state = 'checking' AND (touched_at, id) > ($2, $3::uuid) ORDER BY touched_at, id LIMIT $4`, tenant, from, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Waiting
	for rows.Next() {
		var w Waiting
		var seconds float64
		if err := rows.Scan(&w.ID, &w.Owner.EntityID, &w.Owner.Row, &w.Owner.FieldID, &w.Owner.Version, &w.Bytes, &w.position, &seconds); err != nil {
			return nil, err
		}
		w.Waited = time.Duration(seconds * float64(time.Second))
		out = append(out, w)
	}
	return out, rows.Err()
}

// OpenToCheck gives the reader of a file in the state Checking, for its scan and for nothing else.
func (s *Store) OpenToCheck(ctx context.Context, tx Tx, tenant, id string) (*Reader, error) {
	return s.openIn(ctx, tx, tenant, id, Checking)
}

// Body gives the bytes of the file from its first piece to its last one. It reads each piece with Read, so it holds no
// transaction while its caller works.
func (r *Reader) Body(ctx context.Context, in InTx) io.Reader {
	return &body{ctx: ctx, in: in, reader: r}
}

type body struct {
	ctx    context.Context
	in     InTx
	reader *Reader
	next   int
	rest   []byte
}

func (b *body) Read(out []byte) (n int, err error) {
	for len(b.rest) == 0 {
		if b.next == b.reader.Pieces() {
			return 0, io.EOF
		}
		if b.rest, err = b.reader.Read(b.ctx, b.in, b.next); err != nil {
			return 0, err
		}
		b.next++
	}
	n = copy(out, b.rest)
	b.rest = b.rest[n:]
	return n, nil
}

// Checked gives the file of a row after the answer of its scan: Ready with the mark ScanPassed, or Refused.
func (f File) Checked(v Verdict) File {
	if f.state == Checking && !f.IsNew() {
		f.state, f.scan = Ready, ScanPassed
		if v.Refused {
			f.state, f.scan = Refused, ""
		}
	}
	return f
}

// Settle writes the state of the file f, which Checked gave, into its record, in the transaction that writes it into
// its row. It gives false when the record does not wait for an answer any more.
func Settle(ctx context.Context, tx Tx, tenant string, f File) (bool, error) {
	if f.state != Ready && f.state != Refused {
		return false, errors.New("files: only an answer ends the check of a file")
	}
	result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET state = $3, touched_at = pg_catalog.clock_timestamp() WHERE tenant_id = $1 AND id = $2::uuid AND state = 'checking'`, tenant, f.id, f.state)
	return oneRow(result, err)
}

// SettleKept writes the answer v of the scan of the file id into its record alone: the file is a version of the field of
// the owner that a newer one replaced before the answer came. It gives false when the record does not wait for it.
func SettleKept(ctx context.Context, tx Tx, tenant string, of Owner, id string, v Verdict) (bool, error) {
	state := Ready
	if v.Refused {
		state = Refused
	}
	result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET state = $6, touched_at = pg_catalog.clock_timestamp()
WHERE tenant_id = $1 AND id = $2::uuid AND entity_id = $3 AND row_id = $4 AND field_id = $5 AND state = 'checking'`, tenant, id, of.EntityID, of.Row, of.FieldID, state)
	return oneRow(result, err)
}

func oneRow(result sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// EmptyRefused removes the bytes of at most CleanBatch files of the field that a scan refused longer than keep ago, gives
// their space back, and keeps their records. entityID and fieldID are the IDs of the declaration. The caller queues the
// removal of the objects that it gives in the same transaction.
func EmptyRefused(ctx context.Context, tx Tx, tenant, entityID, fieldID string, keep time.Duration) (n int64, left []Object, err error) {
	var freed int64
	var outside []byte
	err = tx.QueryRowContext(ctx, `WITH gone AS (
	SELECT id, bytes, store, object, next_store, next_object, parts, next_parts FROM stego_files.files
	WHERE tenant_id = $1 AND entity_id = $2 AND field_id = $3 AND state = 'refused' AND NOT emptied AND touched_at < pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => $4::double precision)
	ORDER BY touched_at LIMIT $5 FOR UPDATE SKIP LOCKED
), done AS (
	UPDATE stego_files.files AS f SET emptied = true, store = 'database', object = NULL, next_store = NULL, next_object = NULL, parts = NULL, next_parts = NULL FROM gone WHERE f.tenant_id = $1 AND f.id = gone.id RETURNING f.id
), pieces AS (
	DELETE FROM stego_files.chunks AS c USING gone WHERE c.tenant_id = $1 AND c.file_id = gone.id
)
SELECT (SELECT pg_catalog.count(*) FROM done), (SELECT coalesce(pg_catalog.sum(bytes), 0)::bigint FROM gone),
	`+goneObjects,
		tenant, entityID, fieldID, keep.Seconds(), CleanBatch).Scan(&n, &freed, &outside)
	if err == nil && outside != nil {
		err = json.Unmarshal(outside, &left)
	}
	if err != nil {
		return 0, nil, err
	}
	return n, left, Release(ctx, tx, tenant, freed)
}
