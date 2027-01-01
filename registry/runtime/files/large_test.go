package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

// larges is the env of large files, with one store outside, or two.
type larges struct {
	*outsideEnv
	test  *testing.T
	rules Rules
}

func newLarges(t *testing.T, to string, outside ...*memory) *larges {
	t.Helper()
	l := &larges{outsideEnv: newOutsideEnv(t, to, outside...), test: t}
	l.rules = Rules{Declared: []string{"image/png"}, Leave: func(_ context.Context, _ Tx, objects []Object) error {
		l.left = append(l.left, objects...)
		return nil
	}}
	if why := l.run(t, l.mover); why != "" {
		t.Fatal(why)
	}
	return l
}

func (l *larges) inTx(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error {
	return l.in(l.test, "a", fn)
}

func (l *larges) begin(row, stated string, size int) (*Continued, error) {
	var c *Continued
	home, err := l.store.Home(context.Background())
	if err != nil {
		return nil, err
	}
	err = l.inTx(context.Background(), func(ctx context.Context, tx Tx) (err error) {
		c, err = l.store.StageLarge(ctx, tx, "a", owner(row), stated, int64(size), DefaultTenantBytes, home, true, l.rules.Leave)
		return err
	})
	return c, err
}

func (l *larges) again(row, id string) (*Continued, error) {
	var c *Continued
	err := l.inTx(context.Background(), func(ctx context.Context, tx Tx) (err error) {
		c, err = l.store.Continue(ctx, tx, "a", owner(row), id)
		return err
	})
	return c, err
}

// send is one request with the bytes data, which ends as the one of a client that went away does.
func (l *larges) send(c *Continued, data []byte) error {
	ctx := context.Background()
	for len(data) > 0 {
		place, err := c.Next(ctx, l.inTx)
		if err != nil {
			return err
		}
		n := copy(place, data)
		data = data[n:]
		if err := c.Store(ctx, l.inTx, n, l.rules); err != nil {
			return err
		}
	}
	return l.inTx(ctx, func(ctx context.Context, tx Tx) error { return c.Keep(ctx, tx) })
}

func (l *larges) end(row string, c *Continued) (File, error) {
	f, err := c.Done(l.rules.Declared)
	if err != nil {
		return f, err
	}
	return f, l.inTx(context.Background(), func(ctx context.Context, tx Tx) error {
		_, err := l.store.Put(ctx, tx, "a", []New{{Owner: owner(row), File: f}})
		return err
	})
}

// whole stores one large file of the row.
func (l *larges) whole(t *testing.T, row string, data []byte) File {
	t.Helper()
	c, err := l.begin(row, "image/png", len(data))
	if err == nil {
		err = l.send(c, data)
	}
	var f File
	if err == nil {
		f, err = l.end(row, c)
	}
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func largePicture(n int) []byte { return append([]byte("\x89PNG\r\n\x1a\n"), bytesOf(n-8)...) }

func TestLargeFile(t *testing.T) {
	const size = 2*GroupBytes + 5*PieceBytes + 17
	data := largePicture(size)
	sum := sha256.Sum256(data)

	t.Run("ST-SUP-RP31-LC07-T01 A large file goes to the store in objects of 8 MiB, its upload goes on after a stop at each kind of place, and the database holds no byte of it at the end", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		c, err := l.begin("r1", "image/png", size)
		if err != nil {
			t.Fatal(err)
		}
		at := 0
		for _, stop := range []int{0, 100, PieceBytes, PieceBytes + 7, 3 * PieceBytes, GroupBytes - 1, GroupBytes, GroupBytes + 1, 2*GroupBytes + PieceBytes, size - 1, size} {
			if at > 0 || stop > 0 {
				if c, err = l.again("r1", c.ID()); err != nil {
					t.Fatal(err)
				}
			}
			if !c.Large() || c.Received() != int64(at) {
				t.Fatalf("the upload goes on at %d, want %d", c.Received(), at)
			}
			if err := l.send(c, data[at:stop]); err != nil {
				t.Fatalf("the bytes %d to %d: %v", at, stop, err)
			}
			if at = stop; c.Received() != int64(at) {
				t.Fatalf("after %d bytes the upload has %d", at, c.Received())
			}
			// Only what fills no object waits in the database, sealed.
			var waits int64
			if err := l.admin.QueryRow(`SELECT coalesce(sum(octet_length(sealed) - $1), 0) FROM stego_files.chunks`, pieceOverhead).Scan(&waits); err != nil || waits != int64(at%GroupBytes) && at != size || at == size && waits != 0 {
				t.Errorf("after %d bytes %d wait in the database, %v", at, waits, err)
			}
			if at < size {
				if _, err := c.Done(l.rules.Declared); !errors.Is(err, ErrIncomplete) {
					t.Errorf("an upload with %d bytes ended: %v", at, err)
				}
			}
		}
		// The last answer was lost: another request ends the upload.
		if c, err = l.again("r1", c.ID()); err != nil {
			t.Fatal(err)
		}
		if n := l.count(t, `SELECT count(*) FROM stego_files.files WHERE state = 'ready'`); n != 0 {
			t.Errorf("the file is ready before its row has it")
		}
		f, err := l.end("r1", c)
		if err != nil || f.SHA256() != hex.EncodeToString(sum[:]) || f.State() != Ready || f.MediaType() != "image/png" {
			t.Fatalf("the upload gave %+v, %v", f, err)
		}
		if got, err := l.anywhere(t, "a", f.ID(), nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the file has %d other bytes, %v", len(got), err)
		}
		if b.gets != 3 {
			t.Errorf("the read of 3 objects asked %d times", b.gets)
		}
		if n := l.count(t, `SELECT count(*) FROM stego_files.chunks`); n != 0 {
			t.Errorf("%d pieces are in the database", n)
		}
		var used []string
		if err := l.admin.QueryRow(`SELECT to_jsonb(parts)::text FROM stego_files.files`).Scan(new(string)); err != nil {
			t.Fatal(err)
		}
		names := b.names(ObjectPrefix)
		for _, name := range names {
			if n := l.count(t, `SELECT count(*) FROM stego_files.files WHERE $1 = ANY (parts)`, name); n == 1 {
				used = append(used, name)
				if len(b.objects[name]) > GroupBytes+groupPieces*pieceOverhead || bytes.Contains(b.objects[name], data[1000:1032]) {
					t.Errorf("the object %s has %d bytes, or holds the file in clear", name, len(b.objects[name]))
				}
			}
		}
		if len(used) != 3 || len(names) != 3 {
			t.Errorf("the file has %d objects of %d in the store, want 3", len(used), len(names))
		}
		if got, err := l.again("r1", c.ID()); err != nil || !got.Ended() || got.Received() != size {
			t.Errorf("the ended upload is %+v, %v", got, err)
		}
	})

	t.Run("ST-SUP-RP31-LC07-T02 An older request that still writes its object changes no byte of the file, moves no offset, and its object goes to the removals", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		old, err := l.begin("r1", "image/png", size)
		if err != nil {
			t.Fatal(err)
		}
		var first string
		var other *Continued
		b.put = func(name string) error {
			if first != "" {
				return nil
			}
			// While the store takes the object of the first request, a second one goes on and stores the same bytes.
			if first = name; true {
				if other, err = l.again("r1", old.ID()); err != nil {
					return err
				}
				return l.send(other, data[:GroupBytes+3])
			}
			return nil
		}
		evil := bytes.Clone(data)
		evil[500]++
		var offset *OffsetError
		if err := l.send(old, evil[:GroupBytes]); !errors.As(err, &offset) || offset.Received != GroupBytes+3 {
			t.Errorf("the older request gave %v", err)
		}
		if err := l.send(other, data[GroupBytes+3:]); err != nil {
			t.Fatal(err)
		}
		f, err := l.end("r1", other)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := l.anywhere(t, "a", f.ID(), nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the file has other bytes, %v", err)
		}
		if want := []Object{{Store: b.id(t), Name: first}}; !slices.Equal(l.left, want) {
			t.Errorf("the removals are %v, want %v", l.left, want)
		}
	})

	t.Run("ST-SUP-RP31-LC07-T03 A store that does not answer, or that this installation does not hold, takes no object, and the upload goes on later from its last object", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		c, err := l.begin("r1", "image/png", size)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.send(c, data[:GroupBytes+50]); err != nil {
			t.Fatal(err)
		}
		down := errors.New("no answer")
		b.down = down
		if c, err = l.again("r1", c.ID()); err != nil {
			t.Fatal(err)
		}
		if err := l.send(c, data[GroupBytes+50:]); !errors.Is(err, ErrUnreachable) || !errors.Is(err, down) {
			t.Errorf("a store with no answer gave %v", err)
		}
		b.down = nil
		had := len(b.names(ObjectPrefix))
		l.must(t, `UPDATE stego_files.stores SET beat_at = beat_at - interval '1 hour'`)
		var held *NotHeldError
		if c, err = l.again("r1", c.ID()); err != nil || c.Received() != GroupBytes+50 {
			t.Fatalf("the upload is at %d, %v", c.Received(), err)
		}
		if err := l.send(c, data[GroupBytes+50:]); !errors.As(err, &held) || len(b.names(ObjectPrefix)) != had {
			t.Errorf("a store of another installation gave %v and holds %d objects", err, len(b.names(ObjectPrefix)))
		}
		if _, err := l.begin("r2", "image/png", size); !errors.As(err, &held) {
			t.Errorf("a new upload to it gave %v", err)
		}
		if why := l.run(t, l.mover); why != "" {
			t.Fatal(why)
		}
		if c, err = l.again("r1", c.ID()); err != nil {
			t.Fatal(err)
		}
		if err := l.send(c, data[GroupBytes+50:]); err != nil {
			t.Fatal(err)
		}
		if f, err := l.end("r1", c); err != nil || f.SHA256() != hex.EncodeToString(sum[:]) {
			t.Errorf("the upload that went on gave %+v, %v", f, err)
		}
		bare := newOutsideEnv(t, "bucket", newMemory("bucket"))
		if _, err := bare.store.Home(context.Background()); !errors.As(err, &held) {
			t.Errorf("a store with no mark gave %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC07-T04 The objects of an upload that is given up, begun again or left for 24 hours, and of a deleted file, go to the removals, each of them and one that a request still writes", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		// begun gives an upload with two objects, and the name of a third one that it takes.
		begun := func(row string) *Continued {
			c, err := l.begin(row, "image/png", size)
			if err == nil {
				err = l.send(c, data[:2*GroupBytes+9])
			}
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		check := func(how string, before int) {
			t.Helper()
			if len(l.left) != before+3 {
				t.Errorf("%s queued %d removals, want 3", how, len(l.left)-before)
			}
			for _, name := range b.names(ObjectPrefix) {
				if !slices.Contains(l.left, Object{Store: b.id(t), Name: name}) {
					t.Errorf("%s left the object %s", how, name)
				}
			}
			if n := l.count(t, `SELECT count(*) FROM stego_files.files`) + l.count(t, `SELECT count(*) FROM stego_files.chunks`) + l.count(t, `SELECT coalesce(sum(bytes), 0) FROM stego_files.usage`); n != 0 {
				t.Errorf("%s left %d records, pieces and bytes", how, n)
			}
		}
		c := begun("r1")
		if err := l.inTx(context.Background(), func(ctx context.Context, tx Tx) error { return c.Abandon(ctx, tx, l.rules.Leave) }); err != nil {
			t.Fatal(err)
		}
		check("an upload that was given up", 0)
		begun("r1")
		// A new start for the same field, of a file that is not large, takes the place of the upload.
		if err := l.inTx(context.Background(), func(ctx context.Context, tx Tx) error {
			c, err := l.store.StageContinued(ctx, tx, "a", owner("r1"), "image/png", 10, DefaultTenantBytes, l.rules.Leave)
			if err != nil {
				return err
			}
			return c.Abandon(ctx, tx, nil)
		}); err != nil {
			t.Fatal(err)
		}
		check("a new start", 3)
		begun("r1")
		l.must(t, `UPDATE stego_files.files SET touched_at = touched_at - interval '25 hours'`)
		if n, err := Clean(context.Background(), l.db, "public", Cleaning{}); err != nil || n != 0 {
			t.Errorf("with no way to remove an object the cleaning took %d uploads, %v", n, err)
		}
		if n, err := Clean(context.Background(), l.db, "public", Cleaning{Leave: func(ctx context.Context, tx *sql.Tx, o []Object) error { return l.rules.Leave(ctx, tx, o) }}); err != nil || n != 1 {
			t.Errorf("the cleaning took %d uploads, %v", n, err)
		}
		check("the cleaning", 6)
		f := l.whole(t, "r1", data)
		l.left = append(l.left, l.remove(t, "a", f.ID())...)
		l.must(t, `UPDATE stego_files.usage SET bytes = 0`)
		check("a delete", 9)
	})

	t.Run("ST-SUP-RP31-LC02-T18 The objects of a large file whose row a release before large files deleted go after a wait, and those of each other large file stay", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		kept, gone := l.whole(t, "r1", data), l.whole(t, "r2", data)
		staged, err := l.begin("r3", "image/png", size)
		if err == nil {
			err = l.send(staged, data[:GroupBytes+9])
		}
		if err != nil {
			t.Fatal(err)
		}
		// The delete of such a release takes the record, and tells nobody of the objects.
		l.must(t, `DELETE FROM stego_files.files WHERE id = $1`, gone.ID())
		day := func() {
			t.Helper()
			l.must(t, `UPDATE stego_files.stores SET swept_at = swept_at - interval '25 hours'`)
			for range 2 {
				if why := l.run(t, l.mover); why != "" {
					t.Fatal(why)
				}
			}
		}
		before := len(b.names(ObjectPrefix))
		day()
		if n := len(b.names(ObjectPrefix)); n != before || l.count(t, `SELECT count(*) FROM stego_files.objects WHERE lost_at IS NOT NULL`) != 3 {
			t.Errorf("on the first day %d objects of %d are left", n, before)
		}
		// A record that is there again, such as after a policy that hid it, ends the wait.
		l.must(t, `UPDATE stego_files.objects SET lost_at = pg_catalog.clock_timestamp() - interval '47 hours'`)
		day()
		if n := l.count(t, `SELECT count(*) FROM stego_files.objects WHERE lost_at IS NOT NULL`); n != 3 || len(b.names(ObjectPrefix)) != before {
			t.Errorf("before the end of the wait %d objects wait, and %d are left", n, len(b.names(ObjectPrefix)))
		}
		l.must(t, `UPDATE stego_files.objects SET lost_at = lost_at - interval '2 hours' WHERE lost_at IS NOT NULL`)
		day()
		if n := len(b.names(ObjectPrefix)); n != before-3 || l.count(t, `SELECT count(*) FROM stego_files.objects WHERE file_id = $1`, gone.ID()) != 0 {
			t.Errorf("after the wait %d objects of %d are left", n, before)
		}
		if got, err := l.anywhere(t, "a", kept.ID(), nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the other file gave %d bytes, %v", len(got), err)
		}
		if staged, err = l.again("r3", staged.ID()); err == nil {
			err = l.send(staged, data[GroupBytes+9:])
		}
		if err != nil {
			t.Errorf("the upload does not go on: %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC07-T05 A large file moves to another store object by object and goes on after a stop, and never into the database, which the health shows", func(t *testing.T) {
		from, to := newMemory("bucket"), newMemory("new")
		l := newLarges(t, "bucket", from)
		f := l.whole(t, "r1", data)
		upload, err := l.begin("r2", "image/png", size)
		if err == nil {
			err = l.send(upload, data[:GroupBytes])
		}
		if err != nil {
			t.Fatal(err)
		}
		home := l.newMover(t, InDatabase, "")
		if why := l.run(t, home); !strings.Contains(why, "2 files of more than 100 MiB stay") {
			t.Errorf("the way back into the database says %q", why)
		}
		if store, _ := l.stored(t, f.ID()); store == InDatabase || l.count(t, `SELECT count(*) FROM stego_files.chunks`) != 0 {
			t.Errorf("a large file is in the store %s", store)
		}
		plain, err := NewStore(ringOf(t, "1"))
		if err != nil {
			t.Fatal(err)
		}
		if l.store, err = plain.WithOutside(to, from); err != nil {
			t.Fatal(err)
		}
		puts := 0
		to.put = func(string) error {
			if puts++; puts == 2 {
				return errors.New("a stop")
			}
			return nil
		}
		m := l.newMover(t, "new", "")
		if why := l.run(t, m); !strings.Contains(why, "a stop") {
			t.Errorf("a move that stopped says %q", why)
		}
		if got, err := l.anywhere(t, "a", f.ID(), nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("in the middle of the move the file has other bytes, %v", err)
		}
		if why := l.run(t, m); why != "" || puts != 4 {
			t.Errorf("the next run says %q after %d objects, want 4 with the one that failed", why, puts)
		}
		if store, _ := l.stored(t, f.ID()); store != to.id(t) || len(to.names(ObjectPrefix)) != 3 {
			t.Errorf("the file is in %s, and the new store holds %v", store, to.names(ObjectPrefix))
		}
		if got, err := l.anywhere(t, "a", f.ID(), nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("after the move the file has other bytes, %v", err)
		}
		if len(l.left) != 3 || slices.ContainsFunc(l.left, func(o Object) bool { return o.Store != from.id(t) }) {
			t.Errorf("the removals are %v, want the three objects of the store before", l.left)
		}
		// The upload that is not complete goes on in the store where it began.
		if upload, err = l.again("r2", upload.ID()); err == nil {
			err = l.send(upload, data[GroupBytes:])
		}
		if err != nil {
			t.Fatal(err)
		}
		if g, err := l.end("r2", upload); err != nil {
			t.Error(err)
		} else if got, err := l.anywhere(t, "a", g.ID(), nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the upload that went on has other bytes, %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC04-T24 An answer of a store that breaks in the middle is asked for again from the piece on, and one that gives nothing more ends the read", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		f := l.whole(t, "r1", data)
		var r *Reader
		if err := l.inTx(context.Background(), func(ctx context.Context, tx Tx) (err error) {
			r, err = l.store.Open(ctx, tx, "a", f.ID())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		b.gets, b.cut = 0, 10*sealedPiece+99
		var got []byte
		for n := range r.Pieces() {
			piece, err := r.Read(context.Background(), l.inTx, n)
			if err != nil {
				t.Fatalf("the piece %d gave %v", n, err)
			}
			got = append(got, piece...)
		}
		// Each whole object breaks three times, and the short last one never.
		if !bytes.Equal(got, data) || b.gets != 9 {
			t.Errorf("%d bytes came with %d requests", len(got), b.gets)
		}
		b.cut = 99
		if _, err := r.Read(context.Background(), l.inTx, 3); !errors.Is(err, ErrUnreachable) || b.gets != 10 {
			t.Errorf("an answer with no whole piece gave %v after %d requests", err, b.gets-9)
		}
	})

	t.Run("ST-SUP-RP31-LC08-T03 An upload that no provider can check is refused at the first object that does not fit the form of a video, also after a stop, and a whole one is ready with the mark too_large", func(t *testing.T) {
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		l.rules.Declared, l.rules.Form = []string{Any}, true
		film := bytes.Join([][]byte{typeBox, filmBox, box("mdat", bytesOf(size))}, nil)
		send := func(row string, data []byte, stop int) (File, error) {
			c, err := l.begin(row, "video/mp4", len(data))
			if err == nil {
				err = l.send(c, data[:stop])
			}
			if err == nil {
				if c, err = l.again(row, c.ID()); err == nil {
					err = l.send(c, data[stop:])
				}
			}
			if err != nil {
				return File{}, err
			}
			// The last answer was lost.
			if c, err = l.again(row, c.ID()); err != nil {
				return File{}, err
			}
			return c.Done(l.rules.Declared)
		}
		for i, stop := range []int{0, 3, GroupBytes, GroupBytes + 5, 2 * GroupBytes} {
			f, err := send("ok"+string(rune('a'+i)), film, stop)
			if err != nil || f.ToCheck().State() != Ready || f.ToCheck().Scan() != ScanTooLarge {
				t.Errorf("a video with a stop at %d gave %+v, %v", stop, f.ToCheck(), err)
			}
		}
		had := len(b.names(ObjectPrefix))
		late := append(bytes.Clone(film), "#!/bin/sh"...)
		if _, err := send("late", late, 9); !errors.Is(err, ErrForm) || len(b.names(ObjectPrefix)) != had+2 {
			t.Errorf("bytes behind a video gave %v after %d objects", err, len(b.names(ObjectPrefix))-had)
		}
		early := bytes.Join([][]byte{typeBox, box("evil", make([]byte, 90)), filmBox, box("mdat", bytesOf(size))}, nil)
		had = len(b.names(ObjectPrefix))
		if _, err := send("early", early, 9); !errors.Is(err, ErrForm) || len(b.names(ObjectPrefix)) != had {
			t.Errorf("a box that is not known gave %v, and an object in the store", err)
		}
		if _, err := send("other", data, 9); !errors.Is(err, ErrForm) {
			t.Errorf("a picture with no scan gave %v", err)
		}
		// What waits between two requests is no byte of the file: the head of the next box is there as its two numbers.
		var numbers []byte
		if err := l.admin.QueryRow(`SELECT form_state FROM stego_files.files WHERE row_id = 'late'`).Scan(&numbers); err != nil || len(numbers) > 400 || bytes.Contains(numbers, binary.BigEndian.AppendUint32(nil, 0)) {
			t.Errorf("the numbers of the form are %s, %v", numbers, err)
		}
	})
}
