package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestContinuedUpload(t *testing.T) {
	declared := []string{"image/png"}
	begin := func(t *testing.T, e *env, row string, size int) *Continued {
		t.Helper()
		var c *Continued
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) (err error) {
			c, err = e.store.StageContinued(ctx, tx, "a", owner(row), "image/png; q=1", int64(size), DefaultTenantBytes, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	again := func(t *testing.T, e *env, row, id string) (*Continued, error) {
		t.Helper()
		// Each request can come to another pod, which has a store of its own.
		store, err := NewStore(ringOf(t, "1"))
		if err != nil {
			t.Fatal(err)
		}
		var c *Continued
		err = e.in(t, "a", func(ctx context.Context, tx Tx) (err error) {
			c, err = store.Continue(ctx, tx, "a", owner(row), id)
			return err
		})
		return c, err
	}
	add := func(t *testing.T, e *env, c *Continued, data []byte) error {
		t.Helper()
		for len(data) > 0 {
			n := min(int64(len(data)), c.Room())
			if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return c.Append(ctx, tx, declared, data[:n]) }); err != nil {
				return err
			}
			data = data[n:]
		}
		return nil
	}
	end := func(t *testing.T, e *env, row string, c *Continued) (File, error) {
		t.Helper()
		f, err := c.Done(declared)
		if err != nil {
			return f, err
		}
		return f, e.in(t, "a", func(ctx context.Context, tx Tx) error {
			_, err := e.store.Put(ctx, tx, "a", []New{{Owner: owner(row), File: f}})
			return err
		})
	}
	picture := func(n int) []byte { return append([]byte("\x89PNG\r\n\x1a\n"), bytesOf(n-8)...) }

	t.Run("ST-SUP-RC20-OC67-T01 An upload that breaks at each piece, and inside one, gives the same bytes, and the state of its hash is stored after full pieces only", func(t *testing.T) {
		e := newEnv(t)
		for name, c := range map[string]struct {
			size int
			cuts []int
		}{
			"at each piece":             {3*PieceBytes + 5, []int{PieceBytes, 2 * PieceBytes, 3 * PieceBytes}},
			"at a last piece that fits": {2 * PieceBytes, []int{PieceBytes, 2 * PieceBytes}},
			"inside the pieces":         {3*PieceBytes + 5, []int{1, 700, PieceBytes - 1, PieceBytes + 1, 2*PieceBytes + 63, 3*PieceBytes + 1, 3*PieceBytes + 5}},
			"less than one piece":       {900, []int{4, 9, 900}},
			"exactly one piece":         {PieceBytes, []int{PieceBytes}},
		} {
			data := picture(c.size)
			u := begin(t, e, name, c.size)
			at := 0
			for _, cut := range append(c.cuts, c.size) {
				if err := add(t, e, u, data[at:cut]); err != nil {
					t.Fatalf("%s: the bytes to %d: %v", name, cut, err)
				}
				at = cut
				var err error
				if u, err = again(t, e, name, u.ID()); err != nil || u.Received() != int64(cut) || u.Ended() {
					t.Fatalf("%s: after a break at %d the upload holds %v, %v", name, cut, u, err)
				}
				full := min(cut/PieceBytes, pieces(int64(c.size))-1)
				if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE id = $1 AND sum_state IS NOT NULL`, u.ID()); (n == 1) != (full > 0) {
					t.Errorf("%s: after %d bytes %d states of the hash are stored", name, cut, n)
				}
				if n, want := e.count(t, `SELECT count(*) FROM stego_files.chunks WHERE file_id = $1`, u.ID()), int64(full); n != want && n != want+1 {
					t.Errorf("%s: after %d bytes %d pieces are stored", name, cut, n)
				}
			}
			f, err := end(t, e, name, u)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got, err := e.read(t, "a", f.ID()); err != nil || !bytes.Equal(got, data) || f.MediaType() != "image/png" || f.SHA256() != hashOf(data) {
				t.Errorf("%s: read %d bytes, %v, of %+v", name, len(got), err, f)
			}
			if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE id = $1 AND sum_state IS NULL AND state = 'ready'`, f.ID()); n != 1 {
				t.Errorf("%s: the record of the file keeps the state of the hash", name)
			}
			if u, err := again(t, e, name, f.ID()); err != nil || !u.Ended() || u.Received() != int64(c.size) || u.Append(context.Background(), nil, declared, []byte{1}) == nil {
				t.Errorf("%s: the ended upload gave %v, %v", name, u, err)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC67-T02 Only the newest request of an upload stores bytes, and an upload is not found under another row, field or tenant", func(t *testing.T) {
		e := newEnv(t)
		data := picture(2*PieceBytes + 9)
		old := begin(t, e, "r", len(data))
		if err := add(t, e, old, data[:100]); err != nil {
			t.Fatal(err)
		}
		// The connection of the first request hangs, and the client asks on another one and goes on.
		now, err := again(t, e, "r", old.ID())
		if err != nil {
			t.Fatal(err)
		}
		var offset *OffsetError
		if err := add(t, e, old, data[100:200]); !errors.As(err, &offset) || offset.Received != 100 {
			t.Errorf("the old request stored bytes after a newer one: %v", err)
		}
		if err := add(t, e, now, data[100:]); err != nil {
			t.Fatal(err)
		}
		if f, err := end(t, e, "r", now); err != nil || f.SHA256() != hashOf(data) {
			t.Errorf("the newer request ended with %v", err)
		}
		if _, err := again(t, e, "other", old.ID()); !errors.Is(err, ErrNotFound) {
			t.Errorf("the upload of another row gave %v", err)
		}
		if _, err := again(t, e, "r", "no-id"); !errors.Is(err, ErrNotFound) {
			t.Errorf("an ID that is no ID gave %v", err)
		}
		for name, at := range map[string]Owner{"b": owner("r"), "a": {EntityID: "Photo", Row: "r", FieldID: "extra", Version: 1}} {
			if err := e.in(t, name, func(ctx context.Context, tx Tx) error {
				_, err := e.store.Continue(ctx, tx, name, at, old.ID())
				return err
			}); !errors.Is(err, ErrNotFound) {
				t.Errorf("the upload as %s %v gave %v", name, at, err)
			}
		}
		// An upload in one request cannot be continued.
		var plain *Upload
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) (err error) {
			plain, err = e.store.Stage(ctx, tx, "a", owner("plain"), "image/png", 9, DefaultTenantBytes)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := again(t, e, "plain", plain.ID()); !errors.Is(err, ErrNotFound) {
			t.Errorf("an upload in one request gave %v", err)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T03 An upload that begins again takes its space once, a request that only asks does not keep it, and one of another type is refused", func(t *testing.T) {
		e := newEnv(t)
		first := begin(t, e, "r", 1000)
		if err := add(t, e, first, picture(1000)[:500]); err != nil {
			t.Fatal(err)
		}
		second := begin(t, e, "r", 1000)
		if used, records := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`), e.count(t, `SELECT count(*) FROM stego_files.files`); used != 1000 || records != 1 {
			t.Errorf("two starts use %d bytes in %d records", used, records)
		}
		if _, err := again(t, e, "r", first.ID()); !errors.Is(err, ErrNotFound) {
			t.Errorf("the first upload gave %v", err)
		}
		if err := add(t, e, first, []byte{1}); !errors.Is(err, ErrNotFound) {
			t.Errorf("bytes for the first upload gave %v", err)
		}
		if _, err := e.admin.Exec(`UPDATE stego_files.files SET touched_at = now() - interval '25 hours'`); err != nil {
			t.Fatal(err)
		}
		if _, err := again(t, e, "r", second.ID()); err != nil {
			t.Fatal(err)
		}
		if n, err := Clean(context.Background(), e.db, "public", Cleaning{}); err != nil || n != 1 {
			t.Errorf("the cleaning removed %d, %v", n, err)
		}
		if used := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`); used != 0 {
			t.Errorf("%d bytes are in use after the cleaning", used)
		}
		page := bytes.Repeat([]byte("<html>"), PieceBytes)
		if err := add(t, e, begin(t, e, "page", len(page)), page); !errors.Is(err, ErrType) {
			t.Errorf("a page as a picture gave %v", err)
		}
		small := begin(t, e, "small", 60)
		if err := add(t, e, small, page[:60]); err != nil {
			t.Fatal(err)
		}
		if _, err := end(t, e, "small", small); !errors.Is(err, ErrType) {
			t.Errorf("a small page as a picture gave %v", err)
		}
	})
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
