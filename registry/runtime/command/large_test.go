package command

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// shorten makes a file of more than 1 MiB a large one, of more than 2 MiB one that is over the scanner, and a request
// decide its permission again each 50 ms, until the test ends.
func shorten(t *testing.T) {
	large, scan, every := largeBytes, scanBytes, decideEvery
	largeBytes, scanBytes, decideEvery = files.SmallBytes, 2*files.SmallBytes, 50*time.Millisecond
	t.Cleanup(func() { largeBytes, scanBytes, decideEvery = large, scan, every })
}

// newLarges is the env of a service with object storage whose field extra has a scan and takes large videos with none.
func newLarges(t *testing.T, video bool) *scans {
	t.Helper()
	s := newScans(t)
	s.pictures.spec.Files[1].MaxBytes, s.pictures.spec.Files[1].LargeVideo = 20<<20, video
	if err := s.rt.transfers.AddLarge(0, 0); err != nil {
		t.Fatal(err)
	}
	s.routes(t)
	if why := s.move(); why != "" {
		t.Fatal(why)
	}
	return s
}

func atom(kind string, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(8+len(body))), kind...), body...)
}

// filmOf gives a video of about size bytes, with more behind its last box.
func filmOf(size int, more string) []byte {
	return bytes.Join([][]byte{atom("ftyp", []byte("isom\x00\x00\x02\x00isommp42")),
		atom("moov", atom("trak", atom("mdia", atom("hdlr", make([]byte, 8), []byte("vide"), make([]byte, 13))))), atom("mdat", bytes.Repeat([]byte{7}, size)), []byte(more)}, nil)
}

func TestLargeUpload(t *testing.T) {
	shorten(t)
	const nothing = `SELECT (SELECT count(*) FROM stego_files.files) + (SELECT count(*) FROM stego_files.chunks) + (SELECT coalesce(sum(bytes), 0) FROM stego_files.usage)`

	t.Run("ST-SUP-RP31-LC07-T06 A large file goes to the store at its route, in one request or in more, and becomes visible with its row, and with a store that does not take it the answer is 503", func(t *testing.T) {
		s := newLarges(t, false)
		data := pictureOf(2*files.SmallBytes-5, "large")
		a := s.put("p1", "extra", "image/png", data, func(r *http.Request) { r.Header.Set(ReprDigestHeader, digestOf(data)) })
		if a.status != http.StatusCreated || a.body["state"] != files.Checking || a.body["bytes"] != float64(len(data)) {
			t.Fatalf("the upload gave %d %v", a.status, a.body)
		}
		if n := s.count(allPieces); n != 0 {
			t.Errorf("%d pieces are in the database", n)
		}
		if a := s.put("p1", "extra", "image/png", data, nil); a.status != http.StatusOK {
			t.Errorf("the same bytes again gave %d %v", a.status, a.body)
		}
		long := pictureOf(files.GroupBytes+3*files.PieceBytes, "in parts")
		s.pictures.spec.Files[1].Scan = false
		s.routes(t)
		start := s.call(http.MethodPut, "/pictures/p2/extra", long[:700], "Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, strconv.Itoa(len(long)))
		if start.status != http.StatusCreated || start.header.Get(UploadOffsetHeader) != "700" {
			t.Fatalf("the start gave %d %v %v", start.status, start.header, start.body)
		}
		address := "/pictures/p2/" + start.header.Get("Location")
		// The client goes away in the middle of the second object: what came stays.
		s.cutAt(address, 700, len(long)-700, long[700:files.GroupBytes+files.PieceBytes+9])
		s.waitFor(files.GroupBytes+files.PieceBytes+9, `SELECT max(received)::int FROM stego_files.files`)
		s.bucket.With(func() { s.bucket.Status = http.StatusServiceUnavailable })
		at := files.GroupBytes + files.PieceBytes + 9
		if a := s.patch(address, at, long[at:], true); a.status != http.StatusServiceUnavailable || a.code() != CodeFileStore {
			t.Errorf("a store with no answer gave %d %v", a.status, a.body)
		}
		s.bucket.With(func() { s.bucket.Status = 0 })
		if a := s.patch(address, 5, long[5:], true); a.status != http.StatusConflict || a.header.Get(UploadOffsetHeader) != strconv.Itoa(at) {
			t.Errorf("bytes from another place gave %d %v", a.status, a.header)
		}
		if a := s.patch(address, at, long[at:], true, ReprDigestHeader, digestOf(long)); a.status != http.StatusCreated || a.body["state"] != files.Ready {
			t.Fatalf("the end gave %d %v", a.status, a.body)
		}
		if a := s.patch(address, len(long), nil, true); a.status != http.StatusOK {
			t.Errorf("the end again gave %d %v", a.status, a.body)
		}
		if n := s.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'upload' AND outcome = 'ok'`); n != 2 {
			t.Errorf("%d audit rows of two uploads", n)
		}
		s.exec(`UPDATE stego_files.stores SET beat_at = beat_at - interval '1 hour'`)
		if a := s.put("p3", "extra", "image/png", data, nil); a.status != http.StatusServiceUnavailable || a.code() != CodeFileStore || s.count(allRecords) != 2 {
			t.Errorf("a store of another installation gave %d %v", a.status, a.body)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T16 A clean large file is ready with the mark passed, and the scanner gets each byte of it", func(t *testing.T) {
		s := newLarges(t, false)
		if a := s.put("p1", "extra", "image/png", pictureOf(2*files.SmallBytes, "large"), nil); a.status != http.StatusCreated {
			t.Fatalf("the upload gave %d %v", a.status, a.body)
		}
		if why := s.check(); why != "" || len(s.scanner.sizes) != 1 || s.scanner.sizes[0] != 2*files.SmallBytes || s.inState(files.Ready) != 1 {
			t.Errorf("the job says %q, scanned %v, and %d files are ready", why, s.scanner.sizes, s.inState(files.Ready))
		}
	})

	t.Run("ST-SUP-RC20-OC63-T20 A file over the scanner is refused before its first byte, with the limit and the types that may be larger, and a video is taken only when it is one to its last byte", func(t *testing.T) {
		s := newLarges(t, false)
		refused := func(name string, a fileAnswer, words ...string) {
			t.Helper()
			if a.status != http.StatusRequestEntityTooLarge || a.code() != CodeFileNotScannable {
				t.Errorf("%s gave %d %v", name, a.status, a.body)
			}
			for _, word := range words {
				if !strings.Contains(fmt.Sprint(a.body), word) {
					t.Errorf("%s says %v, and not %s", name, a.body, word)
				}
			}
		}
		// No byte of the body is sent, and the answer comes all the same.
		conn := s.open("p1", "extra", 2*files.SmallBytes+1)
		refused("a picture", s.answerOn(conn), fmt.Sprint(int64(files.ScanBytes)))
		film := filmOf(3*files.SmallBytes, "")
		refused("a video of a field that takes none", s.put("p1", "extra", "video/mp4", film, nil))
		s = newLarges(t, true)
		refused("a picture of a field that takes videos", s.answerOn(s.open("p1", "extra", 2*files.SmallBytes+1)), "video/mp4", "video/quicktime")
		refused("the start of an upload in parts", s.call(http.MethodPut, "/pictures/p1/extra", nil, "Content-Type", "application/zip", UploadCompleteHeader, "?0", UploadLengthHeader, strconv.Itoa(3*files.SmallBytes)))
		for name, data := range map[string][]byte{"a picture that says it is a video": pictureOf(3*files.SmallBytes, "x"), "bytes behind a video": filmOf(3*files.SmallBytes, "#!/bin/sh and more")} {
			if a := s.put("p1", "extra", "video/mp4", data, nil); a.status != http.StatusUnsupportedMediaType || a.code() != CodeFileType {
				t.Errorf("%s gave %d %v", name, a.status, a.body)
			}
			start := s.call(http.MethodPut, "/pictures/p1/extra", data[:99], "Content-Type", "video/mp4", UploadCompleteHeader, "?0", UploadLengthHeader, strconv.Itoa(len(data)))
			address := "/pictures/p1/" + start.header.Get("Location")
			if a := s.patch(address, 99, data[99:], true); a.status != http.StatusUnsupportedMediaType || s.call(http.MethodHead, address, nil).status != http.StatusNotFound {
				t.Errorf("%s in parts gave %d %v", name, a.status, a.body)
			}
			if n := s.count(nothing); n != 0 {
				t.Errorf("%s left %d records, pieces and bytes", name, n)
			}
		}
		a := s.put("p1", "extra", "video/mp4", film, nil)
		if a.status != http.StatusCreated || a.body["state"] != files.Ready || a.body["scan"] != files.ScanTooLarge || a.body["media_type"] != "video/mp4" {
			t.Fatalf("a large video gave %d %v", a.status, a.body)
		}
		if n := s.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'upload' AND outcome = 'ok' AND after->'extra'->>'scan' = 'too_large'`); n != 1 {
			t.Errorf("%d audit rows say that nobody scanned the video", n)
		}
		if why := s.check(); why != "" || len(s.scanner.sizes) != 0 {
			t.Errorf("the job says %q and scanned %v", why, s.scanner.sizes)
		}
		// A video that the scanner takes is scanned as each other file.
		if a := s.put("p2", "extra", "video/mp4", filmOf(files.SmallBytes+9, ""), nil); a.status != http.StatusCreated || a.body["state"] != files.Checking || a.body["scan"] != files.ScanNone {
			t.Errorf("a video that the scanner takes gave %d %v", a.status, a.body)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T11 A request that lasts decides its permission again, and ends when it is gone, for each kind of upload", func(t *testing.T) {
		s := newLarges(t, false)
		for name, c := range map[string]struct {
			field      string
			size, sent int
		}{"an upload in pieces": {"extra", files.SmallBytes - 7, 300}, "a large one": {"extra", 2 * files.SmallBytes, 300}} {
			conn := s.open("p1", c.field, c.size)
			if _, err := conn.Write(pictureOf(c.sent, "slow")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(4 * decideEvery)
			s.decision.setAllow(func(_, action, _ string) bool { return action != "upload" })
			begun := time.Now()
			if a := s.answerOn(conn); a.status != http.StatusNotFound || time.Since(begun) > 5*time.Second {
				t.Errorf("%s with no permission any more gave %d %v after %v", name, a.status, a.body, time.Since(begun))
			}
			s.decision.setAllow(nil)
			if n := s.count(nothing); n != 0 {
				t.Errorf("%s left %d records, pieces and bytes", name, n)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T22 Large uploads have places of their own, two for one principal, and take none from the other files", func(t *testing.T) {
		s := newLarges(t, false)
		for i := range 2 {
			conn := s.open(fmt.Sprint("p", i+1), "extra", 2*files.SmallBytes)
			if _, err := conn.Write(pictureOf(100, "slow")); err != nil {
				t.Fatal(err)
			}
		}
		s.waitFor(2, allRecords)
		if a := s.answerOn(s.open("p3", "extra", 2*files.SmallBytes)); a.status != http.StatusServiceUnavailable || a.code() != CodeFileBusy {
			t.Errorf("a third large upload gave %d %v", a.status, a.body)
		}
		for i := range 3 {
			if a := s.put(fmt.Sprint("p", i+4), "extra", "image/png", pictureOf(300, "small"), nil); a.status != http.StatusCreated {
				t.Errorf("a small upload beside them gave %d %v", a.status, a.body)
			}
		}
	})
}
