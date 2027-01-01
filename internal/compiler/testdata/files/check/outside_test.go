package filescheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"example.com/shop/out/filescheck/objecttest"
)

// marked is what the stand-in of clamd finds.
const marked = "a harmless mark of this check"

// clamd is a stand-in of clamd: it answers INSTREAM and VERSION as clamd does.
func clamd(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var command []byte
				for b := make([]byte, 1); ; command = append(command, b[0]) {
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					if b[0] == 0 {
						break
					}
				}
				if string(command) == "zVERSION" {
					fmt.Fprint(conn, "ClamAV 1.5.0\x00")
					return
				}
				var data bytes.Buffer
				for size := make([]byte, 4); ; {
					if _, err := io.ReadFull(conn, size); err != nil {
						return
					}
					n := int64(binary.BigEndian.Uint32(size))
					if n == 0 {
						break
					}
					if _, err := io.CopyN(&data, conn, n); err != nil {
						return
					}
				}
				answer := "stream: OK\x00"
				if bytes.Contains(data.Bytes(), []byte(marked)) || bytes.HasPrefix(data.Bytes(), []byte("PK")) {
					// The second one is the archive of the check, which is over each limit of clamd.
					answer = "stream: Check.Mark FOUND\x00"
				}
				fmt.Fprint(conn, answer)
			}()
		}
	}()
	return listener.Addr().String()
}

func TestFilesOutside(t *testing.T) {
	bucket := objecttest.Start(t)
	store := []string{"STEGO_FILES_STORE_URL=" + bucket.URL, "STEGO_FILES_STORE_REGION=" + objecttest.Region, "STEGO_FILES_STORE_CREDENTIAL_FILE=" + bucket.CredentialFile,
		"STEGO_FILES_STORE_CA_FILE=" + bucket.CAFile, "STEGO_FILES_CLAMAV_ADDRESS=" + clamd(t), "STEGO_FILES_TENANT_BYTES=" + fmt.Sprint(200<<20)}
	s := start(t, store...)
	owner, stranger := s.as(t, "anna", "t1"), s.as(t, "ben", "t1")
	s.provisioned(t, "t1", owner, stranger)
	create := func(t *testing.T, path, body string) string {
		t.Helper()
		id := s.post(t, owner, path, body).want(t, "a create at "+path, http.StatusCreated).text(t, "id")
		eventually(t, "the owner cannot read the new row", func() bool { return s.get(t, owner, path+"/"+id).status == http.StatusOK })
		return path + "/" + id
	}
	album := create(t, "/albums", `{"title":"First"}`)
	state := func(path string) string {
		file, _ := s.get(t, owner, path).want(t, "the read of the clip", http.StatusOK).json(t)["sound"].(map[string]any)
		return fmt.Sprint(file["state"])
	}
	mark := func(path string) any {
		file, _ := s.get(t, owner, path).want(t, "the read of the clip", http.StatusOK).json(t)["sound"].(map[string]any)
		return file["scan"]
	}
	objects := func() (n int) {
		for _, name := range bucket.Names() {
			if strings.HasPrefix(name, "files/") {
				n++
			}
		}
		return n
	}
	clip := create(t, album+"/clips", `{"name":"one.flac"}`)
	sound := flac(3<<20 + 17)

	t.Run("ST-SUP-RP31-LC06-T10 In a generated service nobody reads a file before its scan is clean, and nobody reads a refused one", func(t *testing.T) {
		if got := s.put(t, owner, clip+"/sound", "audio/flac", sound).want(t, "the upload", http.StatusCreated).json(t); got["state"] != "checking" || got["scan"] != "none" {
			t.Errorf("the upload answered the file %v, want one that is checked first", got)
		}
		if state(clip) == "checking" {
			if status := s.get(t, owner, clip+"/sound").status; status != http.StatusNotFound && state(clip) != "ready" {
				t.Errorf("the download before the scan answered %d", status)
			}
		}
		eventually(t, "the clean file is not ready", func() bool { return state(clip) == "ready" })
		if got := s.get(t, owner, clip+"/sound").want(t, "the download", http.StatusOK); !bytes.Equal(got.body, sound) {
			t.Error("the download gave other bytes")
		}
		if got := mark(clip); got != "passed" {
			t.Errorf("a clean file has the mark %v", got)
		}
		bad := create(t, album+"/clips", `{"name":"bad.flac"}`)
		s.put(t, owner, bad+"/sound", "audio/flac", append(flac(300<<10), marked...)).want(t, "the upload of a marked file", http.StatusCreated)
		eventually(t, "the marked file is not refused", func() bool { return state(bad) == "refused" })
		s.get(t, owner, bad+"/sound").want(t, "the download of a refused file", http.StatusNotFound)
		if got := mark(bad); got != "none" {
			t.Errorf("a refused file has the mark %v", got)
		}
		s.send(t, owner, http.MethodDelete, bad, nil).want(t, "the delete of the clip", http.StatusNoContent)
	})

	t.Run("ST-SUP-RP31-LC04-T19 In a generated service a file goes to the bucket, a download reads it and a part of it there, and it goes with its row", func(t *testing.T) {
		// The controller moves files each minute, and once when it starts.
		s.restart(t)
		eventually(t, "the file is not in the bucket", func() bool {
			return objects() == 1 && s.count(t, "SELECT count(*) FROM stego_files.chunks") == 0
		})
		if got := s.get(t, owner, clip+"/sound").want(t, "the download from the bucket", http.StatusOK); !bytes.Equal(got.body, sound) || got.header.Get("Accept-Ranges") != "bytes" {
			t.Errorf("the download from the bucket gave other bytes, or states no ranges: %v", got.header)
		}
		part := s.get(t, owner, clip+"/sound", "Range", "bytes=1000000-1000099").want(t, "the download of a part", http.StatusPartialContent)
		if !bytes.Equal(part.body, sound[1000000:1000100]) || part.header.Get("Content-Range") != fmt.Sprintf("bytes 1000000-1000099/%d", len(sound)) {
			t.Errorf("the part came with %v", part.header)
		}
		s.get(t, stranger, clip+"/sound", "Range", "bytes=0-9").want(t, "a part for a stranger", http.StatusNotFound)
	})

	t.Run("ST-SUP-RP31-LC03-T18 In a generated service the file of a row that a release with no file field deleted goes from the bucket, with its record and its space", func(t *testing.T) {
		const used = "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'"
		before := s.count(t, used)
		path := create(t, album+"/clips", `{"name":"old.flac"}`)
		s.put(t, owner, path+"/sound", "audio/flac", flac(1<<20)).want(t, "the upload", http.StatusCreated)
		eventually(t, "the file is not ready", func() bool { return state(path) == "ready" })
		s.restart(t)
		eventually(t, "the file is not in the bucket", func() bool { return objects() == 2 })
		// The statement of a pod that does not know the field: it deletes the row alone.
		_, err := s.admin.Exec("DELETE FROM clips WHERE id = $1", path[strings.LastIndex(path, "/")+1:])
		must(t, err)
		s.restart(t)
		eventually(t, "the bucket holds a file of a deleted row", func() bool { return objects() == 1 })
		if n, now := s.count(t, "SELECT count(*) FROM stego_files.files"), s.count(t, used); n != 1 || now != before {
			t.Errorf("%d files with %d bytes are left, want 1 with %d", n, now, before)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T09 In a generated service an upload goes on after a break, and only for a person who may upload", func(t *testing.T) {
		big := flac(30<<20 + 5)
		path := create(t, album+"/clips", `{"name":"big.flac"}`)
		began := s.send(t, owner, http.MethodPut, path+"/sound", bytes.NewReader(big[:7<<20]), "Content-Type", "audio/flac", "Upload-Complete", "?0",
			"Upload-Length", fmt.Sprint(len(big))).want(t, "the start of the upload", http.StatusCreated)
		at := path + "/" + began.header.Get("Location")
		if !strings.HasPrefix(at, path+"/sound/uploads/") {
			t.Fatalf("the upload is at %q", at)
		}
		s.send(t, stranger, http.MethodHead, at, nil).want(t, "a look of a stranger", http.StatusNotFound)
		// The service stops and starts again: the client asks how much is there, and goes on.
		s.restart(t)
		if got := s.send(t, owner, http.MethodHead, at, nil).want(t, "the look at the upload", http.StatusNoContent).header; got.Get("Upload-Offset") != fmt.Sprint(7<<20) || got.Get("Upload-Complete") != "?0" {
			t.Fatalf("the upload has %v", got)
		}
		next := func(from, to int, complete string, more ...string) reply {
			return s.send(t, owner, http.MethodPatch, at, bytes.NewReader(big[from:to]), append([]string{"Content-Type", "application/partial-upload", "Upload-Offset", fmt.Sprint(from), "Upload-Complete", complete}, more...)...)
		}
		next(8<<20, 9<<20, "?0").want(t, "bytes after a hole", http.StatusConflict)
		next(7<<20, 20<<20, "?0").want(t, "the next bytes", http.StatusNoContent)
		hash := sha256.Sum256(big)
		next(20<<20, len(big), "?1", "Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(hash[:])+":").want(t, "the last bytes", http.StatusCreated)
		eventually(t, "the file is not ready", func() bool { return state(path) == "ready" })
		if got := s.get(t, owner, path+"/sound").want(t, "the download", http.StatusOK); !bytes.Equal(got.body, big) {
			t.Error("the download gave other bytes than the parts of the upload")
		}
		tooBig := create(t, album+"/clips", `{"name":"huge.flac"}`)
		s.send(t, owner, http.MethodPut, tooBig+"/sound", http.NoBody, "Content-Type", "audio/flac", "Upload-Complete", "?0", "Upload-Length", fmt.Sprint(int64(5<<30+1))).
			want(t, "an upload over the most", http.StatusRequestEntityTooLarge)
		s.send(t, owner, http.MethodDelete, path, nil).want(t, "the delete of the clip", http.StatusNoContent)
	})

	t.Run("ST-SUP-RP31-LC07-T07 In a generated service a file of more than 100 MiB goes straight to the bucket, is scanned and read there, and goes with its row", func(t *testing.T) {
		eventually(t, "the bucket holds a file of a deleted row", func() bool { return objects() == 1 })
		large := flac(100<<20 + 77)
		path := create(t, album+"/clips", `{"name":"large.flac"}`)
		if got := s.put(t, owner, path+"/sound", "audio/flac", large).want(t, "the upload", http.StatusCreated).json(t); got["state"] != "checking" {
			t.Errorf("the upload answered %v", got)
		}
		if n, pieces := objects(), s.count(t, "SELECT count(*) FROM stego_files.chunks"); n != 14 || pieces != 0 {
			t.Errorf("after the upload %d objects are in the bucket and %d pieces in the database, want 14 and none", n, pieces)
		}
		eventually(t, "the file is not ready", func() bool { return state(path) == "ready" })
		if got := mark(path); got != "passed" {
			t.Errorf("a large file that was scanned has the mark %v", got)
		}
		if got := s.get(t, owner, path+"/sound").want(t, "the download", http.StatusOK); !bytes.Equal(got.body, large) {
			t.Error("the download gave other bytes")
		}
		part := s.get(t, owner, path+"/sound", "Range", "bytes=8388600-8388699").want(t, "a part over two objects", http.StatusPartialContent)
		if !bytes.Equal(part.body, large[8388600:8388700]) {
			t.Error("the part is of another place")
		}
		// No byte of these two comes: the service refuses the first for its scanner, and the second for the space of the tenant.
		other := create(t, album+"/clips", `{"name":"other.mp4"}`)
		for kind, code := range map[string]string{"audio/flac": "file.not_scannable", "video/mp4": "file.space"} {
			got := s.send(t, owner, http.MethodPut, other+"/sound", http.NoBody, "Content-Type", kind, "Upload-Complete", "?0", "Upload-Length", fmt.Sprint(2001<<20)).
				want(t, "an upload over the scanner", http.StatusRequestEntityTooLarge).json(t)
			if got["code"] != code {
				t.Errorf("2001 MiB of %s gave %v, want %s", kind, got, code)
			}
		}
		s.send(t, owner, http.MethodDelete, path, nil).want(t, "the delete of the clip", http.StatusNoContent)
		eventually(t, "an object of the large file is left", func() bool { return objects() == 1 })
	})

	t.Run("ST-SUP-RC20-OC74-T20 In a generated service a version that came in parts and an earlier one in the bucket are read by the old and the new name of the field, and go with their row", func(t *testing.T) {
		eventually(t, "the bucket holds a file of a deleted row", func() bool { return objects() == 1 })
		path := create(t, "/documents", `{"album_id":"`+strings.TrimPrefix(album, "/albums/")+`","name":"plan.pdf"}`)
		pdf := func(size int, fill byte) []byte {
			return append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte{fill}, size)...)
		}
		ready := func(name string, version int) func() bool {
			return func() bool {
				file, _ := s.get(t, owner, path).want(t, "the read of the document", http.StatusOK).json(t)[name].(map[string]any)
				return file["state"] == "ready" && fmt.Sprint(file["version"]) == fmt.Sprint(version)
			}
		}
		one, two := pdf(2<<20, 'a'), pdf(9<<20, 'b')
		first := s.put(t, owner, path+"/content", "application/pdf", one).want(t, "the upload by the old name", http.StatusCreated)
		eventually(t, "the first version is not ready by the new name", ready("paper", 1))

		// The second version comes in parts by the new name, and the service starts again between them.
		began := s.send(t, owner, http.MethodPut, path+"/paper", bytes.NewReader(two[:4<<20]), "Content-Type", "application/pdf", "Upload-Complete", "?0",
			"Upload-Length", fmt.Sprint(len(two)), "If-Match", first.header.Get("ETag")).want(t, "the start of the second version", http.StatusCreated)
		at := path + "/" + began.header.Get("Location")
		s.restart(t)
		second := s.send(t, owner, http.MethodPatch, at, bytes.NewReader(two[4<<20:]), "Content-Type", "application/partial-upload",
			"Upload-Offset", fmt.Sprint(4<<20), "Upload-Complete", "?1").want(t, "the end of the second version", http.StatusCreated)
		eventually(t, "the second version is not ready by the old name", ready("content", 2))
		s.send(t, owner, http.MethodPut, path+"/content", bytes.NewReader(two), "Content-Type", "application/pdf", "If-Match", second.header.Get("ETag")).
			want(t, "the same bytes again", http.StatusOK)
		s.send(t, owner, http.MethodPut, path+"/paper", bytes.NewReader(pdf(10, 'c')), "Content-Type", "application/pdf", "If-Match", first.header.Get("ETag")).
			want(t, "an upload that saw the first version only", http.StatusPreconditionFailed)
		for _, name := range []string{"content", "paper"} {
			got := s.put(t, owner, path+"/"+name, "text/plain", []byte("no plan")).want(t, "a file of another type", http.StatusUnsupportedMediaType).json(t)
			if got["field"] != name {
				t.Errorf("the refusal of an upload to %s names the field %v", name, got["field"])
			}
		}

		s.restart(t)
		eventually(t, "the two versions are not in the bucket", func() bool {
			return objects() == 3 && s.count(t, "SELECT count(*) FROM stego_files.chunks") == 0
		})
		for _, name := range []string{"content", "paper"} {
			if got := s.get(t, owner, path+"/"+name).want(t, "the download of the current version", http.StatusOK); !bytes.Equal(got.body, two) {
				t.Errorf("%s gave other bytes than the second version", name)
			}
			old := s.get(t, owner, path+"/"+name+"/versions/1", "Range", "bytes=1000000-1000099").want(t, "a part of the first version", http.StatusPartialContent)
			if !bytes.Equal(old.body, one[1000000:1000100]) || old.header.Get("Content-Range") != fmt.Sprintf("bytes 1000000-1000099/%d", len(one)) {
				t.Errorf("the part of the first version by the name %s came with %v", name, old.header)
			}
			if list := s.get(t, owner, path+"/"+name+"/versions").want(t, "the versions", http.StatusOK).json(t); fmt.Sprint(list["size"]) != "2" {
				t.Errorf("%s has the versions %v", name, list)
			}
			s.get(t, stranger, path+"/"+name+"/versions/1").want(t, "the first version for a stranger", http.StatusNotFound)
		}
		if n := s.count(t, "SELECT count(*) FROM stego_files.files WHERE entity_id = 'Document' AND field_id = 'content'"); n != 2 {
			t.Errorf("the field has %d stored files, want its two versions", n)
		}
		s.send(t, owner, http.MethodDelete, path, nil).want(t, "the delete of the document", http.StatusNoContent)
		eventually(t, "an object of a version is left", func() bool { return objects() == 1 })
	})

	t.Run("ST-SUP-RP31-LC04-T20 In a generated service the operator brings the files back to the database", func(t *testing.T) {
		eventually(t, "the bucket holds a file of a deleted row", func() bool { return objects() == 1 })
		s.restart(t, "STEGO_FILES_HOME=database")
		eventually(t, "the file is not back", func() bool {
			return objects() == 0 && s.count(t, "SELECT count(*) FROM stego_files.objects") == 0 && s.count(t, "SELECT count(*) FROM stego_files.files WHERE store <> 'database'") == 0
		})
		if got := s.get(t, owner, clip+"/sound").want(t, "the download", http.StatusOK); !bytes.Equal(got.body, sound) {
			t.Error("the file came back with other bytes")
		}
	})

	t.Run("ST-SUP-RC32-OC33-T01 In a generated service 20 creates at one time give an album its 5 clips and no more, and each other one is a 409 that names the field", func(t *testing.T) {
		small := create(t, "/albums", `{"title":"Small"}`)
		var wg sync.WaitGroup
		replies := make([]reply, 20)
		for i := range replies {
			wg.Go(func() { replies[i] = s.post(t, owner, small+"/clips", fmt.Sprintf(`{"name":"%d.flac"}`, i)) })
		}
		wg.Wait()
		made := 0
		for _, r := range replies {
			if r.status == http.StatusCreated {
				made++
				continue
			}
			got := r.want(t, "a create over the limit", http.StatusConflict).json(t)
			if got["code"] != "reference.full" || got["detail"] != "the Clip was not written: album_id: the row that it names has 5 of these rows already, which is the most" {
				t.Errorf("a create over the limit answered %s", r.body)
			}
		}
		if n := s.count(t, "SELECT count(*) FROM clips WHERE album_id = '"+strings.TrimPrefix(small, "/albums/")+"'"); made != 5 || n != 5 {
			t.Errorf("%d creates answered 201 and %d rows are there, want 5", made, n)
		}
		document := s.get(t, owner, "/openapi.json")
		if document.status == http.StatusOK && !strings.Contains(string(document.body), "album_id names a row that has 5 rows of Clip") {
			t.Error("the API document does not tell the limit")
		}
	})

	t.Run("ST-SUP-RP14-LC01-T05 A generated service with object storage does not start with a missing or a wrong setting of it, and names the setting", func(t *testing.T) {
		for _, setting := range []string{"STEGO_FILES_STORE_URL=", "STEGO_FILES_STORE_REGION=", "STEGO_FILES_STORE_CREDENTIAL_FILE=", "STEGO_FILES_HOME=cloud", "STEGO_FILES_CLAMAV_ADDRESS=10.0.0.1:3310"} {
			name, _, _ := strings.Cut(setting, "=")
			if output := s.refused(t, setting); !strings.Contains(output, "service.start.setting.command."+name) {
				t.Errorf("the start with %s does not name its stage:\n%s", setting, output)
			}
		}
	})
	t.Run("ST-SUP-RC01-OC47-T04 A drop of a file field leaves no object of it in the bucket, and the drop of the last one waits until the bucket is empty", func(t *testing.T) {
		refused := func(what, release string) {
			t.Helper()
			output, err := s.next(os.Getenv(release))
			if err == nil || !strings.Contains(output, `"stego.sqlstate":"23001"`) {
				t.Fatalf("%s: the migration job gave %v, want a refusal with SQLSTATE 23001:\n%s", what, err, output)
			}
		}
		passes := func(what, release string) {
			t.Helper()
			if output, err := s.next(os.Getenv(release)); err != nil {
				t.Fatalf("%s: the migration job: %v\n%s", what, err, output)
			}
		}
		names := func() int64 { return s.count(t, "SELECT count(*) FROM stego_files.objects") }
		s.restart(t)
		eventually(t, "the sound is not in the bucket", func() bool { return objects() == 1 && names() == 1 })

		// A pod of the release before stored three files of documents while the expand ran, and the new release deleted
		// their rows: one of them is in the bucket, one on its way, and one is a large file.
		passes("the expand of the documents", "STEGO_FILES_DROP_BINARY")
		s.stop()
		used := s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'")
		for i, columns := range []string{"store, object", "next_store, next_object, store", "store, parts"} {
			name := fmt.Sprintf("files/%032x", i+1)
			bucket.Put(name, objecttest.Object{Data: []byte("sealed")})
			values := "store, '" + name + "'"
			if i == 1 {
				values += ", 'database'"
			}
			if i == 2 {
				values = "store, ARRAY['" + name + "']"
			}
			_, err := s.admin.Exec(`INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, bytes, media_type, sha256, file_key, piece_bytes, ` + columns + `)
				SELECT 't1', gen_random_uuid(), 'Document', gen_random_uuid()::text, 'content', 1, 'ready', 100, 'application/pdf', '00', '\x00', 262144, ` + values + ` FROM stego_files.files WHERE object IS NOT NULL LIMIT 1`)
			must(t, err)
			_, err = s.admin.Exec(`INSERT INTO stego_files.objects (name, store) SELECT $1, store FROM stego_files.objects LIMIT 1`, name)
			must(t, err)
		}
		_, err := s.admin.Exec(`UPDATE stego_files.usage SET bytes = bytes + 300 WHERE tenant_id = 't1'`)
		must(t, err)
		passes("the contract of the documents", "STEGO_FILES_DROPPED_BINARY")
		if n, now := s.count(t, "SELECT count(*) FROM stego_files.files WHERE entity_id = 'Document'"), s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'"); n != 0 || now != used || names() != 4 {
			t.Fatalf("after the contract %d files of the documents, %d used bytes and %d names are there, want none, %d and 4", n, now, names(), used)
		}
		s.binary = os.Getenv("STEGO_FILES_DROPPED_BINARY")
		s.restart(t)
		eventually(t, "an object of the dropped field is still in the bucket", func() bool { return objects() == 1 && names() == 1 })
		if got := s.get(t, owner, clip+"/sound").want(t, "the download of the sound", http.StatusOK); !bytes.Equal(got.body, sound) {
			t.Error("the sound of another field changed")
		}

		refused("a sound has its bytes in the bucket", "STEGO_FILES_LAST_BINARY")

		// The last field: its files go with their rows, and then the bucket must be empty.
		s.send(t, owner, http.MethodDelete, clip, nil).want(t, "the delete of the clip", http.StatusNoContent)
		eventually(t, "the bucket is not empty", func() bool { return objects() == 0 && names() == 0 })
		s.stop()
		late := func() {
			_, err := s.admin.Exec(`INSERT INTO stego_files.objects (name, store) SELECT 'files/late', store FROM stego_files.stores LIMIT 1`)
			must(t, err)
		}
		clear := func() {
			_, err := s.admin.Exec(`DELETE FROM stego_files.objects`)
			must(t, err)
		}
		late()
		refused("an object is left at expand", "STEGO_FILES_LAST_BINARY")
		clear()
		passes("the expand of the last field", "STEGO_FILES_LAST_BINARY")
		late()
		refused("an object is left at contract", "STEGO_FILES_NONE_BINARY")
		clear()
		passes("the contract of the last field", "STEGO_FILES_NONE_BINARY")
		s.binary = os.Getenv("STEGO_FILES_NONE_BINARY")
		s.restart(t)
		s.get(t, owner, album).want(t, "a read of the service with no files", http.StatusOK)
	})
}
