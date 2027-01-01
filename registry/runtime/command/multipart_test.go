package command

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// part is one part of a multipart request.
type part struct {
	name, mediaType string
	data            []byte
}

// addSpec is the declaration of a command that creates a picture of o1 for each entry of its member pictures, whose
// member file names a part. A fill that gets an entry with the ID stop fails.
func (u *uploads) addSpec(count int, bytes int64) ServeSpec[*structpb.Struct, *structpb.Struct, testProbe] {
	entries := func(r *structpb.Struct) []*structpb.Value {
		return r.GetFields()["pictures"].GetListValue().GetValues()
	}
	return ServeSpec[*structpb.Struct, *structpb.Struct, testProbe]{Command: u.cmd, ResourceType: "order", SubjectType: "user", Status: http.StatusCreated,
		NewRequest: func() *structpb.Struct { return &structpb.Struct{} }, NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
		Resource: func(*structpb.Struct) string { return "" },
		Files: &RequestFiles[*structpb.Struct]{Count: count, Bytes: bytes, Names: func(r *structpb.Struct) []string {
			var names []string
			for _, p := range entries(r) {
				names = append(names, p.GetStructValue().GetFields()["file"].GetStringValue())
			}
			return names
		}},
		Fill: func(ctx context.Context, r *structpb.Struct, h *Handle[testProbe]) (*structpb.Struct, error) {
			o, err := repo(u.t, h, u.orders).Get(ctx, "o1")
			if err != nil {
				return nil, err
			}
			var values []picture
			for _, p := range entries(r) {
				fields := p.GetStructValue().GetFields()
				v := picture{ID: fields["id"].GetStringValue(), OrderID: "o1"}
				if name := fields["file"].GetStringValue(); name != "" {
					if v.Extra, err = h.File(name); err != nil {
						return nil, err
					}
				}
				if fields["png"].GetBoolValue() {
					v.Content, v.Extra = v.Extra, files.File{}
				}
				values = append(values, v)
			}
			_, err = repo(u.t, h, u.pictures).CreateAll(ctx, values, o)
			return &structpb.Struct{}, err
		}}
}

// addRoute serves the command of addSpec and gives a function that sends it a request with the parts and the key.
func (u *uploads) addRoute(count int, size int64) func(key string, change func(*http.Request), parts ...part) fileAnswer {
	u.t.Helper()
	h, err := Serve(u.rt, u.addSpec(count, size))
	if err != nil {
		u.t.Fatal(err)
	}
	server := u.serve(h)
	return func(key string, change func(*http.Request), parts ...part) fileAnswer {
		u.t.Helper()
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		for _, p := range parts {
			to, err := w.CreatePart(textproto.MIMEHeader{"Content-Disposition": {fmt.Sprintf(`form-data; name=%q; filename="x"`, p.name)}, "Content-Type": {p.mediaType}})
			if err != nil {
				u.t.Fatal(err)
			}
			_, _ = to.Write(p.data)
		}
		_ = w.Close()
		r, err := http.NewRequest(http.MethodPost, server.URL, &body)
		if err != nil {
			u.t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+u.token)
		r.Header.Set("Content-Type", w.FormDataContentType())
		if key != "" {
			r.Header.Set("Idempotency-Key", `"`+key+`"`)
		}
		if change != nil {
			change(r)
		}
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			u.t.Error(err)
			return fileAnswer{}
		}
		return read(u.t, response)
	}
}

// request gives the JSON part for n pictures whose files are f0 and so on, and the parts of the files.
func pictureParts(n, size int) []part {
	var text bytes.Buffer
	text.WriteString(`{"pictures":[`)
	parts := []part{{}}
	for i := range n {
		if i > 0 {
			text.WriteString(",")
		}
		fmt.Fprintf(&text, `{"id":"m%04d","file":"f%d"}`, i, i)
		parts = append(parts, part{fmt.Sprintf("f%d", i), "image/png", pictureOf(size, fmt.Sprint(i, "."))})
	}
	text.WriteString(`]}`)
	parts[0] = part{RequestPart, "application/json", text.Bytes()}
	return parts
}

func TestCommandWithFiles(t *testing.T) {
	t.Run("ST-SUP-RC20-OC66-T01 A command writes its rows with the files of one request or none of them, and the same request with other text between the parts gives the first answer", func(t *testing.T) {
		u := newUploads(t, nil)
		send := u.addRoute(100, 4<<20)
		parts := pictureParts(100, 1000)
		if a := send("k1", nil, parts...); a.status != http.StatusCreated {
			t.Fatalf("100 files gave %d %v", a.status, a.body)
		}
		if got := u.stored(); got != [3]int{100, 100, 100 * 1000} {
			t.Errorf("the store holds %v", got)
		}
		// The writer makes a new boundary for each request, so its text differs.
		if a := send("k1", nil, parts...); a.status != http.StatusCreated || u.stored() != [3]int{100, 100, 100 * 1000} {
			t.Errorf("the same request gave %d %v, and the store holds %v", a.status, a.body, u.stored())
		}
		other := append([]part(nil), parts...)
		other[7].data = pictureOf(1000, "other")
		if a := send("k1", nil, other...); a.status != http.StatusUnprocessableEntity {
			t.Errorf("the same key with one other file gave %d %v", a.status, a.body)
		}
		// One file that its field does not take: no row and no file at all.
		wrong := []part{{RequestPart, "application/json", []byte(`{"pictures":[{"id":"w1","file":"a","png":true},{"id":"w2","file":"b","png":true},{"id":"w3"}]}`)},
			{"a", "image/png", pictureOf(50, "a")}, {"b", "image/png", []byte("no picture")}}
		if a := send("k2", nil, wrong...); a.status != http.StatusUnsupportedMediaType || a.code() != CodeFileType || a.body["field"] != "content" {
			t.Errorf("a wrong file gave %d %v", a.status, a.body)
		}
		if n := u.count(`SELECT count(*) FROM pictures WHERE id LIKE 'w%'`); n != 0 || u.stored() != [3]int{100, 100, 100 * 1000} {
			t.Errorf("%d rows of a refused command are there, and the store holds %v", n, u.stored())
		}
	})

	t.Run("ST-SUP-RC20-OC66-T02 A part that the JSON does not name, a missing part, a name two times, too many files or bytes, and a request that is not complete are refused, and nothing is stored", func(t *testing.T) {
		u := newUploads(t, nil)
		send := u.addRoute(3, 2<<20)
		text := func(s string) part { return part{RequestPart, "application/json", []byte(s)} }
		one := text(`{"pictures":[{"id":"x1","file":"a"}]}`)
		a := part{"a", "image/png", pictureOf(60, "")}
		for name, c := range map[string]struct {
			status int
			code   any
			parts  []part
			change func(*http.Request)
		}{
			"a part that is not named":    {400, CodeFileParts, []part{one, a, {"b", "image/png", pictureOf(60, "")}}, nil},
			"a missing part":              {400, CodeFileParts, []part{one}, nil},
			"a part two times":            {400, CodeFileParts, []part{one, a, a}, nil},
			"a name two times":            {400, CodeFileParts, []part{text(`{"pictures":[{"id":"x1","file":"a"},{"id":"x2","file":"a"}]}`), a}, nil},
			"a file before the JSON":      {400, CodeFileParts, []part{a, one}, nil},
			"no part":                     {400, CodeFileCut, nil, nil},
			"no multipart":                {415, CodeFileParts, []part{one, a}, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }},
			"JSON that does not decode":   {400, nil, []part{text(`{"pictures":`), a}, nil},
			"one byte over 1 MiB":         {413, CodeFileTooLarge, []part{one, {"a", "image/png", make([]byte, files.SmallBytes+1)}}, nil},
			"more files than declared":    {413, CodeFileTooLarge, pictureParts(4, 60), nil},
			"more bytes than declared":    {413, CodeFileTooLarge, pictureParts(3, 700<<10), nil},
			"a request over all of them":  {413, CodeFileTooLarge, pictureParts(5, files.SmallBytes), nil},
			"the same with no length":     {413, CodeFileTooLarge, []part{one, {"a", "image/png", make([]byte, 4<<20)}}, func(r *http.Request) { r.ContentLength = -1 }},
			"a request that stops":        {400, CodeFileCut, []part{one, a}, func(r *http.Request) { r.Header.Set("Content-Type", r.Header.Get("Content-Type")+"x") }},
			"a file that is not declared": {415, CodeFileType, []part{text(`{"pictures":[{"id":"x1","file":"a","png":true}]}`), {"a", "text/plain", pictureOf(60, "")}}, nil},
		} {
			if got := send("", c.change, c.parts...); got.status != c.status || got.code() != c.code {
				t.Errorf("%s: got %d %v, want %d %v", name, got.status, got.body, c.status, c.code)
			}
		}
		if got := u.stored(); got != [3]int{} {
			t.Errorf("the store holds %v", got)
		}
		if got := send("", nil, text(`{"pictures":[{"id":"x1"}]}`)); got.status != http.StatusCreated {
			t.Errorf("a request that names no file gave %d %v", got.status, got.body)
		}
	})

	t.Run("ST-SUP-RC20-OC66-T03 The most that a declaration may state, 1,000 files and 16 MiB in one request, commits within the time of a request", func(t *testing.T) {
		u := newUploads(t, func(c *Config) {
			var err error
			if c.Transfers, err = files.NewTransfers(16, 16, false); err != nil {
				t.Fatal(err)
			}
		})
		send := u.addRoute(MaxRequestFiles, MaxRequestFileBytes)
		start := time.Now()
		if a := send("k1", nil, pictureParts(MaxRequestFiles, MaxRequestFileBytes/MaxRequestFiles)...); a.status != http.StatusCreated {
			t.Fatalf("1,000 files gave %d %v", a.status, a.body)
		}
		if took := time.Since(start); took > 30*time.Second {
			t.Errorf("1,000 files took %v", took)
		}
		if got := u.stored(); got[0] != MaxRequestFiles || got[1] != MaxRequestFiles {
			t.Errorf("the store holds %v", got)
		}
		if n := u.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'edit-pictures' AND outcome = 'ok'`); n != MaxRequestFiles {
			t.Errorf("%d audit rows, want one for each row", n)
		}
	})

	t.Run("ST-SUP-RC20-OC66-T04 A command with files takes the places of its bytes, and a declaration over the bounds or a gRPC form of it is refused", func(t *testing.T) {
		u := newUploads(t, func(c *Config) {
			var err error
			if c.Transfers, err = files.NewTransfers(1, 1, false); err != nil {
				t.Fatal(err)
			}
		})
		send := u.addRoute(3, 2<<20)
		release := u.rt.transfers.Take(t.Context(), "t1", "someone", 1)
		if a := send("", nil, pictureParts(1, 60)...); a.status != http.StatusServiceUnavailable || a.code() != CodeFileBusy || a.header.Get("Retry-After") == "" {
			t.Errorf("no free place gave %d %v", a.status, a.body)
		}
		release()
		if a := send("", nil, pictureParts(1, 60)...); a.status != http.StatusCreated {
			t.Errorf("a free place gave %d %v", a.status, a.body)
		}
		for _, c := range []struct {
			count int
			bytes int64
		}{{0, 1}, {1001, 1}, {1, 0}, {1, 16<<20 + 1}} {
			if _, err := Serve(u.rt, u.addSpec(c.count, c.bytes)); err == nil {
				t.Errorf("a command with %d files and %d bytes was made", c.count, c.bytes)
			}
		}
		if _, err := ServeRPC(u.rt, u.addSpec(3, 100)); err == nil {
			t.Error("a command with files has a gRPC form")
		}
	})
}
