package clamav

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/internal/clamtest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// daemon is a stand-in of clamd on a socket: it reads one command and its stream, and answers with answer. early makes
// it answer and close before the stream ends. It answers the file of the check, which is over each limit, as a clamd
// that tells its limits.
func daemon(t *testing.T, answer string, early bool, got *bytes.Buffer) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clamd.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			func() {
				defer conn.Close()
				in := bufio.NewReader(conn)
				command, err := in.ReadString(0)
				if err != nil {
					return
				}
				reply, stream := answer, new(bytes.Buffer)
				for command == "zINSTREAM\x00" && !early {
					var size [4]byte
					if _, err := io.ReadFull(in, size[:]); err != nil {
						return
					}
					n := binary.BigEndian.Uint32(size[:])
					if n == 0 {
						break
					}
					if _, err := io.CopyN(io.MultiWriter(got, stream), in, int64(n)); err != nil {
						return
					}
				}
				if bytes.HasPrefix(stream.Bytes(), []byte("PK")) {
					reply = "stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\x00"
				}
				if answer == "" {
					// No answer: the connection stays open until the client gives up.
					_, _ = io.Copy(io.Discard, in)
					return
				}
				_, _ = io.WriteString(conn, reply)
			}()
		}
	}()
	return "unix:" + path
}

func client(t *testing.T, address string, most int64) *Client {
	t.Helper()
	c, err := New(address, most)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClient(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 20000)

	t.Run("ST-SUP-RP31-LC06-T06 Only a whole clean answer of clamd passes a file, a found name refuses it, and each other answer is none", func(t *testing.T) {
		for name, c := range map[string]struct {
			answer  string
			early   bool
			refused bool
			found   string
			none    bool
		}{
			"clean":                   {answer: "stream: OK\x00"},
			"found":                   {answer: "stream: Win.Test.EICAR_HDB-1 FOUND\x00", refused: true, found: "Win.Test.EICAR_HDB-1"},
			"a name with a line":      {answer: "stream: a\nlevel=error FOUND\x00", refused: true, found: "a?level=error"},
			"found before the end":    {answer: "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\x00", early: true, refused: true, found: "Heuristics.Limits.Exceeded.MaxFileSize"},
			"over the limit of clamd": {answer: "INSTREAM size limit exceeded. ERROR\x00", early: true, none: true},
			"an error":                {answer: "stream: Can't allocate memory ERROR\x00", none: true},
			"a cut answer":            {answer: "stream: OK", none: true},
			"another answer":          {answer: "OK\x00", none: true},
			"too long an answer":      {answer: strings.Repeat("x", 2*maxAnswer) + "\x00", none: true},
		} {
			var got bytes.Buffer
			v, err := client(t, daemon(t, c.answer, c.early, &got), MostBytes).Scan(context.Background(), int64(len(data)), bytes.NewReader(data))
			if v.Refused != c.refused || v.Name != c.found || errors.Is(err, files.ErrScanner) != c.none || err != nil && !c.none {
				t.Errorf("%s gave %+v, %v", name, v, err)
			}
			if !c.early && !bytes.Equal(got.Bytes(), data) {
				t.Errorf("%s: clamd got %d bytes", name, got.Len())
			}
		}
		// An answer that says clean before clamd took the whole file passes nothing.
		big := make([]byte, 8<<20)
		if v, err := client(t, daemon(t, "stream: OK\x00", true, nil), MostBytes).Scan(context.Background(), int64(len(big)), bytes.NewReader(big)); !errors.Is(err, files.ErrScanner) || v.Refused {
			t.Errorf("an early clean answer gave %+v, %v", v, err)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T07 A clamd that is not there or gives no answer in its time, a file over its limit, and a file that does not come give no answer", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		for name, scan := range map[string]func() error{
			"not there": func() error {
				_, err := client(t, "unix:"+filepath.Join(t.TempDir(), "none"), 1<<20).Scan(context.Background(), 1, bytes.NewReader([]byte{1}))
				return err
			},
			"no answer": func() error {
				_, err := client(t, daemon(t, "", false, new(bytes.Buffer)), 1<<20).Scan(ctx, 1, bytes.NewReader([]byte{1}))
				return err
			},
			"over the limit": func() error {
				_, err := client(t, "127.0.0.1:1", 10).Scan(context.Background(), 11, bytes.NewReader(make([]byte, 11)))
				return err
			},
		} {
			if err := scan(); !errors.Is(err, files.ErrScanner) {
				t.Errorf("%s gave %v", name, err)
			}
		}
		if _, err := client(t, daemon(t, "stream: OK\x00", false, new(bytes.Buffer)), 1<<20).Scan(context.Background(), 11, bytes.NewReader(make([]byte, 10))); err == nil || errors.Is(err, files.ErrScanner) {
			t.Errorf("a file that ends early gave %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T08 The address of clamd is a socket or a loopback address only, and old signatures are told", func(t *testing.T) {
		for _, address := range []string{"", "clamd:3310", "10.0.0.7:3310", "0.0.0.0:3310", "localhost:3310", "127.0.0.1", "127.0.0.1:0", "unix:clamd.sock", "unix:", "[::]:3310"} {
			if _, err := New(address, 1<<20); err == nil {
				t.Errorf("the address %q was taken", address)
			}
		}
		for _, address := range []string{"127.0.0.1:3310", "[::1]:3310", "unix:/run/clamd/clamd.sock"} {
			if c, err := New(address, 1<<20); err != nil || c.MaxBytes() != 1<<20 || c.Name() != "clamav" {
				t.Errorf("the address %q gave %v", address, err)
			}
		}
		for _, most := range []int64{0, MostBytes + 1} {
			if _, err := New("127.0.0.1:3310", most); err == nil {
				t.Errorf("%d bytes were taken", most)
			}
		}
		now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
		for answer, want := range map[string]string{
			"ClamAV 1.5.1/27860/Sat Dec 26 09:24:51 2026\x00": "",
			"ClamAV 1.5.1/27700/Sat Dec 12 09:24:51 2026\x00": "15 days old",
			"ClamAV 1.5.1\x00":     "does not tell the date",
			"ClamAV 1.5.1/1/x\x00": "does not tell the date",
			"HTTP/1.1 400\x00":     "no answer",
		} {
			c := client(t, daemon(t, answer, false, new(bytes.Buffer)), 1<<20)
			c.now = func() time.Time { return now }
			if err := c.Check(context.Background()); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
				t.Errorf("%q gave %v", answer, err)
			}
		}
	})
}

func TestRealClamd(t *testing.T) {
	t.Run("ST-SUP-RP31-LC06-T13 A real clamd that calls a file clean which it did not check whole is no scanner, and the error names the setting that it needs", func(t *testing.T) {
		// Malware in 30 archives: with its default settings clamd stops before it and says clean.
		nested := []byte(clamtest.Marker)
		for range 30 {
			var archive bytes.Buffer
			w := zip.NewWriter(&archive)
			entry, err := w.Create("a.zip")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := entry.Write(nested); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			nested = archive.Bytes()
		}
		for line, want := range map[string]string{"AlertExceedsMax no": "AlertExceedsMax yes", "MaxRecursion 50": "AlertExceedsMax yes", "AlertExceedsMax yes\nMaxRecursion 50": "",
			"AlertExceedsMax yes\nMaxRecursion 100": "MaxRecursion must be at most 50"} {
			c := client(t, clamtest.Start(t, line), MostBytes)
			v, err := c.Scan(context.Background(), int64(len(nested)), bytes.NewReader(nested))
			if err != nil || v.Refused != (line != "AlertExceedsMax no") {
				t.Errorf("%q: the nested file gave %+v, %v", line, v, err)
			}
			if err := c.Check(context.Background()); errors.Is(err, files.ErrScanner) != (want != "") || err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%q: the check gave %v", line, err)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC06-T09 A real clamd passes a clean file, refuses a marked one and one that it cannot check whole, and tells that its signatures have no date", func(t *testing.T) {
		c := client(t, clamtest.Start(t), MostBytes)
		clean := bytes.Repeat([]byte("a clean file\n"), 60000)
		for name, one := range map[string]struct {
			data    []byte
			refused bool
			none    bool
		}{
			"no byte":                 {data: nil},
			"clean":                   {data: clean},
			"marked at the start":     {data: append([]byte(clamtest.Marker), clean...), refused: true},
			"marked at the end":       {data: append(bytes.Clone(clean), clamtest.Marker...), refused: true},
			"over the limit of clamd": {data: make([]byte, clamtest.Megabytes<<20+1), none: true},
		} {
			v, err := c.Scan(context.Background(), int64(len(one.data)), bytes.NewReader(one.data))
			if v.Refused != one.refused || one.refused && !strings.HasPrefix(v.Name, clamtest.Signature) || errors.Is(err, files.ErrScanner) != one.none || err != nil && !one.none {
				t.Errorf("%s gave %+v, %v", name, v, err)
			}
		}
		if err := c.Check(context.Background()); err == nil || errors.Is(err, files.ErrScanner) {
			t.Errorf("a clamd with the signature of the test only gave %v", err)
		}
	})
}
