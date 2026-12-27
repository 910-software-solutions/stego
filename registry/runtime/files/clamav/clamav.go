// Package clamav is the scan provider clamav (ST-SUP-RP31-LC06): it gives the bytes of a file to clamd, the daemon of
// ClamAV, which runs beside the service in the same pod. The protocol of clamd has no TLS and no sign-in, so the
// address is a Unix socket or a loopback address and nothing else. A scan finds known malware; a clean answer proves
// nothing about a file that is new, encrypted or made for one receiver.
package clamav

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// Name is the name of the provider in a declaration.
const Name = "clamav"

// MostBytes is the most bytes of a file that ClamAV can check: its own limits end below 2 GiB.
const MostBytes = 2000 << 20

// The times of the client: dialTime for a connection, answerTime for the check after the last byte, which is more than
// the 120 seconds that clamd itself works on one file (MaxScanTime), checkTime for one Check, and OldSignatures the age of
// the signatures from which Check calls them weak.
const (
	dialTime      = 5 * time.Second
	answerTime    = 150 * time.Second
	checkTime     = 30 * time.Second
	OldSignatures = 7 * 24 * time.Hour
	maxAnswer     = 4 << 10
	chunk         = 64 << 10
)

// Client asks one clamd. It holds no open connection.
type Client struct {
	network, address string
	most             int64
	now              func() time.Time
}

// Open makes the client of the clamd at address as the scanner that the file runtime takes.
func Open(address string, most int64) (files.Scanner, error) {
	c, err := New(address, most)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// New makes the client of the clamd at address: unix:<absolute path>, or a loopback IP with its port, such as
// 127.0.0.1:3310. most is the most bytes that this clamd is set to take (StreamMaxLength, MaxFileSize and
// MaxScanSize), at most MostBytes.
func New(address string, most int64) (*Client, error) {
	if most < 1 || most > MostBytes {
		return nil, fmt.Errorf("clamav: the most bytes of a file are from 1 to %d", int64(MostBytes))
	}
	c := &Client{network: "tcp", address: address, most: most, now: time.Now}
	if path, ok := strings.CutPrefix(address, "unix:"); ok {
		if !strings.HasPrefix(path, "/") {
			return nil, errors.New("clamav: the path of the socket is not absolute")
		}
		c.network, c.address = "unix", path
		return c, nil
	}
	at, err := netip.ParseAddrPort(address)
	if err != nil || !at.Addr().IsLoopback() || at.Port() == 0 {
		return nil, errors.New("clamav: the address is not unix:<path> or a loopback address with a port; clamd has no TLS and no sign-in, so it runs in the pod of the service")
	}
	return c, nil
}

func (c *Client) Name() string    { return Name }
func (c *Client) MaxBytes() int64 { return c.most }

// Scan sends the body with the command INSTREAM and reads the answer of clamd.
func (c *Client) Scan(ctx context.Context, size int64, body io.Reader) (files.Verdict, error) {
	if size > c.most {
		return files.Verdict{}, fmt.Errorf("%w: the file holds more than %d bytes", files.ErrScanner, c.most)
	}
	return c.scan(ctx, size, body)
}

func (c *Client) scan(ctx context.Context, size int64, body io.Reader) (files.Verdict, error) {
	conn, err := c.dial(ctx, files.TransferTime(size)+answerTime)
	if err != nil {
		return files.Verdict{}, err
	}
	defer conn.Close()
	sent, source := send(conn, size, body)
	if source != nil {
		// The bytes of the file did not come: this says nothing of clamd.
		return files.Verdict{}, source
	}
	// clamd answers before the last byte when a limit of its own is reached, and closes the connection.
	answer, err := read(conn)
	if err != nil {
		return files.Verdict{}, fmt.Errorf("%w: clamd: %w", files.ErrScanner, errors.Join(sent, err))
	}
	result, ok := strings.CutPrefix(answer, "stream: ")
	switch {
	case ok && result == "OK" && sent == nil:
		return files.Verdict{}, nil
	case ok && strings.HasSuffix(result, " FOUND"):
		return files.Verdict{Refused: true, Name: safe(strings.TrimSuffix(result, " FOUND"))}, nil
	}
	return files.Verdict{}, fmt.Errorf("%w: clamd says %q", files.ErrScanner, safe(answer))
}

// send writes the body in the chunks of INSTREAM. source is an error of the body, and sent one of the connection.
func send(conn net.Conn, size int64, body io.Reader) (sent, source error) {
	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return err, nil
	}
	buffer := make([]byte, 4+chunk)
	for left := size; left > 0; {
		n := min(left, chunk)
		if _, err := io.ReadFull(body, buffer[4:4+n]); err != nil {
			return nil, err
		}
		binary.BigEndian.PutUint32(buffer, uint32(n))
		if _, err := conn.Write(buffer[:4+n]); err != nil {
			return err, nil
		}
		left -= n
	}
	_, err := conn.Write(make([]byte, 4))
	return err, nil
}

// Check asks clamd for its version, and tells when its signatures are older than OldSignatures.
//
// It also gives clamd a harmless file that is over its limits. By default clamd stops at a limit and calls the file clean,
// so malware behind the limit passes. A clamd that does so gives no answer that counts, and gets no file: Check fails
// with files.ErrScanner until the operator sets AlertExceedsMax.
func (c *Client) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	conn, err := c.dial(ctx, dialTime)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("zVERSION\x00")); err != nil {
		return fmt.Errorf("%w: clamd: %w", files.ErrScanner, err)
	}
	answer, err := read(conn)
	if err != nil {
		return fmt.Errorf("%w: clamd: %w", files.ErrScanner, err)
	}
	// ClamAV 1.5.1/27850/Sat Dec 26 09:24:51 2026; a clamd with no dated signatures gives only its version.
	parts := strings.SplitN(answer, "/", 3)
	if !strings.HasPrefix(answer, "ClamAV ") {
		return fmt.Errorf("%w: the answer is not one of clamd", files.ErrScanner)
	}
	probe := tooDeep()
	verdict, err := c.scan(ctx, int64(len(probe)), bytes.NewReader(probe))
	if err != nil {
		// A clamd with a high MaxRecursion runs out of its stack on such a file, and each person could send one.
		return fmt.Errorf("%w; it answers its version, but not an archive in 120 archives: its setting MaxRecursion must be at most 50", err)
	}
	if !verdict.Refused {
		return fmt.Errorf("%w: clamd calls a file clean that it did not check whole: its configuration needs the line AlertExceedsMax yes", files.ErrScanner)
	}
	if len(parts) < 3 {
		return errors.New("clamav: clamd does not tell the date of its signatures")
	}
	made, err := time.Parse(time.ANSIC, parts[2])
	if err != nil {
		return errors.New("clamav: clamd does not tell the date of its signatures")
	}
	if age := c.now().Sub(made); age > OldSignatures {
		return fmt.Errorf("clamav: the signatures of clamd are %d days old; new malware passes", int(age/(24*time.Hour)))
	}
	return nil
}

// tooDeep gives a harmless text in 120 zip archives, one in the other. That is over the limit of each clamd: its
// setting MaxRecursion ends at 100. The text is another one each time, because clamd keeps the hashes of clean files:
// a person who uploaded an inner archive of a fixed text would make it clean.
func tooDeep() []byte {
	data := make([]byte, 32)
	_, _ = rand.Read(data)
	for range 120 {
		var archive bytes.Buffer
		w := zip.NewWriter(&archive)
		// A write into memory gives no error.
		entry, _ := w.Create("a")
		_, _ = entry.Write(data)
		_ = w.Close()
		data = archive.Bytes()
	}
	return data
}

func (c *Client) dial(ctx context.Context, most time.Duration) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: dialTime}).DialContext(ctx, c.network, c.address)
	if err != nil {
		return nil, fmt.Errorf("%w: clamd is not there: %w", files.ErrScanner, err)
	}
	end := time.Now().Add(most)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(end) {
		end = deadline
	}
	if err := conn.SetDeadline(end); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", files.ErrScanner, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	return &watched{Conn: conn, stop: stop}, nil
}

// watched ends the watch of the context with the connection.
type watched struct {
	net.Conn
	stop func() bool
}

func (w *watched) Close() error {
	w.stop()
	return w.Conn.Close()
}

// read gives the one answer of clamd, which ends with a zero byte.
func read(conn net.Conn) (string, error) {
	answer, err := bufio.NewReader(io.LimitReader(conn, maxAnswer)).ReadString(0)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(answer, "\x00"), nil
}

// safe keeps the letters, digits and signs of the names of ClamAV, so an answer cannot write its own line in a log.
func safe(text string) string {
	out := strings.Map(func(r rune) rune {
		if r > ' ' && r < 0x7f || r == ' ' {
			return r
		}
		return '?'
	}, text)
	return out[:min(len(out), 200)]
}
