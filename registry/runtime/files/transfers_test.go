package files

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"
	"time"
)

func TestTransfers(t *testing.T) {
	t.Run("ST-SUP-RC20-OC65-T05 A pod has a bounded number of places, one principal a part of them, and a command with many bytes takes more than one", func(t *testing.T) {
		p, err := newTransfers(0, 0, math.MaxInt64)
		if err != nil {
			t.Fatal(err)
		}
		var releases []func()
		for i := range DefaultTransfers {
			release := p.Take(string(rune('a'+i/DefaultTransfersEach)), 0)
			if release == nil {
				t.Fatalf("the transfer %d got no place", i)
			}
			releases = append(releases, release)
		}
		if p.Take("z", 0) != nil {
			t.Error("a pod with no free place gave one")
		}
		releases[0]()
		releases[0]()
		if p.Take("b", 0) != nil {
			t.Error("a principal got a fifth place")
		}
		z := p.Take("z", 0)
		if z == nil || p.Take("y", 0) != nil {
			t.Error("a place that was given back two times counts two times, or not at all")
		}
		for _, release := range append(releases, z) {
			release()
		}
		if p.taken != 0 || len(p.by) != 0 {
			t.Errorf("%d places are taken after the last release, by %v", p.taken, p.by)
		}
		many := p.Take("a", 9<<20)
		if many == nil || p.taken != 3 || p.Take("a", 9<<20) != nil {
			t.Errorf("9 MiB take %d places, want 3 of the 4 of one principal", p.taken)
		}
		many()
		if one, err := newTransfers(2, 1, math.MaxInt64); err != nil || one.Take("a", 16<<20) == nil {
			t.Error("a command of the largest size never gets a place in a deployment with one place for a principal")
		}
	})

	t.Run("ST-SUP-RC20-OC65-T06 A start with a number of transfers that is out of range, or that the memory limit cannot hold, is refused", func(t *testing.T) {
		const pod = 384 << 20
		for _, c := range []struct {
			all, each int
			memory    int64
			ok        bool
		}{{0, 0, pod, true}, {24, 24, pod, true}, {25, 4, pod, false}, {256, 4, math.MaxInt64, true}, {257, 4, math.MaxInt64, false},
			{-1, 0, math.MaxInt64, false}, {4, 5, math.MaxInt64, false}, {4, -1, math.MaxInt64, false}, {2, 0, math.MaxInt64, true}} {
			if _, err := newTransfers(c.all, c.each, c.memory); (err == nil) != c.ok {
				t.Errorf("%d places, %d for each, in %d bytes gave %v", c.all, c.each, c.memory, err)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T07 A transfer gets 30 seconds and one second for each 64 KiB, and a body that ends early is no whole piece", func(t *testing.T) {
		for bytes, want := range map[int64]time.Duration{0: 30 * time.Second, 1: 31 * time.Second, 64 << 10: 31 * time.Second, 10 << 20: 190 * time.Second} {
			if got := TransferTime(bytes); got != want {
				t.Errorf("%d bytes get %v, want %v", bytes, got, want)
			}
		}
		buffer := make([]byte, 4)
		if _, err := ReadPiece(bytes.NewReader(nil), buffer, 6); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("no byte gave %v", err)
		}
		if _, err := ReadPiece(bytes.NewReader([]byte("ab")), buffer, 6); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("half a piece gave %v", err)
		}
		if piece, err := ReadPiece(bytes.NewReader([]byte("abc")), buffer, 2); err != nil || string(piece) != "ab" {
			t.Errorf("the last piece is %q, %v", piece, err)
		}
	})
}
