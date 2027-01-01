package files

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
)

// box gives one box of an MP4 or a QuickTime file.
func box(kind string, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(8+len(body))), kind...), body...)
}

// wideBox gives one box whose length has 64 bits.
func wideBox(kind string, body []byte) []byte {
	out := append(binary.BigEndian.AppendUint32(nil, 1), kind...)
	return append(binary.BigEndian.AppendUint64(out, uint64(16+len(body))), body...)
}

// openBox gives a box that goes to the end of the file.
func openBox(kind string, body []byte) []byte {
	return append(append(make([]byte, 4), kind...), body...)
}

func trackOf(kind string) []byte {
	return box("trak", box("tkhd", make([]byte, 84)), box("mdia", box("mdhd", make([]byte, 24)), box("hdlr", make([]byte, 8), []byte(kind), make([]byte, 13)), box("minf", make([]byte, 40))))
}

var (
	typeBox  = box("ftyp", []byte("isom\x00\x00\x02\x00isomiso2avc1mp41"))
	filmBox  = box("moov", box("mvhd", make([]byte, 100)), trackOf("soun"), trackOf("vide"), box("udta", make([]byte, 30)))
	dataBox  = box("mdat", bytes.Repeat([]byte{0x65, 0x88}, 300))
	appleBox = box("ftyp", []byte("qt  \x00\x00\x00\x00qt  "))
)

// checkForm gives the file to a shape in two parts that end at cut, with the numbers of the shape stored between them.
func checkForm(mediaType string, data []byte, cut int) error {
	s, err := newShape(mediaType, int64(len(data)))
	if err != nil {
		return err
	}
	if err := s.write(data[:cut]); err != nil {
		return err
	}
	state, err := s.state()
	if err != nil {
		return err
	}
	again, err := newShape(mediaType, int64(len(data)))
	if err != nil {
		return err
	}
	if err := errors.Join(again.resume(state, int64(cut)), again.write(data[cut:])); err != nil {
		return err
	}
	return again.end()
}

func TestVideoForm(t *testing.T) {
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	t.Run("ST-SUP-RP31-LC08-T01 Each form of a video passes, also when its bytes stop and go on at each place", func(t *testing.T) {
		for name, data := range map[string][]byte{
			"the film at the front":        join(typeBox, filmBox, box("free", make([]byte, 8)), dataBox),
			"the film at the end":          join(typeBox, dataBox, filmBox),
			"in parts":                     join(typeBox, filmBox, box("sidx", make([]byte, 20)), box("moof", make([]byte, 60)), dataBox, box("moof", make([]byte, 60)), dataBox, box("mfra", make([]byte, 16))),
			"data to the end":              join(typeBox, filmBox, openBox("mdat", dataBox)),
			"a long length":                join(typeBox, wideBox("mdat", dataBox), filmBox),
			"a phone of Apple":             join(appleBox, box("wide"), dataBox, box("moov", trackOf("vide"), trackOf("soun"), make([]byte, 4))),
			"a phone of Samsung":           join(typeBox, dataBox, filmBox, box("sefd", make([]byte, 40))),
			"the letters PK far from ends": join(typeBox, filmBox, box("mdat", []byte("PK\x05\x06"), make([]byte, archiveTail+4))),
			"PK as the last bytes":         join(typeBox, filmBox, box("mdat", make([]byte, 90), []byte("PK\x05\x06"), make([]byte, 17))),
		} {
			mediaType := Type(data)
			step := max(1, len(data)/2000)
			for cut := 0; cut <= len(data); cut += step {
				if cut > 0 && cut < len(data) && len(data) > archiveHead {
					continue
				}
				if err := checkForm(mediaType, data, cut); err != nil {
					t.Fatalf("%s with a stop at %d of %d: %v", name, cut, len(data), err)
				}
			}
		}
		if got := Videos(); !slices.Equal(got, []string{"video/mp4", "video/quicktime"}) {
			t.Errorf("the videos are %v", got)
		}
		for _, name := range Videos() {
			if endings[name] == "" {
				t.Errorf("a file of %s has no ending", name)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC08-T02 A file that is no whole video, that has bytes behind it, or that is an archive or a document too is refused, also when its bytes stop at each place", func(t *testing.T) {
		zip := append([]byte("PK\x05\x06"), make([]byte, 18)...)
		for name, c := range map[string]struct {
			data []byte
			why  string
		}{
			"bytes behind the last box":     {join(typeBox, filmBox, dataBox, []byte("#!/bin/sh\necho")), "wrong place"},
			"a few bytes behind it":         {join(typeBox, filmBox, dataBox, []byte("evil")), "middle of a box"},
			"a box longer than the file":    {join(typeBox, filmBox, dataBox[:len(dataBox)-1]), "wrong place"},
			"a long box that ends too late": {join(typeBox, filmBox, append(append(binary.BigEndian.AppendUint32(nil, 1), "mdat\xff\xff\xff\xff\xff\xff\xff\xff"...), dataBox...)), "longer than the file"},
			"a box that is not known":       {join(typeBox, filmBox, dataBox, box("evil", make([]byte, 90))), "not known"},
			"no picture":                    {join(typeBox, box("moov", trackOf("soun")), dataBox), "no film"},
			"no film":                       {join(typeBox, dataBox), "no film"},
			"no data":                       {join(typeBox, filmBox), "no film"},
			"two films":                     {join(typeBox, filmBox, filmBox, dataBox), "two times"},
			"two types":                     {join(typeBox, filmBox, typeBox, dataBox), "first box"},
			"a picture outside a film":      {join(typeBox, box("free", trackOf("vide")), box("moov", trackOf("soun")), dataBox), "no film"},
			"an open box with no data":      {join(typeBox, filmBox, dataBox, openBox("free", make([]byte, 9))), "no length"},
			"a box over the end of its own": {join(typeBox, box("moov", trackOf("vide"), binary.BigEndian.AppendUint32(nil, 900), []byte("udta")), dataBox), "wrong place"},
			"a ZIP file in the last box":    {join(typeBox, filmBox, box("mdat", make([]byte, 90), []byte("PK\x03\x04"), zip)), "ZIP"},
			"a ZIP file with a comment":     {join(typeBox, filmBox, box("mdat", zip, make([]byte, 1<<16-9))), "ZIP"},
			"a document at the front":       {join(typeBox, box("free", []byte("%PDF-1.7")), filmBox, dataBox), "head of an archive"},
			"a RAR file at the front":       {join(typeBox, box("free", []byte("Rar!\x1a\x07\x01\x00")), filmBox, dataBox), "head of an archive"},
			"a 7-Zip file at the front":     {join(typeBox, box("free", []byte("7z\xbc\xaf\x27\x1c")), filmBox, dataBox), "head of an archive"},
		} {
			step := max(1, len(c.data)/500)
			for cut := 0; cut <= len(c.data); cut += step {
				if cut > 0 && cut < len(c.data) && c.why == "head of an archive" {
					// The first part of a large file holds more than the bytes that this check reads.
					continue
				}
				if err := checkForm("video/mp4", c.data, cut); !errors.Is(err, ErrForm) || !strings.Contains(err.Error(), c.why) {
					t.Fatalf("%s with a stop at %d of %d gave %v, want %q", name, cut, len(c.data), err, c.why)
				}
			}
		}
		// The bytes that a player passes over count together, and a large box needs no byte of its own here.
		b := &boxes{Size: 1 << 40}
		if err := b.feed(join(typeBox, binary.BigEndian.AppendUint32(nil, maxPassedOver-7), []byte("free"))); err != nil {
			t.Fatal(err)
		}
		b.Off = b.Skip
		if err := b.feed(box("skip")); !errors.Is(err, ErrForm) {
			t.Errorf("more than 64 MiB that a player passes over gave %v", err)
		}
		if _, err := newShape("application/pdf", 10); !errors.Is(err, ErrForm) {
			t.Errorf("a document as a large file gave %v", err)
		}
	})
}
