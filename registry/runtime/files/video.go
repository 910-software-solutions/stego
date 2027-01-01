package files

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// A file that is larger than the scanner of its field takes is a video in its form, from its first byte to its last one,
// or it is refused (ST-SUP-RP31-LC08). A file can be a video and something else too, and no check finds all that hides
// in the bytes of a picture. The check stops what it can: bytes behind the video, a shell with no film in it, and a file that
// also opens as an archive. It reads the form and not the content: who wants to can still put any bytes into the data of a
// small true video, so such a file keeps the mark too_large, and its download has the ending of a video.

// ErrForm is the class of a large file that is not a video in its form.
var ErrForm = errors.New("files: the file is not a video from its first byte to its last one")

// form is the check of the form of one file. feed takes the next bytes, of any number, and end tells whether the form is
// whole after the last one. The state between two bytes is its JSON: numbers only.
type form interface {
	feed(data []byte) error
	end() error
}

// forms are the types that have a check of their form, so the types of a file that no provider scans.
var forms = map[string]func(size int64) form{
	"video/mp4":       func(size int64) form { return &boxes{Size: size} },
	"video/quicktime": func(size int64) form { return &boxes{Size: size} },
}

// Videos gives the media types that a field may take without a scan above the most bytes of its provider.
func Videos() []string {
	var out []string
	for _, name := range Types() {
		if forms[name] != nil {
			out = append(out, name)
		}
	}
	return out
}

// The bounds of the form of a video: the bytes in boxes that a player passes over, the bytes of the first box, the first
// bytes of the file that must hold no head of an archive, and the last ones that must hold no end of one.
const (
	maxPassedOver = 64 << 20
	maxFirstBox   = 4 << 10
	archiveHead   = 1 << 20
	archiveTail   = endRecord + 1<<16
)

// boxes checks an ISO base media file (ISO/IEC 14496-12), which MP4 is, and a QuickTime file, which has the same form: a
// row of boxes, each with its length and its type. Some hold boxes again; the check goes into those that lead to the
// kind of a track.
type boxes struct {
	// Size is the size of the file, Off the bytes that came, and Skip the place up to which the bytes do not matter.
	Size, Off, Skip int64
	// Open are the ends of the boxes that hold the next one, and Kinds their types.
	Open  []int64
	Kinds []string
	// At is the place of the box whose head comes now, Had the bytes of the head that came, and Head their numbers.
	At   int64
	Had  int
	Head [3]uint64
	// PassedOver counts the bytes that a player passes over, and the rest is what the file has.
	PassedOver                    int64
	First, Film, Pictures, Medium bool
}

// inside are the boxes that the check goes into, by the box that holds them.
var inside = map[string]string{"moov": "", "trak": "moov", "mdia": "trak"}

// known boxes of the top level that a player needs, and those that it passes over. wide, skip and sefd are of Apple and
// Samsung; the others are registered (mp4ra.org).
var (
	neededBoxes = []string{"ftyp", "moov", "mdat", "moof"}
	passedBoxes = []string{"free", "skip", "wide", "uuid", "meta", "mfra", "sidx", "ssix", "styp", "pdin", "prft", "emsg", "sefd"}
)

func formError(at int64, why string) error { return fmt.Errorf("%w: %s at byte %d", ErrForm, why, at) }

func (b *boxes) feed(data []byte) error {
	for len(data) > 0 {
		if b.Off < b.Skip {
			n := min(b.Skip-b.Off, int64(len(data)))
			b.Off, data = b.Off+n, data[n:]
			continue
		}
		if b.Had == 0 {
			b.close()
			b.At = b.Off
			if n := len(b.Open); n > 0 && b.Open[n-1]-b.Off < 8 {
				// QuickTime can end a box of boxes with a few zero bytes.
				b.Skip = b.Open[n-1]
				continue
			}
		}
		b.Head[b.Had/8] = b.Head[b.Had/8]<<8 | uint64(data[0])
		b.Had, b.Off, data = b.Had+1, b.Off+1, data[1:]
		if err := b.head(); err != nil {
			return err
		}
	}
	return nil
}

// close leaves each box that ends here.
func (b *boxes) close() {
	for n := len(b.Open); n > 0 && b.Off >= b.Open[n-1]; n-- {
		b.Open, b.Kinds = b.Open[:n-1], b.Kinds[:n-1]
	}
}

// head reads the head of a box once its bytes are there.
func (b *boxes) head() error {
	if b.Had < 8 {
		return nil
	}
	length, kind, head := int64(b.Head[0]>>32), string(binary.BigEndian.AppendUint32(nil, uint32(b.Head[0]))), int64(8)
	limit, holder := b.Size, ""
	if n := len(b.Open); n > 0 {
		limit, holder = b.Open[n-1], b.Kinds[n-1]
	}
	if length == 1 {
		// The length has 64 bits and follows the type.
		if b.Had < 16 {
			return nil
		}
		if head = 16; b.Head[1] > uint64(b.Size) {
			return formError(b.At, "a box is longer than the file")
		}
		length = int64(b.Head[1])
	} else if length == 0 {
		// The last box of a file can go to its end.
		if holder == "" && kind != "mdat" {
			return formError(b.At, "a box with no length")
		}
		length = limit - b.At
	}
	if length < head || length > limit-b.At {
		return formError(b.At, "a box that ends at a wrong place")
	}
	if holder == "mdia" && kind == "hdlr" && head == 8 && length >= 24 {
		// The kind of the track is the third number of four bytes in the box.
		if b.Had < 20 {
			return nil
		}
		b.Pictures = b.Pictures || uint32(b.Head[2]) == binary.BigEndian.Uint32([]byte("vide"))
	}
	b.Had, b.Head = 0, [3]uint64{}
	if holder == "" {
		if err := b.top(kind, length); err != nil {
			return err
		}
	}
	if from, ok := inside[kind]; ok && from == holder {
		b.Open, b.Kinds = append(b.Open, b.At+length), append(b.Kinds, kind)
		return nil
	}
	b.Skip = b.At + length
	return nil
}

// top takes one box of the top level.
func (b *boxes) top(kind string, length int64) error {
	switch {
	case (kind == "ftyp") != (b.At == 0):
		return formError(b.At, "the type of the file is not its first box, one time")
	case kind == "ftyp" && length > maxFirstBox, kind == "moov" && b.Film:
		return formError(b.At, "a box that is too large, or there two times")
	case slices.Contains(passedBoxes, kind):
		if b.PassedOver += length; b.PassedOver > maxPassedOver {
			return formError(b.At, "too many bytes that a player passes over")
		}
	case !slices.Contains(neededBoxes, kind):
		return formError(b.At, "a box that is not known")
	}
	b.First, b.Film, b.Medium = true, b.Film || kind == "moov", b.Medium || kind == "mdat" && length > 16
	return nil
}

func (b *boxes) end() error {
	b.close()
	if b.Off != b.Size || b.Had != 0 || b.Skip > b.Off || len(b.Open) > 0 {
		return formError(b.Off, "the end in the middle of a box")
	}
	if !b.First || !b.Film || !b.Pictures || !b.Medium {
		return formError(b.Off, "no film with a picture track and its data")
	}
	return nil
}

// shape is the check of the bytes of one large file: the form of its type, and no archive that begins near its start or
// ends at its end. The caller gives it the first archiveHead bytes, or the whole file, in the first call of write.
type shape struct {
	form      form
	size, off int64
	// mark counts the bytes of endOfZIP that came one after the other.
	mark int
}

// shapeState is what a shape keeps between two requests of an upload: numbers only.
type shapeState struct {
	Form json.RawMessage `json:"form"`
	Mark int             `json:"mark"`
}

func newShape(mediaType string, size int64) (*shape, error) {
	begin := forms[mediaType]
	if begin == nil {
		return nil, formError(0, "a type with no form")
	}
	return &shape{form: begin(size), size: size}, nil
}

// state gives the numbers of the shape, and resume goes on from them at the byte off.
func (s *shape) state() ([]byte, error) {
	text, err := json.Marshal(s.form)
	if err != nil {
		return nil, err
	}
	return json.Marshal(shapeState{Form: text, Mark: s.mark})
}

func (s *shape) resume(state []byte, off int64) error {
	var at shapeState
	if err := json.Unmarshal(state, &at); err != nil || json.Unmarshal(at.Form, s.form) != nil || at.Mark < 0 || at.Mark >= len(endOfZIP) {
		return fmt.Errorf("%w: the numbers of the form do not read", ErrOpen)
	}
	s.off, s.mark = off, at.Mark
	return nil
}

func (s *shape) write(data []byte) error {
	if s.off == 0 {
		if err := noArchiveAtStart(data); err != nil {
			return err
		}
	}
	if err := s.form.feed(data); err != nil {
		return err
	}
	return s.noArchiveAtEnd(data)
}

func (s *shape) end() error { return s.form.end() }

// archives are the first bytes of the files that a program also finds behind other bytes near the start of a file.
var archives = [][]byte{[]byte("%PDF-"), []byte("Rar!\x1a\x07"), []byte("7z\xbc\xaf\x27\x1c")}

func noArchiveAtStart(first []byte) error {
	first = first[:min(len(first), archiveHead)]
	for _, mark := range archives {
		if at := bytes.Index(first, mark); at >= 0 {
			return formError(int64(at), "the head of an archive or a document")
		}
	}
	return nil
}

// endOfZIP begins the record at the end of a ZIP file, which has endRecord bytes and then a comment of at most 64 KiB. A
// program finds a ZIP file from there, whatever is before it. Java programs and Office files are ZIP files too.
const (
	endOfZIP  = "PK\x05\x06"
	endRecord = 22
)

// noArchiveAtEnd looks for the end of a ZIP file in the last archiveTail bytes. It does not look at the length of the
// comment, because some programs do not look at it.
func (s *shape) noArchiveAtEnd(data []byte) error {
	from := max(0, s.size-archiveTail-s.off)
	base := s.off
	s.off += int64(len(data))
	for i := from; i < int64(len(data)); i++ {
		switch data[i] {
		case endOfZIP[s.mark]:
			s.mark++
		case endOfZIP[0]:
			s.mark = 1
		default:
			s.mark = 0
		}
		if s.mark == len(endOfZIP) {
			s.mark = 0
			if at := base + i + 1 - int64(len(endOfZIP)); s.size-at >= endRecord {
				return formError(at, "the end of a ZIP file")
			}
		}
	}
	return nil
}
