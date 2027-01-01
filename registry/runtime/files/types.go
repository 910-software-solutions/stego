package files

import (
	"bytes"
	"mime"
	"slices"
	"strings"
)

// Any is the word of the declaration that accepts each type of file (ST-DECL-INV116), and Binary the neutral type that
// a file gets when its first bytes show no type that this package knows.
const (
	Any    = "any"
	Binary = "application/octet-stream"
)

// SniffBytes is the most first bytes of a file that Type reads.
const SniffBytes = 64

// known are the media types that this package can check by the first bytes of a file, in the order that Type tries
// them. None of them is a page or a script: a browser runs none of them.
var known = []struct {
	name string
	fits func(head []byte) bool
}{
	{"image/jpeg", starts("\xff\xd8\xff")},
	{"image/png", starts("\x89PNG\r\n\x1a\n")},
	{"image/webp", riff("WEBP")},
	{"image/heic", brand("heic", "heix", "hevc", "heim", "heis", "hevm", "hevs", "mif1", "msf1")},
	{"video/mp4", brand("isom", "iso2", "iso3", "iso4", "iso5", "iso6", "iso7", "iso8", "iso9", "mp41", "mp42", "avc1", "hvc1", "M4V ", "M4VH", "M4VP", "MSNV", "XAVC")},
	{"video/quicktime", brand("qt  ")},
	{"application/pdf", starts("%PDF-")},
	{"audio/flac", starts("fLaC")},
	{"audio/wav", riff("WAVE")},
}

func starts(prefix string) func([]byte) bool {
	return func(head []byte) bool { return bytes.HasPrefix(head, []byte(prefix)) }
}

// riff tells a RIFF file of the form: RIFF, a size of four bytes, and the form.
func riff(form string) func([]byte) bool {
	return func(head []byte) bool {
		return len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == form
	}
}

// brand tells an ISO base media file, such as HEIC, MP4 or QuickTime, by the main brand of its first box: a size of four bytes, ftyp, and
// the brand. The standard library does not know HEIC.
func brand(brands ...string) func([]byte) bool {
	return func(head []byte) bool {
		return len(head) >= 12 && string(head[4:8]) == "ftyp" && slices.Contains(brands, string(head[8:12]))
	}
}

// endings are the endings of the names of the types that a file can have with no scan: a computer opens a file by its
// ending.
var endings = map[string]string{"video/mp4": ".mp4", "video/quicktime": ".mov"}

// Types gives the media types that a declaration may name: those that Type can check.
func Types() []string {
	out := make([]string, len(known))
	for i, k := range known {
		out[i] = k.name
	}
	return out
}

// Type gives the media type that the first bytes of a file show, or Binary when they show none that this package
// knows. It never takes the word of the client.
func Type(head []byte) string {
	for _, k := range known {
		if k.fits(head) {
			return k.name
		}
	}
	return Binary
}

// Accept gives the media type to store for a file with the first bytes head, whose client states the media type
// stated, for a field that declares the types declared; false refuses the file. For a list, the stated type must be
// one of the list and the first bytes must fit it. For Any, each file is accepted, and the type is what the first
// bytes show, whatever the client states (ST-DECL-INV116).
func Accept(declared []string, stated string, head []byte) (string, bool) {
	found := Type(head)
	if len(declared) == 1 && declared[0] == Any {
		return found, true
	}
	return found, found != Binary && slices.Contains(declared, found) && found == base(stated)
}

// Stated tells whether a client may send the media type stated to a field that declares the types declared, before its
// first byte is read.
func Stated(declared []string, stated string) bool {
	return (len(declared) == 1 && declared[0] == Any) || slices.Contains(declared, base(stated))
}

// base gives a media type in lower case with no parameter, or empty text for one that does not parse.
func base(stated string) string {
	name, _, err := mime.ParseMediaType(stated)
	if err != nil {
		return ""
	}
	return strings.ToLower(name)
}
