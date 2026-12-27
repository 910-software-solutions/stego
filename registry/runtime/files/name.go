package files

import (
	"mime"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// SafeName tells whether name is a safe name of a file, for a field with the format file_name (ST-DECL-EN03), and why
// not. It refuses and never changes a value, as each check of a field does. A safe name is not empty, is valid UTF-8
// in the normal form NFC, does not start or end with a space, is not . or .., and holds no / and no \, no control
// character, and no character that is not visible or that turns the direction of the text, with which a name can hide
// its true ending.
func SafeName(name string) (string, bool) {
	switch {
	case name == "" || !utf8.ValidString(name):
		return "is empty or not valid UTF-8", false
	case name == "." || name == "..":
		return "is . or ..", false
	case strings.ContainsAny(name, `/\`):
		return `holds a / or a \`, false
	case strings.TrimSpace(name) != name:
		return "starts or ends with a space", false
	}
	for _, r := range name {
		// Cc holds the control characters, and Cf the format characters: the marks and overrides of the direction, the
		// zero-width characters and the byte order mark. Two of Cf are part of a word or an emoji.
		if unicode.Is(unicode.Cc, r) || r == '\u2028' || r == '\u2029' || (unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d') {
			return "holds a control character or a character that is not visible", false
		}
	}
	if !norm.NFC.IsNormalString(name) {
		return "is not in the Unicode normal form NFC", false
	}
	return "", true
}

// DownloadName gives the name of a download of the file f, whose row gives the name, or empty text for none. A file that no
// provider checked is named by its type alone (ST-SUP-RC20-OC64): a computer opens a file by the ending of its name, so
// holiday.mp4.exe becomes holiday.mp4, and plan.zip becomes plan.mp4.
func DownloadName(f File, name string) string {
	ending := endings[f.mediaType]
	if f.Scan() != ScanTooLarge || ending == "" {
		return name
	}
	fits := func(name string) bool {
		return len(name) > len(ending) && strings.EqualFold(name[len(name)-len(ending):], ending)
	}
	if at := strings.LastIndexByte(name, '.'); !fits(name) && at >= 0 && isEnding(name[at+1:]) {
		name = name[:at]
	}
	switch {
	case fits(name):
		return name
	case strings.Trim(name, ". ") == "":
		return "video" + ending
	}
	return strings.TrimRight(name, ". ") + ending
}

// isEnding tells whether the text behind the last dot of a name is an ending: letters and digits, with a letter.
func isEnding(text string) bool {
	letter := false
	for _, r := range text {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
		letter = letter || unicode.IsLetter(r)
	}
	return letter
}

// Disposition gives the Content-Disposition of a download: attachment, and the name of the file when it is not empty
// (RFC 6266). mime.FormatMediaType quotes a name of plain characters and encodes each other one (RFC 2231), so no
// character of it can end the header. A name that it cannot write gives no name.
func Disposition(name string) string {
	if name != "" {
		if _, ok := SafeName(name); ok {
			if value := mime.FormatMediaType("attachment", map[string]string{"filename": name}); value != "" {
				return value
			}
		}
	}
	return "attachment"
}
