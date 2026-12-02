package delivery

import (
	"fmt"
	"regexp"
	"strings"
)

// PinnedReference is a reference to shared pipeline code that cannot move (ST-VO52): the location of a workflow
// file or of a bundle repository, and its pin, a full 40-character commit or a sha256 OCI digest, never a tag, a
// branch or a short commit (ST-VO52-C01).
type PinnedReference struct {
	Location string
	Pin      string
}

var (
	// commitPin is a full commit: 40 lower-case hexadecimal characters.
	commitPin = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// digestPin is a sha256 OCI digest: sha256: and 64 lower-case hexadecimal characters.
	digestPin = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// pinLocation is the location before the pin: printable characters with no space, no '@' and no '$', '{' or
	// '}', so that no location holds an expression that the CI provider evaluates, such as ${{ ... }} (as
	// signerText, ST-DLV-Q16 (A)).
	pinLocation = regexp.MustCompile(`^[\x21-\x23\x25-\x3f\x41-\x7a\x7c\x7e]{1,512}$`)
)

// ParsePinnedReference reads a reference written as <location>@<pin> and refuses it, with a reason that names the
// pin, unless the pin is a full 40-character commit or a sha256 digest (ST-VO52-C01).
func ParsePinnedReference(reference string) (PinnedReference, error) {
	at := strings.LastIndexByte(reference, '@')
	if at < 0 {
		return PinnedReference{}, fmt.Errorf("the pipeline reference %q names no pin after '@'", reference)
	}
	ref := PinnedReference{Location: reference[:at], Pin: reference[at+1:]}
	if !pinLocation.MatchString(ref.Location) {
		return PinnedReference{}, fmt.Errorf("the pipeline reference %q names no location before its pin %q", reference, ref.Pin)
	}
	if !commitPin.MatchString(ref.Pin) && !digestPin.MatchString(ref.Pin) {
		return PinnedReference{}, fmt.Errorf("the pin %q of the pipeline reference %s is not a full 40-character commit or a sha256 digest", ref.Pin, ref.Location)
	}
	return ref, nil
}

// String gives the reference as <location>@<pin>.
func (r PinnedReference) String() string { return r.Location + "@" + r.Pin }

// ByDigest tells if the reference is pinned by a sha256 digest, as a bundle is.
func (r PinnedReference) ByDigest() bool { return digestPin.MatchString(r.Pin) }

// pinned tells if a pipeline reference names a full 40-character commit or a sha256 OCI digest (ST-DLV-SP02).
func pinned(reference string) bool {
	_, err := ParsePinnedReference(reference)
	return err == nil
}

// pinnedByDigest tells if a pipeline reference is pinned by a sha256 OCI digest, as a Konflux bundle must be.
func pinnedByDigest(reference string) bool {
	ref, err := ParsePinnedReference(reference)
	return err == nil && ref.ByDigest()
}

// pinnedFor tells if a pipeline reference is pinned by the kind of pin that the CI provider takes: a full commit
// on the hosted CI provider, whose uses and checks name a repository at a commit, and a sha256 digest on Konflux,
// whose bundles are OCI artifacts. Any other provider takes no pin.
func pinnedFor(provider, reference string) bool {
	ref, err := ParsePinnedReference(reference)
	if err != nil {
		return false
	}
	switch provider {
	case GitHubActions:
		return commitPin.MatchString(ref.Pin)
	case Konflux:
		return ref.ByDigest()
	}
	return false
}
