package delivery

import (
	"strconv"
	"strings"
	"testing"
)

// The pins of the tests of ST-DLV-SP02 and ST-VO52-C01, written out here apart from the patterns of pin.go.
var (
	fullCommit = "0123456789abcdef0123456789abcdef01234567"
	fullDigest = "sha256:" + strings.Repeat("0123456789abcdef", 4)
	// loosePinValues are pins that do not pin: each names a tag, a branch, a short or a wrong-length commit, a
	// character that is not hexadecimal, a short digest, another digest algorithm, or nothing.
	loosePinValues = map[string]string{
		"tag v1.2.0":             "v1.2.0",
		"branch main":            "main",
		"branch refs/heads/main": "refs/heads/main",
		"short hash":             "0123456",
		"39-character hash":      fullCommit[:39],
		"41-character hash":      fullCommit + "8",
		"non-hexadecimal hash":   fullCommit[:39] + "g",
		"upper-case hash":        strings.ToUpper(fullCommit),
		"63-character sha256":    fullDigest[:len(fullDigest)-1],
		"sha512 digest":          "sha512:" + strings.Repeat("0123456789abcdef", 8),
		"empty pin":              "",
	}
)

// expressionLocations are references whose location holds '$', '{' or '}', so an expression that the CI provider
// evaluates, such as ${{ ... }}; each is refused at a commit and at a digest (security review sec-93 C1).
var expressionLocations = []string{
	"example/${{github.event.head_commit.message}}/.github/workflows/stego.yml@" + fullCommit,
	"quay.io/example/${{secrets.TOKEN}}@" + fullDigest,
	"example/$platform/stego.yml@" + fullCommit,
	"example/{platform/stego.yml@" + fullCommit,
	"example/platform}/stego.yml@" + fullDigest,
}

const (
	workflowLocation = "example/platform/.github/workflows/stego.yml"
	bundleLocation   = "quay.io/example/platform/stego-checks-bundle"
)

func TestPinnedReference(t *testing.T) {
	t.Run("ST-DLV-SP02-T A pipeline reference is pinned only by a full commit hash or a sha256 digest", func(t *testing.T) {
		// Only the 40-character commit and the 64-character sha256 digest pin a reference.
		for _, reference := range []string{workflowLocation + "@" + fullCommit, bundleLocation + "@" + fullDigest} {
			if !pinned(reference) {
				t.Errorf("the reference %q is not pinned", reference)
			}
		}
		for name, pin := range loosePinValues {
			for _, location := range []string{workflowLocation, bundleLocation} {
				if reference := location + "@" + pin; pinned(reference) {
					t.Errorf("%s: the reference %q is pinned", name, reference)
				}
			}
		}
		// A reference with no pin at all, or with no location before its pin, is not pinned either.
		for _, reference := range append([]string{workflowLocation, workflowLocation + ":latest", "@" + fullCommit, "a b@" + fullCommit}, expressionLocations...) {
			if pinned(reference) {
				t.Errorf("the reference %q is pinned", reference)
			}
		}
		// Only a digest pins a bundle: a Konflux reference at a commit is not pinned by digest.
		if !pinnedByDigest(bundleLocation+"@"+fullDigest) || pinnedByDigest(bundleLocation+"@"+fullCommit) {
			t.Errorf("only the sha256 digest pins a bundle by digest")
		}
	})

	t.Run("ST-VO52-C01-T A pipeline reference is accepted only by a full commit hash or a sha256 digest", func(t *testing.T) {
		for _, want := range []PinnedReference{{Location: workflowLocation, Pin: fullCommit}, {Location: bundleLocation, Pin: fullDigest}} {
			got, err := ParsePinnedReference(want.Location + "@" + want.Pin)
			if err != nil {
				t.Fatalf("the reference %s is refused: %v", want, err)
			}
			if got != want || got.String() != want.Location+"@"+want.Pin {
				t.Errorf("the reference %s reads as %+v", want, got)
			}
			if got.ByDigest() != strings.HasPrefix(want.Pin, "sha256:") {
				t.Errorf("the reference %s: by digest is %t", want, got.ByDigest())
			}
		}
		// Each loose pin is refused with a reason that names the pin, so that no record holds an unpinned reference.
		for name, pin := range loosePinValues {
			for _, location := range []string{workflowLocation, bundleLocation} {
				_, err := ParsePinnedReference(location + "@" + pin)
				if err == nil {
					t.Errorf("%s: the reference %s@%s is accepted", name, location, pin)
					continue
				}
				if !strings.Contains(err.Error(), "pin "+strconv.Quote(pin)) {
					t.Errorf("%s: the reason %q does not name the pin %q", name, err, pin)
				}
			}
		}
		// A reference with no '@' names no pin, and one with no location before its pin is refused as well.
		for _, reference := range append([]string{workflowLocation, "@" + fullCommit, "a b@" + fullCommit}, expressionLocations...) {
			if _, err := ParsePinnedReference(reference); err == nil {
				t.Errorf("the reference %q is accepted", reference)
			}
		}
	})
}
