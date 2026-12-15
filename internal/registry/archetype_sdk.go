package registry

import (
	"errors"
	"fmt"
	"regexp"
)

// GoSDKPin is one official Go SDK release (ST-VO48): its version and the inventory of its contents, which is the
// SHA-256 digest of the ordered list of its files with their digests and executable bits, its file count and its
// byte count. An archetype pins exactly one (ST-SUP-INV08), and a build of a service of the archetype uses that SDK
// and refuses any other (ST-BLD-INV05).
type GoSDKPin struct {
	Version string `yaml:"version"`
	SHA256  string `yaml:"sha256"`
	Files   int    `yaml:"files"`
	Bytes   int64  `yaml:"bytes"`
}

// goRelease matches the version of a stable official Go release, such as go1.26.12. A beta, a release candidate or
// a development build is not a release that an archetype pins.
var goRelease = regexp.MustCompile(`^go1\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?$`)

// sdkDigest matches a lowercase SHA-256 digest.
var sdkDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate enforces the form of ST-VO48-C01: the pin names a stable official Go release and the digest, the file
// count and the byte count of that release's contents. Each error names the missing or wrong part of the pin.
func (p GoSDKPin) Validate() error {
	if p.Version == "" {
		return errors.New("go_sdk.version is missing: a Go SDK pin names an official Go release such as go1.26.12")
	}
	if !goRelease.MatchString(p.Version) {
		return fmt.Errorf("go_sdk.version %q is not a stable official Go release such as go1.26.12", p.Version)
	}
	if p.SHA256 == "" {
		return errors.New("go_sdk.sha256 is missing: a Go SDK pin names the digest of the release's contents")
	}
	if !sdkDigest.MatchString(p.SHA256) {
		return fmt.Errorf("go_sdk.sha256 %q is not a lowercase SHA-256 digest", p.SHA256)
	}
	if p.Files < 1 {
		return errors.New("go_sdk.files is missing: a Go SDK pin names the number of files of the release's contents")
	}
	if p.Bytes < 1 {
		return errors.New("go_sdk.bytes is missing: a Go SDK pin names the number of bytes of the release's contents")
	}
	return nil
}

// checkGoSDKPin enforces ST-SUP-INV08 at load: an archetype pins exactly one official Go SDK, by version and
// contents digest. The YAML decoder refuses a second go_sdk key, and a go_sdk value that is a list. Each error names
// the archetype.
func checkGoSDKPin(a *Archetype) error {
	if a.GoSDK == nil {
		return fmt.Errorf("archetype %s %s pins no Go SDK: add go_sdk with its version, sha256, files and bytes", a.Name, a.Version)
	}
	if err := a.GoSDK.Validate(); err != nil {
		return fmt.Errorf("archetype %s %s: %w", a.Name, a.Version, err)
	}
	return nil
}
