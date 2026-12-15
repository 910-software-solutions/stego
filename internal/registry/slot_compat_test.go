package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedBufRefusals(t *testing.T) {
	t.Run("ST-SUP-UC08-R02-T05 A buf with the pinned sha256 but another version, a platform with no pin and a pin that does not parse are refused", func(t *testing.T) {
		// The embedded pin parses and pins the platforms of the CI image and of the developer workstations.
		pin := PinnedBuf()
		for _, platform := range []string{"Linux-x86_64", "Linux-aarch64", "Darwin-arm64", "Darwin-x86_64"} {
			if pin.SHA256[platform] == "" {
				t.Errorf("%s pins no sha256 for %s", BufPinFile, platform)
			}
		}
		if got := BufPlatform("linux", "arm64"); got != "Linux-aarch64" {
			t.Errorf("BufPlatform(linux, arm64) = %s", got)
		}
		if got := BufPlatform("darwin", "arm64"); got != "Darwin-arm64" {
			t.Errorf("BufPlatform(darwin, arm64) = %s", got)
		}
		for _, bad := range []string{"", "version 1.76.0\n", "version 1.76\nsha256 Linux-x86_64 " + strings.Repeat("a", 64) + "\n",
			"version 1.76.0\nversion 1.76.0\nsha256 Linux-x86_64 " + strings.Repeat("a", 64) + "\n",
			"version 1.76.0\nsha256 Linux-x86_64 " + strings.Repeat("a", 63) + "\n", "version 1.76.0\nsha256 Linux-x86_64 " + strings.Repeat("A", 64) + "\n"} {
			if _, err := ParseBufPin([]byte(bad)); err == nil {
				t.Errorf("ParseBufPin accepts %q", bad)
			}
		}

		// A program with the pinned sha256 that prints another version is refused, and so is one with the version but
		// another sha256.
		fake := filepath.Join(t.TempDir(), "buf")
		if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 1.75.0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(fake)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		test := BufPin{Version: "1.76.0", SHA256: map[string]string{"Linux-x86_64": hex.EncodeToString(sum[:])}}
		noLookup := func(string) (string, error) { return "", errors.New("no buf on PATH") }
		refused := func(err error, words ...string) {
			t.Helper()
			var bufErr *BufError
			if !errors.As(err, &bufErr) {
				t.Fatalf("got %v, want a refusal of the pinned buf", err)
			}
			for _, word := range append(words, "1.76.0", "ci/install-buf.sh", "STEGO_BUF", BufPinFile) {
				if !strings.Contains(err.Error(), word) {
					t.Errorf("the refusal does not name %q:\n%v", word, err)
				}
			}
		}
		_, err = openBuf(fake, noLookup, test, "Linux-x86_64")
		refused(err, "1.75.0", "not the pinned 1.76.0")
		test.Version = "1.75.0"
		runner, err := openBuf(fake, noLookup, test, "Linux-x86_64")
		if err != nil {
			t.Fatalf("a buf with the pinned sha256 and version is refused: %v", err)
		}
		runner.Close()
		test.Version = "1.76.0"
		_, err = openBuf(fake, noLookup, test, "Darwin-arm64")
		refused(err, "no sha256 for the platform Darwin-arm64")
		test.SHA256["Linux-x86_64"] = strings.Repeat("0", 64)
		_, err = openBuf(fake, noLookup, test, "Linux-x86_64")
		refused(err, "sha256")
		_, err = openBuf("", noLookup, test, "Linux-x86_64")
		refused(err, "PATH holds no buf")
		_, err = openBuf(filepath.Join(t.TempDir(), "absent"), noLookup, test, "Linux-x86_64")
		refused(err, "missing")
	})
}
