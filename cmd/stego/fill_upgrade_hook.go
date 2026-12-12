//go:build stegotesthook

package main

import (
	"fmt"
	"os"
)

// In a test build of stego (go build -tags stegotesthook), STEGO_TEST_FILL_UPGRADE_FAIL_WRITE names a fill whose
// temporary file stego fill upgrade fails to write, so that a test can check that a failed write leaves every manifest
// as it was and no temporary file, also as root, whom file permissions do not stop (ST-EXT-UC04-R05-T03). A product
// build holds no part of this file.
func init() {
	failing := os.Getenv("STEGO_TEST_FILL_UPGRADE_FAIL_WRITE")
	if failing == "" {
		return
	}
	fillUpgradeBeforeWrite = func(name string) error {
		if name == failing {
			return fmt.Errorf("the test build fails the write of the temporary file of %s", name)
		}
		return nil
	}
}
