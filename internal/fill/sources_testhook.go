//go:build stegotestmodules

package fill

import (
	"fmt"
	"os"
)

// A test build of stego (go build -tags stegotestmodules) takes the test module sources of UseTestModuleSources from
// its environment: STEGO_TEST_MODULE_PROXY, the file URL of the download folder of the checked module cache of
// localtest, and STEGO_TEST_MODULE_SUMS, the file of its checked go.sum lines. localtest.GoEnv gives both, so each run
// of a stego binary that a test builds runs its fill checks as the fill checks of the test binary do: with the checked
// cache and the checked lines, and no network (ST-STD-LOCAL-R03-T34). When neither is set, the test build takes the
// sources of a product build. A product build holds no part of this file, so no variable changes its sources.
func init() {
	proxy, sums := os.Getenv("STEGO_TEST_MODULE_PROXY"), os.Getenv("STEGO_TEST_MODULE_SUMS")
	if proxy == "" && sums == "" {
		return
	}
	if _, err := useTestModuleSources(proxy, sums); err != nil {
		// A test build that is given broken sources stops: it never falls back to the network.
		fmt.Fprintln(os.Stderr, "stego (test build): "+err.Error())
		os.Exit(2)
	}
}
