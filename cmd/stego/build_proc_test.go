package main

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/internal/appbuild"
	"github.com/910-software-solutions/stego/internal/appbuild/proxytest"
)

// standInMu lets one test at a time point the downloads of this process at its local module proxy and sum database
// (appbuild.UseTestModuleSources), which are global to the process: a second holder is refused. A test that runs in
// parallel starts its servers (moduleStandIns) without the lock, and holds it only for the in-process step that must
// take them (withStandIns), such as a stego build download; its offline builds run through the stego binary, which
// takes no stand-in, so they run while another test downloads.
var standInMu sync.Mutex

// moduleStandIns starts the local module proxy and sum database of proxytest with the modules mods, module@version, as
// localModuleSources does, and does not point the downloads of the process at them: withStandIns does, for one step.
func moduleStandIns(t *testing.T, mods ...string) *proxytest.Servers {
	t.Helper()
	return proxytest.Start(t, pinnedGo(t), checkedModules(t), mods...)
}

// runtimeStandIns starts the local stand-ins with each module that the go.sum of registry/runtime names, as
// runtimeModuleSources does, for withStandIns.
func runtimeStandIns(t *testing.T) *proxytest.Servers {
	t.Helper()
	return moduleStandIns(t, proxytest.ModulesOf(t, filepath.Join("..", "..", "registry", "runtime", "go.sum"))...)
}

// withStandIns runs step while the downloads and builds of this process take the servers in place of
// proxy.golang.org and sum.golang.org, and no other test of the binary holds them.
func withStandIns(t *testing.T, servers *proxytest.Servers, step func()) {
	t.Helper()
	standInMu.Lock()
	defer standInMu.Unlock()
	restore, err := appbuild.UseTestModuleSources(servers.ProxyURL, servers.SumDBKey, servers.SumDBURL)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	step()
}

// standInBuild runs stego build in process with the arguments, as capture does, while the downloads take the servers
// (withStandIns), and gives what it printed and its error.
func standInBuild(t *testing.T, servers *proxytest.Servers, args ...string) (string, error) {
	t.Helper()
	var printed string
	var err error
	withStandIns(t, servers, func() { printed, err = capture(t, runBuild, args...) })
	return printed, err
}
