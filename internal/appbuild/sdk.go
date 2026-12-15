package appbuild

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/910-software-solutions/stego/internal/compiler"
)

// archetypeSDK gives the Go SDK that a build of the service in module, at revision of the Git repository source,
// must use: the Go SDK pin of the service's archetype, which stego apply records in the generation state
// .stego/state.yaml (ST-SUP-INV08, ST-BLD-INV05). The build runs offline, so the pin comes from the revision and
// from no registry. It refuses a revision whose state records no pin, and a pin that is not the official release
// that this stego builds with (ST-VO48-C01).
func archetypeSDK(ctx context.Context, source, revision, module string) (Inventory, error) {
	statePath := ".stego/state.yaml"
	if module != "." {
		statePath = path.Join(module, statePath)
	}
	dir, err := os.MkdirTemp("", "stego-build-sdk-")
	if err != nil {
		return Inventory{}, err
	}
	defer os.RemoveAll(dir)
	snapshot := filepath.Join(dir, "source")
	if err := os.Mkdir(snapshot, 0o700); err != nil {
		return Inventory{}, err
	}
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	archive, err := os.OpenFile(filepath.Join(dir, "state.tar"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return Inventory{}, err
	}
	defer archive.Close()
	err = command(ctx, source, env, archive, maxFileBytes+(1<<20), "/usr/bin/git", "archive", "--format=tar", revision, "--", statePath)
	if err == nil {
		_, err = archive.Seek(0, io.SeekStart)
	}
	if err == nil {
		err = unpack(archive, snapshot)
	}
	if err != nil {
		return Inventory{}, fmt.Errorf("build: revision %s holds no generation state %s to read the Go SDK pin of the archetype from: %w", revision, statePath, err)
	}
	full := filepath.Join(snapshot, filepath.FromSlash(statePath))
	if _, err := os.Lstat(full); err != nil {
		return Inventory{}, fmt.Errorf("build: revision %s holds no generation state %s to read the Go SDK pin of the archetype from", revision, statePath)
	}
	state, err := compiler.LoadState(full)
	if err != nil {
		return Inventory{}, fmt.Errorf("build: %w", err)
	}
	if state.LastApplied == nil || state.LastApplied.Archetype == nil {
		return Inventory{}, fmt.Errorf("build: the generation state %s of revision %s names no archetype, so the build has no Go SDK pin", statePath, revision)
	}
	archetype := state.LastApplied.Archetype
	if archetype.GoSDK == nil {
		return Inventory{}, fmt.Errorf("build: the generation state %s of revision %s records no Go SDK pin of the archetype %s %s: run stego apply with a registry whose archetype pins go_sdk, and commit the state", statePath, revision, archetype.Name, archetype.Version)
	}
	sdk := *archetype.GoSDK
	if err := sdk.Validate(); err != nil {
		return Inventory{}, fmt.Errorf("build: the generation state %s of revision %s: archetype %s %s: %w", statePath, revision, archetype.Name, archetype.Version, err)
	}
	pin := Inventory{SHA256: sdk.SHA256, Files: sdk.Files, Bytes: sdk.Bytes}
	if sdk.Version != GoVersion {
		return Inventory{}, fmt.Errorf("build: the archetype %s %s pins the Go SDK %s; this stego builds only with the official release %s", archetype.Name, archetype.Version, sdk.Version, GoVersion)
	}
	if pin != sdkIdentity {
		return Inventory{}, fmt.Errorf("build: the archetype %s %s pins the Go SDK %s with files=%d bytes=%d SHA-256=%s, which is not the official release: its contents are files=%d bytes=%d SHA-256=%s", archetype.Name, archetype.Version, sdk.Version, pin.Files, pin.Bytes, pin.SHA256, sdkIdentity.Files, sdkIdentity.Bytes, sdkIdentity.SHA256)
	}
	return pin, nil
}

// checkSDK refuses a Go SDK whose contents differ from the pin, and names the inventory it found and the one the
// pin names. The inventory walk stops at the pin's file and byte counts, so a larger folder is refused without a
// full read.
func checkSDK(sdk string, pin Inventory) (Inventory, error) {
	if pin.SHA256 == "" {
		return Inventory{}, errors.New("build: no Go SDK pin to check the SDK against")
	}
	toolchain, _, err := inventory(sdk, pin.Files, pin.Bytes)
	if err != nil {
		return Inventory{}, fmt.Errorf("Go SDK %s is not the pinned official release: its inventory cannot be read (%v); expected files=%d bytes=%d SHA-256=%s", sdk, err, pin.Files, pin.Bytes, pin.SHA256)
	}
	if toolchain != pin {
		return Inventory{}, fmt.Errorf("Go SDK %s is not the pinned official release: found files=%d bytes=%d SHA-256=%s; expected files=%d bytes=%d SHA-256=%s", sdk, toolchain.Files, toolchain.Bytes, toolchain.SHA256, pin.Files, pin.Bytes, pin.SHA256)
	}
	return toolchain, nil
}
