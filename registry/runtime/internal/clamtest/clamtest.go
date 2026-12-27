// Package clamtest starts a real clamd for the tests of the scan of files. Its one signature finds the harmless text
// Marker, so no test holds, stores or sends a file that a virus scanner of its machine stops.
package clamtest

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

// Image is the pinned clamd of the tests: clamav/clamav:1.5_base, which has no signatures, by the digest of its
// multi-platform index.
const Image = "docker.io/clamav/clamav:1.5_base@sha256:ee425afd8686954aa1cb6588d92d38ede7b26323e8a1c16b4a9fa1d05032463a"

// Marker is the text that the signature of the tests finds, under the name Signature.
const (
	Marker    = "stego scan test: refuse this file"
	Signature = "Stego.Test.Marker"
)

// Megabytes is the most of a file that this clamd takes.
const Megabytes = 2

// startTime is the time that the container has to pull its image and become ready.
const startTime = 3 * time.Minute

// Start gives the address of a clamd for one test, which the cleanup of the test removes. Its configuration ends with
// the lines, or with the one that a service needs, AlertExceedsMax yes, when there are none. The container runs with
// podman when podman can start it, else with docker, with no privilege and no capability, as a user that is not root,
// with a read-only root file system, 512 MiB of memory, one CPU and 64 processes, and its port on 127.0.0.1 only. The
// TestMain of the package calls pgtest.Main, which removes the container also when the test binary is killed.
func Start(t *testing.T, lines ...string) string {
	t.Helper()
	if len(lines) == 0 {
		lines = []string{"AlertExceedsMax yes"}
	}
	dir := t.TempDir()
	for name, text := range map[string]string{
		"test.ndb": Signature + ":0:*:" + hex.EncodeToString([]byte(Marker)) + "\n",
		"clamd.conf": fmt.Sprintf("Foreground yes\nTCPSocket 3310\nTCPAddr 0.0.0.0\nDatabaseDirectory /etc/clamtest\nTemporaryDirectory /tmp\nStreamMaxLength %dM\nMaxFileSize %dM\nMaxScanSize %dM\nMaxThreads 4\n%s\n",
			Megabytes, Megabytes, 4*Megabytes, strings.Join(lines, "\n")),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil { // #nosec G306 -- the container reads it as another user.
			t.Fatal(err)
		}
	}
	var failed []string
	for _, tool := range []string{"podman", "docker"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		address, err := run(t, path, dir)
		if err == nil {
			return address
		}
		failed = append(failed, err.Error())
	}
	if len(failed) == 0 {
		if os.Getenv(pgtest.NoContainersVariable) == "1" {
			t.Skip("clamtest: neither podman nor docker is on PATH (" + pgtest.NoContainersVariable + "=1)")
		}
		failed = []string{"neither podman nor docker is on PATH"}
	}
	t.Fatal("clamtest: start clamd: " + strings.Join(failed, "; then: "))
	return ""
}

func run(t *testing.T, tool, dir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startTime)
	defer cancel()
	name := "stego-clamtest-" + pgtest.Suffix()
	pgtest.Reap(tool, name)
	out, err := exec.CommandContext(ctx, tool, "run", "--detach", "--name", name, // #nosec G204 -- a test starts its own container.
		"--memory", "512m", "--cpus", "1", "--pids-limit", "64", "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--read-only", "--user", "1000:1000",
		"--tmpfs", "/tmp:rw,size=64m,mode=1777", "--volume", dir+":/etc/clamtest:ro,z", "--publish", "127.0.0.1::3310",
		"--entrypoint", "clamd", Image, "--config-file=/etc/clamtest/clamd.conf").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command(tool, "rm", "--force", name).Run() })      // #nosec G204 -- as above.
	port, err := exec.CommandContext(ctx, tool, "port", name, "3310/tcp").Output() // #nosec G204 -- as above.
	if err != nil {
		return "", fmt.Errorf("read the port: %w", err)
	}
	address, _, _ := strings.Cut(strings.TrimSpace(string(port)), "\n")
	for {
		if answers(address) {
			return address, nil
		}
		select {
		case <-ctx.Done():
			logs, _ := exec.Command(tool, "logs", "--tail", "20", name).CombinedOutput() // #nosec G204 -- as above.
			return "", fmt.Errorf("clamd did not answer: %s", logs)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func answers(address string) bool {
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("zPING\x00")); err != nil {
		return false
	}
	answer := make([]byte, 5)
	n, _ := conn.Read(answer)
	return strings.HasPrefix(string(answer[:n]), "PONG")
}
