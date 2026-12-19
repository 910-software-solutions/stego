package pgtest

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeTool writes a tool that records its arguments, one call to a line, in the file calls of its folder.
func fakeTool(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	tool, calls := filepath.Join(dir, "tool"), filepath.Join(dir, "calls")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho \"$@\" >> \""+calls+"\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return tool, calls
}

func TestReap(t *testing.T) {
	t.Run("ST-STD-LOCAL-R05-T02 A container of an image with no time limit is removed when the tests end and when the test binary is killed", func(t *testing.T) {
		// waitCall waits for the one call of the tool, with no bound of its own (-test.timeout).
		waitCall := func(calls, want string) {
			t.Helper()
			for {
				data, err := os.ReadFile(calls)
				if err == nil && strings.HasSuffix(string(data), "\n") {
					if got := strings.TrimSpace(string(data)); got != want {
						t.Fatalf("the reaper called the tool with %q, want %s", got, want)
					}
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		// Main's path: remove removes each container and then each network that Reap and ReapNetwork took, and
		// stops their reapers, so no reaper outlives a clean exit and calls the tool again.
		tool, calls := fakeTool(t)
		Reap(tool, "spicedb-a")
		ReapNetwork(tool, "net-a")
		mu.Lock()
		took := append([]reapedContainer(nil), reaped...)
		mu.Unlock()
		remove()
		for _, r := range took {
			if r.reaper == nil {
				t.Fatalf("no reaper started for the %s %s", r.kind, r.name)
			}
			<-r.reaper.ended
		}
		if data, err := os.ReadFile(calls); err != nil || strings.TrimSpace(string(data)) != "rm --force spicedb-a\nnetwork rm net-a" {
			t.Fatalf("remove and the reapers called the tool with %q, %v; want the container and then the network, once each", data, err)
		}

		// The killed path: the end of the binary closes the write end of the pipe, and only then does the reaper remove
		// the container. It is in a process group of its own, so a kill of the group of the binary does not take it.
		tool, calls = fakeTool(t)
		r, err := reap(kindContainer, tool, "spicedb-b")
		if err != nil {
			t.Fatal(err)
		}
		if group, err := syscall.Getpgid(r.pid); err != nil || group != r.pid || group == syscall.Getpgrp() {
			t.Fatalf("the reaper is in the process group %d (%v), want one of its own, not %d", group, err, syscall.Getpgrp())
		}
		if _, err := os.Stat(calls); !os.IsNotExist(err) {
			t.Fatalf("the reaper called the tool while the binary runs: %v", err)
		}
		_ = r.stop.Close()
		waitCall(calls, "rm --force spicedb-b")
		<-r.ended

		// A removal that fails leaves the reaper, which removes the object when the binary ends (security review of PR
		// #429, L3).
		dir := t.TempDir()
		failing, failed := filepath.Join(dir, "tool"), filepath.Join(dir, "calls")
		if err := os.WriteFile(failing, []byte("#!/bin/sh\necho \"$@\" >> \""+failed+"\"\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		Reap(failing, "spicedb-c")
		mu.Lock()
		kept := reaped[len(reaped)-1].reaper
		mu.Unlock()
		remove()
		select {
		case <-kept.ended:
			t.Fatal("the reaper ended after a removal that failed")
		default:
		}
		_ = kept.stop.Close()
		<-kept.ended
		if data, err := os.ReadFile(failed); err != nil || strings.TrimSpace(string(data)) != "rm --force spicedb-c\nrm --force spicedb-c" {
			t.Fatalf("the failed removal and the reaper called the tool with %q, %v; want rm --force spicedb-c twice", data, err)
		}

		// A network of the harness is reaped too, after its containers.
		tool, calls = fakeTool(t)
		if r, err = reap(kindNetwork, tool, "net-b"); err != nil {
			t.Fatal(err)
		}
		_ = r.stop.Close()
		waitCall(calls, "network rm net-b")
		<-r.ended
	})
}

func TestOwnDSN(t *testing.T) {
	t.Run("A server that OwnDSN started is owned by its test alone, and its container is removed when the test ends", func(t *testing.T) {
		// A fake docker on PATH records its calls; the start gives a URL of its own and takes the container as runOwn
		// does, so the test needs no container.
		tool, calls := fakeTool(t)
		dir := filepath.Dir(tool)
		if err := os.Rename(tool, filepath.Join(dir, "docker")); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		previous := ownStart
		t.Cleanup(func() { ownStart = previous })
		started := 0
		ownStart = func(path string) (string, string, error) {
			started++
			name := "own-" + string(rune('a'+started-1))
			Reap(path, name)
			return "postgres://postgres:secret@127.0.0.1:1/postgres?n=" + name, name, nil
		}
		shared := "postgres://postgres:secret@127.0.0.1:2/postgres"
		var mine, theirs string
		t.Run("mine", func(t *testing.T) {
			mine = OwnDSN(t)
			t.Run("theirs", func(t *testing.T) {
				theirs = OwnDSN(t)
				if err := Owned(t, theirs); err != nil {
					t.Fatalf("Owned refused the server of its own test: %v", err)
				}
				if err := Owned(t, mine); err == nil {
					t.Fatal("Owned took the server of another test")
				}
			})
			if mine == theirs {
				t.Fatalf("two tests got the same server %s", mine)
			}
			if err := Owned(t, mine); err != nil {
				t.Fatalf("Owned refused the server of its own test: %v", err)
			}
			for _, server := range []string{shared, "", theirs} {
				if err := Owned(t, server); err == nil {
					t.Fatalf("Owned took %q, which OwnDSN did not start for the test", server)
				} else if strings.Contains(err.Error(), "secret") {
					t.Fatalf("the refusal shows the password: %v", err)
				}
			}
			// The inner test ended: its container is removed, and its server is forgotten.
			if data, err := os.ReadFile(calls); err != nil || strings.TrimSpace(string(data)) != "rm --force own-b" {
				t.Fatalf("the end of the inner test called the tool with %q, %v; want rm --force own-b", data, err)
			}
		})
		if err := Owned(t, mine); err == nil {
			t.Fatal("Owned took a server whose test ended")
		}
		if data, err := os.ReadFile(calls); err != nil || strings.TrimSpace(string(data)) != "rm --force own-b\nrm --force own-a" {
			t.Fatalf("the ends of the tests called the tool with %q, %v; want rm --force own-b, then own-a", data, err)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, r := range reaped {
			if strings.HasPrefix(r.name, "own-") {
				t.Fatalf("the container %s stays for Main after its test removed it", r.name)
			}
		}
	})
}
