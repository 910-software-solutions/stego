package main

import (
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/lifecycle"
)

// These tests read the lifecycle records at the head of a local registry repository through a fake git: a shell
// script first on PATH that writes each call to a log, can hang the fetch of the head, and runs the real git for
// the rest. The registry is reached through file://, so the tests need no network.

const fakeGitScript = `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_GIT_LOG"
case " $* " in
*" fetch "*" HEAD "*)
	case "$FAKE_GIT_MODE" in
	hang) exec sleep 30 ;;
	hang-once)
		if [ ! -e "$FAKE_GIT_LOG.hung" ]; then
			: > "$FAKE_GIT_LOG.hung"
			exec sleep 30
		fi ;;
	esac ;;
esac
exec "$REAL_GIT" "$@"
`

// fakeGit puts the fake git first on PATH with the mode given, makes the pause between tries short, and returns
// the log of its calls.
func fakeGit(t *testing.T, mode string) func() []string {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(fakeGitScript), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "calls")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("REAL_GIT", real)
	t.Setenv("FAKE_GIT_LOG", log)
	t.Setenv("FAKE_GIT_MODE", mode)
	pause := gitRetryPause
	gitRetryPause = 10 * time.Millisecond
	t.Cleanup(func() { gitRetryPause = pause })
	return func() []string {
		data, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(data)), "\n")
	}
}

// headFetches are the calls of the log that fetch the head of the registry.
func headFetches(calls []string) []string {
	var fetches []string
	for _, call := range calls {
		if strings.Contains(" "+call+" ", " fetch ") && strings.HasSuffix(call, " HEAD") {
			fetches = append(fetches, call)
		}
	}
	return fetches
}

// lifecycleRegistry makes a registry repository whose head holds a lifecycle folder with a README and one
// advisory, and a large file outside the folder. The repository answers partial fetches, as GitHub does.
func lifecycleRegistry(t *testing.T) (dir, url, big string) {
	t.Helper()
	dir = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		command := exec.Command("git", slices.Concat(noMaintenance, []string{"-C", dir}, args)...)
		command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}
	run("init", "-q", "-b", "main")
	run("config", "uploadpack.allowFilter", "true")
	run("config", "uploadpack.allowAnySHA1InWant", "true")
	if err := os.MkdirAll(filepath.Join(dir, "lifecycle"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "lifecycle"), "README.md", "The lifecycle records of the registry.\n", 0o644)
	writeFile(t, filepath.Join(dir, "lifecycle"), "STEGO-2026-0001.json", `{
  "schema_version": "1.6.0",
  "id": "STEGO-2026-0001",
  "modified": "2026-11-01T09:00:00Z",
  "published": "2026-11-01T09:00:00Z",
  "summary": "the fix of the health check",
  "affected": [{"package": {"ecosystem": "STEGO", "name": "health-check"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "`+strings.Repeat("a", 64)+`"}, {"fixed": "`+strings.Repeat("b", 64)+`"}]}]}],
  "database_specific": {"stego": {"kind": "supersession", "fails_after": "2099-01-01",
    "needs_declaration_change": false, "needs_fill_change": false}}
}
`, 0o644)
	large := make([]byte, 1<<20)
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "large.bin"), large, 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-q", "-m", "head")
	return dir, "file://" + dir, run("rev-parse", "HEAD:data/large.bin")
}

func TestStandingFetchIsTriedAgain(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T04 A fetch of the registry's head that is stopped at its deadline is tried again with a deadline of its own, and the records are read", func(t *testing.T) {
		calls := fakeGit(t, "hang-once")
		t.Setenv(gitTimeoutVariable, "8s")
		_, url, _ := lifecycleRegistry(t)
		records, err := gitHeadLifecycles(url, "")
		if err != nil {
			t.Fatalf("got %v, want the records after a second try", err)
		}
		if len(records) != 1 || records[0].Subject.Name != "health-check" {
			t.Fatalf("got the records %+v, want the one advisory of the head", records)
		}
		if fetches := headFetches(calls()); len(fetches) != 2 {
			t.Fatalf("the head was fetched %d times, want 2: %q", len(fetches), fetches)
		}
	})
}

func TestStandingFetchNamesItsDeadline(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T05 A fetch of the registry's head that hangs on each try stops after the tries and names the deadline and its variable", func(t *testing.T) {
		calls := fakeGit(t, "hang")
		t.Setenv(gitTimeoutVariable, "300ms")
		_, url, _ := lifecycleRegistry(t)
		start := time.Now()
		records, err := gitHeadLifecycles(url, "")
		if err == nil || records != nil {
			t.Fatalf("got %d records and %v, want a failure", len(records), err)
		}
		for _, want := range []string{"fetching the head of the registry " + url, "git fetch was stopped after 300ms",
			"set STEGO_GIT_TIMEOUT to change it", "(3 tries)"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error does not name %q: %v", want, err)
			}
		}
		if fetches := headFetches(calls()); len(fetches) != gitTries {
			t.Fatalf("the head was fetched %d times, want %d, each with a deadline of its own: %q", len(fetches), gitTries, fetches)
		}
		if elapsed := time.Since(start); elapsed > 20*time.Second {
			t.Fatalf("the read took %s; the deadline did not stop git", elapsed)
		}
	})
}

func TestStandingFetchGetsOnlyTheLifecycleFolder(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T06 The head of the registry is fetched without blobs from a promisor remote, only the files of the lifecycle folder are fetched, and the records are those of the folder", func(t *testing.T) {
		calls := fakeGit(t, "")
		dir, url, large := lifecycleRegistry(t)
		repository := filepath.Join(t.TempDir(), "head.git")
		if err := fetchHeadFolder(time.Minute, repository, url, lifecycle.Folder); err != nil {
			t.Fatal(err)
		}
		log := calls()
		for _, want := range []string{
			"-C " + repository + " config remote.origin.url " + url,
			"-C " + repository + " config remote.origin.promisor true",
			"-C " + repository + " config remote.origin.partialclonefilter blob:none",
			"-C " + repository + " fetch -q --depth 1 --no-tags --filter=blob:none -- origin HEAD",
			"-C " + repository + " -c fetch.negotiationAlgorithm=noop fetch -q --no-tags --no-write-fetch-head --recurse-submodules=no --filter=blob:none --stdin origin",
		} {
			found := false
			for _, call := range log {
				found = found || call == want
			}
			if !found {
				t.Errorf("no git call %q in:\n%s", want, strings.Join(log, "\n"))
			}
		}
		// rev-list with --missing=print names each object that the repository lacks and fetches none of them.
		objects, err := exec.Command("git", slices.Concat(noMaintenance, []string{"-C", repository, "rev-list", "--objects",
			"--missing=print", "FETCH_HEAD"})...).Output()
		if err != nil {
			t.Fatal(err)
		}
		missing := map[string]bool{}
		for _, line := range strings.Split(string(objects), "\n") {
			if strings.HasPrefix(line, "?") {
				missing[strings.TrimPrefix(line, "?")] = true
			}
		}
		if !missing[large] {
			t.Errorf("the fetch got the blob %s outside the lifecycle folder:\n%s", large, objects)
		}
		for _, name := range []string{"README.md", "STEGO-2026-0001.json"} {
			blob, err := exec.Command("git", slices.Concat(noMaintenance, []string{"-C", repository, "rev-parse", "FETCH_HEAD:lifecycle/" + name})...).Output()
			if err != nil || missing[strings.TrimSpace(string(blob))] {
				t.Errorf("the fetch did not get lifecycle/%s: %v", name, err)
			}
		}
		records, err := gitHeadLifecycles(url, "")
		if err != nil {
			t.Fatal(err)
		}
		want, err := lifecycle.NewStore(dir).All()
		if err != nil {
			t.Fatal(err)
		}
		if len(records) != 1 || !reflect.DeepEqual(records, want) {
			t.Fatalf("got the records %+v, want those of the folder %+v", records, want)
		}
	})
}

func TestStandingFetchDoesNotRetryARefusal(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T07 A refusal of the registry is not tried again, and a deadline that is not a duration is refused before git runs", func(t *testing.T) {
		t.Run("unknown registry", func(t *testing.T) {
			calls := fakeGit(t, "")
			url := "file://" + filepath.Join(t.TempDir(), "missing")
			if _, err := gitHeadLifecycles(url, ""); err == nil || !strings.Contains(err.Error(), "fetching the head of the registry") ||
				strings.Contains(err.Error(), "tries") {
				t.Fatalf("got %v, want one refused fetch", err)
			}
			if fetches := headFetches(calls()); len(fetches) != 1 {
				t.Fatalf("the head was fetched %d times, want 1: %q", len(fetches), fetches)
			}
		})
		t.Run("no lifecycle folder", func(t *testing.T) {
			calls := fakeGit(t, "")
			_, url, _ := lifecycleRegistry(t)
			if _, err := gitHeadLifecycles(url, "other"); !errors.Is(err, lifecycle.ErrNoFolder) {
				t.Fatalf("got %v, want no lifecycle folder", err)
			}
			if fetches := headFetches(calls()); len(fetches) != 1 {
				t.Fatalf("the head was fetched %d times, want 1: %q", len(fetches), fetches)
			}
		})
		t.Run("not a duration", func(t *testing.T) {
			calls := fakeGit(t, "")
			for _, value := range []string{"soon", "0s", "-1m"} {
				t.Setenv(gitTimeoutVariable, value)
				_, err := gitHeadLifecycles("file:///registry", "")
				if err == nil || !strings.Contains(err.Error(), "STEGO_GIT_TIMEOUT is \""+value+"\"") {
					t.Fatalf("got %v, want a refusal of STEGO_GIT_TIMEOUT=%s", err, value)
				}
			}
			if log := calls(); len(log) != 1 || log[0] != "" {
				t.Fatalf("git ran: %q", log)
			}
		})
		t.Run("faults and refusals", func(t *testing.T) {
			for text, want := range map[string]bool{
				"fatal: early EOF": true,
				"error: RPC failed; curl 92 HTTP/2 stream 5 was not closed cleanly":                  true,
				"fatal: unable to access 'https://x/': The requested URL returned error: 502":        true,
				"fatal: unable to access 'https://x/': Could not resolve host: x":                    true,
				"fatal: unable to access 'https://x/': The requested URL returned error: 403":        false,
				"remote: Repository not found.\nfatal: repository 'https://x/' not found":            false,
				"fatal: could not read Username for 'https://github.com': terminal prompts disabled": false,
				"fatal: couldn't find remote ref HEAD":                                               false,
				"fatal: not a tree object":                                                           false,
			} {
				if got := transportFault(text); got != want {
					t.Errorf("transportFault(%q) = %v, want %v", text, got, want)
				}
			}
		})
	})
}
