package main

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/lifecycle"
)

// These tests read the lifecycle records at the head of a local registry repository through a fake git: a shell
// script first on PATH that writes each call to a log, can hang the fetch of the head (hang, hang-once) or every
// fetch but the third (hang-net), can answer the fetch of the lifecycle files with success and no files
// (blobs-noop), and runs the real git for the rest. The registry is reached through file://, so the tests need no network.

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
*" fetch "*" --stdin "*)
	case "$FAKE_GIT_MODE" in
	blobs-noop) cat > /dev/null; exit 0 ;;
	esac ;;
esac
case " $* " in
*" fetch "*)
	if [ "$FAKE_GIT_MODE" = hang-net ]; then
		echo x >> "$FAKE_GIT_LOG.fetches"
		[ $(wc -l < "$FAKE_GIT_LOG.fetches") -eq 3 ] || exec sleep 30
	fi ;;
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
		read := gitRead{ctx: context.Background(), timeout: time.Minute, repository: repository}
		if err := fetchHeadFolder(read, url, lifecycle.Folder); err != nil {
			t.Fatal(err)
		}
		log := calls()
		for _, want := range []string{
			"--git-dir=" + repository + " config remote.origin.url " + url,
			"--git-dir=" + repository + " config remote.origin.promisor true",
			"--git-dir=" + repository + " config remote.origin.partialclonefilter blob:none",
			"--git-dir=" + repository + " fetch -q --depth 1 --no-tags --filter=blob:none -- origin HEAD",
			"--git-dir=" + repository + " -c fetch.negotiationAlgorithm=noop fetch -q --no-tags --no-write-fetch-head --recurse-submodules=no --filter=blob:none --stdin origin",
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
		t.Run("longer than 24h", func(t *testing.T) {
			// 700000h is a duration, but four of it overflow the limit of the whole read (delta review sec-79b, D2).
			calls := fakeGit(t, "")
			for _, value := range []string{"24h0m1s", "700000h"} {
				t.Setenv(gitTimeoutVariable, value)
				_, err := gitHeadLifecycles("file:///registry", "")
				if !errors.Is(err, errGitTimeoutTooLong) || !strings.Contains(err.Error(), "STEGO_GIT_TIMEOUT is \""+value+"\"") ||
					!strings.Contains(err.Error(), "at most 24h0m0s") {
					t.Fatalf("got %v, want a refusal of STEGO_GIT_TIMEOUT=%s as longer than 24h", err, value)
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

// gitAt runs git with maintenance off in the directory, with the environment of the test, and fails the test on an
// error.
func gitAt(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", slices.Concat(noMaintenance, []string{"-c", "user.name=t", "-c", "user.email=t@example.com",
		"-c", "commit.gpgsign=false", "-C", dir}, args)...)
	command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

// callerState is the configuration and the fetch files of a repository of the caller, to tell whether the standing
// read changed them.
func callerState(t *testing.T, gitDirs ...string) map[string]string {
	t.Helper()
	state := map[string]string{}
	for _, dir := range gitDirs {
		for _, name := range []string{"config", "config.worktree", "FETCH_HEAD", "shallow", "packed-refs", "objects/info/alternates"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err == nil {
				state[filepath.Join(dir, name)] = string(data)
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		packs, _ := filepath.Glob(filepath.Join(dir, "objects", "pack", "*"))
		state[filepath.Join(dir, "objects/pack")] = strings.Join(packs, "\n")
	}
	return state
}

func TestStandingFetchLeavesTheCallersRepository(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T08 The standing read runs git on its own repository whatever repository and settings of git the environment names, and leaves the caller's repository as it was", func(t *testing.T) {
		// The caller's repository, its origin and a linked worktree, as a developer has them.
		caller := t.TempDir()
		gitAt(t, caller, "init", "-q", "-b", "main")
		gitAt(t, caller, "remote", "add", "origin", "https://example.invalid/mine.git")
		writeFile(t, caller, "a.txt", "a\n", 0o644)
		gitAt(t, caller, "add", "-A")
		gitAt(t, caller, "commit", "-q", "-m", "a")
		worktree := filepath.Join(t.TempDir(), "w")
		gitAt(t, caller, "worktree", "add", "-q", "-b", "w", worktree)
		common := filepath.Join(caller, ".git")
		linked := filepath.Join(common, "worktrees", "w")
		_, url, _ := lifecycleRegistry(t)
		// git refuses file:// with protocol.file.allow=never; when stego passes the settings of the environment on
		// to its git calls, the fetch fails.
		blockFile := map[string]string{"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "protocol.file.allow", "GIT_CONFIG_VALUE_0": "never"}
		for name, environment := range map[string]map[string]string{
			// git exports GIT_DIR to hooks and to rebase --exec in a linked worktree.
			"a hook in a linked worktree": {"GIT_DIR": linked},
			"a repository and its parts": {"GIT_DIR": common, "GIT_WORK_TREE": caller, "GIT_INDEX_FILE": filepath.Join(common, "index"),
				"GIT_OBJECT_DIRECTORY": filepath.Join(common, "objects"), "GIT_COMMON_DIR": common},
			"settings in GIT_CONFIG_COUNT":      blockFile,
			"settings in GIT_CONFIG_PARAMETERS": {"GIT_CONFIG_PARAMETERS": "'protocol.file.allow'='never'"},
		} {
			t.Run(name, func(t *testing.T) {
				calls := fakeGit(t, "")
				before := callerState(t, common, linked)
				for variable, value := range environment {
					t.Setenv(variable, value)
				}
				records, err := gitHeadLifecycles(url, "")
				for variable := range environment {
					os.Unsetenv(variable)
				}
				log := calls()
				if err != nil || len(records) != 1 {
					t.Fatalf("got %d records and %v, want the one advisory of the head", len(records), err)
				}
				if after := callerState(t, common, linked); !reflect.DeepEqual(after, before) {
					t.Errorf("the read changed the caller's repository:\nbefore %q\nafter  %q", before, after)
				}
				if origin := gitAt(t, worktree, "config", "--get-all", "remote.origin.url"); origin != "https://example.invalid/mine.git" {
					t.Errorf("the caller's origin is %q", origin)
				}
				for _, call := range log {
					if !strings.HasPrefix(call, "--git-dir=") {
						t.Errorf("a git call does not name its repository with --git-dir: %q", call)
					}
				}
			})
		}
		// Each variable that git itself drops for another repository is dropped.
		listed := strings.Fields(gitAt(t, caller, "rev-parse", "--local-env-vars"))
		for _, variable := range listed {
			if !slices.Contains(gitRepositoryVariables, variable) {
				t.Errorf("git rev-parse --local-env-vars lists %s, which the standing read keeps", variable)
			}
		}
	})
}

func TestStandingFetchArchivesOffline(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T09 When the fetch of the lifecycle files gets none of them, the read fails and fetches nothing more", func(t *testing.T) {
		calls := fakeGit(t, "blobs-noop")
		_, url, _ := lifecycleRegistry(t)
		trace := filepath.Join(t.TempDir(), "trace2")
		t.Setenv("GIT_TRACE2_EVENT", trace)
		records, err := gitHeadLifecycles(url, "")
		if err == nil || records != nil {
			t.Fatalf("got %d records and %v, want a failure: the blobs of the folder are missing", len(records), err)
		}
		if !strings.Contains(err.Error(), "reading the lifecycle files at the head of the registry "+url) {
			t.Errorf("the error does not name the read of the lifecycle files: %v", err)
		}
		// Each git process writes its start to the trace; the registry answers each fetch with one upload-pack.
		data, _ := os.ReadFile(trace)
		sessions := 0
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, `"event":"start"`) && strings.Contains(line, "upload-pack") {
				sessions++
			}
		}
		if sessions != 1 {
			t.Errorf("the registry answered %d fetches, want 1 (the head): a missing blob was fetched lazily\n%s", sessions, data)
		}
		fetches := 0
		for _, call := range calls() {
			if strings.Contains(" "+call+" ", " fetch ") {
				fetches++
			}
		}
		if fetches != 2 {
			t.Errorf("stego ran %d fetches, want 2 (the head and the files)", fetches)
		}
	})
}

func TestStandingFetchHasOneTimeLimit(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T10 The whole standing read stops after four deadlines of a git call and names the limit and its variable", func(t *testing.T) {
		// The head is fetched at the third try, so the read has used two deadlines and more before the fetch of
		// the files hangs; with each try of each call in full the read would take six deadlines.
		calls := fakeGit(t, "hang-net")
		t.Setenv(gitTimeoutVariable, "2s")
		_, url, _ := lifecycleRegistry(t)
		start := time.Now()
		records, err := gitHeadLifecycles(url, "")
		elapsed := time.Since(start)
		if err == nil || records != nil {
			t.Fatalf("got %d records and %v, want a failure", len(records), err)
		}
		for _, want := range []string{"fetching the lifecycle files at the head of the registry " + url,
			"the standing read of the registry was stopped after 8s, 4 times the deadline of each git call (set STEGO_GIT_TIMEOUT to change it)"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error does not name %q: %v", want, err)
			}
		}
		if strings.Contains(err.Error(), "tries)") {
			t.Errorf("the read went on to the last try of the call: %v", err)
		}
		fetches := 0
		for _, call := range calls() {
			if strings.Contains(" "+call+" ", " fetch ") {
				fetches++
			}
		}
		if fetches >= 2*gitTries {
			t.Errorf("stego ran %d fetches, all the tries of both calls", fetches)
		}
		if elapsed < 8*time.Second || elapsed > 20*time.Second {
			t.Errorf("the read took %s, want the limit of 8s", elapsed)
		}
	})
}

func TestStandingFetchHidesThePassword(t *testing.T) {
	t.Run("ST-DIS-UC05-R04-T11 The errors of the standing read do not show the password or token in the registry address", func(t *testing.T) {
		fakeGit(t, "")
		_, err := gitHeadLifecycles("https://user:s3cr3tT0ken@127.0.0.1:1/r.git", "")
		if err == nil || strings.Contains(err.Error(), "s3cr3tT0ken") || !strings.Contains(err.Error(), "https://user:xxxxx@127.0.0.1:1/r.git") {
			t.Fatalf("got %v, want an error with the address and no password", err)
		}
		t.Run("a registry that answers 401", func(t *testing.T) {
			// git sends the credentials of an address whose user is a token only after a 401, then asks for the
			// password; with prompts off it fails with "could not read Password for 'https://<token>@host'"
			// (delta review sec-79b, D1). The fake git of the test runs the real git.
			t.Setenv(gitTimeoutVariable, "20s")
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer server.Close()
			authority := strings.TrimPrefix(server.URL, "https://")
			certificate := filepath.Join(t.TempDir(), "server.pem")
			if err := os.WriteFile(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			global := filepath.Join(t.TempDir(), "gitconfig")
			if err := os.WriteFile(global, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			// No credential helper and no askpass program may answer in place of the prompt.
			t.Setenv("GIT_CONFIG_GLOBAL", global)
			t.Setenv("GIT_SSL_CAINFO", certificate)
			t.Setenv("GIT_ASKPASS", "")
			t.Setenv("SSH_ASKPASS", "")
			token := "ghp_" + rand.Text()
			for address, want := range map[string]string{
				"https://" + token + "@" + authority + "/auth/r.git":      "could not read Password for 'https://xxxxx@" + authority + "'",
				"https://user:" + token + "@" + authority + "/auth/r.git": "https://user:xxxxx@" + authority + "/auth/r.git",
				"https://" + token + "%2Fx@" + authority + "/auth/r.git":  "https://xxxxx@" + authority + "/auth/r.git",
			} {
				_, err := gitHeadLifecycles(address, "")
				if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), want) {
					t.Errorf("read of %s: got %v, want an error that names %q and not the token", redactedURL(address), err, want)
				}
			}
			if requests.Load() == 0 {
				t.Fatal("git sent no request to the registry")
			}
		})
		if got := redactedText("for 'https://a%2Fb@h' and a/b", addressSecrets("https://a%2Fb@h/r.git")); got != "for 'https://xxxxx@h' and xxxxx" {
			t.Errorf("redactedText = %q, want the token as given and decoded hidden", got)
		}
		for address, want := range map[string]string{
			"https://user:s3cr3t@github.com/o/r.git":         "https://user:xxxxx@github.com/o/r.git",
			"https://ghp_token@github.com/o/r.git":           "https://xxxxx@github.com/o/r.git",
			"HTTP://x-access-token:t@github.com/o/r.git?a=b": "HTTP://x-access-token:xxxxx@github.com/o/r.git?a=b",
			"ssh://git@github.com/o/r.git":                   "ssh://git@github.com/o/r.git",
			"ssh://git:pw@github.com:22/o/r.git":             "ssh://git:xxxxx@github.com:22/o/r.git",
			"git@github.com:o/r.git":                         "git@github.com:o/r.git",
			"user:pw@host.example:o/r.git":                   "user:xxxxx@host.example:o/r.git",
			"https://github.com/o/r@v1.git":                  "https://github.com/o/r@v1.git",
			"file:///srv/registry":                           "file:///srv/registry",
		} {
			if got := redactedURL(address); got != want {
				t.Errorf("redactedURL(%q) = %q, want %q", address, got, want)
			}
		}
	})
}
