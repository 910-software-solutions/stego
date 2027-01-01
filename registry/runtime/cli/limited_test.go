package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// limitAnswer writes a 429 with the problem code and the Retry-After, each left out when it is empty.
func limitAnswer(w http.ResponseWriter, code, after string) {
	w.Header().Set("Content-Type", "application/problem+json")
	if after != "" {
		w.Header().Set("Retry-After", after)
	}
	w.WriteHeader(http.StatusTooManyRequests)
	fmt.Fprintf(w, `{"type":"about:blank","status":429,"code":%q}`, code)
}

func TestLimitedRequests(t *testing.T) {
	// waits holds each wait of a command for a limit, which takes no time in the test.
	var waits []time.Duration
	previousWait, previousRetry := waitForLimit, writeRetryWait
	waitForLimit = func(_ context.Context, d time.Duration) bool { waits = append(waits, d); return true }
	writeRetryWait = time.Millisecond
	defer func() { waitForLimit, writeRetryWait = previousWait, previousRetry }()

	app := applyDefinition()
	keeps, err := IdempotentWritesFrom(app, []byte(keyedDocument))
	if err != nil {
		t.Fatal(err)
	}
	f := keySetup(t, app)
	// script gives each request in turn to its step: "" is an answer of the service by the script of the fixture,
	// "other" a 429 with another code, "proxy" a 429 that is no problem, and "caller 3" or "tenant 3" that limit with the
	// Retry-After 3.
	script := func(steps ...string) {
		f.next()
		waits = nil
		f.limit = func(w http.ResponseWriter, r *http.Request) bool {
			if len(steps) == 0 {
				return false
			}
			step := steps[0]
			steps = steps[1:]
			kind, after, _ := strings.Cut(step, " ")
			switch kind {
			case "":
				return false
			case "caller", "tenant", "search":
				limitAnswer(w, "rate."+kind+"_limited", after)
			case "other":
				limitAnswer(w, "quota.exceeded", after)
			case "proxy":
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Retry-After", after)
				w.WriteHeader(http.StatusTooManyRequests)
				fmt.Fprint(w, "rate.caller_limited")
			default:
				w.Header().Set("Idempotency-Kept", "1")
				status, _ := strconv.Atoi(kind)
				w.WriteHeader(status)
			}
			return true
		}
	}
	run := func(ctx context.Context, app Application, args ...string) error {
		var output bytes.Buffer
		return Run(ctx, app, args, &output)
	}
	create := []string{"create", "record", "--name", "first"}
	read := []string{"get", "record", "one"}

	t.Run("ST-SUP-RC04-OC39-T01 A request that a rate limit refuses is sent one more time with the same key and body, and no other 429 is", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			args     []string
			steps    []string
			requests int
			waited   time.Duration
			says     string
		}{
			{"a create over the caller limit", create, []string{"caller 1"}, 2, time.Second, ""},
			{"a create over the tenant limit", create, []string{"tenant 5"}, 2, 5 * time.Second, ""},
			{"a read", read, []string{"caller 2"}, 2, 2 * time.Second, ""},
			{"a read over the long lists of the caller", read, []string{"search 2"}, 2, 2 * time.Second, ""},
			{"a second limit", create, []string{"caller 1", "caller 4"}, 2, time.Second, "try again after 4 s"},
			{"a second limit of a read", read, []string{"tenant 1", "tenant 90"}, 2, time.Second, "try again after 90 s"},
			{"a long Retry-After", create, []string{"caller 6"}, 1, 0, "try again after 6 s"},
			{"a Retry-After of 0", create, []string{"caller 0"}, 1, 0, "try again later"},
			{"no Retry-After", create, []string{"caller"}, 1, 0, "try again later"},
			{"another code", create, []string{"other 1"}, 1, 0, "HTTP 429"},
			{"a 429 that is no problem", read, []string{"proxy 1"}, 1, 0, "HTTP 429"},
		} {
			script(c.steps...)
			err := run(context.Background(), app, c.args...)
			if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: the command gave %v, want %q", c.name, err, c.says)
			}
			if err != nil && strings.HasPrefix(c.says, "HTTP") && strings.Contains(err.Error(), "try again") {
				t.Errorf("%s: the command took it as a limit of the service: %v", c.name, err)
			}
			got := f.got()
			if len(got) != c.requests || len(waits) != c.requests-1 || len(waits) == 1 && waits[0] != c.waited {
				t.Errorf("%s: %d requests and the waits %v, want %d and %v", c.name, len(got), waits, c.requests, c.waited)
				continue
			}
			if got[0] != got[len(got)-1] || (c.args[0] == "create") != structuredKey.MatchString(got[0].key) {
				t.Errorf("%s: the requests differ, or have no key: %+v", c.name, got)
			}
		}
		// The deadline of the command comes before the end of the wait.
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		script("caller 5")
		if err := run(ctx, app, create...); err == nil || !strings.Contains(err.Error(), "try again after 5 s") || len(f.got()) != 1 || len(waits) != 0 {
			t.Errorf("with 4 s left, a Retry-After of 5 gave %v after %d requests and the waits %v", err, len(f.got()), waits)
		}
	})

	t.Run("ST-SUP-RC04-OC39-T02 An apply of 500 resources over a small limit ends with each resource created", func(t *testing.T) {
		// One apply takes at most 128 documents, so the resources are in four files.
		var inputs []string
		for first := 0; first < 500; first += 125 {
			var text strings.Builder
			for i := first; i < first+125; i++ {
				text.WriteString("---\n" + manifest("Record", fmt.Sprintf("record-%d", i), "{}"))
			}
			inputs = append(inputs, applyFile(t, filepath.Join(f.directory, fmt.Sprintf("many-%d.yaml", first)), text.String()))
		}
		// The limit gives 7 requests, and then 3 for each second that the command waits.
		script()
		tokens, limited := 7, 0
		f.limit = func(w http.ResponseWriter, _ *http.Request) bool {
			if tokens == 0 {
				limited++
				limitAnswer(w, "rate.caller_limited", "1")
				return true
			}
			tokens--
			return false
		}
		previous := waitForLimit
		waitForLimit = func(_ context.Context, d time.Duration) bool { tokens += 3 * int(d/time.Second); return true }
		defer func() { waitForLimit = previous }()
		creates := map[string]int{}
		for _, input := range inputs {
			results, _, err := runApplyTest(t, app, "apply", "-f", input, "-o", "json")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range results {
				if r.Status != "created" {
					t.Errorf("the resource %s ended as %s", r.Name, r.Status)
				}
				creates[r.Name]++
			}
		}
		if len(creates) != 500 || limited < 300 {
			t.Errorf("%d resources were created, and the limit refused %d requests, want 500 and more than 300", len(creates), limited)
		}
	})

	t.Run("ST-SUP-RC04-OC39-T03 A limit on the second request of a write leaves an unknown outcome unknown", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			steps    []string
			requests int
			says     string
		}{
			{"a 503, then a limit with a long wait", []string{"503", "caller 30"}, 2, "outcome is unknown"},
			{"a 503, then two limits", []string{"503", "caller 1", "tenant 2"}, 3, "outcome is unknown"},
			{"a 503, a limit, and then the answer of the service", []string{"503", "caller 1"}, 3, ""},
			{"a limit, then a 503, then the answer of the service", []string{"caller 1", "503"}, 3, ""},
			{"a limit, a 503 and a limit", []string{"caller 1", "503", "caller 1"}, 3, "outcome is unknown"},
		} {
			script(c.steps...)
			err := run(context.Background(), keeps, create...)
			if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: the command gave %v, want %q", c.name, err, c.says)
			}
			got := f.got()
			if len(got) != c.requests {
				t.Errorf("%s: %d requests, want %d", c.name, len(got), c.requests)
			}
			for _, r := range got {
				if r != got[0] {
					t.Errorf("%s: a request differs from the first: %+v and %+v", c.name, got[0], r)
				}
			}
		}
		// apply gives the status unknown for the document, not failed.
		input := applyFile(t, filepath.Join(f.directory, "one.yaml"), manifest("Record", "first", "{}"))
		for steps, want := range map[string]string{",503,caller 30": "unknown", ",caller 30": "failed"} {
			script(strings.Split(steps, ",")...)
			results, _, err := runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
			if err == nil || len(results) != 1 || results[0].Status != want || !strings.Contains(err.Error(), "try again after 30 s") {
				t.Errorf("apply with the answers %q gave %v and %+v, want the status %s", steps, err, results, want)
			}
		}
	})
}
