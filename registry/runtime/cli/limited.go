package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	client "github.com/910-software-solutions/stego/registry/runtime/httpclient"
)

// limitedCodes are the problem codes with which the service refuses a request over a limit: a rate limit, before it does
// any work for the request (ST-SUP-RP10-LC68, ST-SUP-RP14-LC19), or the long lists of one caller, which change nothing
// (ST-SUP-RP11-LC32).
var limitedCodes = map[string]bool{"rate.caller_limited": true, "rate.tenant_limited": true, "rate.search_limited": true}

// longestLimitWait is the longest Retry-After that the CLI waits for before it sends a limited request again.
const longestLimitWait = 5

// waitForLimit waits for d or until ctx ends, and tells whether d passed. Only the tests of this package change it.
var waitForLimit = func(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// limited tells whether the answer is that of a rate limit of the service, and gives its Retry-After in seconds, or 0
// when it gives no whole number of at least 1. Another 429, such as of a proxy or of a command, is not that answer.
func limited(response client.Response) (seconds int, ok bool) {
	if response.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	media, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(media), "application/problem+json") {
		return 0, false
	}
	var problem struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(response.Body, &problem) != nil || !limitedCodes[problem.Code] {
		return 0, false
	}
	if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds >= 1 {
		return seconds, true
	}
	return 0, true
}

// tryAgain says after how many seconds to try again, for an answer of a rate limit, and gives "" for another answer.
func tryAgain(response client.Response) string {
	seconds, ok := limited(response)
	switch {
	case !ok:
		return ""
	case seconds == 0:
		return "; the service limits these requests; try again later"
	}
	return fmt.Sprintf("; the service limits these requests; try again after %d s", seconds)
}

// oneWait is the one time that a request may wait for a rate limit (ST-SUP-RC04-OC39).
type oneWait struct{ used bool }

// do sends one request, and sends it one more time, with the same headers and body, when a rate limit refused it with a
// Retry-After of 1 to 5 seconds and the deadline of ctx allows the wait. The service did no work for a request that a
// limit refused, so a write is not done two times.
func (w *oneWait) do(ctx context.Context, transport *client.Client, method, route string, headers http.Header, payload []byte) (client.Response, error) {
	response, err := transport.Do(ctx, method, route, headers, payload)
	if err != nil || w.used {
		return response, err
	}
	seconds, ok := limited(response)
	if !ok || seconds < 1 || seconds > longestLimitWait {
		return response, nil
	}
	wait := time.Duration(seconds) * time.Second
	if deadline, set := ctx.Deadline(); set && time.Until(deadline) <= wait {
		return response, nil
	}
	w.used = true
	if !waitForLimit(ctx, wait) {
		return response, nil
	}
	return transport.Do(ctx, method, route, headers, payload)
}
