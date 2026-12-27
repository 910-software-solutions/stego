package browser

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestProviderAway(t *testing.T) {
	t.Run("ST-SUP-RC02-OC64-T05 Renewals that wait for a silent provider do not hold the places of the other requests", func(t *testing.T) {
		f := setup(t)
		// It takes connections and never answers.
		silent, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		good, _ := login(t, f)
		var due []*http.Cookie
		for range 16 {
			due = append(due, dueSession(t, f))
		}
		token := f.backend.provider.metadata.Token
		f.backend.provider.metadata.Token = "https://" + silent.Addr().String() + "/token"
		records := func(c *http.Cookie) int {
			return send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{c}, nil).Code
		}
		stop := make(chan struct{})
		var pages sync.WaitGroup
		for _, c := range due {
			pages.Go(func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(20 * time.Millisecond):
						if code := records(c); code != 503 {
							t.Errorf("a page with a due token got %d, want 503", code)
							return
						}
					}
				}
			})
		}
		// Each due page asks once and waits up to 5 s for its connection.
		eventually(t, func() bool { return records(good) == 503 }, "the due pages did not take the places")
		for deadline := time.Now().Add(8 * time.Second); records(good) != 201; time.Sleep(20 * time.Millisecond) {
			require(t, time.Now().Before(deadline), "the silent provider shuts out a person with a good token")
		}
		// The pages ask again all the time, also after the pause. Their short answers can take each place for a
		// moment, and never for a second.
		last := time.Now()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if records(good) == 201 {
				last = time.Now()
			}
			require(t, time.Since(last) < time.Second, "the silent provider shuts out a person with a good token again")
		}
		close(stop)
		silent.Close()
		pages.Wait()
		f.backend.provider.metadata.Token = token
		for _, c := range due {
			eventually(t, func() bool { return records(c) == 201 }, "a session did not go on after the provider came back")
		}
	})
	t.Run("ST-SUP-RC02-OC64-T06 After a renewal with no answer one renewal at a time asks, and one person cannot hold back the others", func(t *testing.T) {
		f := setup(t)
		b := f.backend
		ctx := context.Background()
		renew := func(ctx context.Context) error {
			_, err := b.renew(ctx, "initial-refresh-value")
			return err
		}
		refreshes := func() int { _, n, _ := f.oidc.counts(); return n }
		endPause := func() {
			b.away.mu.Lock()
			defer b.away.mu.Unlock()
			b.away.until = time.Now().Add(-time.Millisecond)
		}
		for _, mode := range []string{"status-429", "status-503", "status-504", "cut"} {
			f.oidc.setMode(mode)
			first := renew(ctx)
			require(t, errors.Is(first, errNotAsked) || errors.Is(first, errLost), mode+": a renewal with no answer is taken for a refusal")
			before := refreshes()
			for range 20 {
				require(t, errors.Is(renew(ctx), errNotAsked), mode+": a renewal in the pause was not held back")
			}
			require(t, refreshes() == before, mode+": a renewal asked in the pause")
			endPause()
			require(t, b.away.ask() && !b.away.ask(), mode+": two renewals ask at one time after the pause")
			b.away.answer(providerAnswered)
			require(t, b.away.ask() && b.away.ask(), mode+": the renewals do not go on after an answer")
		}
		// A refusal of the token is an answer: it holds back nobody.
		f.oidc.setMode("status-400")
		require(t, errors.Is(renew(ctx), errSession) && errors.Is(renew(ctx), errSession), "a refused token held back the next renewal")
		f.oidc.setMode("")
		// A caller that left at once and a backend with no free place tell nothing about the provider.
		gone, cancel := context.WithCancel(ctx)
		cancel()
		require(t, renew(gone) != nil && renew(ctx) == nil, "a caller that left held back another person")
		end := holdRenewals(t, f, b)
		full := renew(ctx)
		end()
		require(t, errors.Is(full, errNoPlace) && renew(ctx) == nil, "a full backend held back the next renewal")
		// A renewal that panics gives its turn back.
		transport := b.provider.transport
		b.provider.transport = nil
		func() {
			defer func() { _ = recover() }()
			_ = renew(ctx)
		}()
		b.provider.transport = transport
		endPause()
		require(t, renew(ctx) == nil, "a renewal that panicked kept its turn")
	})
}
