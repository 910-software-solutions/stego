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
		for range MaxRenewals {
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
	t.Run("ST-SUP-RC02-OC64-T06 After a renewal that waited for no answer one renewal at a time asks, and one that failed at once holds back its own person only", func(t *testing.T) {
		f := setup(t)
		b := f.backend
		ctx := context.Background()
		renew := func(ctx context.Context, person string) error {
			_, err := b.renew(ctx, b.provider, &b.away, session{Subject: person, Refresh: "initial-refresh-value"})
			return err
		}
		refreshes := func() int { _, n, _ := f.oidc.counts(); return n }
		for _, mode := range []string{"status-429", "status-502", "status-503", "status-500", "cut"} {
			f.oidc.setMode(mode)
			before := refreshes()
			for range 5 {
				err := renew(ctx, "one")
				require(t, errors.Is(err, errNotAsked) || errors.Is(err, errLost), mode+": a renewal with no answer is taken for a refusal")
			}
			require(t, refreshes() == before+5 && !b.away.waiting("other"), mode+": a renewal that failed at once holds back another person")
			require(t, b.away.waiting("one"), mode+": the person can ask again at once")
			endPauses(b)
		}
		f.oidc.setMode("")
		// The same status after a second held a place for that time.
		f.oidc.mu.Lock()
		f.oidc.limited = map[string]time.Duration{"slow": providerPause + 50*time.Millisecond}
		f.oidc.mu.Unlock()
		_, err := b.renew(ctx, b.provider, &b.away, session{Subject: "one", Refresh: "slow"})
		require(t, errors.Is(err, errNotAsked), "a slow 429 is taken for an answer")
		before := refreshes()
		for range 20 {
			require(t, b.away.waiting("other") && errors.Is(renew(ctx, "other"), errNotAsked), "a renewal in the pause was not held back")
		}
		require(t, refreshes() == before, "a renewal asked in the pause")
		eventually(t, func() bool { return !b.away.waiting("other") }, "the pause does not end")
		require(t, b.away.waiting("one"), "the person who caused the pause has the next turn")
		ask := func() bool { ok, _ := b.away.ask(); return ok }
		ok, turn := b.away.ask()
		require(t, ok && turn && !ask(), "two renewals ask at one time after the pause")
		// One from before the pause ends now. It does not have the turn, so it does not give it back.
		b.away.answer("old", false, providerUnknown)
		require(t, !ask(), "a renewal from before the pause gave the turn of another one back")
		b.away.answer("other", turn, providerAnswered)
		require(t, ask() && ask(), "the renewals do not go on after an answer")
		endPauses(b)
		// A refusal of the token is an answer: it holds back nobody.
		f.oidc.setMode("status-400")
		require(t, errors.Is(renew(ctx, "one"), errSession) && !b.away.waiting("one") && !b.away.waiting("other"), "a refused token held back a renewal")
		f.oidc.setMode("")
		// A caller that left at once and a backend with no free place tell nothing about the provider.
		gone, cancel := context.WithCancel(ctx)
		cancel()
		require(t, renew(gone, "one") != nil && !b.away.waiting("one"), "a caller that left at once held back a renewal")
		end := holdRenewals(t, f, b)
		full := renew(ctx, "one")
		end()
		require(t, errors.Is(full, errNoPlace) && !b.away.waiting("one"), "a full backend held back a renewal")
		// A renewal that panics gives its turn back.
		transport := b.provider.transport
		b.provider.transport = nil
		func() {
			defer func() { _ = recover() }()
			_ = renew(ctx, "one")
		}()
		b.provider.transport = transport
		eventually(t, func() bool { return renew(ctx, "other") == nil }, "a renewal that panicked kept its turn")
	})
	t.Run("ST-SUP-RC02-OC64-T07 One person whose renewals get 429, at once or late, holds back nobody else", func(t *testing.T) {
		for name, wait := range map[string]time.Duration{"at once": 0, "late": providerPause + 100*time.Millisecond} {
			f := setup(t)
			records := func(c *http.Cookie) int {
				return send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{c}, nil).Code
			}
			// One person with four sessions, each with a page that asks without a break.
			var limited []*http.Cookie
			for range 4 {
				c := dueSession(t, f)
				changeSession(t, f, c, func(value *session) { value.Subject, value.Refresh = "limited", "limited" })
				limited = append(limited, c)
			}
			f.oidc.mu.Lock()
			f.oidc.limited = map[string]time.Duration{"limited": wait}
			f.oidc.mu.Unlock()
			var others []*http.Cookie
			for range 10 {
				others = append(others, dueSession(t, f))
			}
			require(t, records(limited[0]) == 503, name+": the 429 did not keep the session")
			stop := make(chan struct{})
			var pages, people sync.WaitGroup
			for _, c := range limited {
				pages.Go(func() {
					for {
						select {
						case <-stop:
							return
						default:
							if code := records(c); code != 503 {
								t.Errorf("%s: a page of the person with the limit got %d, want 503", name, code)
								return
							}
						}
					}
				})
			}
			for _, c := range others {
				people.Go(func() {
					// A page asks again after the second of Retry-After.
					for range 8 {
						if records(c) == 201 {
							return
						}
						time.Sleep(time.Second)
					}
					t.Errorf("%s: another person could not renew", name)
				})
			}
			people.Wait()
			close(stop)
			pages.Wait()
		}
	})
}
