package browser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSignOutOfAClosedTab(t *testing.T) {
	t.Run("ST-SUP-RC02-OC69-T01 A sign-out whose tab closes still ends the session and revokes its token", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		hold, got := make(chan struct{}), make(chan struct{}, 1)
		f.oidc.mu.Lock()
		f.oidc.holdRevokes, f.oidc.revokeGot = hold, got
		f.oidc.mu.Unlock()
		ctx, closeTab := context.WithCancel(context.Background())
		r := httptest.NewRequest("POST", origin+"/auth/logout", http.NoBody).WithContext(ctx)
		r.Header.Set("Origin", origin)
		r.Header.Set(CSRFHeader, csrfOf(t, f, active))
		r.AddCookie(active)
		w, done := httptest.NewRecorder(), make(chan struct{})
		go func() {
			defer close(done)
			f.backend.ServeHTTP(w, r)
		}()
		select {
		case <-got:
		case <-done:
			t.Fatal("the sign-out ended with no revocation:", w.Code, w.Body)
		}
		closeTab()
		// A request that ends with the tab ends now, before the provider answers.
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
		close(hold)
		<-done
		_, _, revokes := f.oidc.counts()
		require(t, w.Code == 204 && revokes == 1, "the sign-out of a closed tab did not revoke the token at the provider")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 401, "the session of a closed tab stayed")
	})
}
