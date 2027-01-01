package browser

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"
)

// rowsOf counts the rows of the session store with the state.
func rowsOf(t *testing.T, f *fixture, state string) int {
	t.Helper()
	var n int
	if err := f.backend.store.db.QueryRow("SELECT count(*) FROM public.stego_browser_sessions WHERE state=$1", state).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSessionsOfOnePerson(t *testing.T) {
	t.Run("ST-SUP-RC02-OC68-T01 A person who signs in above the limit loses the oldest session, and its token is revoked", func(t *testing.T) {
		f := setup(t)
		require(t, f.backend.store.perPerson == MaxSessionsPerPerson && MaxSessionsPerPerson == 50, "a service that states nothing has another limit than 50")
		f.backend.store.perPerson = 3
		var all []*http.Cookie
		for range 5 {
			c, _ := login(t, f)
			// The sessions end one after the other, as sign-ins at different times do.
			if _, err := f.backend.store.db.Exec("UPDATE public.stego_browser_sessions SET expires_at=expires_at-interval '10 seconds' WHERE state='active'"); err != nil {
				t.Fatal(err)
			}
			all = append(all, c)
		}
		for i, c := range all {
			want := 201
			if i < 2 {
				want = 401
			}
			require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{c}, nil).Code == want, "the wrong sessions of the person ended")
		}
		eventually(t, func() bool { _, _, revokes := f.oidc.counts(); return revokes == 2 }, "the tokens of the ended sessions were not revoked")
		// A sign-out gives its place back.
		require(t, send(f.backend, "POST", "/auth/logout", "", all[4:], mutationHeaders(csrfOf(t, f, all[4]))).Code == 204, "the sign-out failed")
		next, _ := login(t, f)
		for _, c := range []*http.Cookie{all[2], all[3], next} {
			require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{c}, nil).Code == 201, "a session under the limit ended")
		}
	})
	t.Run("ST-SUP-RC02-OC68-T02 A provider that does not revoke does not stop the sign-in", func(t *testing.T) {
		f := setup(t)
		f.backend.store.perPerson = 1
		first, _ := login(t, f)
		f.oidc.mu.Lock()
		f.oidc.failRevokes = true
		f.oidc.mu.Unlock()
		second, _ := login(t, f)
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{first}, nil).Code == 401, "the oldest session stayed")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{second}, nil).Code == 201, "the new sign-in got no session")
	})
	t.Run("ST-SUP-RC02-OC68-T03 The limit counts one person, after a switch of the session key too, and the list tells no reader of the database whose sessions they are", func(t *testing.T) {
		db := database(t)
		migrate(t, db)
		ctx := context.Background()
		older, newer := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
		var ids []string
		sign := func(subject string, keys ...[]byte) int {
			t.Helper()
			s, err := checkedStore(ctx, db, keys...)
			if err != nil {
				t.Fatal(err)
			}
			s.perPerson = 2
			id, _ := randomValue()
			ended, err := s.activate(ctx, id, session{Kind: "active", Subject: subject, Access: "access of " + id, Expires: time.Now().Add(time.Hour + time.Duration(len(ids))*time.Second).Unix()}, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range ended {
				require(t, e.Access == "access of "+ids[0], "another session than the oldest one ended")
			}
			ids = append(ids, id)
			return len(ended)
		}
		require(t, sign("ann", older) == 0 && sign("ann", older) == 0, "a sign-in under the limit ended a session")
		require(t, sign("bob", older) == 0, "a sign-in of another person ended a session")
		require(t, sign("ann", newer, older) == 1, "the limit did not hold after a switch of the key")
		var lists, plain int
		if err := db.QueryRow("SELECT count(*),count(*) FILTER (WHERE position('ann'::bytea IN payload)>0) FROM public.stego_browser_sessions WHERE state='login'").Scan(&lists, &plain); err != nil {
			t.Fatal(err)
		}
		require(t, lists == 2 && plain == 0, "there is not one sealed list for each person")
	})
	t.Run("ST-SUP-RC02-OC68-T04 Sign-ins of one person at one time leave no more sessions than the limit", func(t *testing.T) {
		f := setup(t)
		f.backend.store.perPerson = 2
		value := session{Kind: "active", Subject: "ann", Expires: time.Now().Add(time.Hour).Unix()}
		done := make(chan error, 12)
		for range cap(done) {
			go func() {
				id, err := randomValue()
				if err == nil {
					_, err = f.backend.store.activate(context.Background(), id, value, "")
				}
				done <- err
			}()
		}
		for range cap(done) {
			require(t, <-done == nil, "a sign-in failed")
		}
		require(t, rowsOf(t, f, "active") == 2, "one person has more sessions than the limit")
	})
	t.Run("ST-SUP-RC02-OC68-T05 Two sign-ins at one time, one of them in the browser of the oldest session, do not block each other", func(t *testing.T) {
		f := setup(t)
		f.backend.store.perPerson = 1
		sign := func(subject, previous string) (string, error) {
			id, err := randomValue()
			if err == nil {
				_, err = f.backend.store.activate(context.Background(), id, session{Kind: "active", Subject: subject, Expires: time.Now().Add(time.Hour).Unix()}, previous)
			}
			return id, err
		}
		for range 12 {
			oldest, err := sign("ann", "")
			require(t, err == nil, "a sign-in failed")
			done := make(chan error, 6)
			for i := range cap(done) {
				previous := []string{oldest, ""}[i%2]
				go func() { _, err := sign("ann", previous); done <- err }()
			}
			for range cap(done) {
				require(t, <-done == nil, "a sign-in failed beside another one of the person")
			}
		}
	})
	t.Run("ST-SUP-RC02-OC68-T06 A sign-in does not wait for the revocation of the session that it ended", func(t *testing.T) {
		f := setup(t)
		f.backend.store.perPerson = 1
		login(t, f)
		hold, got := make(chan struct{}), make(chan struct{}, 1)
		f.oidc.mu.Lock()
		f.oidc.holdRevokes, f.oidc.revokeGot = hold, got
		f.oidc.mu.Unlock()
		second, _ := login(t, f)
		<-got
		require(t, len(f.backend.exchanges) == 0, "the revocation holds a place of the callbacks")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{second}, nil).Code == 201, "the new session does not work before the provider revoked the old one")
		_, _, revokes := f.oidc.counts()
		require(t, revokes == 0, "the provider revoked the token before its time")
		close(hold)
		// The end of the backend waits for the revocation.
		f.backend.Close()
		_, _, revokes = f.oidc.counts()
		require(t, revokes == 1, "the end of the backend broke the revocation off")
	})
}
