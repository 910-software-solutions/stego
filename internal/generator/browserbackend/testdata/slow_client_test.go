package browser

import (
	"bufio"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// slowClients is more than each place of the backend and of its reserve.
const slowClients = 40

// others checks that a signed-in person and a person who signs in get their answers.
func others(t *testing.T, f *fixture, active *http.Cookie, name string) {
	t.Helper()
	require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 201, name+": a signed-in person was shut out")
	require(t, send(f.backend, "GET", "/auth/login", "", nil, http.Header{"Sec-Fetch-Site": {"none"}}).Code == 302, name+": a person who signs in was shut out")
	require(t, send(f.backend, "GET", "/", "", nil, nil).Code == 200, name+": a page was not served")
}

// deadlines records the read deadlines of a request.
type deadlines struct {
	*httptest.ResponseRecorder
	read []time.Time
}

func (d *deadlines) SetReadDeadline(at time.Time) error { d.read = append(d.read, at); return nil }

// unread is the connection of a client that asks and never reads the answer.
type unread struct {
	*httptest.ResponseRecorder
	writes, stop chan struct{}
}

func (u unread) Write([]byte) (int, error) {
	u.writes <- struct{}{}
	<-u.stop
	return 0, http.ErrHandlerTimeout
}

func TestSlowStranger(t *testing.T) {
	t.Run("ST-SUP-RC02-OC58-T07 A stranger who sends the sign-out form slowly takes no place of the other users", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		server := httptest.NewUnstartedServer(f.backend)
		server.Config.ReadTimeout, server.Config.WriteTimeout = 30*time.Second, 30*time.Second
		server.StartTLS()
		defer server.Close()
		defer server.CloseClientConnections()
		var clients []*tls.Conn
		for range slowClients {
			c, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			// The body never comes.
			if _, err := c.Write([]byte("POST /auth/logout HTTP/1.1\r\nHost: " + strings.TrimPrefix(origin, "https://") + "\r\nOrigin: " + origin + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\n")); err != nil {
				t.Fatal(err)
			}
			clients = append(clients, c)
		}
		for range 5 {
			time.Sleep(100 * time.Millisecond)
			others(t, f, active, "slow sign-out forms")
		}
		// The time of the form ends long before the 30 seconds of the server.
		_ = clients[0].SetReadDeadline(time.Now().Add(logoutFormTime + 5*time.Second))
		answer, err := http.ReadResponse(bufio.NewReader(clients[0]), nil)
		require(t, err == nil && answer.StatusCode == 400, "a form that did not come got no 400")
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", []*http.Cookie{active}, nil).Code == 201, "a form that did not come ended a session")

		// A form that came gives the request its time back, so a slow provider does not cancel the sign-out. One
		// with too many bytes keeps the short time for the rest.
		for body, open := range map[string]bool{"csrf_token=x": true, strings.Repeat("x", maxLogoutForm+1): false} {
			w := &deadlines{ResponseRecorder: httptest.NewRecorder()}
			r := httptest.NewRequest("POST", origin+"/auth/logout", strings.NewReader(body))
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			f.backend.ServeHTTP(w, r)
			require(t, len(w.read) > 0 && time.Until(w.read[0]) <= logoutFormTime && w.read[len(w.read)-1].IsZero() == open, "the time for the form is wrong")
			require(t, (w.Code == 400) == !open, "the answer to a sign-out with no session is wrong")
		}
	})
	t.Run("ST-SUP-RC02-OC58-T08 A stranger who never reads an asset takes no place of the other users", func(t *testing.T) {
		f := setup(t)
		active, _ := login(t, f)
		client := unread{writes: make(chan struct{}, slowClients), stop: make(chan struct{})}
		defer close(client.stop)
		for i := range slowClients {
			path := []string{"/assets/main.js", "/", "/records/record-1"}[i%3]
			go f.backend.ServeHTTP(unread{httptest.NewRecorder(), client.writes, client.stop}, httptest.NewRequest("GET", origin+path, nil))
			// One after the other, so that they never need more than one place at one time.
			select {
			case <-client.writes:
			case <-time.After(5 * time.Second):
				t.Fatal("a request for an asset got no place")
			}
		}
		others(t, f, active, "assets that nobody reads")
	})
}
