package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func testListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// waitResult waits for the result of a server or a request. It has no time bound of its own: under load, a bound
// fails a run that only is slow. The -timeout of the run stops a run that never ends, and its goroutine dump names
// the step that waits.
func waitResult(t *testing.T, result <-chan error) error {
	t.Helper()
	return <-result
}

// untilTestEnd is a drain time that does not end before the run: a test that proves that the shutdown waits for a
// request gives the server this time, so that only the end of the request ends the shutdown.
func untilTestEnd(t *testing.T) time.Duration {
	if deadline, ok := t.Deadline(); ok {
		return time.Until(deadline)
	}
	return math.MaxInt64
}

// requestListener gives the server of a limit test one connection only when the client has written its whole
// request (written), so that the deadlines of the server, and not the speed of the client under load, decide what
// the client gets. For a TLS listener (config), it completes the handshake first, and the server reads the request
// with its deadlines from the end of the handshake; the test of a client that sends no handshake uses
// tls.NewListener. The connection closes as lingeringConn.
type requestListener struct {
	net.Listener
	config  *tls.Config
	written <-chan struct{}
}

func (l *requestListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	var served net.Conn = &lingeringConn{TCPConn: conn.(*net.TCPConn)}
	if l.config != nil {
		secure := tls.Server(served, l.config)
		if err := secure.Handshake(); err != nil {
			served.Close()
			return nil, err
		}
		served = secure
	}
	<-l.written
	return served, nil
}

// lingeringConn reads what the client sent before it closes. A server that closes with unread input, as net/http
// does after it refuses a large header, resets the connection, and the reset removes the response that the client
// did not read yet; net/http only waits 500 ms (rstAvoidanceDelay) before it closes. lingeringConn first ends its
// output, so that the client reads the response and the end, then reads until the client closes.
type lingeringConn struct {
	*net.TCPConn
	once sync.Once
	err  error
}

func (c *lingeringConn) Close() error {
	c.once.Do(func() {
		c.TCPConn.CloseWrite()
		c.TCPConn.SetReadDeadline(time.Time{})
		io.Copy(io.Discard, c.TCPConn)
		c.err = c.TCPConn.Close()
	})
	return c.err
}

// closedSignal sets the ConnState of server so that the returned channel closes when the server has closed its
// connection and no longer tracks it. A test that cancels the server after this point does not race the shutdown
// against a connection that closes.
func closedSignal(server *http.Server) <-chan struct{} {
	closed := make(chan struct{})
	var once sync.Once
	server.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			once.Do(func() { close(closed) })
		}
	}
	return closed
}

func TestHTTPShutdownDrainsActiveRequest(t *testing.T) {
	t.Run("ST-GEN-INV17-T shutdown waits for the active request", func(t *testing.T) {
		listener := testListener(t)
		entered := make(chan struct{})
		release := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			select {
			case <-release:
				w.Write([]byte("complete"))
			case <-r.Context().Done():
				t.Error("shutdown canceled a request before the drain deadline")
			}
		}))
		result := make(chan error, 1)
		go func() { result <- stegoServeHTTP(ctx, listener, server, untilTestEnd(t)) }()
		request := make(chan error, 1)
		go func() {
			response, err := http.Get("http://" + listener.Addr().String())
			if err == nil {
				defer response.Body.Close()
				body, readErr := io.ReadAll(response.Body)
				err = readErr
				if string(body) != "complete" {
					err = errors.New("request did not complete during drain")
				}
			}
			request <- err
		}()
		<-entered
		cancel()
		select {
		case err := <-result:
			t.Fatalf("shutdown returned before the active request: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		close(release)
		if err := waitResult(t, request); err != nil {
			t.Fatal(err)
		}
		if err := waitResult(t, result); err != nil {
			t.Fatal(err)
		}
	})
}

func TestHTTPShutdownClosesRequestsAfterDeadline(t *testing.T) {
	listener := testListener(t)
	entered, exited := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		close(exited)
	}))
	result := make(chan error, 1)
	go func() { result <- stegoServeHTTP(ctx, listener, server, 20*time.Millisecond) }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	<-entered
	cancel()
	if err := waitResult(t, result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lost drain deadline error: %v", err)
	}
	// The force-close cancels the request; a request that stays is a run that does not end.
	<-exited
}

func TestHTTPNetworkLimits(t *testing.T) {
	for _, kind := range []string{"headers", "slow-header", "slow-body", "slow-write", "idle"} {
		t.Run(kind, func(t *testing.T) {
			// Each case has a server of its own: the cases run at the same time.
			t.Parallel()
			listener := testListener(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if kind == "slow-write" {
					time.Sleep(100 * time.Millisecond)
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					http.Error(w, "request body timeout", http.StatusRequestTimeout)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			if server.ReadHeaderTimeout <= 0 || server.ReadTimeout <= 0 || server.WriteTimeout <= 0 || server.IdleTimeout <= 0 || server.MaxHeaderBytes != 32<<10 {
				t.Fatal("server network limits are missing")
			}
			// Each case shortens only the deadline that decides its outcome. A header over the limit gets the limit
			// of the emitted server, and a slow server under load does not reach a shortened deadline of another case
			// before it answers.
			switch kind {
			case "slow-header":
				server.ReadHeaderTimeout = 30 * time.Millisecond
			case "slow-body":
				server.ReadTimeout = 60 * time.Millisecond
			case "slow-write":
				server.WriteTimeout = 80 * time.Millisecond
			case "idle":
				server.IdleTimeout = 30 * time.Millisecond
			}
			closed := closedSignal(server)
			written := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- stegoServeHTTP(ctx, &requestListener{Listener: listener, written: written}, server, time.Second)
			}()
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			request := "GET / HTTP/1.1\r\nHost: test\r\n"
			switch kind {
			case "headers":
				request += "X-Large: " + strings.Repeat("a", 64<<10) + "\r\n\r\n"
			case "slow-header":
				request += "X-Incomplete: "
			case "slow-body":
				request = "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 100\r\n\r\na"
			default:
				request += "\r\n"
			}
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			close(written)
			// The client has no deadline: the server must answer or close the connection, and a server that does
			// neither is a run that does not end.
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if kind == "slow-header" || kind == "slow-write" {
				if err == nil {
					response.Body.Close()
					t.Fatal("server accepted a request after its network deadline")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				want := http.StatusRequestHeaderFieldsTooLarge
				if kind == "slow-body" {
					want = http.StatusRequestTimeout
				} else if kind == "idle" {
					want = http.StatusNoContent
				}
				if response.StatusCode != want {
					t.Fatalf("status = %d, want %d", response.StatusCode, want)
				}
				if kind == "idle" {
					var one [1]byte
					if _, err := conn.Read(one[:]); !errors.Is(err, io.EOF) {
						t.Fatalf("idle connection was not closed: %v", err)
					}
				}
			}
			conn.Close()
			<-closed
			cancel()
			if err := waitResult(t, result); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTPListenerFailureReturnsError(t *testing.T) {
	listener := testListener(t)
	listener.Close()
	err := stegoServeHTTP(context.Background(), listener, stegoHTTPServer(http.NotFoundHandler()), time.Second)
	if err == nil {
		t.Fatal("closed listener returned success")
	}
}

func TestHTTPCanceledStartClosesListener(t *testing.T) {
	t.Run("ST-GEN-INV17-T a start under a canceled context closes the listener", func(t *testing.T) {
		listener := testListener(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := stegoServeHTTP(ctx, listener, stegoHTTPServer(http.NotFoundHandler()), time.Second)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled startup returned %v", err)
		}
		if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("canceled startup did not close the listener: %v", err)
		}
	})
}

func TestHTTPSignalChild(t *testing.T) {
	if os.Getenv("STEGO_HTTP_SIGNAL_TEST") != "1" {
		return
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPSignalStopsService(t *testing.T) {
	t.Run("ST-GEN-INV17-T SIGTERM stops the service successfully", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not support this POSIX signal test")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestHTTPSignalChild$")
		cmd.Env = append(os.Environ(), "STEGO_HTTP_SIGNAL_TEST=1", "PORT="+freePort(t))
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill() })
		// The child sends its address when it listens, and the channel closes when its output ends: the test waits
		// for the line, or for the end of a child that stopped without it, and not for a time.
		address := make(chan string, 1)
		listening := regexp.MustCompile(`service\.listening.*address[=":]+([^"\s]+)`)
		go func() {
			defer close(address)
			scanner := bufio.NewScanner(stderr)
			found := false
			for scanner.Scan() {
				line := scanner.Text()
				// The line service.listening names the address, as JSON or as the text of the default handler.
				if match := listening.FindStringSubmatch(line); match != nil && !found {
					found = true
					address <- match[1]
				}
			}
		}()
		addr, ok := <-address
		if !ok {
			t.Fatal("child service did not open a listener")
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.Get("http://127.0.0.1:" + port)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- cmd.Wait() }()
		if err := waitResult(t, result); err != nil {
			t.Fatalf("SIGTERM did not stop the service successfully: %v", err)
		}
	})
}

func TestHTTPShutdownDrainsUpgradedHandler(t *testing.T) {
	t.Run("ST-GEN-INV17-T shutdown waits for an upgraded handler", func(t *testing.T) {
		listener := testListener(t)
		entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			close(entered)
			<-release
			// Outer handler work, such as telemetry, must finish before shutdown returns.
			close(finished)
		}))
		result := make(chan error, 1)
		go func() { result <- stegoServeHTTP(ctx, listener, server, untilTestEnd(t)) }()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		<-entered
		cancel()
		select {
		case err := <-result:
			close(release)
			t.Fatalf("shutdown returned before upgraded handler: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		close(release)
		if err := waitResult(t, result); err != nil {
			t.Fatal(err)
		}
		select {
		case <-finished:
		default:
			t.Fatal("handler work remained after shutdown")
		}
	})
}
func TestHTTPShutdownReportsStalledUpgradedHandler(t *testing.T) {
	t.Run("ST-GEN-INV17-T an upgraded handler that stalls past the drain is not a successful stop", func(t *testing.T) {
		listener := testListener(t)
		entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := stegoHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			close(entered)
			<-release
			close(finished)
		}))
		result := make(chan error, 1)
		go func() { result <- stegoServeHTTP(ctx, listener, server, 40*time.Millisecond) }()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		<-entered
		cancel()
		err = waitResult(t, result)
		close(release)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("stalled upgrade was reported as a successful stop", err)
		}
		<-finished
	})
}

// freePort gives a free port of the loopback address: the service takes a port from 1 to 65535 and never 0.
func freePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}
