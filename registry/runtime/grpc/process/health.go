package process

import (
	"context"
	"errors"
	"golang.org/x/net/netutil"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/failure"
)

func monitorAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("RPC monitor requires a loopback IP and port")
	}
	ip, err := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || portErr != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
		return errors.New("RPC monitor requires a loopback IP and port")
	}
	return nil
}

func processCommand(ctx context.Context, args []string, address string, open Open, options Options) error {
	if ctx == nil || monitorAddress(address) != nil {
		return failure.At(stageMonitor, errUsage)
	}
	if len(args) != 0 {
		if len(args) != 1 {
			return failure.At(stageArguments, errUsage)
		}
		var path string
		switch args[0] {
		case "--stego-probe=live":
			path = "/livez"
		case "--stego-probe=ready":
			path = "/readyz"
		default:
			return failure.At(stageArguments, errUsage)
		}
		if err := processProbe(ctx, address, path); err != nil {
			return failure.At(stageProbe, err)
		}
		return nil
	}
	if open == nil {
		return failure.At(stageOpen, errUsage)
	}
	return superviseWork(ctx, 10*time.Second, 20*time.Second, func(ctx context.Context, limit *startLimit, ready, stopping chan struct{}) error {
		return monitored(ctx, address, open, options, limit, ready, stopping)
	})
}

func processProbe(parent context.Context, address, path string) error {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, DisableKeepAlives: true, MaxResponseHeaderBytes: 4096, ResponseHeaderTimeout: time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4))
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "ok\n" {
		return errors.New("RPC probe failed")
	}
	return nil
}

func monitored(parent context.Context, address string, open Open, options Options, limit *startLimit, ready, stopping chan struct{}) (result error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return failure.At(stageMonitor, err)
	}
	server := &http.Server{Handler: processHealth(ctx, ready, stopping), ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second, IdleTimeout: time.Second, MaxHeaderBytes: 4096}
	served := make(chan error, 1)
	go func() { err := server.Serve(netutil.LimitListener(listener, 8)); cancel(); served <- err }()
	defer func() {
		server.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) && result == nil {
			result = failure.At(stageMonitor, err)
		}
	}()
	return run(ctx, open, options, limit, ready, stopping)
}

// Readiness means that registration is complete and the TLS listener is bound.
// It does not test an external service. Cancellation removes readiness before
// RPC drain or domain cleanup. The monitor is available only on loopback.
func processHealth(ctx context.Context, ready, stopping <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != "/livez" && r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		healthy := ctx.Err() == nil
		select {
		case <-stopping:
			healthy = false
		default:
		}
		if r.URL.Path == "/readyz" {
			select {
			case <-ready:
			default:
				healthy = false
			}
		}
		if !healthy {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
}
