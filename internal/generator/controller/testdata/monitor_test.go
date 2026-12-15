package controller

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	stegocontroller "github.com/910-software-solutions/stego/registry/runtime/controller"
)

func TestMonitorLifecycleAndAddressBoundary(t *testing.T) {
	t.Run("ST-SUP-RP02-LC13-T09 The generated Monitor binds loopback only, refuses a busy listener, serves the metrics and joins on cancellation", func(t *testing.T) {
		for _, address := range []string{":9090", "0.0.0.0:9090", "[::]:9090", "localhost:9090", "192.0.2.1:9090", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:09090", "[::1%lo]:9090"} {
			called := false
			if err := Monitor(context.Background(), address, func(context.Context, *stegocontroller.Metrics) error { called = true; return nil }); err == nil || called {
				t.Fatal("unsafe address accepted", address, err)
			}
		}
		if err := Monitor(context.Background(), "", func(_ context.Context, m *stegocontroller.Metrics) error {
			if m != nil {
				t.Fatal("disabled metrics allocated a collector")
			}
			return denied
		}); !errors.Is(err, denied) {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := listener.Addr().String()
		if err := Monitor(context.Background(), address, func(context.Context, *stegocontroller.Metrics) error {
			t.Error("busy listener started controller")
			return nil
		}); err == nil {
			t.Fatal("busy listener accepted")
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- monitorListener(ctx, listener, func(ctx context.Context, m *stegocontroller.Metrics) error {
				if m == nil {
					return errors.New("no metrics")
				}
				<-ctx.Done()
				return nil
			})
		}()
		client := http.Client{Timeout: time.Second}
		response, err := client.Get("http://" + address + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 16384))
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || !strings.Contains(string(body), "stego_controller_running 0") {
			t.Fatal("metrics endpoint", err)
		}
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("monitor did not join")
		}
		if response, err := client.Get("http://" + address + "/metrics"); err == nil {
			response.Body.Close()
			t.Fatal("listener remained open")
		}
	})
}
