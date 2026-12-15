package controller

import (
	"context"
	"io"
	"net/http"
)

// HealthHandler answers the probe paths /livez and /readyz of a controller process and gives every other request to
// the collector: live while ctx runs, ready while ctx runs and the collector's queue is attached, running and ready.
// Each probe answer is no-store and nosniff, a method other than GET gets 405 with Allow: GET, and a ready answer is
// the text "ok" and a newline. The generated controller package of a service serves it on its monitor address, which
// its probe commands ask (ST-SUP-RC05).
func HealthHandler(ctx context.Context, metrics *Metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/livez" && r.URL.Path != "/readyz" {
			metrics.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ready := ctx.Err() == nil
		if r.URL.Path == "/readyz" {
			snapshot := metrics.Snapshot()
			ready = ready && snapshot.Running && snapshot.Queue.Ready
		}
		if !ready {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
}
