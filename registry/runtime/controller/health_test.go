package controller

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestProcessHealthTracksQueueAndCancellation(t *testing.T) {
	t.Run("ST-SUP-RP02-LC13-T08 The health answers follow the context and the attached queue and allow only GET", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		metrics := new(Metrics)
		var ready atomic.Bool
		handler := HealthHandler(ctx, metrics)
		check := func(path string, want int) {
			t.Helper()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != want {
				t.Fatalf("%s: %d", path, w.Code)
			}
		}
		check("/livez", 200)
		check("/readyz", 503)
		if err := metrics.attach(func() QueueMetrics { return QueueMetrics{Ready: ready.Load()} }); err != nil {
			t.Fatal(err)
		}
		check("/readyz", 503)
		ready.Store(true)
		check("/readyz", 200)
		ready.Store(false)
		check("/readyz", 503)
		ready.Store(true)
		metrics.detach()
		check("/readyz", 503)
		if err := metrics.attach(func() QueueMetrics { return QueueMetrics{Ready: true} }); err != nil {
			t.Fatal(err)
		}
		cancel()
		check("/livez", 503)
		check("/readyz", 503)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", "/livez", nil))
		if w.Code != 405 || w.Header().Get("Allow") != "GET" {
			t.Fatal("probe method accepted")
		}
	})
}
