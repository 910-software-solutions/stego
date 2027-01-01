package service

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func TestSpiceDBReconnect(t *testing.T) {
	t.Run("ST-SUP-RP14-LC28-T01 While SpiceDB is away the service tries to connect again at least each two seconds, however long it is away", func(t *testing.T) {
		t.Parallel()
		// A server that takes each connection and closes it is a SpiceDB that does not serve yet, and it counts the tries.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		var mu sync.Mutex
		tries := []time.Time{time.Now()}
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				tries = append(tries, time.Now())
				mu.Unlock()
				_ = c.Close()
			}
		}()
		conn, err := DialSpiceDB(SpiceDB{Endpoint: listener.Addr().String(), Key: "k", InsecureLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// The requests of a service go on, and each of them fails.
		const away = 12 * time.Second
		for start := time.Now(); time.Since(start) < away; time.Sleep(20 * time.Millisecond) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if _, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{}); err == nil {
				t.Fatal("a server that closes each connection answered")
			}
			cancel()
		}
		mu.Lock()
		defer mu.Unlock()
		tries = append(tries, time.Now())
		for i := 1; i < len(tries); i++ {
			if gap := tries[i].Sub(tries[i-1]); gap > 2*time.Second {
				t.Errorf("the service waited %s after try %d, want at most 2 s", gap.Round(time.Millisecond), i-1)
			}
		}
		if n := len(tries) - 2; n > 40 {
			t.Errorf("the service tried %d times in %s, want no flood of tries", n, away)
		}
	})
}
