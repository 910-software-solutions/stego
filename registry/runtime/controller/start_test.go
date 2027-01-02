package controller

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestWaitAtStart(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	t.Run("ST-SUP-RC05-OC14-T02 A callback that meets an outage before a controller was ready runs again, and each error after it ends the process", func(t *testing.T) {
		runs := 0
		metrics := new(Metrics)
		err := WaitAtStart(func(ctx context.Context, m *Metrics) error {
			runs++
			if runs <= 2 {
				return refused
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			source := KeyedSource[string]{
				Observe: func(ctx context.Context, sink *KeySink[string]) error {
					sink.SetReady(true)
					for m.QueueReady() == false {
						time.Sleep(time.Millisecond)
					}
					cancel()
					<-ctx.Done()
					return ctx.Err()
				},
				Scan: func(context.Context, func(string) error) error { return nil },
			}
			if err := RunKeyed(ctx, source, func(context.Context, string) error { return nil }, KeyedOptions{Capacity: 1, ResyncInterval: time.Hour, Timeout: time.Second, RetryMin: time.Millisecond, RetryMax: time.Millisecond, Metrics: m, Terminal: func(error) bool { return false }}); err != nil {
				return err
			}
			return refused
		})(context.Background(), metrics)
		if err != error(refused) || runs != 3 {
			t.Fatal("wrong end", err, runs)
		}
	})
	t.Run("ST-SUP-RC05-OC14-T03 An error that is no outage ends a start at once, and a stop during a wait is no failure", func(t *testing.T) {
		stays := errors.New("refused setting")
		for _, c := range []struct {
			name    string
			metrics *Metrics
			err     error
			stop    bool
			want    error
		}{
			{"stays", new(Metrics), stays, false, stays},
			{"no collector", nil, refused, false, refused},
			{"stop in an outage", new(Metrics), refused, true, nil},
			{"stop of a callback that gives the end of its context", new(Metrics), context.Canceled, true, nil},
			{"stop of a callback that fails", new(Metrics), stays, true, stays},
		} {
			ctx, cancel := context.WithCancel(context.Background())
			runs := 0
			err := WaitAtStart(func(context.Context, *Metrics) error {
				runs++
				if c.stop {
					cancel()
				}
				return c.err
			})(ctx, c.metrics)
			cancel()
			if err != c.want || runs != 1 {
				t.Error(c.name, err, runs)
			}
		}
	})
}
