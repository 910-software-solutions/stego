package controller

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyedScanBackpressureReachesLaterKeysWithOnePersistentFailure(t *testing.T) {
	t.Run("ST-SUP-RP02-LC02-T03 A keyed scan under backpressure reaches its later keys in one scan while one key keeps failing", func(t *testing.T) {
		genNoReconnectDrain(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var scans atomic.Int32
		source := Source[string]{Watch: func(ctx context.Context) (func() (string, error), error) {
			return func() (string, error) { <-ctx.Done(); return "", ctx.Err() }, nil
		}, Scan: func(ctx context.Context, emit func(string) error) error {
			scans.Add(1)
			for _, key := range []string{"failed", "first", "second", "last"} {
				if err := emit(key); err != nil {
					return err
				}
			}
			return nil
		}}
		o := genWatchKeyOptions()
		o.Capacity = 2
		o.Workers = 1
		err := RunKeyedWatch(ctx, source, func(ctx context.Context, key string) error {
			if key == "failed" {
				return errors.New("provider unavailable")
			}
			if key == "last" {
				return genDenied
			}
			select {
			case <-time.After(5 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}, o)
		if !errors.Is(err, genDenied) || scans.Load() != 1 {
			t.Fatal("discovery did not reach its last key in one scan", err, scans.Load())
		}
	})
}

func TestKeyedWatchBackpressurePreservesKeys(t *testing.T) {
	t.Run("ST-SUP-RP02-LC02-T04 A keyed watch under backpressure keeps every key and does not reconnect", func(t *testing.T) {
		genNoReconnectDrain(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var watches atomic.Int32
		keys := []string{"failed", "first", "second", "last"}
		source := Source[string]{Watch: func(ctx context.Context) (func() (string, error), error) {
			watches.Add(1)
			next := 0
			return func() (string, error) {
				if next < len(keys) {
					key := keys[next]
					next++
					return key, nil
				}
				<-ctx.Done()
				return "", ctx.Err()
			}, nil
		}, Scan: func(context.Context, func(string) error) error { return nil }}
		o := genWatchKeyOptions()
		o.Capacity = 2
		o.Workers = 1
		err := RunKeyedWatch(ctx, source, func(ctx context.Context, key string) error {
			if key == "failed" {
				return errors.New("provider unavailable")
			}
			if key == "last" {
				return genDenied
			}
			select {
			case <-time.After(5 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}, o)
		if !errors.Is(err, genDenied) || watches.Load() != 1 {
			t.Fatal("watch lost keys or reconnected under queue pressure", err, watches.Load())
		}
	})
}

func TestFullRetryQueueResumesAdmissionAfterRecovery(t *testing.T) {
	t.Run("ST-SUP-RP02-LC02-T05 A queue full of retrying keys admits its waiting key after recovery", func(t *testing.T) {
		genNoReconnectDrain(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		failed := make(chan string, 2)
		var first, second, recovered atomic.Bool
		source := Source[string]{Watch: func(ctx context.Context) (func() (string, error), error) {
			return func() (string, error) { <-ctx.Done(); return "", ctx.Err() }, nil
		}, Scan: func(ctx context.Context, emit func(string) error) error {
			for _, key := range []string{"first", "second", "last"} {
				if err := emit(key); err != nil {
					return err
				}
			}
			return nil
		}}
		o := genWatchKeyOptions()
		o.Capacity = 2
		o.Workers = 2
		done := make(chan error, 1)
		go func() {
			done <- RunKeyedWatch(ctx, source, func(_ context.Context, key string) error {
				if key == "last" {
					return genDenied
				}
				if !recovered.Load() {
					observed := &first
					if key == "second" {
						observed = &second
					}
					if !observed.Swap(true) {
						failed <- key
					}
					return errors.New("provider unavailable")
				}
				return nil
			}, o)
		}()
		for i := 0; i < 2; i++ {
			select {
			case <-failed:
			case <-ctx.Done():
				t.Fatal("both failing keys did not receive a turn")
			}
		}
		select {
		case err := <-done:
			t.Fatal("full retry queue discarded an admitted key", err)
		default:
		}
		recovered.Store(true)
		select {
		case err := <-done:
			if !errors.Is(err, genDenied) {
				t.Fatal("recovered queue did not admit its waiting key", err)
			}
		case <-ctx.Done():
			t.Fatal("recovery did not release capacity")
		}
	})
}

func BenchmarkKeyAdmission(b *testing.B) {
	for _, wait := range []bool{false, true} {
		name := "nonblocking"
		if wait {
			name = "backpressure"
		}
		b.Run(name, func(b *testing.B) {
			q := newKeyQueue[string](1)
			q.setReady(true)
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var err error
				if wait {
					err = q.addWait(ctx, "record")
				} else {
					err = q.add("record")
				}
				if err != nil {
					b.Fatal(err)
				}
				key, err := q.take(ctx)
				if err != nil {
					b.Fatal(err)
				}
				q.finish(key, false, time.Millisecond, time.Second)
			}
		})
	}
}
