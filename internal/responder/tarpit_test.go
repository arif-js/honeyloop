package responder

import (
	"context"
	"testing"
	"time"

	"honeyloop/internal/config"
)

func TestTarpitCancelsImmediatelyOnContextDone(t *testing.T) {
	tp := NewTarpit(config.TarpitConfig{
		Enabled:    true,
		MinDelayMs: 2000,
		MaxDelayMs: 2000,
	}, 10)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	elapsed, completed := tp.Wait(ctx)
	if completed {
		t.Fatalf("expected Wait to cancel early when context expires")
	}
	if elapsed >= 500 {
		t.Fatalf("expected rapid cancellation, took %dms", elapsed)
	}
}

func TestTarpitRespectsConcurrencySemaphore(t *testing.T) {
	tp := NewTarpit(config.TarpitConfig{
		Enabled:    true,
		MinDelayMs: 150,
		MaxDelayMs: 150,
	}, 1)

	done := make(chan struct{})
	go func() {
		_, _ = tp.Wait(context.Background())
		close(done)
	}()

	time.Sleep(20 * time.Millisecond)

	// Second concurrent caller should not block past semaphore cap.
	elapsed, ok := tp.Wait(context.Background())
	if !ok || elapsed > 50 {
		t.Fatalf("expected saturated semaphore to skip delay immediately, got elapsed=%dms ok=%v", elapsed, ok)
	}
	<-done
}
