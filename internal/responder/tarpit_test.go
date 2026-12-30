package responder

import (
	"context"
	"net/http/httptest"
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

func TestTarpitWriteBodyRespectsSemaphoreWhenSaturated(t *testing.T) {
	tp := NewTarpit(config.TarpitConfig{
		Enabled:         true,
		DripBytesPerSec: 10,
	}, 1)
	var active int
	tp.SetActiveHook(func(delta int) { active += delta })

	// Saturate the single semaphore slot.
	tp.sem <- struct{}{}

	start := time.Now()
	rec := httptest.NewRecorder()
	dripMs := tp.WriteBody(context.Background(), rec, "0123456789abcdefghij")
	if dripMs != 0 || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("expected WriteBody to bypass slow drip when semaphore is saturated, got dripMs=%d", dripMs)
	}
	if active != 0 {
		t.Fatalf("expected active count 0 when bypassed, got %d", active)
	}
	if rec.Body.String() != "0123456789abcdefghij" {
		t.Fatalf("unexpected body: %q", rec.Body.String())
	}
	<-tp.sem

	// Unsaturated slow drip records elapsed delay and balances activeHook.
	rec2 := httptest.NewRecorder()
	dripMs2 := tp.WriteBody(context.Background(), rec2, "012345")
	if dripMs2 <= 0 {
		t.Fatalf("expected positive dripMs when unsaturated, got %d", dripMs2)
	}
	if active != 0 {
		t.Fatalf("expected active count to return to 0 after WriteBody, got %d", active)
	}
}
