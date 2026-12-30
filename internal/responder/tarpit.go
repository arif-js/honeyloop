package responder

import (
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"net/http"
	"time"

	"honeyloop/internal/config"
)

// Tarpit enforces bounded concurrent delays and optional slow-drip response writing.
type Tarpit struct {
	enabled         bool
	minDelay        time.Duration
	maxDelay        time.Duration
	dripBytesPerSec int
	sem             chan struct{}
	activeHook      func(delta int)
}

// NewTarpit builds a resource-bounded tarpit from configuration.
func NewTarpit(cfg config.TarpitConfig, maxConcurrent int) *Tarpit {
	if maxConcurrent < 1 {
		maxConcurrent = 100
	}
	return &Tarpit{
		enabled:         cfg.Enabled,
		minDelay:        time.Duration(cfg.MinDelayMs) * time.Millisecond,
		maxDelay:        time.Duration(cfg.MaxDelayMs) * time.Millisecond,
		dripBytesPerSec: cfg.DripBytesPerSec,
		sem:             make(chan struct{}, maxConcurrent),
	}
}

// SetActiveHook registers an optional observer invoked with +1/-1 while a semaphore slot is held.
func (t *Tarpit) SetActiveHook(fn func(delta int)) {
	t.activeHook = fn
}

func (t *Tarpit) addActive(delta int) {
	if t.activeHook != nil {
		t.activeHook(delta)
	}
}

// Wait pauses for a jittered duration unless the request context is canceled or concurrency cap is full.
// Returns the actual elapsed delay in milliseconds and whether the client stayed connected.
func (t *Tarpit) Wait(ctx context.Context) (int64, bool) {
	if !t.enabled || t.maxDelay <= 0 {
		return 0, true
	}

	// Non-blocking acquire: if max_concurrent_tarpits is saturated, return immediately instead of stalling the host.
	select {
	case t.sem <- struct{}{}:
		t.addActive(1)
		defer func() {
			t.addActive(-1)
			<-t.sem
		}()
	default:
		return 0, true
	}

	delay := t.pickDelay()
	if delay <= 0 {
		return 0, true
	}

	start := time.Now()
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-timer.C:
		return time.Since(start).Milliseconds(), true
	case <-ctx.Done():
		return time.Since(start).Milliseconds(), false
	}
}

// WriteBody writes body either immediately or in slow-dripped chunks when drip_bytes_per_sec > 0.
// Returns the elapsed slow-drip delay in milliseconds (0 when immediate or bypassed).
func (t *Tarpit) WriteBody(ctx context.Context, w http.ResponseWriter, body string) int64 {
	if !t.enabled || t.dripBytesPerSec <= 0 || len(body) == 0 {
		_, _ = io.WriteString(w, body)
		return 0
	}

	// Non-blocking acquire: enforce max_concurrent_tarpits during slow-drip responses too.
	select {
	case t.sem <- struct{}{}:
		t.addActive(1)
		defer func() {
			t.addActive(-1)
			<-t.sem
		}()
	default:
		_, _ = io.WriteString(w, body)
		return 0
	}

	start := time.Now()
	flusher, canFlush := w.(http.Flusher)
	chunkSize := t.dripBytesPerSec / 4
	if chunkSize < 1 {
		chunkSize = 1
	}
	interval := time.Duration(float64(chunkSize) / float64(t.dripBytesPerSec) * float64(time.Second))
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}

	for offset := 0; offset < len(body); offset += chunkSize {
		end := offset + chunkSize
		if end > len(body) {
			end = len(body)
		}
		if _, err := io.WriteString(w, body[offset:end]); err != nil {
			return time.Since(start).Milliseconds()
		}
		if canFlush {
			flusher.Flush()
		}
		if end < len(body) {
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return time.Since(start).Milliseconds()
			}
		}
	}
	return time.Since(start).Milliseconds()
}

func (t *Tarpit) pickDelay() time.Duration {
	if t.maxDelay <= t.minDelay {
		return t.minDelay
	}
	span := t.maxDelay - t.minDelay
	n, err := rand.Int(rand.Reader, big.NewInt(int64(span)+1))
	if err != nil {
		return t.minDelay
	}
	return t.minDelay + time.Duration(n.Int64())
}
