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

// Wait pauses for a jittered duration unless the request context is canceled or concurrency cap is full.
// Returns the actual elapsed delay in milliseconds and whether the client stayed connected.
func (t *Tarpit) Wait(ctx context.Context) (int64, bool) {
	if !t.enabled || t.maxDelay <= 0 {
		return 0, true
	}

	// Non-blocking acquire: if max_concurrent_tarpits is saturated, return immediately instead of stalling the host.
	select {
	case t.sem <- struct{}{}:
		defer func() { <-t.sem }()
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
func (t *Tarpit) WriteBody(ctx context.Context, w http.ResponseWriter, body string) {
	if !t.enabled || t.dripBytesPerSec <= 0 || len(body) == 0 {
		_, _ = io.WriteString(w, body)
		return
	}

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
			return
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
				return
			}
		}
	}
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
