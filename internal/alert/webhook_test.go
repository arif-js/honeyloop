package alert

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"honeyloop/internal/config"
)

type captureTransport struct {
	mu       sync.Mutex
	requests []string
}

func (c *captureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	c.mu.Lock()
	c.requests = append(c.requests, string(body))
	c.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewBufferString("ok")),
		Header:     make(http.Header),
	}, nil
}

func TestDispatcherCooldownAndSlackFormatting(t *testing.T) {
	tr := &captureTransport{}
	client := &http.Client{Transport: tr}
	cfg := config.AlertsConfig{
		WebhookURL:      "http://localhost:9999/webhook",
		WebhookFormat:   "slack",
		AlertOnTier:     3,
		CooldownMinutes: 15,
	}

	d := NewDispatcher(cfg, client, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ev := Event{
		SessionID:  "s1",
		IP:         "203.0.113.77",
		Tier:       3,
		Persona:    "saas-api",
		Method:     "GET",
		Path:       "/.env",
		Reason:     "env_probe",
		Tags:       []string{"env_probe"},
		OccurredAt: time.Now().UTC(),
	}

	if !d.Notify(ev) {
		t.Fatalf("expected first Tier 3 alert to be enqueued")
	}
	if d.Notify(ev) {
		t.Fatalf("expected second rapid alert from same IP to be suppressed")
	}
	ev2 := ev
	ev2.IP = "203.0.113.78"
	ev2.Tier = 2
	if d.Notify(ev2) {
		t.Fatalf("expected Tier 2 event not to trigger alert")
	}

	d.Close()

	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.requests) != 1 {
		t.Fatalf("expected exactly 1 webhook call, got %d", len(tr.requests))
	}
	if !strings.Contains(tr.requests[0], "blocks") || !strings.Contains(tr.requests[0], "203.0.113.77") {
		t.Fatalf("expected Slack block payload with IP, got %s", tr.requests[0])
	}
}
