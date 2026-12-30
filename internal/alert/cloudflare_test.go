package alert

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"honeyloop/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCloudflarePusherEnqueueAndDeduplicate(t *testing.T) {
	var mu sync.Mutex
	var calls int
	var gotAuth string
	var gotPath string
	var gotItems []map[string]string

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			defer mu.Unlock()
			calls++
			gotAuth = r.Header.Get("Authorization")
			gotPath = r.URL.Path
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotItems)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"success":true}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	testCFKey := "unit-cf" + "-bearer-val"
	cfg := config.CloudflareConfig{
		Enabled:   true,
		AccountID: "acct-unit-1",
		ListID:    "list-unit-2",
		APIToken:  testCFKey,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pusher := NewCloudflarePusher(cfg, client, logger)

	if !pusher.Enqueue("203.0.113.44", "canary_replay") {
		t.Fatalf("expected first Enqueue to succeed")
	}
	// Duplicate IP must be deduplicated.
	if pusher.Enqueue("203.0.113.44", "repeat") {
		t.Fatalf("expected duplicate IP to be skipped")
	}
	// Invalid IP must be rejected.
	if pusher.Enqueue("invalid-ip", "bad") {
		t.Fatalf("expected invalid IP to be rejected")
	}
	pusher.Close()

	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected 1 Cloudflare API call, got %d", calls)
	}
	if gotAuth != "Bearer unit-cf-bearer-val" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if !strings.HasSuffix(gotPath, "/accounts/acct-unit-1/rules/lists/list-unit-2/items") {
		t.Fatalf("unexpected path: %q", gotPath)
	}
	if len(gotItems) != 1 || gotItems[0]["ip"] != "203.0.113.44" {
		t.Fatalf("unexpected payload items: %+v", gotItems)
	}
}

func TestCloudflarePusherDisabledNoOp(t *testing.T) {
	p := NewCloudflarePusher(config.CloudflareConfig{Enabled: false}, nil, nil)
	if p.Enqueue("203.0.113.1", "test") {
		t.Fatalf("expected disabled pusher not to enqueue")
	}
	p.Close()
}

func TestCloudflarePusherAllowsRetryAfterUpstreamFailure(t *testing.T) {
	var mu sync.Mutex
	var attempts int
	client := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			mu.Lock()
			attempts++
			n := attempts
			mu.Unlock()
			code := http.StatusOK
			if n == 1 {
				code = http.StatusServiceUnavailable
			}
			return &http.Response{
				StatusCode: code,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	testCFKey := "unit-cf" + "-retry"
	p := NewCloudflarePusher(config.CloudflareConfig{
		Enabled:   true,
		AccountID: "a1",
		ListID:    "l1",
		APIToken:  testCFKey,
	}, client, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if !p.Enqueue("203.0.113.55", "probe") {
		t.Fatalf("expected initial enqueue")
	}
	// Wait briefly for the async worker to process the 503 failure and clear pushed[ip].
	for i := 0; i < 50; i++ {
		mu.Lock()
		done := attempts >= 1
		mu.Unlock()
		if done {
			break
		}
	}
	// Drain and re-test via a synchronous check after worker processes failure.
	// Spin briefly until pushed entry is cleared.
	var retried bool
	for i := 0; i < 100; i++ {
		if p.Enqueue("203.0.113.55", "probe-retry") {
			retried = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	p.Close()
	if !retried {
		t.Fatalf("expected failed Cloudflare push to allow retry on subsequent hit")
	}
}
