package session

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestSessionBreadcrumbsAndTokenPersistence(t *testing.T) {
	store := NewStore(100, time.Hour)

	s1 := store.Record("203.0.113.5", "scanner/1.0", "saas-api", 3, []string{"env_probe"}, "GET", "/.env", 200, 1000, true, []string{"/v2/internal/status"})
	if s1.Token == "" || s1.RequestCount != 1 {
		t.Fatalf("unexpected first session snapshot: %+v", s1)
	}

	hits, hitCrumb, llmCalls, tok := store.Peek("203.0.113.5", "scanner/1.0", "/v2/internal/status")
	if hits != 1 || !hitCrumb || llmCalls != 1 || tok != s1.Token {
		t.Fatalf("expected hits=1 hitCrumb=true llmCalls=1 token=%q, got hits=%d hitCrumb=%v llmCalls=%d token=%q", s1.Token, hits, hitCrumb, llmCalls, tok)
	}
}

func TestUserAgentRotationCannotBypassPerIPCounters(t *testing.T) {
	store := NewStore(100, time.Hour)

	store.Record("203.0.113.88", "ua-alpha", "saas-api", 3, []string{"env_probe"}, "GET", "/.env", 200, 100, true, []string{"/v2/internal/status"})

	// Same IP rotates to a completely new User-Agent.
	hits, hitCrumb, llmCalls, _ := store.Peek("203.0.113.88", "ua-beta-rotated", "/v2/internal/status")
	if hits != 1 {
		t.Fatalf("expected per-IP priorHits=1 across UA rotation, got %d", hits)
	}
	if llmCalls != 1 {
		t.Fatalf("expected per-IP llmCalls=1 across UA rotation, got %d", llmCalls)
	}
	if !hitCrumb {
		t.Fatalf("expected per-IP breadcrumb match across UA rotation")
	}
}

func TestSessionLRUEvictionAndTTL(t *testing.T) {
	store := NewStore(2, 10*time.Minute)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	store.Record("198.51.100.1", "ua", "saas-api", 2, nil, "GET", "/", 200, 0, false, nil)
	store.Record("198.51.100.2", "ua", "saas-api", 2, nil, "GET", "/", 200, 0, false, nil)
	store.Record("198.51.100.3", "ua", "saas-api", 2, nil, "GET", "/", 200, 0, false, nil)

	if store.Len() != 2 {
		t.Fatalf("expected LRU cap of 2, got %d", store.Len())
	}
	if _, ok := store.Get("198.51.100.1", "ua"); ok {
		t.Fatalf("expected oldest IP 198.51.100.1 to be evicted")
	}

	now = now.Add(15 * time.Minute)
	if _, ok := store.Get("198.51.100.3", "ua"); ok {
		t.Fatalf("expected session to expire after idle TTL")
	}
}

func TestSessionConcurrentAccess(t *testing.T) {
	store := NewStore(50, time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("203.0.113.%d", id%10)
			for j := 0; j < 25; j++ {
				store.Peek(ip, "agent", "/.env")
				store.Record(ip, "agent", "saas-api", 3, []string{"env_probe"}, "GET", "/.env", 200, 10, false, []string{"/v2/internal/status"})
			}
		}(i)
	}
	wg.Wait()
	if store.Len() != 10 {
		t.Fatalf("expected 10 unique sessions, got %d", store.Len())
	}
}

func TestSessionCanaryDetectionAndEviction(t *testing.T) {
	store := NewStore(2, time.Hour)
	s1 := store.Record("203.0.113.11", "ua", "saas-api", 2, nil, "GET", "/.env", 200, 0, false, nil)
	if len(s1.CanaryToken) != 20 || s1.CanaryToken[:4] != "hlk_" {
		t.Fatalf("expected hlk_<16hex> canary token, got %q", s1.CanaryToken)
	}

	canary, origin, ok := store.DetectCanary("Authorization: Bearer " + s1.CanaryToken)
	if !ok || canary != s1.CanaryToken || origin != "203.0.113.11" {
		t.Fatalf("expected DetectCanary to return origin 203.0.113.11, got canary=%q origin=%q ok=%v", canary, origin, ok)
	}

	// Evict s1 by adding two more sessions.
	store.Record("203.0.113.12", "ua", "saas-api", 2, nil, "GET", "/", 200, 0, false, nil)
	store.Record("203.0.113.13", "ua", "saas-api", 2, nil, "GET", "/", 200, 0, false, nil)

	if _, _, ok := store.DetectCanary(s1.CanaryToken); ok {
		t.Fatalf("expected evicted session canary to be removed from index")
	}
}

func TestSessionFakeAuthAndJWT(t *testing.T) {
	store := NewStore(10, time.Hour)
	jwtTok, sessTok := store.MarkAuthenticated("203.0.113.77", "ua", "saas-api")
	if jwtTok == "" || sessTok == "" {
		t.Fatalf("expected non-empty fake JWT and session token")
	}
	st := store.PeekState("203.0.113.77", "ua", "/")
	if !st.Authenticated || st.FakeJWT != jwtTok {
		t.Fatalf("expected authenticated state with matching JWT, got %+v", st)
	}
}

