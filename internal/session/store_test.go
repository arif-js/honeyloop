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
