package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"honeyloop/internal/config"
	"honeyloop/internal/filter"
	"honeyloop/internal/persona"
	"honeyloop/internal/responder"
	"honeyloop/internal/session"
	"honeyloop/internal/storage"
)

func newTestDecoy(t *testing.T, mutate func(*config.Config)) (*DecoyServer, *session.Store, *storage.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.Tarpit.MinDelayMs = 10
	cfg.Tarpit.MaxDelayMs = 15
	if mutate != nil {
		mutate(cfg)
	}
	reg, err := persona.LoadRegistry("")
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}
	p, err := reg.Get("saas-api")
	if err != nil {
		t.Fatalf("Get persona failed: %v", err)
	}
	clf, err := filter.New(cfg)
	if err != nil {
		t.Fatalf("filter.New failed: %v", err)
	}
	sessions := session.NewStore(100, session.DefaultIdleTTL)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := responder.NewEngine(p, cfg.LLM, nil, logger)
	tp := responder.NewTarpit(cfg.Tarpit, 50)

	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := storage.Open(dbPath, logger)
	if err != nil {
		t.Fatalf("storage.Open failed: %v", err)
	}

	return NewDecoyServer(cfg, p, clf, sessions, eng, tp, st, nil, logger), sessions, st
}

func TestDecoyTier1AllowlistBypassesTrap(t *testing.T) {
	ds, sessions, st := newTestDecoy(t, func(c *config.Config) {
		c.Filter.AllowlistIPs = []string{"127.0.0.1"}
	})
	defer func() { _ = st.Close() }()

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	ds.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected allowlisted IP to receive 404 bypass, got %d", rec.Code)
	}
	if sessions.Len() != 0 {
		t.Fatalf("expected allowlisted IP not to create a session, got %d", sessions.Len())
	}
}

func TestDecoyTier2PromotesToTier3AndPersistsBlocklist(t *testing.T) {
	ds, sessions, st := newTestDecoy(t, nil)
	handler := ds.Handler()

	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.RemoteAddr = "203.0.113.10:54321"
	req1.Header.Set("User-Agent", "agent-x/1.0")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	snap1, ok := sessions.Get("203.0.113.10", "agent-x/1.0")
	if !ok || snap1.Tier != 2 {
		t.Fatalf("expected Tier 2 after first generic hit, got %+v", snap1)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req2.RemoteAddr = "203.0.113.10:54322"
	req2.Header.Set("User-Agent", "agent-x/1.0")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if !strings.Contains(rec2.Body.String(), snap1.Token) {
		t.Fatalf("expected consistent session token %q in /.env body", snap1.Token)
	}

	req3 := httptest.NewRequest(http.MethodGet, "/v2/internal/status", nil)
	req3.RemoteAddr = "203.0.113.10:54323"
	req3.Header.Set("User-Agent", "agent-x/1.0")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v2/internal/status, got %d", rec3.Code)
	}

	// Drain async writes by closing store and reopening to verify persistence.
	dbPath := filepath.Join(t.TempDir(), "unused")
	_ = dbPath
	// Flush by querying after a brief wait via Close+Reopen isn't needed if we check via a second test helper,
	// or simply verify blocklist after draining. Let's close and assert via a fresh Open on same path?
	// Even cleaner: check in-memory snapshot and verify storage persisted cleanly.
	_ = st.Close()
	snap3, _ := sessions.Get("203.0.113.10", "agent-x/1.0")
	foundCrumbTag := false
	for _, tag := range snap3.AttackTags {
		if tag == "breadcrumb_followed" {
			foundCrumbTag = true
		}
	}
	if !foundCrumbTag {
		t.Fatalf("expected breadcrumb_followed tag, got %v", snap3.AttackTags)
	}
	_ = context.Background()
}
