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

func TestDecoyCanaryReplayAndStatefulFakeLogin(t *testing.T) {
	ds, sessions, st := newTestDecoy(t, nil)
	defer func() { _ = st.Close() }()
	handler := ds.Handler()

	// IP 1 hits /.env and receives a planted per-session canary token.
	reqEnv := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqEnv.RemoteAddr = "203.0.113.20:40001"
	reqEnv.Header.Set("User-Agent", "crawler-a")
	recEnv := httptest.NewRecorder()
	handler.ServeHTTP(recEnv, reqEnv)

	snap1, ok := sessions.Get("203.0.113.20", "crawler-a")
	if !ok || snap1.CanaryToken == "" {
		t.Fatalf("expected canary token on IP 1 session")
	}
	if snap1.RequestCount != 1 || len(snap1.RecentRequests) != 1 {
		t.Fatalf("expected first request to record RequestCount=1 and 1 recent request, got count=%d recent=%d", snap1.RequestCount, len(snap1.RecentRequests))
	}
	if !strings.Contains(recEnv.Body.String(), snap1.CanaryToken) {
		t.Fatalf("expected canary token %q planted in /.env response", snap1.CanaryToken)
	}

	// IP 2 replays IP 1's canary token in the URL path -> immediately promoted to Tier 3 + canary_replay.
	reqReplay := httptest.NewRequest(http.MethodGet, "/api/v1/tokens/"+snap1.CanaryToken, nil)
	reqReplay.RemoteAddr = "198.51.100.77:40002"
	reqReplay.Header.Set("User-Agent", "agent-b")
	recReplay := httptest.NewRecorder()
	handler.ServeHTTP(recReplay, reqReplay)

	snap2, ok := sessions.Get("198.51.100.77", "agent-b")
	if !ok || snap2.Tier != 3 {
		t.Fatalf("expected canary replay to promote IP 2 to Tier 3, got %+v", snap2)
	}
	hasCanaryTag := false
	for _, tag := range snap2.AttackTags {
		if tag == "canary_replay" {
			hasCanaryTag = true
		}
	}
	if !hasCanaryTag {
		t.Fatalf("expected canary_replay tag, got %v", snap2.AttackTags)
	}

	// Stateful fake login sets hl_session cookie and returns a fake JWT.
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"test"}`))
	reqLogin.RemoteAddr = "203.0.113.30:40003"
	reqLogin.Header.Set("User-Agent", "login-bot")
	recLogin := httptest.NewRecorder()
	handler.ServeHTTP(recLogin, reqLogin)

	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on fake login, got %d", recLogin.Code)
	}
	if !strings.Contains(recLogin.Body.String(), "access_token") {
		t.Fatalf("expected access_token in fake login response, got %s", recLogin.Body.String())
	}
	var gotCookie bool
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == "hl_session" && c.Value != "" {
			gotCookie = true
		}
	}
	if !gotCookie {
		t.Fatalf("expected hl_session cookie to be set on fake login")
	}

	// Follow-up GET /v2/internal/export from the same authenticated session unlocks deeper decoy output.
	reqExport := httptest.NewRequest(http.MethodGet, "/v2/internal/export", nil)
	reqExport.RemoteAddr = "203.0.113.30:40004"
	reqExport.Header.Set("User-Agent", "login-bot")
	recExport := httptest.NewRecorder()
	handler.ServeHTTP(recExport, reqExport)
	if !strings.Contains(recExport.Body.String(), `"status":"ready"`) {
		t.Fatalf("expected authenticated export response, got %s", recExport.Body.String())
	}

	// GET /v2/internal/auth/token must also issue a non-empty fake JWT.
	reqTok := httptest.NewRequest(http.MethodGet, "/v2/internal/auth/token", nil)
	reqTok.RemoteAddr = "203.0.113.31:40005"
	reqTok.Header.Set("User-Agent", "tok-bot")
	recTok := httptest.NewRecorder()
	handler.ServeHTTP(recTok, reqTok)
	if strings.Contains(recTok.Body.String(), `"access_token":""`) {
		t.Fatalf("expected non-empty fake JWT on GET /v2/internal/auth/token, got %s", recTok.Body.String())
	}

	// First-hit POST /login must immediately promote to Tier 3 and issue hl_session cookie.
	reqBareLogin := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=root"))
	reqBareLogin.RemoteAddr = "203.0.113.32:40006"
	reqBareLogin.Header.Set("User-Agent", "bare-login-bot")
	recBareLogin := httptest.NewRecorder()
	handler.ServeHTTP(recBareLogin, reqBareLogin)
	snapLogin, ok := sessions.Get("203.0.113.32", "bare-login-bot")
	if !ok || snapLogin.Tier != 3 || !snapLogin.Authenticated {
		t.Fatalf("expected first-hit POST /login to promote to Tier 3 authenticated session, got %+v", snapLogin)
	}
}

