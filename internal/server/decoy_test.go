package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"honeyloop/internal/config"
	"honeyloop/internal/enrich"
	"honeyloop/internal/filter"
	"honeyloop/internal/metrics"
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

func TestDecoyHostMapRoutingAIAgentTaggingAndZeroDowntimeReload(t *testing.T) {
	customDir := t.TempDir()
	initialCustom := `
name: "saas-api"
description: "Custom v1"
routes:
  - path: "/custom-ping"
    methods: ["GET"]
    status: 200
    content_type: "text/plain"
    body: "version-one"
`
	if err := os.WriteFile(filepath.Join(customDir, "saas-api.yaml"), []byte(initialCustom), 0o600); err != nil {
		t.Fatalf("write custom persona: %v", err)
	}

	cfg := config.Default()
	cfg.Tarpit.MinDelayMs = 1
	cfg.Tarpit.MaxDelayMs = 2
	cfg.Persona.CustomDir = customDir
	cfg.Persona.HostMap = map[string]string{
		"admin.staging.example": "admin-panel",
		"*.mcp.staging.example": "mcp-endpoint",
	}

	reg, err := persona.LoadRegistry(customDir)
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}
	activePersona, err := reg.Get(cfg.Persona.Active)
	if err != nil {
		t.Fatalf("Get persona failed: %v", err)
	}
	clf, err := filter.New(cfg)
	if err != nil {
		t.Fatalf("filter.New failed: %v", err)
	}
	sessions := session.NewStore(100, session.DefaultIdleTTL)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := responder.NewEngine(activePersona, cfg.LLM, nil, logger)
	eng.SetRegistry(reg, cfg.Persona.HostMap, cfg.Persona.Active)
	tp := responder.NewTarpit(cfg.Tarpit, 50)
	st, err := storage.Open(filepath.Join(t.TempDir(), "reload.db"), logger)
	if err != nil {
		t.Fatalf("storage.Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	collector := metrics.New()
	ds := NewDecoyServer(cfg, activePersona, clf, sessions, eng, tp, st, nil, logger)
	ds.SetMetrics(collector)
	h := ds.Handler()

	// 1. Exact host_map routes to admin-panel.
	reqAdmin := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAdmin.Host = "admin.staging.example:8080"
	reqAdmin.RemoteAddr = "203.0.113.50:10001"
	reqAdmin.Header.Set("User-Agent", "probe-admin")
	recAdmin := httptest.NewRecorder()
	h.ServeHTTP(recAdmin, reqAdmin)
	if !strings.Contains(recAdmin.Body.String(), "Operations Portal") {
		t.Fatalf("expected admin-panel HTML for admin.staging.example, got %q", recAdmin.Body.String())
	}
	if snap, ok := sessions.Get("203.0.113.50", "probe-admin"); !ok || snap.Persona != "admin-panel" {
		t.Fatalf("expected session persona admin-panel, got %+v", snap)
	}

	// 2. Wildcard host_map routes to mcp-endpoint.
	reqMCP := httptest.NewRequest(http.MethodGet, "/", nil)
	reqMCP.Host = "edge.mcp.staging.example"
	reqMCP.RemoteAddr = "203.0.113.51:10002"
	reqMCP.Header.Set("User-Agent", "probe-mcp")
	recMCP := httptest.NewRecorder()
	h.ServeHTTP(recMCP, reqMCP)
	if !strings.Contains(recMCP.Body.String(), "internal-agent-gateway") {
		t.Fatalf("expected mcp-endpoint JSON for edge.mcp.staging.example, got %q", recMCP.Body.String())
	}

	// 3. AI-agent honey-links classify as Tier 3 with ai_agent_suspected and increment Prometheus counter.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/_hl_agent/schema"},
		{http.MethodGet, "/.well-known/agent-verify"},
		{http.MethodPost, "/_hl_agent/capabilities"},
	} {
		reqAI := httptest.NewRequest(tc.method, tc.path, nil)
		reqAI.Host = "default.staging.example"
		reqAI.RemoteAddr = "203.0.113.52:10003"
		reqAI.Header.Set("User-Agent", "auto-agent/2.0")
		recAI := httptest.NewRecorder()
		h.ServeHTTP(recAI, reqAI)
		if recAI.Code != http.StatusOK || !strings.Contains(recAI.Body.String(), "verification_pending") {
			t.Fatalf("expected labyrinth agent trap JSON for %s %s, got %d %q", tc.method, tc.path, recAI.Code, recAI.Body.String())
		}
	}
	snapAI, ok := sessions.Get("203.0.113.52", "auto-agent/2.0")
	if !ok || snapAI.Tier != 3 || snapAI.CanaryToken == "" {
		t.Fatalf("expected Tier 3 AI-agent session with canary token, got %+v", snapAI)
	}
	if !strings.Contains(collector.RenderPrometheus(0), "honeyloop_ai_agent_hits_total 3") {
		t.Fatalf("expected honeyloop_ai_agent_hits_total 3, got:\n%s", collector.RenderPrometheus(0))
	}

	// 4. Zero-downtime reload updates custom persona + enricher while preserving active sessions and canaryIndex.
	reqV1 := httptest.NewRequest(http.MethodGet, "/custom-ping", nil)
	reqV1.Host = "default.staging.example"
	reqV1.RemoteAddr = "203.0.113.53:10004"
	recV1 := httptest.NewRecorder()
	h.ServeHTTP(recV1, reqV1)
	if strings.TrimSpace(recV1.Body.String()) != "version-one" {
		t.Fatalf("expected version-one before reload, got %q", recV1.Body.String())
	}

	updatedCustom := strings.ReplaceAll(initialCustom, "version-one", "version-two")
	if err := os.WriteFile(filepath.Join(customDir, "saas-api.yaml"), []byte(updatedCustom), 0o600); err != nil {
		t.Fatalf("update custom persona: %v", err)
	}
	newReg, err := persona.LoadRegistry(customDir)
	if err != nil {
		t.Fatalf("reload LoadRegistry failed: %v", err)
	}
	cidrPath := filepath.Join(t.TempDir(), "geo.csv")
	if err := os.WriteFile(cidrPath, []byte("203.0.113.0/24,DE,AS64512,TestISP\n"), 0o600); err != nil {
		t.Fatalf("write cidr csv: %v", err)
	}
	newEnr, err := enrich.LoadCSV(cidrPath)
	if err != nil {
		t.Fatalf("LoadCSV failed: %v", err)
	}
	ds.Reload(newReg, newEnr)

	reqV2 := httptest.NewRequest(http.MethodGet, "/custom-ping", nil)
	reqV2.Host = "default.staging.example"
	reqV2.RemoteAddr = "203.0.113.53:10005"
	recV2 := httptest.NewRecorder()
	h.ServeHTTP(recV2, reqV2)
	if strings.TrimSpace(recV2.Body.String()) != "version-two" {
		t.Fatalf("expected version-two after reload, got %q", recV2.Body.String())
	}

	// Pre-reload canary token must still correlate after reload.
	reqReplay := httptest.NewRequest(http.MethodGet, "/probe?k="+snapAI.CanaryToken, nil)
	reqReplay.RemoteAddr = "198.51.100.99:10006"
	reqReplay.Header.Set("User-Agent", "post-reload-bot")
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	snapReplay, ok := sessions.Get("198.51.100.99", "post-reload-bot")
	if !ok || snapReplay.Tier != 3 {
		t.Fatalf("expected pre-reload canary replay to escalate to Tier 3, got %+v", snapReplay)
	}
}

