package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"honeyloop/internal/config"
	"honeyloop/internal/storage"
)

const testAdminKey = "hl-unit-key-9f8e7d6c5b4a3210"

func newTestAdmin(t *testing.T) (*AdminServer, *storage.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.Server.AdminToken = testAdminKey
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	st, err := storage.Open(filepath.Join(t.TempDir(), "admin.db"), logger)
	if err != nil {
		t.Fatalf("storage.Open failed: %v", err)
	}
	adm, err := NewAdminServer(cfg, st, nil, logger)
	if err != nil {
		t.Fatalf("NewAdminServer failed: %v", err)
	}
	return adm, st
}

func TestAdminRequiresTokenAndRejectsQueryParam(t *testing.T) {
	adm, st := newTestAdmin(t)
	defer func() { _ = st.Close() }()
	h := adm.Handler()

	paths := []string{"/", "/sessions", "/blocklist", "/blocklist.txt", "/blocklist.nginx", "/blocklist.json", "/api/stats"}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token on %s, got %d", p, rec.Code)
		}
	}

	// Query-string credentials must be rejected.
	reqQuery := httptest.NewRequest(http.MethodGet, "/blocklist.txt?token="+testAdminKey, nil)
	recQuery := httptest.NewRecorder()
	h.ServeHTTP(recQuery, reqQuery)
	if recQuery.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query-string token, got %d", recQuery.Code)
	}
}

func TestAdminTranscriptEscapesXSSAndCSRFProtectsRemove(t *testing.T) {
	adm, st := newTestAdmin(t)
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	err := st.WriteSync(context.Background(), storage.WritePayload{
		Session: storage.SessionRecord{
			ID:           "xss-sess-1",
			IP:           "198.51.100.88",
			UserAgent:    "<script>alert(1)</script>",
			Persona:      "saas-api",
			Tier:         3,
			RequestCount: 1,
			FirstSeen:    now,
			LastSeen:     now,
		},
		Event: storage.EventRecord{
			SessionID:      "xss-sess-1",
			IP:             "198.51.100.88",
			Tier:           3,
			Timestamp:      now,
			Method:         "POST",
			Path:           "/<script>alert(2)</script>",
			BodySnippet:    `<img src=x onerror=alert(3)>`,
			StatusCode:     200,
			ResponseSource: "template",
			ResponseBody:   "ok",
		},
		BlocklistAdd: &storage.BlocklistEntry{
			IP:           "198.51.100.88",
			Reason:       "xss",
			FirstBlocked: now,
			LastSeen:     now,
			ExpiresAt:    now.Add(24 * time.Hour),
		},
	})
	if err != nil {
		t.Fatalf("WriteSync failed: %v", err)
	}

	h := adm.Handler()

	// Transcript HTML must auto-escape XSS payloads.
	req := httptest.NewRequest(http.MethodGet, "/sessions/xss-sess-1", nil)
	req.Header.Set("Authorization", "Bearer "+testAdminKey)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on transcript, got %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, "<img src=x onerror=alert(3)>") {
		t.Fatalf("raw XSS payload leaked into admin HTML")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected HTML-escaped payload in transcript")
	}

	// Blocklist exports return canonical IP.
	reqNgx := httptest.NewRequest(http.MethodGet, "/blocklist.nginx", nil)
	reqNgx.Header.Set("X-Admin-Token", testAdminKey)
	recNgx := httptest.NewRecorder()
	h.ServeHTTP(recNgx, reqNgx)
	if strings.TrimSpace(recNgx.Body.String()) != "deny 198.51.100.88;" {
		t.Fatalf("unexpected /blocklist.nginx: %q", recNgx.Body.String())
	}

	// Cross-origin POST without CSRF token must be rejected with 403.
	formBad := url.Values{"ip": {"198.51.100.88"}}
	reqCSRF := httptest.NewRequest(http.MethodPost, "/blocklist/remove", strings.NewReader(formBad.Encode()))
	reqCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCSRF.Header.Set("X-Admin-Token", testAdminKey)
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST without CSRF token, got %d", recCSRF.Code)
	}

	// Same-origin POST with valid CSRF token succeeds.
	formOK := url.Values{"ip": {"198.51.100.88"}, "csrf_token": {adm.csrfToken}}
	reqDel := httptest.NewRequest(http.MethodPost, "/blocklist/remove", strings.NewReader(formOK.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.Header.Set("X-Admin-Token", testAdminKey)
	reqDel.Header.Set("Sec-Fetch-Site", "same-origin")
	recDel := httptest.NewRecorder()
	h.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect after valid CSRF remove, got %d", recDel.Code)
	}
}

func TestAdminEdgeExportersAndPrometheusMetrics(t *testing.T) {
	adm, st := newTestAdmin(t)
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	err := st.WriteSync(context.Background(), storage.WritePayload{
		Session: storage.SessionRecord{
			ID:           "exp-sess-1",
			IP:           "203.0.113.90",
			UserAgent:    "bot/1",
			Persona:      "saas-api",
			Tier:         3,
			RequestCount: 1,
			FirstSeen:    now,
			LastSeen:     now,
		},
		Event: storage.EventRecord{
			SessionID:      "exp-sess-1",
			IP:             "203.0.113.90",
			Tier:           3,
			Timestamp:      now,
			Method:         "GET",
			Path:           "/.env",
			StatusCode:     200,
			ResponseSource: "template",
			ResponseBody:   "ok",
		},
		BlocklistAdd: &storage.BlocklistEntry{
			IP:           "203.0.113.90",
			Reason:       "env_probe",
			FirstBlocked: now,
			LastSeen:     now,
			ExpiresAt:    now.Add(24 * time.Hour),
		},
	})
	if err != nil {
		t.Fatalf("WriteSync failed: %v", err)
	}

	h := adm.Handler()
	cases := []struct {
		path string
		want string
	}{
		{"/blocklist.caddy", "remote_ip 203.0.113.90"},
		{"/blocklist.cloudflare", "203.0.113.90,Honeyloop: env_probe"},
		{"/blocklist.crowdsec", "cscli decisions add --ip 203.0.113.90"},
		{"/metrics", "honeyloop_requests_total"},
	}
	for _, tc := range cases {
		// Must require admin auth.
		reqUnauth := httptest.NewRequest(http.MethodGet, tc.path, nil)
		recUnauth := httptest.NewRecorder()
		h.ServeHTTP(recUnauth, reqUnauth)
		if recUnauth.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 without token on %s, got %d", tc.path, recUnauth.Code)
		}

		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("X-Admin-Token", testAdminKey)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("expected %s to contain %q, got %q", tc.path, tc.want, rec.Body.String())
		}
	}
}

func TestAdminReloadCSRFAndCallback(t *testing.T) {
	adm, st := newTestAdmin(t)
	defer func() { _ = st.Close() }()

	reloads := 0
	adm.SetReloadFunc(func() error {
		reloads++
		return nil
	})
	h := adm.Handler()

	// Missing CSRF token must be rejected with 403.
	reqBad := httptest.NewRequest(http.MethodPost, "/admin/reload", nil)
	reqBad.Header.Set("X-Admin-Token", testAdminKey)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", recBad.Code)
	}
	if reloads != 0 {
		t.Fatalf("expected 0 reloads on rejected CSRF, got %d", reloads)
	}

	// Valid CSRF form POST redirects to /?reloaded=1.
	formOK := url.Values{"csrf_token": {adm.csrfToken}}
	reqOK := httptest.NewRequest(http.MethodPost, "/admin/reload", strings.NewReader(formOK.Encode()))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOK.Header.Set("X-Admin-Token", testAdminKey)
	reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusSeeOther || recOK.Header().Get("Location") != "/?reloaded=1" {
		t.Fatalf("expected 303 to /?reloaded=1, got %d (%q)", recOK.Code, recOK.Header().Get("Location"))
	}
	if reloads != 1 {
		t.Fatalf("expected 1 reload, got %d", reloads)
	}

	// JSON Accept returns 200 JSON payload.
	reqJSON := httptest.NewRequest(http.MethodPost, "/admin/reload", strings.NewReader(formOK.Encode()))
	reqJSON.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqJSON.Header.Set("X-Admin-Token", testAdminKey)
	reqJSON.Header.Set("Sec-Fetch-Site", "same-origin")
	reqJSON.Header.Set("Accept", "application/json")
	recJSON := httptest.NewRecorder()
	h.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK || !strings.Contains(recJSON.Body.String(), `"ok":true`) {
		t.Fatalf("expected 200 JSON ok:true, got %d %q", recJSON.Code, recJSON.Body.String())
	}
	if reloads != 2 {
		t.Fatalf("expected 2 reloads, got %d", reloads)
	}
}

func TestAdminHeaderShowsHostMapCount(t *testing.T) {
	cfg := config.Default()
	cfg.Server.AdminToken = testAdminKey
	cfg.Persona.Active = "saas-api"
	cfg.Persona.HostMap = map[string]string{
		"admin.example.com": "admin-panel",
		"*.mcp.example.com": "mcp-endpoint",
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := storage.Open(filepath.Join(t.TempDir(), "admin_hostmap.db"), logger)
	if err != nil {
		t.Fatalf("storage.Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	adm, err := NewAdminServer(cfg, st, nil, logger)
	if err != nil {
		t.Fatalf("NewAdminServer failed: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Admin-Token", testAdminKey)
	rec := httptest.NewRecorder()
	adm.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	if got := adm.personaHeaderLabel(); got != "saas-api (+2 host routes)" {
		t.Fatalf("expected personaHeaderLabel %q, got %q", "saas-api (+2 host routes)", got)
	}
	if !strings.Contains(rec.Body.String(), "saas-api (&#43;2 host routes)") {
		t.Fatalf("expected host_map count in admin header, got body without badge")
	}
}

