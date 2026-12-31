package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"honeyloop/internal/config"
	"honeyloop/internal/metrics"
	"honeyloop/internal/responder"
	"honeyloop/internal/storage"
	"honeyloop/web"
)

// AdminServer serves the token-protected local dashboard, JSON API, Prometheus metrics, and blocklist exports.
type AdminServer struct {
	cfg       *config.Config
	store     *storage.Store
	engine    *responder.Engine
	metrics   *metrics.Collector
	reloadFn  func() error
	logger    *slog.Logger
	tmpls     map[string]*template.Template
	feedTpl   *template.Template
	tokenHash [32]byte
	csrfToken string
}

// NewAdminServer builds the private admin server and parses embedded HTML templates.
func NewAdminServer(cfg *config.Config, store *storage.Store, engine *responder.Engine, logger *slog.Logger) (*AdminServer, error) {
	if logger == nil {
		logger = slog.Default()
	}

	pages := map[string][]string{
		"overview":   {"templates/layout.html", "templates/overview.html", "templates/feed.html"},
		"sessions":   {"templates/layout.html", "templates/sessions.html"},
		"transcript": {"templates/layout.html", "templates/transcript.html"},
		"blocklist":  {"templates/layout.html", "templates/blocklist.html"},
	}
	tmpls := make(map[string]*template.Template, len(pages))
	for name, files := range pages {
		t, err := template.ParseFS(web.FS, files...)
		if err != nil {
			return nil, fmt.Errorf("parse admin template %q: %w", name, err)
		}
		tmpls[name] = t
	}
	feedTpl, err := template.ParseFS(web.FS, "templates/feed.html")
	if err != nil {
		return nil, fmt.Errorf("parse feed partial: %w", err)
	}

	csrfBytes := make([]byte, 16)
	if _, err := rand.Read(csrfBytes); err != nil {
		return nil, fmt.Errorf("generate csrf token: %w", err)
	}

	return &AdminServer{
		cfg:       cfg,
		store:     store,
		engine:    engine,
		metrics:   metrics.New(),
		logger:    logger,
		tmpls:     tmpls,
		feedTpl:   feedTpl,
		tokenHash: sha256.Sum256([]byte(cfg.Server.AdminToken)),
		csrfToken: hex.EncodeToString(csrfBytes),
	}, nil
}

// SetMetrics attaches a shared Prometheus metrics collector.
func (a *AdminServer) SetMetrics(m *metrics.Collector) {
	if m != nil {
		a.metrics = m
	}
}

// SetReloadFunc attaches a zero-downtime reload callback triggered via POST /admin/reload.
func (a *AdminServer) SetReloadFunc(fn func() error) {
	a.reloadFn = fn
}

// Handler returns the token-protected admin http.Handler.
func (a *AdminServer) Handler() http.Handler {
	mux := http.NewServeMux()

	staticFS, _ := fs.Sub(web.FS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))

	mux.HandleFunc("GET /{$}", a.handleOverview)
	mux.HandleFunc("GET /partials/feed", a.handleFeedPartial)
	mux.HandleFunc("GET /sessions", a.handleSessions)
	mux.HandleFunc("GET /sessions/{id}", a.handleTranscript)
	mux.HandleFunc("GET /blocklist", a.handleBlocklistPage)
	mux.HandleFunc("POST /blocklist/remove", a.handleBlocklistRemove)
	mux.HandleFunc("POST /admin/reload", a.handleReload)

	mux.HandleFunc("GET /blocklist.txt", a.handleBlocklistTxt)
	mux.HandleFunc("GET /blocklist.nginx", a.handleBlocklistNginx)
	mux.HandleFunc("GET /blocklist.json", a.handleBlocklistJSON)
	mux.HandleFunc("GET /blocklist.caddy", a.handleBlocklistCaddy)
	mux.HandleFunc("GET /blocklist.cloudflare", a.handleBlocklistCloudflare)
	mux.HandleFunc("GET /blocklist.crowdsec", a.handleBlocklistCrowdSec)
	mux.HandleFunc("GET /api/stats", a.handleAPIStats)
	mux.HandleFunc("GET /metrics", a.handleMetrics)

	return a.requireAuth(mux)
}

// HTTPServer builds the private admin *http.Server bound to cfg.Server.AdminBind.
func (a *AdminServer) HTTPServer() *http.Server {
	return &http.Server{
		Addr:              a.cfg.Server.AdminBind,
		Handler:           a.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

func (a *AdminServer) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.checkToken(r) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="Honeyloop Admin"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

// checkToken verifies credentials via SHA-256 constant-time comparison so token length is never leaked.
// Query-string tokens are intentionally not accepted to prevent credential leakage in logs or browser history.
func (a *AdminServer) checkToken(r *http.Request) bool {
	if a.cfg.Server.AdminToken == "" {
		return false
	}
	match := func(candidate string) bool {
		if candidate == "" {
			return false
		}
		sum := sha256.Sum256([]byte(candidate))
		return subtle.ConstantTimeCompare(sum[:], a.tokenHash[:]) == 1
	}

	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		if match(strings.TrimPrefix(auth, "Bearer ")) {
			return true
		}
	}
	if hdr := r.Header.Get("X-Admin-Token"); hdr != "" {
		if match(hdr) {
			return true
		}
	}
	if _, pass, ok := r.BasicAuth(); ok {
		if match(pass) {
			return true
		}
	}
	return false
}

func (a *AdminServer) checkSameOriginAndCSRF(r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	got := []byte(r.FormValue("csrf_token"))
	want := []byte(a.csrfToken)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (a *AdminServer) handleOverview(w http.ResponseWriter, r *http.Request) {
	stats, err := a.store.Stats(r.Context())
	if err != nil {
		http.Error(w, "failed to load stats", http.StatusInternalServerError)
		return
	}
	recent, err := a.store.ListRecentEvents(r.Context(), 25)
	if err != nil {
		http.Error(w, "failed to load events", http.StatusInternalServerError)
		return
	}
	dailyLLM := 0
	if a.engine != nil {
		dailyLLM = a.engine.DailyLLMCalls()
	}

	data := map[string]any{
		"ActiveNav":     "overview",
		"Persona":       a.personaHeaderLabel(),
		"Stats":         stats,
		"TotalDelaySec": fmt.Sprintf("%.1f", float64(stats.TotalDelayMs)/1000.0),
		"DailyLLMCalls": dailyLLM,
		"MaxDailyLLM":   a.cfg.LLM.MaxCallsPerDay,
		"RecentEvents":  recent,
		"CSRFToken":     a.csrfToken,
		"ReloadEnabled": a.reloadFn != nil,
		"Reloaded":      r.URL.Query().Get("reloaded") == "1",
		"ReloadError":   r.URL.Query().Get("reload_error") == "1",
	}
	a.renderPage(w, "overview", data)
}

func (a *AdminServer) handleReload(w http.ResponseWriter, r *http.Request) {
	if !a.checkSameOriginAndCSRF(r) {
		http.Error(w, "forbidden: invalid origin or csrf token", http.StatusForbidden)
		return
	}
	if a.reloadFn == nil {
		http.Error(w, "reload not configured", http.StatusNotImplemented)
		return
	}
	err := a.reloadFn()
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return
	}
	if err != nil {
		a.logger.Error("admin_reload_failed", "error", err)
		http.Redirect(w, r, "/?reload_error=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?reloaded=1", http.StatusSeeOther)
}

func (a *AdminServer) handleFeedPartial(w http.ResponseWriter, r *http.Request) {
	recent, err := a.store.ListRecentEvents(r.Context(), 25)
	if err != nil {
		http.Error(w, "failed to load feed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = a.feedTpl.ExecuteTemplate(w, "feed_table", map[string]any{
		"RecentEvents": recent,
	})
}

func (a *AdminServer) handleSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := a.store.ListSessions(r.Context(), 100)
	if err != nil {
		http.Error(w, "failed to load sessions", http.StatusInternalServerError)
		return
	}
	a.renderPage(w, "sessions", map[string]any{
		"ActiveNav": "sessions",
		"Persona":   a.personaHeaderLabel(),
		"Sessions":  sessions,
	})
}

func (a *AdminServer) handleTranscript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, err := a.store.GetSession(r.Context(), id)
	if err != nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	events, err := a.store.GetSessionEvents(r.Context(), id, 250)
	if err != nil {
		http.Error(w, "failed to load transcript", http.StatusInternalServerError)
		return
	}
	a.renderPage(w, "transcript", map[string]any{
		"ActiveNav": "sessions",
		"Persona":   a.personaHeaderLabel(),
		"Session":   sess,
		"Events":    events,
	})
}

func (a *AdminServer) handleBlocklistPage(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	a.renderPage(w, "blocklist", map[string]any{
		"ActiveNav": "blocklist",
		"Persona":   a.personaHeaderLabel(),
		"Blocklist": entries,
		"CSRFToken": a.csrfToken,
	})
}

func (a *AdminServer) personaHeaderLabel() string {
	n := len(a.cfg.Persona.HostMap)
	if n == 0 {
		return a.cfg.Persona.Active
	}
	if n == 1 {
		return fmt.Sprintf("%s (+1 host route)", a.cfg.Persona.Active)
	}
	return fmt.Sprintf("%s (+%d host routes)", a.cfg.Persona.Active, n)
}

func (a *AdminServer) handleBlocklistRemove(w http.ResponseWriter, r *http.Request) {
	if !a.checkSameOriginAndCSRF(r) {
		http.Error(w, "forbidden: invalid origin or csrf token", http.StatusForbidden)
		return
	}
	ip := strings.TrimSpace(r.FormValue("ip"))
	if ip != "" {
		_ = a.store.RemoveBlocklistIP(r.Context(), ip)
	}
	http.Redirect(w, r, "/blocklist", http.StatusSeeOther)
}

func (a *AdminServer) handleBlocklistTxt(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, e := range entries {
		if ip, ok := storage.CanonicalIP(e.IP); ok {
			_, _ = fmt.Fprintln(w, ip)
		}
	}
}

func (a *AdminServer) handleBlocklistNginx(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, e := range entries {
		if ip, ok := storage.CanonicalIP(e.IP); ok {
			_, _ = fmt.Fprintf(w, "deny %s;\n", ip)
		}
	}
}

func (a *AdminServer) handleBlocklistCaddy(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	var ips []string
	for _, e := range entries {
		if ip, ok := storage.CanonicalIP(e.IP); ok {
			ips = append(ips, ip)
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if len(ips) == 0 {
		_, _ = fmt.Fprintln(w, "# No blocked IPs yet")
		return
	}
	_, _ = fmt.Fprintf(w, "@honeyloop_blocked {\n\tremote_ip %s\n}\nrespond @honeyloop_blocked 403\n", strings.Join(ips, " "))
}

func (a *AdminServer) handleBlocklistCloudflare(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	for _, e := range entries {
		if ip, ok := storage.CanonicalIP(e.IP); ok {
			reason := strings.NewReplacer(",", " ", "\r", " ", "\n", " ").Replace(strings.TrimSpace(e.Reason))
			_, _ = fmt.Fprintf(w, "%s,Honeyloop: %s\n", ip, reason)
		}
	}
}

func (a *AdminServer) handleBlocklistCrowdSec(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, e := range entries {
		if ip, ok := storage.CanonicalIP(e.IP); ok {
			_, _ = fmt.Fprintf(w, "cscli decisions add --ip %s --duration 24h --reason honeyloop\n", ip)
		}
	}
}

func (a *AdminServer) handleBlocklistJSON(w http.ResponseWriter, r *http.Request) {
	entries, err := a.store.ListBlocklist(r.Context())
	if err != nil {
		http.Error(w, "failed to load blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entries)
}

func (a *AdminServer) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	stats, err := a.store.Stats(r.Context())
	if err != nil {
		http.Error(w, "failed to load stats", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(stats)
}

func (a *AdminServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	blockCount := 0
	if stats, err := a.store.Stats(r.Context()); err == nil {
		blockCount = stats.BlockedIPCount
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprint(w, a.metrics.RenderPrometheus(blockCount))
}

func (a *AdminServer) renderPage(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.tmpls[name].ExecuteTemplate(w, "layout", data); err != nil {
		a.logger.Error("render_admin_template_failed", "template", name, "error", err)
	}
}
