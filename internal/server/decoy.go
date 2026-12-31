package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"honeyloop/internal/alert"
	"honeyloop/internal/config"
	"honeyloop/internal/enrich"
	"honeyloop/internal/filter"
	"honeyloop/internal/metrics"
	"honeyloop/internal/persona"
	"honeyloop/internal/responder"
	"honeyloop/internal/session"
	"honeyloop/internal/storage"
)

const (
	maxBodyBytes   = 64 * 1024
	maxHeaderBytes = 64 << 10
)

// DecoyServer serves the public catch-all honeypot listener.
type DecoyServer struct {
	cfg        *config.Config
	reloadMu   sync.RWMutex
	persona    *persona.Persona
	classifier *filter.Classifier
	sessions   *session.Store
	engine     *responder.Engine
	tarpit     *responder.Tarpit
	store      *storage.Store
	alerts     *alert.Dispatcher
	metrics    *metrics.Collector
	enricher   *enrich.Enricher
	cfPusher   *alert.CloudflarePusher
	logger     *slog.Logger
}

// NewDecoyServer creates a public decoy handler wired to all pipeline components.
func NewDecoyServer(
	cfg *config.Config,
	activePersona *persona.Persona,
	classifier *filter.Classifier,
	sessions *session.Store,
	engine *responder.Engine,
	tarpit *responder.Tarpit,
	store *storage.Store,
	alerts *alert.Dispatcher,
	logger *slog.Logger,
) *DecoyServer {
	if logger == nil {
		logger = slog.Default()
	}
	if sessions == nil {
		sessions = session.NewStore(session.DefaultMaxSessions, session.DefaultIdleTTL)
	}
	if engine == nil {
		engine = responder.NewEngine(activePersona, cfg.LLM, nil, logger)
	}
	if tarpit == nil {
		tarpit = responder.NewTarpit(cfg.Tarpit, cfg.Server.MaxConcurrentTarpits)
	}
	return &DecoyServer{
		cfg:        cfg,
		persona:    activePersona,
		classifier: classifier,
		sessions:   sessions,
		engine:     engine,
		tarpit:     tarpit,
		store:      store,
		alerts:     alerts,
		logger:     logger,
	}
}

// SetMetrics attaches a Prometheus metrics collector.
func (d *DecoyServer) SetMetrics(m *metrics.Collector) {
	d.metrics = m
	if d.tarpit != nil {
		if m == nil {
			d.tarpit.SetActiveHook(nil)
		} else {
			d.tarpit.SetActiveHook(func(delta int) {
				if delta > 0 {
					m.IncActiveTarpits()
				} else if delta < 0 {
					m.DecActiveTarpits()
				}
			})
		}
	}
}

// SetEnricher attaches an offline GeoIP/ASN CIDR enricher.
func (d *DecoyServer) SetEnricher(e *enrich.Enricher) {
	d.reloadMu.Lock()
	d.enricher = e
	d.reloadMu.Unlock()
}

// Reload atomically updates the loaded persona registry and CIDR enricher without
// resetting active in-memory sessions or canary token indices.
func (d *DecoyServer) Reload(reg *persona.Registry, enricher *enrich.Enricher) {
	if d.engine != nil && reg != nil {
		d.engine.Reload(reg)
	}
	d.reloadMu.Lock()
	if reg != nil && d.cfg != nil {
		if p, err := reg.Get(d.cfg.Persona.Active); err == nil && p != nil {
			d.persona = p
		}
	}
	d.enricher = enricher
	d.reloadMu.Unlock()
}

func (d *DecoyServer) resolvePersonaName(host string) string {
	if d.engine != nil {
		if p := d.engine.ResolvePersona(host); p != nil {
			return p.Name
		}
	}
	d.reloadMu.RLock()
	p := d.persona
	d.reloadMu.RUnlock()
	if p != nil {
		return p.Name
	}
	return ""
}

// SetCloudflarePusher attaches an optional Cloudflare Custom IP List pusher.
func (d *DecoyServer) SetCloudflarePusher(p *alert.CloudflarePusher) {
	d.cfPusher = p
}

// Handler returns the catch-all http.Handler for the decoy server.
func (d *DecoyServer) Handler() http.Handler {
	return http.HandlerFunc(d.serveDecoy)
}

// HTTPServer builds a hardened *http.Server with configured timeouts and header limits.
func (d *DecoyServer) HTTPServer() *http.Server {
	writeTimeout := time.Duration(d.cfg.Server.WriteTimeoutSeconds) * time.Second
	if d.cfg.Tarpit.Enabled && d.cfg.Tarpit.DripBytesPerSec > 0 && writeTimeout < 120*time.Second {
		writeTimeout = 120 * time.Second
	}
	return &http.Server{
		Addr:              fmt.Sprintf(":%d", d.cfg.Server.DecoyPort),
		Handler:           d.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       time.Duration(d.cfg.Server.ReadTimeoutSeconds) * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       time.Duration(d.cfg.Server.IdleTimeoutSeconds) * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

func (d *DecoyServer) serveDecoy(w http.ResponseWriter, r *http.Request) {
	var bodySnippet string
	if r.Body != nil {
		rawBody, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
		_ = r.Body.Close()
		bodySnippet = string(rawBody)
	}

	clientIP := r.RemoteAddr
	if d.classifier != nil {
		if extracted := d.classifier.ExtractClientIP(r); extracted != "" {
			clientIP = extracted
		}
	}
	userAgent := r.UserAgent()
	peek := d.sessions.PeekState(clientIP, userAgent, r.URL.Path)

	classification := filter.Result{Tier: filter.Tier2Noise, Reason: "unfiltered"}
	if d.classifier != nil {
		classification = d.classifier.Classify(
			clientIP,
			r.Method,
			r.URL.Path,
			r.URL.RawQuery,
			userAgent,
			bodySnippet,
			peek.PriorHits,
			peek.HitBreadcrumb,
		)
	}

	// Detect per-session canary token replay across path, headers, query, and bounded body.
	var canaryOriginIP string
	if _, originIP, found := d.sessions.DetectCanary(collectCanaryScanText(r, bodySnippet)); found {
		canaryOriginIP = originIP
		if classification.Tier != filter.Tier1Allowlist {
			classification.Tier = filter.Tier3Attacker
			classification.Reason = "canary_replay"
			classification.Tags = append(classification.Tags, "canary_replay")
			d.metrics.IncCanaryReplay()
		}
	}

	isLoginTrap := isFakeLoginRequest(r.Method, r.URL.Path)
	if isLoginTrap && classification.Tier != filter.Tier1Allowlist && classification.Tier < filter.Tier3Attacker {
		classification.Tier = filter.Tier3Attacker
		classification.Reason = "auth_probe"
		classification.Tags = append(classification.Tags, "auth_probe")
	}

	d.metrics.IncRequest(int(classification.Tier))

	// Tier 1 (Allowlist / verified crawler): fast bypass, never tarpitted or logged.
	if classification.Tier == filter.Tier1Allowlist {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "404 page not found\n")
		return
	}

	if slices.Contains(classification.Tags, "ai_agent_suspected") {
		d.metrics.IncAIAgentHit()
	}

	personaName := d.resolvePersonaName(r.Host)

	// Wait in tarpit BEFORE invoking the responder/LLM so scanners that disconnect
	// during the delay never burn an LLM call.
	var delayMs int64
	if classification.Tier == filter.Tier3Attacker {
		var stayed bool
		delayMs, stayed = d.tarpit.Wait(r.Context())
		d.metrics.AddTarpitMs(delayMs)
		if !stayed {
			snap := d.sessions.Record(clientIP, userAgent, personaName, int(classification.Tier), classification.Tags, r.Method, r.URL.Path, 499, delayMs, false, nil)
			d.recordTelemetry(snap, classification, r, bodySnippet, responder.Result{Source: responder.SourceTemplate}, 499, delayMs, canaryOriginIP)
			return
		}
	}

	reqID := randomHex(6)
	sessionToken := peek.Token
	canaryToken := peek.CanaryToken
	authenticated := peek.Authenticated
	fakeJWT := peek.FakeJWT

	// Stateful fake login trap: issue fake JWT & session cookie on login POSTs.
	if isLoginTrap {
		fakeJWT, sessionToken = d.sessions.MarkAuthenticated(clientIP, userAgent, personaName)
		authenticated = true
		if snap, ok := d.sessions.Get(clientIP, userAgent); ok && snap.CanaryToken != "" {
			canaryToken = snap.CanaryToken
		}
		d.metrics.IncFakeAuthLogin()
	}

	if canaryToken == "" || sessionToken == "" {
		// Initialize session token + canary token without double-counting RequestCount or RecentRequests.
		tok, canary := d.sessions.EnsureSession(clientIP, userAgent, personaName, int(classification.Tier))
		if sessionToken == "" {
			sessionToken = tok
		}
		if canaryToken == "" {
			canaryToken = canary
		}
	}

	var knownBreadcrumbs, recentPaths []string
	if existingSnap, ok := d.sessions.Get(clientIP, userAgent); ok {
		knownBreadcrumbs = existingSnap.Breadcrumbs
		for _, prev := range existingSnap.RecentRequests {
			recentPaths = append(recentPaths, prev.Method+" "+prev.Path)
		}
	}

	res := d.engine.Respond(r.Context(), responder.RequestContext{
		ClientIP:         clientIP,
		Tier:             int(classification.Tier),
		Method:           r.Method,
		Path:             r.URL.Path,
		Query:            r.URL.RawQuery,
		Host:             r.Host,
		BodySnippet:      bodySnippet,
		AttackTags:       classification.Tags,
		KnownBreadcrumbs: knownBreadcrumbs,
		RecentPaths:      recentPaths,
		SessionToken:     sessionToken,
		CanaryToken:      canaryToken,
		Authenticated:    authenticated,
		FakeJWT:          fakeJWT,
		RequestID:        reqID,
		LLMCallsForIP:    peek.LLMCallsForIP,
	})
	usedLLM := res.Source == responder.SourceLLM
	d.metrics.IncResponseSource(string(res.Source))

	for k, v := range res.Headers {
		w.Header().Set(k, v)
	}
	if isLoginTrap && sessionToken != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     "hl_session",
			Value:    "ops_" + sessionToken,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}
	if res.ContentType != "" {
		w.Header().Set("Content-Type", res.ContentType)
	}
	w.WriteHeader(res.Status)

	if classification.Tier == filter.Tier3Attacker {
		dripMs := d.tarpit.WriteBody(r.Context(), w, res.Body)
		delayMs += dripMs
		d.metrics.AddTarpitMs(dripMs)
	} else {
		_, _ = io.WriteString(w, res.Body)
	}

	snap := d.sessions.Record(
		clientIP,
		userAgent,
		personaName,
		int(classification.Tier),
		classification.Tags,
		r.Method,
		r.URL.Path,
		res.Status,
		delayMs,
		usedLLM,
		res.Breadcrumbs,
	)

	d.recordTelemetry(snap, classification, r, bodySnippet, res, res.Status, delayMs, canaryOriginIP)

	d.logger.Info("decoy_hit",
		"session_id", snap.ID,
		"client_ip", clientIP,
		"tier", snap.Tier,
		"reason", classification.Reason,
		"source", string(res.Source),
		"persona", personaName,
		"method", r.Method,
		"path", r.URL.Path,
		"status", res.Status,
		"delay_ms", delayMs,
		"request_id", reqID,
	)
}

func (d *DecoyServer) recordTelemetry(
	snap session.Snapshot,
	classification filter.Result,
	r *http.Request,
	bodySnippet string,
	res responder.Result,
	statusCode int,
	delayMs int64,
	canaryOriginIP string,
) {
	now := time.Now().UTC()
	var country, asnOrg string
	d.reloadMu.RLock()
	enr := d.enricher
	d.reloadMu.RUnlock()
	if enr != nil {
		info := enr.Lookup(snap.IP)
		country = info.Country
		asnOrg = strings.TrimSpace(strings.TrimSpace(info.ASN + " " + info.Org))
	}

	if d.store != nil {
		hdrs, _ := json.Marshal(r.Header)
		payload := storage.WritePayload{
			Session: storage.SessionRecord{
				ID:           snap.ID,
				IP:           snap.IP,
				UserAgent:    snap.UserAgent,
				Persona:      snap.Persona,
				Tier:         snap.Tier,
				RequestCount: snap.RequestCount,
				TotalDelayMs: snap.TotalDelayMs,
				LLMCalls:     snap.LLMCallsUsed,
				Country:      country,
				ASNOrg:       asnOrg,
				Tags:         snap.AttackTags,
				FirstSeen:    snap.FirstSeen,
				LastSeen:     snap.LastSeen,
			},
			Event: storage.EventRecord{
				SessionID:      snap.ID,
				IP:             snap.IP,
				Tier:           int(classification.Tier),
				Timestamp:      now,
				Method:         r.Method,
				Path:           r.URL.Path,
				Query:          r.URL.RawQuery,
				HeadersJSON:    string(hdrs),
				BodySnippet:    bodySnippet,
				StatusCode:     statusCode,
				ResponseSource: string(res.Source),
				ResponseBody:   res.Body,
				DelayMs:        delayMs,
			},
		}
		if classification.Tier >= filter.Tier3Attacker {
			retention := d.cfg.Storage.RetentionDays
			if retention < 1 {
				retention = 30
			}
			payload.BlocklistAdd = &storage.BlocklistEntry{
				IP:           snap.IP,
				Reason:       classification.Reason,
				FirstBlocked: now,
				LastSeen:     now,
				ExpiresAt:    now.AddDate(0, 0, retention),
			}
		}
		d.store.Enqueue(payload)
	}

	if classification.Tier >= filter.Tier3Attacker && d.cfPusher != nil {
		if ip, ok := storage.CanonicalIP(snap.IP); ok {
			d.cfPusher.Enqueue(ip, classification.Reason)
		}
	}

	if d.alerts != nil && int(classification.Tier) >= d.cfg.Alerts.AlertOnTier {
		d.alerts.Notify(alert.Event{
			SessionID:      snap.ID,
			IP:             snap.IP,
			Country:        country,
			ASNOrg:         asnOrg,
			CanaryOriginIP: canaryOriginIP,
			Tier:           int(classification.Tier),
			Persona:        snap.Persona,
			Method:         r.Method,
			Path:           r.URL.Path,
			Reason:         classification.Reason,
			Tags:           classification.Tags,
			HitCount:       snap.RequestCount,
			OccurredAt:     now,
		})
	}
}

func collectCanaryScanText(r *http.Request, body string) string {
	var b strings.Builder
	b.WriteString(r.URL.Path)
	b.WriteByte(' ')
	b.WriteString(r.URL.RawQuery)
	b.WriteByte(' ')
	for _, vals := range r.Header {
		for _, v := range vals {
			b.WriteString(v)
			b.WriteByte(' ')
		}
	}
	b.WriteString(body)
	return b.String()
}

func isFakeLoginRequest(method, reqPath string) bool {
	clean := strings.ToLower(strings.TrimRight(strings.TrimSpace(reqPath), "/"))
	if clean == "/v2/internal/auth/token" {
		return strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodPost)
	}
	if !strings.EqualFold(method, http.MethodPost) {
		return false
	}
	switch clean {
	case "/login", "/admin/login", "/wp-login.php", "/api/v1/auth/login":
		return true
	default:
		return false
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
