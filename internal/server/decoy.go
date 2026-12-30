package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"honeyloop/internal/alert"
	"honeyloop/internal/config"
	"honeyloop/internal/filter"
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
	persona    *persona.Persona
	classifier *filter.Classifier
	sessions   *session.Store
	engine     *responder.Engine
	tarpit     *responder.Tarpit
	store      *storage.Store
	alerts     *alert.Dispatcher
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
	priorHits, hitBreadcrumb, llmCallsForIP, existingToken := d.sessions.Peek(clientIP, userAgent, r.URL.Path)

	classification := filter.Result{Tier: filter.Tier2Noise, Reason: "unfiltered"}
	if d.classifier != nil {
		classification = d.classifier.Classify(
			clientIP,
			r.Method,
			r.URL.Path,
			r.URL.RawQuery,
			userAgent,
			bodySnippet,
			priorHits,
			hitBreadcrumb,
		)
	}

	// Tier 1 (Allowlist / verified crawler): fast bypass, never tarpitted or logged.
	if classification.Tier == filter.Tier1Allowlist {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "404 page not found\n")
		return
	}

	// Wait in tarpit BEFORE invoking the responder/LLM so scanners that disconnect
	// during the delay never burn an LLM call.
	var delayMs int64
	if classification.Tier == filter.Tier3Attacker {
		var stayed bool
		delayMs, stayed = d.tarpit.Wait(r.Context())
		if !stayed {
			snap := d.sessions.Record(clientIP, userAgent, d.persona.Name, int(classification.Tier), classification.Tags, r.Method, r.URL.Path, 499, delayMs, false, nil)
			d.recordTelemetry(snap, classification, r, bodySnippet, responder.Result{Source: responder.SourceTemplate}, 499, delayMs)
			return
		}
	}

	reqID := randomHex(6)
	sessionToken := existingToken
	if sessionToken == "" {
		sessionToken = randomHex(4)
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
		RequestID:        reqID,
		LLMCallsForIP:    llmCallsForIP,
	})
	usedLLM := res.Source == responder.SourceLLM

	for k, v := range res.Headers {
		w.Header().Set(k, v)
	}
	if res.ContentType != "" {
		w.Header().Set("Content-Type", res.ContentType)
	}
	w.WriteHeader(res.Status)

	if classification.Tier == filter.Tier3Attacker {
		d.tarpit.WriteBody(r.Context(), w, res.Body)
	} else {
		_, _ = io.WriteString(w, res.Body)
	}

	snap := d.sessions.Record(
		clientIP,
		userAgent,
		d.persona.Name,
		int(classification.Tier),
		classification.Tags,
		r.Method,
		r.URL.Path,
		res.Status,
		delayMs,
		usedLLM,
		res.Breadcrumbs,
	)

	d.recordTelemetry(snap, classification, r, bodySnippet, res, res.Status, delayMs)

	d.logger.Info("decoy_hit",
		"session_id", snap.ID,
		"client_ip", clientIP,
		"tier", snap.Tier,
		"reason", classification.Reason,
		"source", string(res.Source),
		"persona", d.persona.Name,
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
) {
	now := time.Now().UTC()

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

	if d.alerts != nil && int(classification.Tier) >= d.cfg.Alerts.AlertOnTier {
		d.alerts.Notify(alert.Event{
			SessionID:  snap.ID,
			IP:         snap.IP,
			Tier:       int(classification.Tier),
			Persona:    snap.Persona,
			Method:     r.Method,
			Path:       r.URL.Path,
			Reason:     classification.Reason,
			Tags:       classification.Tags,
			HitCount:   snap.RequestCount,
			OccurredAt: now,
		})
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
