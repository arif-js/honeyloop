package responder

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"honeyloop/internal/config"
	"honeyloop/internal/persona"
)

// ResponseSource identifies which layer generated a decoy response.
type ResponseSource string

const (
	SourceTemplate  ResponseSource = "template"
	SourceLabyrinth ResponseSource = "labyrinth"
	SourceCache     ResponseSource = "cache"
	SourceLLM       ResponseSource = "llm"
)

// PersistentCache is an optional backing store (such as SQLite) for LLM response caching across restarts.
type PersistentCache interface {
	GetLLMCache(ctx context.Context, key string) (status int, contentType, body string, breadcrumbs []string, expiresAt time.Time, ok bool)
	SetLLMCache(ctx context.Context, key string, status int, contentType, body string, breadcrumbs []string, expiresAt time.Time)
}

// RequestContext carries all inputs needed to produce a decoy response.
type RequestContext struct {
	ClientIP         string
	Tier             int
	Method           string
	Path             string
	Query            string
	Host             string
	BodySnippet      string
	AttackTags       []string
	KnownBreadcrumbs []string
	RecentPaths      []string
	SessionToken     string
	CanaryToken      string
	Authenticated    bool
	FakeJWT          string
	RequestID        string
	LLMCallsForIP    int
}

// Result is the final decoy response plus provenance metadata.
type Result struct {
	Status      int
	ContentType string
	Headers     map[string]string
	Body        string
	Breadcrumbs []string
	Source      ResponseSource
}

type cacheEntry struct {
	output    LLMOutput
	expiresAt time.Time
}

// Engine coordinates deterministic persona templates, infinite labyrinth routes,
// memory + SQLite response caching, and cost-guarded LLM fallback.
type Engine struct {
	personaMu        sync.RWMutex
	persona          *persona.Persona
	registry         *persona.Registry
	hostMap          map[string]string
	activeName       string
	cfg              config.LLMConfig
	provider         LLMProvider
	logger           *slog.Logger
	labyrinthEnabled bool
	persistentCache  PersistentCache

	mu         sync.Mutex
	now        func() time.Time
	cache      map[string]cacheEntry
	dailyDay   string
	dailyCalls int
}

// NewEngine creates a hybrid responder engine.
func NewEngine(activePersona *persona.Persona, cfg config.LLMConfig, provider LLMProvider, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Enabled && provider == nil {
		provider = NewHTTPProvider(cfg)
	}
	activeName := ""
	if activePersona != nil {
		activeName = activePersona.Name
	}
	return &Engine{
		persona:          activePersona,
		activeName:       activeName,
		cfg:              cfg,
		provider:         provider,
		logger:           logger,
		labyrinthEnabled: true,
		now:              time.Now,
		cache:            make(map[string]cacheEntry),
	}
}

// SetRegistry attaches a persona registry and host routing map for multi-tenant persona dispatch.
func (e *Engine) SetRegistry(reg *persona.Registry, hostMap map[string]string, activeName string) {
	e.personaMu.Lock()
	defer e.personaMu.Unlock()
	e.registry = reg
	if len(hostMap) > 0 {
		cp := make(map[string]string, len(hostMap))
		for k, v := range hostMap {
			cp[k] = v
		}
		e.hostMap = cp
	} else {
		e.hostMap = nil
	}
	if activeName != "" {
		e.activeName = activeName
	}
	if reg != nil && e.activeName != "" {
		if p, err := reg.Get(e.activeName); err == nil {
			e.persona = p
		}
	}
}

// Reload atomically swaps the loaded persona registry without dropping active sessions or quotas.
func (e *Engine) Reload(reg *persona.Registry) {
	if reg == nil {
		return
	}
	e.personaMu.Lock()
	e.registry = reg
	if e.activeName != "" {
		if p, err := reg.Get(e.activeName); err == nil {
			e.persona = p
		}
	}
	e.personaMu.Unlock()
}

// ResolvePersona selects the persona matching the request Host header, falling back to the default active persona.
func (e *Engine) ResolvePersona(host string) *persona.Persona {
	e.personaMu.RLock()
	defer e.personaMu.RUnlock()
	if e.registry != nil {
		if p, err := e.registry.ResolveForHost(host, e.hostMap, e.activeName); err == nil && p != nil {
			return p
		}
	}
	return e.persona
}

// SetLabyrinthEnabled toggles the zero-cost infinite labyrinth generator.
func (e *Engine) SetLabyrinthEnabled(enabled bool) {
	e.labyrinthEnabled = enabled
}

// SetPersistentCache attaches an optional persistent cache (e.g. SQLite) for LLM responses.
func (e *Engine) SetPersistentCache(c PersistentCache) {
	e.persistentCache = c
}

// Respond executes: Template Match -> Labyrinth -> Cache (Memory + Persistent) -> Optional Cost-Guarded LLM -> Persona Default.
func (e *Engine) Respond(ctx context.Context, rc RequestContext) Result {
	active := e.ResolvePersona(rc.Host)
	rendered := active.Render(rc.Method, rc.Path, persona.TemplateData{
		SessionToken:  rc.SessionToken,
		CanaryToken:   rc.CanaryToken,
		Authenticated: rc.Authenticated,
		FakeJWT:       rc.FakeJWT,
		RequestID:     rc.RequestID,
		Timestamp:     e.now().UTC().Format(time.RFC3339),
		Host:          rc.Host,
	})

	// Step A: Explicit persona route always wins immediately ($0, fastest).
	if rendered.Matched {
		return Result{
			Status:      rendered.Status,
			ContentType: rendered.ContentType,
			Headers:     rendered.Headers,
			Body:        rendered.Body,
			Breadcrumbs: rendered.Breadcrumbs,
			Source:      SourceTemplate,
		}
	}

	// Step A2: Zero-cost infinite labyrinth routes (OpenAPI, endless pagination, recursive directory).
	if e.labyrinthEnabled {
		if labRes, ok := TryLabyrinth(rc.Method, rc.Path, rc.Query, rc.Host, rc.CanaryToken); ok {
			labRes.Headers = rendered.Headers
			return labRes
		}
	}

	// Only Tier 3 attackers with LLM enabled can reach cache / LLM generation.
	if rc.Tier >= 3 && e.cfg.Enabled && e.provider != nil {
		cacheKey := makeCacheKey(active.Name, rc.Method, rc.Path, rc.AttackTags)

		// Step B: Check in-memory and persistent response cache.
		if cached, ok := e.getCache(ctx, cacheKey); ok {
			return Result{
				Status:      cached.Status,
				ContentType: cached.ContentType,
				Headers:     rendered.Headers,
				Body:        cached.Body,
				Breadcrumbs: cached.Breadcrumbs,
				Source:      SourceCache,
			}
		}

		// Step C: Enforce per-IP and global daily LLM call caps.
		if e.tryConsumeQuota(rc.LLMCallsForIP) {
			timeout := time.Duration(e.cfg.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			llmCtx, cancel := context.WithTimeout(ctx, timeout)
			out, err := e.provider.Generate(llmCtx, PromptInput{
				PersonaName:        active.Name,
				PersonaDescription: active.Description,
				SystemPrompt:       active.SystemPrompt,
				Method:             rc.Method,
				Path:               rc.Path,
				Query:              rc.Query,
				BodySnippet:        rc.BodySnippet,
				AttackTags:         rc.AttackTags,
				KnownBreadcrumbs:   rc.KnownBreadcrumbs,
				RecentPaths:        rc.RecentPaths,
				SessionToken:       rc.SessionToken,
			})
			cancel()

			if err == nil && strings.TrimSpace(out.Body) != "" {
				e.setCache(ctx, cacheKey, out)
				return Result{
					Status:      out.Status,
					ContentType: out.ContentType,
					Headers:     rendered.Headers,
					Body:        out.Body,
					Breadcrumbs: out.Breadcrumbs,
					Source:      SourceLLM,
				}
			}
			if err != nil {
				e.logger.Warn("llm_fallback_to_template", "error", err, "path", rc.Path)
			}
		}
	}

	// Step D: Fallback to persona default response.
	return Result{
		Status:      rendered.Status,
		ContentType: rendered.ContentType,
		Headers:     rendered.Headers,
		Body:        rendered.Body,
		Breadcrumbs: rendered.Breadcrumbs,
		Source:      SourceTemplate,
	}
}

// DailyLLMCalls returns today's global LLM call count (used by the admin dashboard).
func (e *Engine) DailyLLMCalls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	today := e.now().UTC().Format("2006-01-02")
	if e.dailyDay != today {
		return 0
	}
	return e.dailyCalls
}

func (e *Engine) tryConsumeQuota(ipCalls int) bool {
	if e.cfg.MaxCallsPerIP > 0 && ipCalls >= e.cfg.MaxCallsPerIP {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	today := e.now().UTC().Format("2006-01-02")
	if e.dailyDay != today {
		e.dailyDay = today
		e.dailyCalls = 0
	}
	if e.cfg.MaxCallsPerDay > 0 && e.dailyCalls >= e.cfg.MaxCallsPerDay {
		return false
	}
	e.dailyCalls++
	return true
}

func (e *Engine) getCache(ctx context.Context, key string) (LLMOutput, bool) {
	if e.cfg.CacheTTLMinutes <= 0 {
		return LLMOutput{}, false
	}
	e.mu.Lock()
	if entry, ok := e.cache[key]; ok {
		if e.now().After(entry.expiresAt) {
			delete(e.cache, key)
		} else {
			e.mu.Unlock()
			return entry.output, true
		}
	}
	e.mu.Unlock()

	if e.persistentCache != nil {
		status, ct, body, crumbs, exp, ok := e.persistentCache.GetLLMCache(ctx, key)
		if ok {
			out := LLMOutput{
				Status:      status,
				ContentType: ct,
				Body:        body,
				Breadcrumbs: crumbs,
			}
			if exp.IsZero() {
				exp = e.now().Add(time.Duration(e.cfg.CacheTTLMinutes) * time.Minute)
			}
			e.mu.Lock()
			e.putMemoryCacheLocked(key, out, exp)
			e.mu.Unlock()
			return out, true
		}
	}

	return LLMOutput{}, false
}

func (e *Engine) setCache(ctx context.Context, key string, out LLMOutput) {
	if e.cfg.CacheTTLMinutes <= 0 {
		return
	}
	expiresAt := e.now().Add(time.Duration(e.cfg.CacheTTLMinutes) * time.Minute)
	e.mu.Lock()
	e.putMemoryCacheLocked(key, out, expiresAt)
	e.mu.Unlock()

	if e.persistentCache != nil {
		e.persistentCache.SetLLMCache(ctx, key, out.Status, out.ContentType, out.Body, out.Breadcrumbs, expiresAt)
	}
}

func (e *Engine) putMemoryCacheLocked(key string, out LLMOutput, expiresAt time.Time) {
	// Bound cache size cleanly to prevent memory bloat under random URL fuzzing.
	if len(e.cache) >= 2000 {
		now := e.now()
		for k, v := range e.cache {
			if now.After(v.expiresAt) {
				delete(e.cache, k)
			}
		}
		if len(e.cache) >= 2000 {
			for k := range e.cache {
				delete(e.cache, k)
				break
			}
		}
	}
	e.cache[key] = cacheEntry{
		output:    out,
		expiresAt: expiresAt,
	}
}

func makeCacheKey(personaName, method, path string, tags []string) string {
	tag := ""
	if len(tags) > 0 {
		tag = tags[0]
	}
	return personaName + "|" + strings.ToUpper(method) + "|" + strings.ToLower(strings.TrimRight(path, "/")) + "|" + tag
}
