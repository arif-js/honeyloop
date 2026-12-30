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
	SourceTemplate ResponseSource = "template"
	SourceCache    ResponseSource = "cache"
	SourceLLM      ResponseSource = "llm"
)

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

// Engine coordinates deterministic persona templates, response caching, and cost-guarded LLM fallback.
type Engine struct {
	persona  *persona.Persona
	cfg      config.LLMConfig
	provider LLMProvider
	logger   *slog.Logger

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
	return &Engine{
		persona:  activePersona,
		cfg:      cfg,
		provider: provider,
		logger:   logger,
		now:      time.Now,
		cache:    make(map[string]cacheEntry),
	}
}

// Respond executes: Template Match -> Cache -> Optional Cost-Guarded LLM -> Persona Default.
func (e *Engine) Respond(ctx context.Context, rc RequestContext) Result {
	rendered := e.persona.Render(rc.Method, rc.Path, persona.TemplateData{
		SessionToken: rc.SessionToken,
		RequestID:    rc.RequestID,
		Timestamp:    e.now().UTC().Format(time.RFC3339),
		Host:         rc.Host,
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

	// Only Tier 3 attackers with LLM enabled can reach cache / LLM generation.
	if rc.Tier >= 3 && e.cfg.Enabled && e.provider != nil {
		cacheKey := makeCacheKey(e.persona.Name, rc.Method, rc.Path, rc.AttackTags)

		// Step B: Check response cache.
		if cached, ok := e.getCache(cacheKey); ok {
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
				PersonaName:        e.persona.Name,
				PersonaDescription: e.persona.Description,
				SystemPrompt:       e.persona.SystemPrompt,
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
				e.setCache(cacheKey, out)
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

func (e *Engine) getCache(key string) (LLMOutput, bool) {
	if e.cfg.CacheTTLMinutes <= 0 {
		return LLMOutput{}, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	entry, ok := e.cache[key]
	if !ok {
		return LLMOutput{}, false
	}
	if e.now().After(entry.expiresAt) {
		delete(e.cache, key)
		return LLMOutput{}, false
	}
	return entry.output, true
}

func (e *Engine) setCache(key string, out LLMOutput) {
	if e.cfg.CacheTTLMinutes <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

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
		expiresAt: e.now().Add(time.Duration(e.cfg.CacheTTLMinutes) * time.Minute),
	}
}

func makeCacheKey(personaName, method, path string, tags []string) string {
	tag := ""
	if len(tags) > 0 {
		tag = tags[0]
	}
	return personaName + "|" + strings.ToUpper(method) + "|" + strings.ToLower(strings.TrimRight(path, "/")) + "|" + tag
}
