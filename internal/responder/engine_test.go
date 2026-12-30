package responder

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"honeyloop/internal/config"
	"honeyloop/internal/persona"
)

type mockProvider struct {
	calls atomic.Int32
	out   LLMOutput
	err   error
}

func (m *mockProvider) Generate(_ context.Context, _ PromptInput) (LLMOutput, error) {
	m.calls.Add(1)
	if m.err != nil {
		return LLMOutput{}, m.err
	}
	return m.out, nil
}

func loadSaaSPersona(t *testing.T) *persona.Persona {
	t.Helper()
	reg, err := persona.LoadRegistry("")
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	p, err := reg.Get("saas-api")
	if err != nil {
		t.Fatalf("Get saas-api: %v", err)
	}
	return p
}

func TestEngineTemplateMatchSkipsLLM(t *testing.T) {
	p := loadSaaSPersona(t)
	mock := &mockProvider{out: LLMOutput{Status: 200, Body: `{"fake":"llm"}`}}
	cfg := config.Default().LLM
	cfg.Enabled = true

	eng := NewEngine(p, cfg, mock, slog.New(slog.NewTextHandler(io.Discard, nil)))
	res := eng.Respond(context.Background(), RequestContext{
		Tier:         3,
		Method:       "GET",
		Path:         "/.env",
		SessionToken: "tok1",
		RequestID:    "req1",
	})

	if res.Source != SourceTemplate {
		t.Fatalf("expected SourceTemplate, got %s", res.Source)
	}
	if mock.calls.Load() != 0 {
		t.Fatalf("expected 0 LLM calls on matched route, got %d", mock.calls.Load())
	}
}

func TestEngineNovelProbeCachesAndRespectsCaps(t *testing.T) {
	p := loadSaaSPersona(t)
	mock := &mockProvider{
		out: LLMOutput{
			Status:      200,
			ContentType: "application/json",
			Body:        `{"debug":"staged-ok"}`,
			Breadcrumbs: []string{"/v2/internal/secrets"},
		},
	}
	cfg := config.Default().LLM
	cfg.Enabled = true
	cfg.MaxCallsPerIP = 1
	cfg.MaxCallsPerDay = 10
	cfg.CacheTTLMinutes = 60

	eng := NewEngine(p, cfg, mock, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1st novel Tier 3 probe -> invokes LLM
	res1 := eng.Respond(context.Background(), RequestContext{
		Tier:          3,
		Method:        "GET",
		Path:          "/api/v9/novel-probe",
		AttackTags:    []string{"repeat_probe"},
		LLMCallsForIP: 0,
	})
	if res1.Source != SourceLLM || res1.Body != `{"debug":"staged-ok"}` {
		t.Fatalf("expected LLM response, got %+v", res1)
	}

	// 2nd identical probe -> hits cache without calling LLM
	res2 := eng.Respond(context.Background(), RequestContext{
		Tier:          3,
		Method:        "GET",
		Path:          "/api/v9/novel-probe",
		AttackTags:    []string{"repeat_probe"},
		LLMCallsForIP: 1,
	})
	if res2.Source != SourceCache {
		t.Fatalf("expected SourceCache on repeat probe, got %s", res2.Source)
	}
	if mock.calls.Load() != 1 {
		t.Fatalf("expected 1 total LLM call, got %d", mock.calls.Load())
	}

	// 3rd different probe from IP that hit max_calls_per_ip -> falls back to template
	res3 := eng.Respond(context.Background(), RequestContext{
		Tier:          3,
		Method:        "GET",
		Path:          "/api/v9/another-probe",
		AttackTags:    []string{"repeat_probe"},
		LLMCallsForIP: 1,
	})
	if res3.Source != SourceTemplate {
		t.Fatalf("expected template fallback once per-IP cap hit, got %s", res3.Source)
	}
}

func TestEngineFallsBackOnLLMErrorAndTier2(t *testing.T) {
	p := loadSaaSPersona(t)
	mock := &mockProvider{err: errors.New("upstream timeout")}
	cfg := config.Default().LLM
	cfg.Enabled = true

	eng := NewEngine(p, cfg, mock, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Tier 2 never calls LLM
	resTier2 := eng.Respond(context.Background(), RequestContext{
		Tier:   2,
		Method: "GET",
		Path:   "/unknown-tier2",
	})
	if resTier2.Source != SourceTemplate || mock.calls.Load() != 0 {
		t.Fatalf("expected Tier 2 not to invoke LLM")
	}

	// Tier 3 with LLM error falls back cleanly to default template
	resErr := eng.Respond(context.Background(), RequestContext{
		Tier:   3,
		Method: "GET",
		Path:   "/unknown-tier3",
	})
	if resErr.Source != SourceTemplate || resErr.Status != 404 {
		t.Fatalf("expected graceful fallback to 404 template, got %+v", resErr)
	}
}
