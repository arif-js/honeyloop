package metrics

import (
	"strings"
	"sync"
	"testing"
)

func TestCollectorConcurrentAndPrometheusFormat(t *testing.T) {
	c := New()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.IncRequest(1)
			c.IncRequest(2)
			c.IncRequest(3)
			c.IncResponseSource("template")
			c.IncResponseSource("labyrinth")
			c.IncResponseSource("llm")
			c.IncResponseSource("cache")
			c.IncCanaryReplay()
			c.IncFakeAuthLogin()
			c.IncAIAgentHit()
			c.AddTarpitMs(150)
			c.IncActiveTarpits()
			c.DecActiveTarpits()
		}()
	}
	wg.Wait()

	out := c.RenderPrometheus(3)
	checks := []string{
		`honeyloop_requests_total{tier="1"} 10`,
		`honeyloop_requests_total{tier="2"} 10`,
		`honeyloop_requests_total{tier="3"} 10`,
		`honeyloop_responses_total{source="template"} 10`,
		`honeyloop_responses_total{source="labyrinth"} 10`,
		`honeyloop_responses_total{source="llm"} 10`,
		`honeyloop_responses_total{source="cache"} 10`,
		`honeyloop_canary_replays_total 10`,
		`honeyloop_fake_auth_logins_total 10`,
		`honeyloop_ai_agent_hits_total 10`,
		`honeyloop_tarpit_seconds_total 1.500`,
		`honeyloop_active_tarpits 0`,
		`honeyloop_blocklist_entries 3`,
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Fatalf("expected Prometheus output to contain %q, got:\n%s", want, out)
		}
	}
}
