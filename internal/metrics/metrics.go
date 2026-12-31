package metrics

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// Collector tracks atomic runtime counters and renders Prometheus text exposition format.
type Collector struct {
	reqTier1       atomic.Int64
	reqTier2       atomic.Int64
	reqTier3       atomic.Int64
	tarpitMsTotal  atomic.Int64
	activeTarpits  atomic.Int64
	llmHit         atomic.Int64
	llmCache       atomic.Int64
	llmTemplate    atomic.Int64
	labyrinthHits  atomic.Int64
	canaryReplays  atomic.Int64
	fakeAuthLogins atomic.Int64
	aiAgentHits    atomic.Int64
}

// New creates a zeroed Prometheus metrics collector.
func New() *Collector {
	return &Collector{}
}

func (c *Collector) IncRequest(tier int) {
	if c == nil {
		return
	}
	switch tier {
	case 1:
		c.reqTier1.Add(1)
	case 2:
		c.reqTier2.Add(1)
	case 3:
		c.reqTier3.Add(1)
	}
}

func (c *Collector) AddTarpitMs(ms int64) {
	if c == nil || ms <= 0 {
		return
	}
	c.tarpitMsTotal.Add(ms)
}

func (c *Collector) IncActiveTarpits() {
	if c != nil {
		c.activeTarpits.Add(1)
	}
}

func (c *Collector) DecActiveTarpits() {
	if c != nil {
		c.activeTarpits.Add(-1)
	}
}

func (c *Collector) IncResponseSource(source string) {
	if c == nil {
		return
	}
	switch source {
	case "llm":
		c.llmHit.Add(1)
	case "cache":
		c.llmCache.Add(1)
	case "labyrinth":
		c.labyrinthHits.Add(1)
	default:
		c.llmTemplate.Add(1)
	}
}

func (c *Collector) IncCanaryReplay() {
	if c != nil {
		c.canaryReplays.Add(1)
	}
}

func (c *Collector) IncFakeAuthLogin() {
	if c != nil {
		c.fakeAuthLogins.Add(1)
	}
}

func (c *Collector) IncAIAgentHit() {
	if c != nil {
		c.aiAgentHits.Add(1)
	}
}

// RenderPrometheus formats all counters and gauges in Prometheus text exposition format (0.0.4).
func (c *Collector) RenderPrometheus(blocklistEntries int) string {
	var b strings.Builder
	b.WriteString("# HELP honeyloop_requests_total Total HTTP requests handled by the decoy server by tier.\n")
	b.WriteString("# TYPE honeyloop_requests_total counter\n")
	fmt.Fprintf(&b, "honeyloop_requests_total{tier=\"1\"} %d\n", c.reqTier1.Load())
	fmt.Fprintf(&b, "honeyloop_requests_total{tier=\"2\"} %d\n", c.reqTier2.Load())
	fmt.Fprintf(&b, "honeyloop_requests_total{tier=\"3\"} %d\n", c.reqTier3.Load())

	b.WriteString("# HELP honeyloop_tarpit_seconds_total Cumulative seconds scanners were held in the tarpit.\n")
	b.WriteString("# TYPE honeyloop_tarpit_seconds_total counter\n")
	fmt.Fprintf(&b, "honeyloop_tarpit_seconds_total %.3f\n", float64(c.tarpitMsTotal.Load())/1000.0)

	b.WriteString("# HELP honeyloop_active_tarpits Current number of connections held in the tarpit.\n")
	b.WriteString("# TYPE honeyloop_active_tarpits gauge\n")
	fmt.Fprintf(&b, "honeyloop_active_tarpits %d\n", c.activeTarpits.Load())

	b.WriteString("# HELP honeyloop_responses_total Decoy responses served by source.\n")
	b.WriteString("# TYPE honeyloop_responses_total counter\n")
	fmt.Fprintf(&b, "honeyloop_responses_total{source=\"template\"} %d\n", c.llmTemplate.Load())
	fmt.Fprintf(&b, "honeyloop_responses_total{source=\"labyrinth\"} %d\n", c.labyrinthHits.Load())
	fmt.Fprintf(&b, "honeyloop_responses_total{source=\"cache\"} %d\n", c.llmCache.Load())
	fmt.Fprintf(&b, "honeyloop_responses_total{source=\"llm\"} %d\n", c.llmHit.Load())

	b.WriteString("# HELP honeyloop_canary_replays_total Number of requests that replayed a planted per-session canary token.\n")
	b.WriteString("# TYPE honeyloop_canary_replays_total counter\n")
	fmt.Fprintf(&b, "honeyloop_canary_replays_total %d\n", c.canaryReplays.Load())

	b.WriteString("# HELP honeyloop_fake_auth_logins_total Number of stateful fake login traps triggered.\n")
	b.WriteString("# TYPE honeyloop_fake_auth_logins_total counter\n")
	fmt.Fprintf(&b, "honeyloop_fake_auth_logins_total %d\n", c.fakeAuthLogins.Load())

	b.WriteString("# HELP honeyloop_ai_agent_hits_total Number of requests hitting hidden AI-agent honey-links.\n")
	b.WriteString("# TYPE honeyloop_ai_agent_hits_total counter\n")
	fmt.Fprintf(&b, "honeyloop_ai_agent_hits_total %d\n", c.aiAgentHits.Load())

	b.WriteString("# HELP honeyloop_blocklist_entries Current active IPs in the confirmed blocklist.\n")
	b.WriteString("# TYPE honeyloop_blocklist_entries gauge\n")
	fmt.Fprintf(&b, "honeyloop_blocklist_entries %d\n", blocklistEntries)
	return b.String()
}
