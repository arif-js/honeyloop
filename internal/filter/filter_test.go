package filter

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"honeyloop/internal/config"
)

type fakeResolver struct {
	ptr map[string][]string
	fwd map[string][]net.IPAddr
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return f.ptr[addr], nil
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	return f.fwd[host], nil
}

func TestExtractClientIPTrustedProxiesAndIPv6Zone(t *testing.T) {
	cfg := config.Default()
	cfg.Server.TrustedProxies = []string{"127.0.0.1", "10.0.0.0/8"}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New filter failed: %v", err)
	}

	reqUntrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUntrusted.RemoteAddr = "198.51.100.7:4444"
	reqUntrusted.Header.Set("X-Forwarded-For", "127.0.0.1")
	if got := c.ExtractClientIP(reqUntrusted); got != "198.51.100.7" {
		t.Fatalf("untrusted proxy spoof accepted: got %q", got)
	}

	reqTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqTrusted.RemoteAddr = "10.1.2.3:4444"
	reqTrusted.Header.Set("CF-Connecting-IP", "203.0.113.42")
	if got := c.ExtractClientIP(reqTrusted); got != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42 from trusted proxy, got %q", got)
	}

	reqZone := httptest.NewRequest(http.MethodGet, "/", nil)
	reqZone.RemoteAddr = "[fe80::1%en0]:5555"
	if got := c.ExtractClientIP(reqZone); got != "fe80::1" {
		t.Fatalf("expected IPv6 zone stripped to fe80::1, got %q", got)
	}
}

func TestClassifyTiersAndFCrDNSVerification(t *testing.T) {
	cfg := config.Default()
	cfg.Filter.AllowlistIPs = []string{"127.0.0.1", "192.168.1.0/24"}
	cfg.Filter.IgnoreVerifiedCrawlers = true
	cfg.Filter.Tier3RequestThreshold = 2
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New filter failed: %v", err)
	}

	c.resolver = &fakeResolver{
		ptr: map[string][]string{
			"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.9": {"attacker.example.net."},
		},
		fwd: map[string][]net.IPAddr{
			"crawl-66-249-66-1.googlebot.com.": {{IP: net.ParseIP("66.249.66.1")}},
		},
	}

	cases := []struct {
		name          string
		ip            string
		path          string
		query         string
		ua            string
		body          string
		priorHits     int
		hitBreadcrumb bool
		wantTier      Tier
	}{
		{
			name:     "allowlisted ip bypasses even sensitive path",
			ip:       "192.168.1.55",
			path:     "/.env",
			wantTier: Tier1Allowlist,
		},
		{
			name:     "FCrDNS verified Googlebot on robots.txt is Tier 1",
			ip:       "66.249.66.1",
			path:     "/robots.txt",
			ua:       "Mozilla/5.0 (compatible; Googlebot/2.1)",
			wantTier: Tier1Allowlist,
		},
		{
			name:     "spoofed Googlebot UA failing FCrDNS is NOT bypassed",
			ip:       "203.0.113.9",
			path:     "/robots.txt",
			ua:       "Mozilla/5.0 (compatible; Googlebot/2.1)",
			wantTier: Tier2Noise,
		},
		{
			name:      "spoofed Googlebot UA promotes to Tier 3 on repeat hit",
			ip:        "203.0.113.9",
			path:      "/about",
			ua:        "Mozilla/5.0 (compatible; Googlebot/2.1)",
			priorHits: 1,
			wantTier:  Tier3Attacker,
		},
		{
			name:     "single generic hit is Tier 2 noise",
			ip:       "203.0.113.20",
			path:     "/",
			ua:       "curl/8.4.0",
			wantTier: Tier2Noise,
		},
		{
			name:      "second generic hit promotes to Tier 3",
			ip:        "203.0.113.20",
			path:      "/about",
			ua:        "curl/8.4.0",
			priorHits: 1,
			wantTier:  Tier3Attacker,
		},
		{
			name:     "sqli in query promotes immediately to Tier 3",
			ip:       "203.0.113.30",
			path:     "/search",
			query:    "q=1' or '1'='1",
			wantTier: Tier3Attacker,
		},
		{
			name:          "following planted breadcrumb promotes to Tier 3",
			ip:            "203.0.113.40",
			path:          "/v2/internal/status",
			hitBreadcrumb: true,
			wantTier:      Tier3Attacker,
		},
		{
			name:     "hidden AI-agent honey-link promotes immediately to Tier 3",
			ip:       "203.0.113.41",
			path:     "/_hl_agent/schema",
			wantTier: Tier3Attacker,
		},
		{
			name:     "well-known agent-verify promotes immediately to Tier 3",
			ip:       "203.0.113.42",
			path:     "/.well-known/agent-verify",
			wantTier: Tier3Attacker,
		},
		{
			name:     "sibling prefix _hl_agent_anything does not false-trigger AI agent tag",
			ip:       "203.0.113.43",
			path:     "/_hl_agent_anything",
			wantTier: Tier2Noise,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := c.Classify(tc.ip, "GET", tc.path, tc.query, tc.ua, tc.body, tc.priorHits, tc.hitBreadcrumb)
			if res.Tier != tc.wantTier {
				t.Fatalf("got tier %d (%s), want %d", res.Tier, res.Reason, tc.wantTier)
			}
			if tc.path == "/_hl_agent/schema" || tc.path == "/.well-known/agent-verify" {
				if res.Reason != "ai_agent_suspected" {
					t.Fatalf("expected reason ai_agent_suspected, got %q (tags=%v)", res.Reason, res.Tags)
				}
			}
		})
	}
}
