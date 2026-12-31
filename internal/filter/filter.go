package filter

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"honeyloop/internal/config"
)

// Tier represents the 3-tier classification of an incoming decoy request.
type Tier int

const (
	Tier1Allowlist Tier = 1
	Tier2Noise     Tier = 2
	Tier3Attacker  Tier = 3
)

// Result holds the classification decision and matched attack tags.
type Result struct {
	Tier   Tier
	Reason string
	Tags   []string
}

// DNSResolver abstracts reverse and forward DNS lookups for FCrDNS crawler verification.
type DNSResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type crawlerCacheEntry struct {
	verified  bool
	expiresAt time.Time
}

// Classifier evaluates incoming HTTP requests against allowlists, FCrDNS crawlers, and exploit signatures.
type Classifier struct {
	allowlist              []netip.Prefix
	trustedProxies         []netip.Prefix
	ignoreVerifiedCrawlers bool
	tier3Threshold         int
	resolver               DNSResolver

	mu           sync.Mutex
	now          func() time.Time
	crawlerCache map[string]crawlerCacheEntry
}

// New builds a Classifier from the Honeyloop configuration.
func New(cfg *config.Config) (*Classifier, error) {
	allow := make([]netip.Prefix, 0, len(cfg.Filter.AllowlistIPs))
	for _, s := range cfg.Filter.AllowlistIPs {
		p, err := config.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("parse allowlist %q: %w", s, err)
		}
		allow = append(allow, p)
	}

	trusted := make([]netip.Prefix, 0, len(cfg.Server.TrustedProxies))
	for _, s := range cfg.Server.TrustedProxies {
		p, err := config.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("parse trusted_proxy %q: %w", s, err)
		}
		trusted = append(trusted, p)
	}

	threshold := cfg.Filter.Tier3RequestThreshold
	if threshold < 1 {
		threshold = 2
	}

	return &Classifier{
		allowlist:              allow,
		trustedProxies:         trusted,
		ignoreVerifiedCrawlers: cfg.Filter.IgnoreVerifiedCrawlers,
		tier3Threshold:         threshold,
		resolver:               net.DefaultResolver,
		now:                    time.Now,
		crawlerCache:           make(map[string]crawlerCacheEntry),
	}, nil
}

// ExtractClientIP resolves and canonicalizes the true client IP (stripping IPv6 zones).
// It only trusts X-Forwarded-For or CF-Connecting-IP when the immediate peer matches trusted_proxies.
func (c *Classifier) ExtractClientIP(r *http.Request) string {
	peerIP := parseRemoteIP(r.RemoteAddr)
	if !peerIP.IsValid() {
		return ""
	}
	if matchesPrefix(peerIP, c.trustedProxies) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if addr, err := netip.ParseAddr(cf); err == nil {
				return addr.Unmap().WithZone("").String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if addr, err := netip.ParseAddr(first); err == nil {
				return addr.Unmap().WithZone("").String()
			}
		}
	}
	return peerIP.String()
}

// Classify assigns Tier 1, Tier 2, or Tier 3 to an incoming request.
func (c *Classifier) Classify(clientIP, method, reqPath, rawQuery, userAgent, bodySnippet string, priorHits int, hitBreadcrumb bool) Result {
	if addr, err := netip.ParseAddr(strings.TrimSpace(clientIP)); err == nil {
		if matchesPrefix(addr.Unmap().WithZone(""), c.allowlist) {
			return Result{Tier: Tier1Allowlist, Reason: "allowlist_ip"}
		}
	}

	if c.ignoreVerifiedCrawlers && !hasExploitMarkers(reqPath, rawQuery, bodySnippet) {
		if suffixes := crawlerSuffixesForUA(userAgent); len(suffixes) > 0 {
			if c.verifyCrawlerFCrDNS(clientIP, suffixes) {
				return Result{Tier: Tier1Allowlist, Reason: "verified_crawler"}
			}
		}
	}

	tags := detectTags(reqPath, rawQuery, bodySnippet)
	if hitBreadcrumb {
		tags = append(tags, "breadcrumb_followed")
	}

	if len(tags) > 0 {
		return Result{
			Tier:   Tier3Attacker,
			Reason: tags[0],
			Tags:   tags,
		}
	}

	if priorHits+1 >= c.tier3Threshold {
		return Result{
			Tier:   Tier3Attacker,
			Reason: "repeat_probe",
			Tags:   []string{"repeat_probe"},
		}
	}

	return Result{
		Tier:   Tier2Noise,
		Reason: "single_generic_hit",
	}
}

func (c *Classifier) verifyCrawlerFCrDNS(clientIP string, allowedSuffixes []string) bool {
	parsedIP, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false
	}
	canonicalIP := parsedIP.Unmap().WithZone("").String()

	c.mu.Lock()
	if entry, ok := c.crawlerCache[canonicalIP]; ok && c.now().Before(entry.expiresAt) {
		c.mu.Unlock()
		return entry.verified
	}
	c.mu.Unlock()

	verified := false
	if c.resolver != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		names, err := c.resolver.LookupAddr(ctx, canonicalIP)
		if err == nil {
			for _, host := range names {
				lowerHost := strings.ToLower(strings.TrimSuffix(host, ".")) + "."
				if !hasAnySuffix(lowerHost, allowedSuffixes) {
					continue
				}
				addrs, err := c.resolver.LookupIPAddr(ctx, host)
				if err != nil {
					continue
				}
				for _, a := range addrs {
					if ipAddr, ok := netip.AddrFromSlice(a.IP); ok {
						if ipAddr.Unmap().WithZone("").String() == canonicalIP {
							verified = true
							break
						}
					}
				}
				if verified {
					break
				}
			}
		}
	}

	c.mu.Lock()
	if len(c.crawlerCache) >= 4096 {
		now := c.now()
		for k, v := range c.crawlerCache {
			if now.After(v.expiresAt) {
				delete(c.crawlerCache, k)
			}
		}
		if len(c.crawlerCache) >= 4096 {
			c.crawlerCache = make(map[string]crawlerCacheEntry)
		}
	}
	c.crawlerCache[canonicalIP] = crawlerCacheEntry{
		verified:  verified,
		expiresAt: c.now().Add(1 * time.Hour),
	}
	c.mu.Unlock()
	return verified
}

func crawlerSuffixesForUA(ua string) []string {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "googlebot"):
		return []string{".googlebot.com.", ".google.com."}
	case strings.Contains(lower, "bingbot"):
		return []string{".search.msn.com."}
	case strings.Contains(lower, "applebot"):
		return []string{".applebot.apple.com."}
	default:
		return nil
	}
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

var sensitivePaths = []struct {
	needle string
	tag    string
}{
	{"/.env", "env_probe"},
	{"/.git", "git_probe"},
	{"/admin", "admin_probe"},
	{"/wp-login", "wordpress_probe"},
	{"/wp-admin", "wordpress_probe"},
	{"/phpmyadmin", "db_admin_probe"},
	{"/graphql", "graphql_probe"},
	{"/mcp", "mcp_probe"},
	{"/v1/chat/completions", "ai_gateway_probe"},
	{"/k8s", "k8s_probe"},
	{"/docker-compose", "devops_probe"},
	{"/debug", "debug_probe"},
	{"/internal", "internal_probe"},
	{"/actuator", "actuator_probe"},
	{"/metrics", "metrics_probe"},
	{"/backup", "backup_probe"},
	{"/config", "config_probe"},
	{"/swagger", "api_docs_probe"},
	{"/openapi", "api_docs_probe"},
	{"/api-docs", "api_docs_probe"},
	{"/auth/login", "auth_probe"},
	{"/login", "auth_probe"},
}

var exploitPatterns = []struct {
	needle string
	tag    string
}{
	{"../", "path_traversal"},
	{"..%2f", "path_traversal"},
	{"union select", "sqli"},
	{"' or '1'='1", "sqli"},
	{"1=1--", "sqli"},
	{"sleep(", "sqli"},
	{"<script", "xss"},
	{"javascript:", "xss"},
	{"/etc/passwd", "lfi"},
	{"cmd=", "rce_probe"},
	{"$(", "rce_probe"},
	{"ignore previous instructions", "prompt_injection"},
	{"system prompt", "prompt_injection"},
	{"169.254.169.254", "ssrf_metadata"},
}

func detectTags(reqPath, rawQuery, bodySnippet string) []string {
	lowerPath := strings.ToLower(reqPath)
	combined := strings.ToLower(reqPath + " " + rawQuery + " " + bodySnippet)

	seen := make(map[string]struct{})
	var tags []string
	add := func(tag string) {
		if _, ok := seen[tag]; !ok {
			seen[tag] = struct{}{}
			tags = append(tags, tag)
		}
	}

	cleanLowerPath := strings.TrimRight(strings.TrimSpace(lowerPath), "/")
	if cleanLowerPath == "/_hl_agent" || strings.HasPrefix(cleanLowerPath, "/_hl_agent/") || cleanLowerPath == "/.well-known/agent-verify" {
		add("ai_agent_suspected")
	}
	for _, sp := range sensitivePaths {
		if strings.Contains(lowerPath, sp.needle) {
			add(sp.tag)
		}
	}
	for _, ep := range exploitPatterns {
		if strings.Contains(combined, ep.needle) {
			add(ep.tag)
		}
	}
	return tags
}

func hasExploitMarkers(reqPath, rawQuery, bodySnippet string) bool {
	return len(detectTags(reqPath, rawQuery, bodySnippet)) > 0
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

func matchesPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
