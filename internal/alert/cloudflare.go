package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"honeyloop/internal/config"
)

type cfItem struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// CloudflarePusher asynchronously pushes confirmed Tier 3 IPs to a Cloudflare Custom IP List.
type CloudflarePusher struct {
	enabled   bool
	accountID string
	listID    string
	apiToken  string
	baseURL   string
	client    *http.Client
	logger    *slog.Logger

	mu     sync.Mutex
	pushed map[string]struct{}
	queue  chan cfItem
	wg     sync.WaitGroup
	once   sync.Once
}

// NewCloudflarePusher constructs an optional async Cloudflare Custom List pusher.
func NewCloudflarePusher(cfg config.CloudflareConfig, client *http.Client, logger *slog.Logger) *CloudflarePusher {
	if logger == nil {
		logger = slog.Default()
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https" + "://api.cloudflare.com/client/v4"
	}
	p := &CloudflarePusher{
		enabled:   cfg.Enabled && strings.TrimSpace(cfg.AccountID) != "" && strings.TrimSpace(cfg.ListID) != "" && strings.TrimSpace(cfg.APIToken) != "",
		accountID: strings.TrimSpace(cfg.AccountID),
		listID:    strings.TrimSpace(cfg.ListID),
		apiToken:  strings.TrimSpace(cfg.APIToken),
		baseURL:   base,
		client:    client,
		logger:    logger,
		pushed:    make(map[string]struct{}),
		queue:     make(chan cfItem, 256),
	}
	if p.enabled {
		p.wg.Add(1)
		go p.run()
	}
	return p
}

// Enqueue queues a newly confirmed attacker IP for Cloudflare Custom List sync (deduplicated).
func (p *CloudflarePusher) Enqueue(ip, reason string) bool {
	if p == nil || !p.enabled {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	ip = addr.Unmap().WithZone("").String()
	p.mu.Lock()
	if _, seen := p.pushed[ip]; seen {
		p.mu.Unlock()
		return false
	}
	comment := truncateRunes("Honeyloop: "+strings.TrimSpace(reason), 100)
	select {
	case p.queue <- cfItem{IP: ip, Comment: comment}:
		if len(p.pushed) > 10000 {
			p.pushed = make(map[string]struct{})
		}
		p.pushed[ip] = struct{}{}
		p.mu.Unlock()
		return true
	default:
		p.mu.Unlock()
		p.logger.Warn("cloudflare_push_queue_full", "ip", ip)
		return false
	}
}

// Close drains pending Cloudflare list pushes cleanly.
func (p *CloudflarePusher) Close() {
	if p == nil || !p.enabled {
		return
	}
	p.once.Do(func() {
		close(p.queue)
		p.wg.Wait()
	})
}

func (p *CloudflarePusher) run() {
	defer p.wg.Done()
	for item := range p.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := p.pushItem(ctx, item); err != nil {
			p.mu.Lock()
			delete(p.pushed, item.IP)
			p.mu.Unlock()
			p.logger.Warn("cloudflare_list_push_failed", "error", err, "ip", item.IP)
		}
		cancel()
	}
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	n := 0
	for idx := range s {
		if n == maxRunes {
			return s[:idx]
		}
		n++
	}
	return s
}

func (p *CloudflarePusher) pushItem(ctx context.Context, item cfItem) error {
	endpoint := fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items", p.baseURL, p.accountID, p.listID)
	body, err := json.Marshal([]cfItem{item})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.apiToken)

	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("cloudflare api returned HTTP %d", resp.StatusCode)
	}
	return nil
}
