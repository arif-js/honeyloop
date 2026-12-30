package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"honeyloop/internal/config"
)

// Event describes a confirmed decoy hit eligible for webhook notification.
type Event struct {
	SessionID      string    `json:"session_id"`
	IP             string    `json:"ip"`
	Country        string    `json:"country,omitempty"`
	ASNOrg         string    `json:"asn_org,omitempty"`
	CanaryOriginIP string    `json:"canary_origin_ip,omitempty"`
	Tier           int       `json:"tier"`
	Persona        string    `json:"persona"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	Reason         string    `json:"reason"`
	Tags           []string  `json:"tags"`
	HitCount       int       `json:"hit_count"`
	OccurredAt     time.Time `json:"occurred_at"`
}

// Dispatcher sends non-blocking webhook alerts with per-IP cooldown deduplication.
type Dispatcher struct {
	webhookURL string
	format     string
	minTier    int
	cooldown   time.Duration
	client     *http.Client
	logger     *slog.Logger

	mu       sync.Mutex
	now      func() time.Time
	lastSent map[string]time.Time
	queue    chan Event
	wg       sync.WaitGroup
	once     sync.Once
}

// NewDispatcher creates an async webhook alert dispatcher.
func NewDispatcher(cfg config.AlertsConfig, client *http.Client, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	format := strings.ToLower(strings.TrimSpace(cfg.WebhookFormat))
	if format == "" || format == "auto" {
		format = detectFormat(cfg.WebhookURL)
	}
	d := &Dispatcher{
		webhookURL: strings.TrimSpace(cfg.WebhookURL),
		format:     format,
		minTier:    cfg.AlertOnTier,
		cooldown:   time.Duration(cfg.CooldownMinutes) * time.Minute,
		client:     client,
		logger:     logger,
		now:        time.Now,
		lastSent:   make(map[string]time.Time),
		queue:      make(chan Event, 256),
	}
	d.wg.Add(1)
	go d.run()
	return d
}

// Notify enqueues an alert if webhook_url is configured, tier meets threshold, and cooldown elapsed.
func (d *Dispatcher) Notify(ev Event) bool {
	if d.webhookURL == "" || ev.Tier < d.minTier {
		return false
	}
	if !d.allowIP(ev.IP) {
		return false
	}
	select {
	case d.queue <- ev:
		return true
	default:
		d.logger.Warn("alert_queue_full_dropping", "ip", ev.IP)
		return false
	}
}

// Close drains pending alerts and stops the background worker.
func (d *Dispatcher) Close() {
	d.once.Do(func() {
		close(d.queue)
		d.wg.Wait()
	})
}

func (d *Dispatcher) allowIP(ip string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if prev, ok := d.lastSent[ip]; ok && d.cooldown > 0 && now.Sub(prev) < d.cooldown {
		return false
	}
	if len(d.lastSent) > 5000 {
		for k, ts := range d.lastSent {
			if now.Sub(ts) >= d.cooldown {
				delete(d.lastSent, k)
			}
		}
	}
	d.lastSent[ip] = now
	return true
}

func (d *Dispatcher) run() {
	defer d.wg.Done()
	for ev := range d.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := d.send(ctx, ev); err != nil {
			d.logger.Warn("alert_webhook_failed", "error", err, "ip", ev.IP)
		}
		cancel()
	}
}

func (d *Dispatcher) send(ctx context.Context, ev Event) error {
	payload, err := FormatPayload(d.format, ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.webhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// FormatPayload renders a Slack, Discord, or generic JSON webhook payload.
func FormatPayload(format string, ev Event) ([]byte, error) {
	tags := strings.Join(ev.Tags, ", ")
	if tags == "" {
		tags = ev.Reason
	}
	geoParts := make([]string, 0, 2)
	if ev.Country != "" {
		geoParts = append(geoParts, ev.Country)
	}
	if ev.ASNOrg != "" {
		geoParts = append(geoParts, ev.ASNOrg)
	}
	geoStr := strings.Join(geoParts, " / ")

	extra := ""
	if geoStr != "" {
		extra += fmt.Sprintf(" [%s]", geoStr)
	}
	if ev.CanaryOriginIP != "" {
		extra += fmt.Sprintf(" [canary origin: %s]", ev.CanaryOriginIP)
	}

	summary := fmt.Sprintf("Honeyloop Tier %d alert: %s%s probed %s %s (persona: %s, tags: %s). Block: iptables -A INPUT -s %s -j DROP",
		ev.Tier, ev.IP, extra, ev.Method, ev.Path, ev.Persona, tags, ev.IP)

	switch format {
	case "slack":
		slackText := fmt.Sprintf("*Honeyloop Tier %d Trap Triggered*\n*IP:* `%s`\n*Request:* `%s %s`\n*Persona:* `%s`\n*Tags:* `%s`",
			ev.Tier, ev.IP, ev.Method, ev.Path, ev.Persona, tags)
		if geoStr != "" {
			slackText += fmt.Sprintf("\n*Location/ASN:* `%s`", geoStr)
		}
		if ev.CanaryOriginIP != "" {
			slackText += fmt.Sprintf("\n*Canary Origin IP:* `%s`", ev.CanaryOriginIP)
		}
		slackText += fmt.Sprintf("\n*Nginx:* `deny %s;`", ev.IP)
		return json.Marshal(map[string]any{
			"text": summary,
			"blocks": []map[string]any{
				{
					"type": "section",
					"text": map[string]string{
						"type": "mrkdwn",
						"text": slackText,
					},
				},
			},
		})
	case "discord":
		fields := []map[string]any{
			{"name": "Attacker IP", "value": ev.IP, "inline": true},
			{"name": "Request", "value": ev.Method + " " + ev.Path, "inline": true},
			{"name": "Persona", "value": ev.Persona, "inline": true},
			{"name": "Tags", "value": tags, "inline": false},
		}
		if geoStr != "" {
			fields = append(fields, map[string]any{"name": "Location / ASN", "value": geoStr, "inline": true})
		}
		if ev.CanaryOriginIP != "" {
			fields = append(fields, map[string]any{"name": "Canary Origin IP", "value": ev.CanaryOriginIP, "inline": true})
		}
		return json.Marshal(map[string]any{
			"content": summary,
			"embeds": []map[string]any{
				{
					"title":  fmt.Sprintf("Honeyloop Tier %d Trap Triggered", ev.Tier),
					"color":  15158332,
					"fields": fields,
				},
			},
		})
	default:
		return json.Marshal(ev)
	}
}

func detectFormat(url string) string {
	lower := strings.ToLower(url)
	switch {
	case strings.Contains(lower, "hooks.slack.com"):
		return "slack"
	case strings.Contains(lower, "discord.com/api/webhooks") || strings.Contains(lower, "discordapp.com/api/webhooks"):
		return "discord"
	default:
		return "json"
	}
}
