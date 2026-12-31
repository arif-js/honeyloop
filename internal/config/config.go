package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds all runtime settings for Honeyloop.
type Config struct {
	Server       ServerConfig       `yaml:"server"`
	Persona      PersonaConfig      `yaml:"persona"`
	Filter       FilterConfig       `yaml:"filter"`
	Tarpit       TarpitConfig       `yaml:"tarpit"`
	Labyrinth    LabyrinthConfig    `yaml:"labyrinth"`
	LLM          LLMConfig          `yaml:"llm"`
	Storage      StorageConfig      `yaml:"storage"`
	Alerts       AlertsConfig       `yaml:"alerts"`
	Enrich       EnrichConfig       `yaml:"enrich"`
	Integrations IntegrationsConfig `yaml:"integrations"`
}

type LabyrinthConfig struct {
	Enabled bool `yaml:"enabled"`
}

type EnrichConfig struct {
	CIDRFile string `yaml:"cidr_file"`
}

type IntegrationsConfig struct {
	Cloudflare CloudflareConfig `yaml:"cloudflare"`
}

type CloudflareConfig struct {
	Enabled   bool   `yaml:"enabled"`
	AccountID string `yaml:"account_id"`
	ListID    string `yaml:"list_id"`
	APIToken  string `yaml:"api_token"`
	BaseURL   string `yaml:"base_url"`
}

type ServerConfig struct {
	DecoyPort            int      `yaml:"decoy_port"`
	AdminBind            string   `yaml:"admin_bind"`
	AdminToken           string   `yaml:"admin_token"`
	TrustedProxies       []string `yaml:"trusted_proxies"`
	MaxConcurrentTarpits int      `yaml:"max_concurrent_tarpits"`
	ReadTimeoutSeconds   int      `yaml:"read_timeout_seconds"`
	WriteTimeoutSeconds  int      `yaml:"write_timeout_seconds"`
	IdleTimeoutSeconds   int      `yaml:"idle_timeout_seconds"`
}

type PersonaConfig struct {
	Active    string            `yaml:"active"`
	CustomDir string            `yaml:"custom_dir"`
	HostMap   map[string]string `yaml:"host_map,omitempty"`
}

type FilterConfig struct {
	AllowlistIPs           []string `yaml:"allowlist_ips"`
	IgnoreVerifiedCrawlers bool     `yaml:"ignore_verified_crawlers"`
	Tier3RequestThreshold  int      `yaml:"tier3_request_threshold"`
}

type TarpitConfig struct {
	Enabled         bool `yaml:"enabled"`
	MinDelayMs      int  `yaml:"min_delay_ms"`
	MaxDelayMs      int  `yaml:"max_delay_ms"`
	DripBytesPerSec int  `yaml:"drip_bytes_per_sec"`
}

type LLMConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Provider        string `yaml:"provider"`
	BaseURL         string `yaml:"base_url"`
	APIKey          string `yaml:"api_key"`
	Model           string `yaml:"model"`
	TimeoutSeconds  int    `yaml:"timeout_seconds"`
	MaxCallsPerIP   int    `yaml:"max_calls_per_ip"`
	MaxCallsPerDay  int    `yaml:"max_calls_per_day"`
	CacheTTLMinutes int    `yaml:"cache_ttl_minutes"`
}

type StorageConfig struct {
	SQLitePath    string `yaml:"sqlite_path"`
	RetentionDays int    `yaml:"retention_days"`
}

type AlertsConfig struct {
	WebhookURL      string `yaml:"webhook_url"`
	WebhookFormat   string `yaml:"webhook_format"`
	AlertOnTier     int    `yaml:"alert_on_tier"`
	CooldownMinutes int    `yaml:"cooldown_minutes"`
}

// Default returns a Config populated with safe, zero-cost defaults and no hardcoded credentials.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			DecoyPort:            8080,
			AdminBind:            "127.0.0.1:9090",
			AdminToken:           "",
			TrustedProxies:       []string{"127.0.0.1", "::1"},
			MaxConcurrentTarpits: 500,
			ReadTimeoutSeconds:   10,
			WriteTimeoutSeconds:  30,
			IdleTimeoutSeconds:   60,
		},
		Persona: PersonaConfig{
			Active:    "saas-api",
			CustomDir: "",
		},
		Filter: FilterConfig{
			AllowlistIPs:           []string{"127.0.0.1", "::1"},
			IgnoreVerifiedCrawlers: false,
			Tier3RequestThreshold:  2,
		},
		Tarpit: TarpitConfig{
			Enabled:         true,
			MinDelayMs:      1500,
			MaxDelayMs:      5000,
			DripBytesPerSec: 0,
		},
		Labyrinth: LabyrinthConfig{
			Enabled: true,
		},
		LLM: LLMConfig{
			Enabled:         false,
			Provider:        "ollama",
			BaseURL:         "http://localhost:11434",
			APIKey:          "",
			Model:           "llama3.2:3b",
			TimeoutSeconds:  5,
			MaxCallsPerIP:   20,
			MaxCallsPerDay:  500,
			CacheTTLMinutes: 60,
		},
		Storage: StorageConfig{
			SQLitePath:    "./data/honeyloop.db",
			RetentionDays: 30,
		},
		Alerts: AlertsConfig{
			WebhookURL:      "",
			WebhookFormat:   "auto",
			AlertOnTier:     3,
			CooldownMinutes: 15,
		},
		Enrich: EnrichConfig{
			CIDRFile: "",
		},
		Integrations: IntegrationsConfig{
			Cloudflare: CloudflareConfig{
				Enabled: false,
			},
		},
	}
}

// GenerateToken returns a cryptographically random 32-character hex token.
func GenerateToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// IsLoopbackBind reports whether bindAddr targets a loopback host (127.0.0.1, ::1, or localhost).
func IsLoopbackBind(bindAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

// Load reads a YAML file on top of safe defaults, applies HONEYLOOP_* env overrides, and validates.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// WriteDefault writes a starter YAML configuration file with a freshly generated admin token.
func WriteDefault(path string, overwrite bool) error {
	if !overwrite {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("config file %q already exists (use --force to overwrite)", path)
		}
	}
	cfg := Default()
	tok, err := GenerateToken()
	if err != nil {
		return err
	}
	cfg.Server.AdminToken = tok

	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal default config: %w", err)
	}
	header := "# Honeyloop configuration file\n# Environment overrides use the HONEYLOOP_ prefix.\n\n"
	if err := os.WriteFile(path, []byte(header+string(raw)), 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", path, err)
	}
	return nil
}

// Validate checks bounds, network prefixes, admin token safety, and enum values.
func (c *Config) Validate() error {
	var errs []error

	if c.Server.DecoyPort < 1 || c.Server.DecoyPort > 65535 {
		errs = append(errs, fmt.Errorf("server.decoy_port must be between 1 and 65535, got %d", c.Server.DecoyPort))
	}
	if strings.TrimSpace(c.Server.AdminBind) == "" {
		errs = append(errs, errors.New("server.admin_bind cannot be empty"))
	} else if _, _, err := net.SplitHostPort(strings.TrimSpace(c.Server.AdminBind)); err != nil {
		errs = append(errs, fmt.Errorf("server.admin_bind must be host:port, got %q", c.Server.AdminBind))
	}

	tok := strings.TrimSpace(c.Server.AdminToken)
	if isPlaceholderToken(tok) {
		errs = append(errs, errors.New("server.admin_token cannot use a placeholder value; generate a random token with honeyloop init"))
	}
	if tok == "" && !IsLoopbackBind(c.Server.AdminBind) {
		errs = append(errs, errors.New("server.admin_token is required when server.admin_bind is not loopback"))
	}

	if c.Server.MaxConcurrentTarpits < 1 {
		errs = append(errs, errors.New("server.max_concurrent_tarpits must be >= 1"))
	}
	if c.Server.ReadTimeoutSeconds < 1 || c.Server.WriteTimeoutSeconds < 1 || c.Server.IdleTimeoutSeconds < 1 {
		errs = append(errs, errors.New("server timeouts must be >= 1 second"))
	}
	for _, entry := range c.Server.TrustedProxies {
		if _, err := ParsePrefix(entry); err != nil {
			errs = append(errs, fmt.Errorf("server.trusted_proxies invalid entry %q: %w", entry, err))
		}
	}

	if strings.TrimSpace(c.Persona.Active) == "" {
		errs = append(errs, errors.New("persona.active cannot be empty"))
	}
	for hostPattern, personaName := range c.Persona.HostMap {
		pat := strings.TrimSpace(hostPattern)
		if pat == "" {
			errs = append(errs, errors.New("persona.host_map contains an empty host key"))
		} else if pat == "*" || pat == "*." || (strings.HasPrefix(pat, "*.") && strings.Contains(pat[2:], "*")) || (!strings.HasPrefix(pat, "*.") && strings.Contains(pat, "*")) {
			errs = append(errs, fmt.Errorf("persona.host_map invalid wildcard pattern %q (use exact host or *.domain)", hostPattern))
		}
		if strings.TrimSpace(personaName) == "" {
			errs = append(errs, fmt.Errorf("persona.host_map[%q] cannot be empty", hostPattern))
		}
	}

	for _, entry := range c.Filter.AllowlistIPs {
		if _, err := ParsePrefix(entry); err != nil {
			errs = append(errs, fmt.Errorf("filter.allowlist_ips invalid entry %q: %w", entry, err))
		}
	}
	if c.Filter.Tier3RequestThreshold < 1 {
		errs = append(errs, errors.New("filter.tier3_request_threshold must be >= 1"))
	}

	if c.Tarpit.MinDelayMs < 0 || c.Tarpit.MaxDelayMs < 0 {
		errs = append(errs, errors.New("tarpit delays must be >= 0"))
	}
	if c.Tarpit.MinDelayMs > c.Tarpit.MaxDelayMs {
		errs = append(errs, errors.New("tarpit.min_delay_ms cannot exceed tarpit.max_delay_ms"))
	}
	if c.Tarpit.DripBytesPerSec < 0 {
		errs = append(errs, errors.New("tarpit.drip_bytes_per_sec must be >= 0"))
	}

	switch strings.ToLower(strings.TrimSpace(c.LLM.Provider)) {
	case "ollama", "openai", "anthropic":
	default:
		errs = append(errs, fmt.Errorf("llm.provider must be ollama, openai, or anthropic, got %q", c.LLM.Provider))
	}
	if c.LLM.TimeoutSeconds < 1 || c.LLM.TimeoutSeconds > 60 {
		errs = append(errs, errors.New("llm.timeout_seconds must be between 1 and 60"))
	}
	if c.LLM.MaxCallsPerIP < 0 || c.LLM.MaxCallsPerDay < 0 {
		errs = append(errs, errors.New("llm call limits must be >= 0"))
	}
	if c.LLM.CacheTTLMinutes < 0 {
		errs = append(errs, errors.New("llm.cache_ttl_minutes must be >= 0"))
	}
	if c.LLM.Enabled {
		if strings.TrimSpace(c.LLM.Model) == "" {
			errs = append(errs, errors.New("llm.model is required when llm.enabled is true"))
		}
		if (c.LLM.Provider == "openai" || c.LLM.Provider == "anthropic") && strings.TrimSpace(c.LLM.APIKey) == "" {
			errs = append(errs, fmt.Errorf("llm.api_key is required for provider %q when llm.enabled is true", c.LLM.Provider))
		}
	}

	if strings.TrimSpace(c.Storage.SQLitePath) == "" {
		errs = append(errs, errors.New("storage.sqlite_path cannot be empty"))
	}
	if c.Storage.RetentionDays < 1 {
		errs = append(errs, errors.New("storage.retention_days must be >= 1"))
	}

	switch strings.ToLower(strings.TrimSpace(c.Alerts.WebhookFormat)) {
	case "auto", "slack", "discord", "json":
	default:
		errs = append(errs, fmt.Errorf("alerts.webhook_format must be auto, slack, discord, or json, got %q", c.Alerts.WebhookFormat))
	}
	if c.Alerts.AlertOnTier < 2 || c.Alerts.AlertOnTier > 3 {
		errs = append(errs, errors.New("alerts.alert_on_tier must be 2 or 3"))
	}
	if c.Alerts.CooldownMinutes < 0 {
		errs = append(errs, errors.New("alerts.cooldown_minutes must be >= 0"))
	}

	if c.Integrations.Cloudflare.Enabled {
		if strings.TrimSpace(c.Integrations.Cloudflare.AccountID) == "" {
			errs = append(errs, errors.New("integrations.cloudflare.account_id is required when enabled"))
		}
		if strings.TrimSpace(c.Integrations.Cloudflare.ListID) == "" {
			errs = append(errs, errors.New("integrations.cloudflare.list_id is required when enabled"))
		}
		if strings.TrimSpace(c.Integrations.Cloudflare.APIToken) == "" {
			errs = append(errs, errors.New("integrations.cloudflare.api_token is required when enabled"))
		}
	}

	return errors.Join(errs...)
}

func isPlaceholderToken(tok string) bool {
	if tok == "" {
		return false
	}
	lower := strings.ToLower(tok)
	return strings.HasPrefix(lower, "change-me") || lower == "changeme" || lower == "placeholder"
}

// ParsePrefix parses either a bare IP address or a CIDR string into a netip.Prefix.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap().WithZone("")
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func applyEnv(cfg *Config) error {
	if v, ok := os.LookupEnv("HONEYLOOP_SERVER_DECOY_PORT"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("HONEYLOOP_SERVER_DECOY_PORT: %w", err)
		}
		cfg.Server.DecoyPort = n
	}
	if v, ok := os.LookupEnv("HONEYLOOP_SERVER_ADMIN_BIND"); ok && v != "" {
		cfg.Server.AdminBind = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_SERVER_ADMIN_TOKEN"); ok && v != "" {
		cfg.Server.AdminToken = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_PERSONA_ACTIVE"); ok && v != "" {
		cfg.Persona.Active = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_PERSONA_CUSTOM_DIR"); ok && v != "" {
		cfg.Persona.CustomDir = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_TARPIT_ENABLED"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("HONEYLOOP_TARPIT_ENABLED: %w", err)
		}
		cfg.Tarpit.Enabled = b
	}
	if v, ok := os.LookupEnv("HONEYLOOP_LABYRINTH_ENABLED"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("HONEYLOOP_LABYRINTH_ENABLED: %w", err)
		}
		cfg.Labyrinth.Enabled = b
	}
	if v, ok := os.LookupEnv("HONEYLOOP_LLM_ENABLED"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("HONEYLOOP_LLM_ENABLED: %w", err)
		}
		cfg.LLM.Enabled = b
	}
	if v, ok := os.LookupEnv("HONEYLOOP_LLM_PROVIDER"); ok && v != "" {
		cfg.LLM.Provider = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_LLM_BASE_URL"); ok && v != "" {
		cfg.LLM.BaseURL = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_LLM_API_KEY"); ok && v != "" {
		cfg.LLM.APIKey = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_LLM_MODEL"); ok && v != "" {
		cfg.LLM.Model = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_STORAGE_SQLITE_PATH"); ok && v != "" {
		cfg.Storage.SQLitePath = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_ALERTS_WEBHOOK_URL"); ok && v != "" {
		cfg.Alerts.WebhookURL = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_ENRICH_CIDR_FILE"); ok && v != "" {
		cfg.Enrich.CIDRFile = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_INTEGRATIONS_CLOUDFLARE_ENABLED"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("HONEYLOOP_INTEGRATIONS_CLOUDFLARE_ENABLED: %w", err)
		}
		cfg.Integrations.Cloudflare.Enabled = b
	}
	if v, ok := os.LookupEnv("HONEYLOOP_INTEGRATIONS_CLOUDFLARE_ACCOUNT_ID"); ok && v != "" {
		cfg.Integrations.Cloudflare.AccountID = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_INTEGRATIONS_CLOUDFLARE_LIST_ID"); ok && v != "" {
		cfg.Integrations.Cloudflare.ListID = v
	}
	if v, ok := os.LookupEnv("HONEYLOOP_INTEGRATIONS_CLOUDFLARE_API_TOKEN"); ok && v != "" {
		cfg.Integrations.Cloudflare.APIToken = v
	}
	return nil
}
