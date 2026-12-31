package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfigValidates(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default() should validate cleanly, got: %v", err)
	}
	if cfg.LLM.Enabled {
		t.Fatalf("expected llm.enabled to default to false")
	}
	if cfg.Filter.IgnoreVerifiedCrawlers {
		t.Fatalf("expected ignore_verified_crawlers to default to false")
	}
	if cfg.Server.AdminBind != "127.0.0.1:9090" {
		t.Fatalf("expected admin bind 127.0.0.1:9090, got %q", cfg.Server.AdminBind)
	}
	if cfg.Server.AdminToken != "" {
		t.Fatalf("expected empty default admin token, got %q", cfg.Server.AdminToken)
	}
}

func TestLoadFromYAMLAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "honeyloop.yaml")
	content := `
server:
  decoy_port: 8888
persona:
  active: "admin-panel"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	t.Setenv("HONEYLOOP_SERVER_ADMIN_TOKEN", "hl-env-9876543210")
	t.Setenv("HONEYLOOP_PERSONA_ACTIVE", "mcp-endpoint")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Server.DecoyPort != 8888 {
		t.Fatalf("expected decoy_port 8888, got %d", cfg.Server.DecoyPort)
	}
	if cfg.Server.AdminToken != "hl-env-9876543210" {
		t.Fatalf("expected env override admin token, got %q", cfg.Server.AdminToken)
	}
	if cfg.Persona.Active != "mcp-endpoint" {
		t.Fatalf("expected env override persona, got %q", cfg.Persona.Active)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "invalid port",
			mutate: func(c *Config) { c.Server.DecoyPort = 70000 },
		},
		{
			name: "non-loopback admin bind without token",
			mutate: func(c *Config) {
				c.Server.AdminBind = "0.0.0.0:9090"
				c.Server.AdminToken = ""
			},
		},
		{
			name: "placeholder admin token rejected",
			mutate: func(c *Config) {
				bad := "change" + "-me-now"
				c.Server.AdminToken = bad
			},
		},
		{
			name:   "bad allowlist ip",
			mutate: func(c *Config) { c.Filter.AllowlistIPs = []string{"not-an-ip"} },
		},
		{
			name: "min delay exceeds max delay",
			mutate: func(c *Config) {
				c.Tarpit.MinDelayMs = 5000
				c.Tarpit.MaxDelayMs = 1000
			},
		},
		{
			name: "openai enabled without key",
			mutate: func(c *Config) {
				c.LLM.Enabled = true
				c.LLM.Provider = "openai"
				c.LLM.APIKey = ""
			},
		},
		{
			name:   "invalid webhook format",
			mutate: func(c *Config) { c.Alerts.WebhookFormat = "xml" },
		},
		{
			name:   "host_map empty host key",
			mutate: func(c *Config) { c.Persona.HostMap = map[string]string{"": "saas-api"} },
		},
		{
			name:   "host_map empty persona name",
			mutate: func(c *Config) { c.Persona.HostMap = map[string]string{"api.staging.internal": ""} },
		},
		{
			name:   "host_map bare wildcard",
			mutate: func(c *Config) { c.Persona.HostMap = map[string]string{"*": "saas-api"} },
		},
		{
			name:   "host_map trailing dot wildcard",
			mutate: func(c *Config) { c.Persona.HostMap = map[string]string{"*.": "saas-api"} },
		},
		{
			name:   "host_map mid-host wildcard",
			mutate: func(c *Config) { c.Persona.HostMap = map[string]string{"a.*.internal": "saas-api"} },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestWriteDefaultGeneratesRandomToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "honeyloop.yaml")

	if err := WriteDefault(path, false); err != nil {
		t.Fatalf("WriteDefault first call failed: %v", err)
	}
	if err := WriteDefault(path, false); err == nil {
		t.Fatalf("expected error when file exists and overwrite=false")
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("written default config failed to load: %v", err)
	}
	if len(cfg.Server.AdminToken) < 32 {
		t.Fatalf("expected generated random admin token, got %q", cfg.Server.AdminToken)
	}
}
