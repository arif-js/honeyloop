package persona

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadBuiltInPersonas(t *testing.T) {
	reg, err := LoadRegistry("")
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}

	expected := []string{"admin-panel", "devops-staging", "mcp-endpoint", "saas-api"}
	for _, name := range expected {
		p, err := reg.Get(name)
		if err != nil {
			t.Fatalf("expected built-in persona %q, got error: %v", name, err)
		}
		if len(p.Routes) == 0 {
			t.Fatalf("persona %q has no routes", name)
		}
	}
}

func TestRenderRouteAndBreadcrumbs(t *testing.T) {
	reg, err := LoadRegistry("")
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}
	p, err := reg.Get("saas-api")
	if err != nil {
		t.Fatalf("Get saas-api failed: %v", err)
	}

	data := TemplateData{
		SessionToken: "tok42",
		RequestID:    "req-999",
	}

	res := p.Render("GET", "/.env", data)
	if !res.Matched {
		t.Fatalf("expected /.env to match")
	}
	if res.Status != 200 {
		t.Fatalf("expected status 200, got %d", res.Status)
	}
	if !strings.Contains(res.Body, "tok42") {
		t.Fatalf("expected rendered session token in body, got %q", res.Body)
	}
	if res.Headers["X-Request-Id"] != "req-999" {
		t.Fatalf("expected X-Request-Id header req-999, got %q", res.Headers["X-Request-Id"])
	}
	if len(res.Breadcrumbs) == 0 {
		t.Fatalf("expected breadcrumbs for /.env")
	}

	miss := p.Render("GET", "/nonexistent/path", data)
	if miss.Matched {
		t.Fatalf("expected miss to have Matched=false")
	}
	if miss.Status != 404 {
		t.Fatalf("expected default 404, got %d", miss.Status)
	}
}

func TestCustomPersonaOverride(t *testing.T) {
	dir := t.TempDir()
	custom := `
name: "custom-bank"
description: "Custom decoy"
routes:
  - path: "/vault-ping"
    methods: ["GET"]
    status: 200
    content_type: "text/plain"
    body: "ok-{{.SessionToken}}"
`
	if err := os.WriteFile(filepath.Join(dir, "custom-bank.yaml"), []byte(custom), 0o600); err != nil {
		t.Fatalf("write custom persona: %v", err)
	}

	reg, err := LoadRegistry(dir)
	if err != nil {
		t.Fatalf("LoadRegistry with custom dir failed: %v", err)
	}
	p, err := reg.Get("custom-bank")
	if err != nil {
		t.Fatalf("Get custom-bank failed: %v", err)
	}
	res := p.Render("GET", "/vault-ping", TemplateData{SessionToken: "xyz"})
	if !res.Matched || res.Body != "ok-xyz" {
		t.Fatalf("unexpected custom render: %+v", res)
	}
}

func TestResolveForHostExactWildcardAndFallback(t *testing.T) {
	reg, err := LoadRegistry("")
	if err != nil {
		t.Fatalf("LoadRegistry failed: %v", err)
	}

	hostMap := map[string]string{
		"admin.staging.example":     "admin-panel",
		"*.staging.example":         "devops-staging",
		"*.mcp.staging.example":     "mcp-endpoint",
		"exact.mcp.staging.example": "saas-api",
		"::1":                       "devops-staging",
	}

	if err := reg.ValidateHostMap(hostMap); err != nil {
		t.Fatalf("expected valid hostMap, got error: %v", err)
	}
	if err := reg.ValidateHostMap(map[string]string{"bad.example": "does-not-exist"}); err == nil {
		t.Fatalf("expected ValidateHostMap to fail for unknown persona")
	}

	cases := []struct {
		host string
		want string
	}{
		{"admin.staging.example", "admin-panel"},
		{"ADMIN.STAGING.EXAMPLE:8080", "admin-panel"},
		{"ci.staging.example", "devops-staging"},
		{"agent1.mcp.staging.example:443", "mcp-endpoint"},
		{"exact.mcp.staging.example", "saas-api"},
		{"[::1]", "devops-staging"},
		{"[::1]:8080", "devops-staging"},
		{"staging.example", "saas-api"}, // wildcard *.staging.example does not match bare apex
		{"unknown.other.org", "saas-api"},
		{"", "saas-api"},
	}

	for _, tc := range cases {
		p, err := reg.ResolveForHost(tc.host, hostMap, "saas-api")
		if err != nil {
			t.Fatalf("ResolveForHost(%q) failed: %v", tc.host, err)
		}
		if p.Name != tc.want {
			t.Fatalf("ResolveForHost(%q) = %q, want %q", tc.host, p.Name, tc.want)
		}
	}
}
