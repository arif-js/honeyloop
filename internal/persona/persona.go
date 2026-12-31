package persona

import (
	"bytes"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"

	"honeyloop/personas"
	"gopkg.in/yaml.v3"
)

// TemplateData holds safe, server-generated values available to trusted persona YAML templates.
// Attacker-controlled input is never compiled as template source.
type TemplateData struct {
	SessionToken  string
	CanaryToken   string
	Authenticated bool
	FakeJWT       string
	RequestID     string
	Timestamp     string
	Host          string
}

// Route defines a single decoy HTTP route inside a persona.
type Route struct {
	Path        string            `yaml:"path"`
	Methods     []string          `yaml:"methods"`
	Status      int               `yaml:"status"`
	ContentType string            `yaml:"content_type"`
	Headers     map[string]string `yaml:"headers"`
	Breadcrumbs []string          `yaml:"breadcrumbs"`
	Body        string            `yaml:"body"`

	bodyTmpl    *template.Template
	headerTmpls map[string]*template.Template
}

// DefaultResponse is returned when no explicit route matches.
type DefaultResponse struct {
	Status      int               `yaml:"status"`
	ContentType string            `yaml:"content_type"`
	Headers     map[string]string `yaml:"headers"`
	Body        string            `yaml:"body"`

	bodyTmpl    *template.Template
	headerTmpls map[string]*template.Template
}

// Persona describes a complete decoy identity.
type Persona struct {
	Name            string            `yaml:"name"`
	Description     string            `yaml:"description"`
	SystemPrompt    string            `yaml:"system_prompt"`
	Headers         map[string]string `yaml:"headers"`
	Routes          []Route           `yaml:"routes"`
	DefaultResponse DefaultResponse   `yaml:"default_response"`

	headerTmpls map[string]*template.Template
}

// RenderedResponse is the concrete HTTP response produced by a persona template.
type RenderedResponse struct {
	Status      int
	ContentType string
	Headers     map[string]string
	Body        string
	Breadcrumbs []string
	Matched     bool
}

// Registry holds all loaded personas indexed by name.
type Registry struct {
	items map[string]*Persona
}

// LoadRegistry loads embedded built-in personas and optionally overlays *.yaml files from customDir.
func LoadRegistry(customDir string) (*Registry, error) {
	reg := &Registry{items: make(map[string]*Persona)}

	entries, err := fs.ReadDir(personas.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded personas: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !isYAML(entry.Name()) {
			continue
		}
		raw, err := fs.ReadFile(personas.FS, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded persona %q: %w", entry.Name(), err)
		}
		p, err := Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("parse embedded persona %q: %w", entry.Name(), err)
		}
		reg.items[p.Name] = p
	}

	if strings.TrimSpace(customDir) != "" {
		dirEntries, err := os.ReadDir(customDir)
		if err != nil {
			return nil, fmt.Errorf("read custom persona dir %q: %w", customDir, err)
		}
		for _, entry := range dirEntries {
			if entry.IsDir() || !isYAML(entry.Name()) {
				continue
			}
			fullPath := filepath.Join(customDir, entry.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				return nil, fmt.Errorf("read custom persona %q: %w", fullPath, err)
			}
			p, err := Parse(raw)
			if err != nil {
				return nil, fmt.Errorf("parse custom persona %q: %w", fullPath, err)
			}
			reg.items[p.Name] = p
		}
	}

	return reg, nil
}

// Get returns the named persona or an error listing available personas.
func (r *Registry) Get(name string) (*Persona, error) {
	p, ok := r.items[strings.TrimSpace(name)]
	if !ok {
		return nil, fmt.Errorf("persona %q not found (available: %s)", name, strings.Join(r.Names(), ", "))
	}
	return p, nil
}

// Names returns all loaded persona names sorted alphabetically.
func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.items))
	for k := range r.items {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ValidateHostMap verifies that every persona named in hostMap exists in the registry.
func (r *Registry) ValidateHostMap(hostMap map[string]string) error {
	for hostPattern, name := range hostMap {
		if _, err := r.Get(name); err != nil {
			return fmt.Errorf("persona.host_map[%q]: %w", hostPattern, err)
		}
	}
	return nil
}

// ResolveForHost resolves the persona for an incoming HTTP Host header using exact
// matches first, then the most specific wildcard (*.domain.com) match, falling back
// to the configured default persona name.
func (r *Registry) ResolveForHost(host string, hostMap map[string]string, fallback string) (*Persona, error) {
	normHost := normalizeHost(host)
	if normHost != "" && len(hostMap) > 0 {
		var bestWildcardSuffix string
		var bestWildcardPersona string

		for rawPattern, targetName := range hostMap {
			pat := normalizeHost(rawPattern)
			if pat == "" {
				continue
			}
			if !strings.HasPrefix(pat, "*.") {
				if normHost == pat {
					if p, err := r.Get(targetName); err == nil {
						return p, nil
					}
				}
				continue
			}
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(normHost, suffix) && len(normHost) > len(suffix) {
				if len(suffix) > len(bestWildcardSuffix) {
					bestWildcardSuffix = suffix
					bestWildcardPersona = targetName
				}
			}
		}

		if bestWildcardPersona != "" {
			if p, err := r.Get(bestWildcardPersona); err == nil {
				return p, nil
			}
		}
	}
	return r.Get(fallback)
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	return h
}

// Parse unmarshals a persona YAML definition and precompiles all trusted templates.
func Parse(raw []byte) (*Persona, error) {
	var p Persona
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.Name) == "" {
		return nil, fmt.Errorf("persona name is required")
	}
	if p.DefaultResponse.Status == 0 {
		p.DefaultResponse.Status = 404
	}
	if p.DefaultResponse.ContentType == "" {
		p.DefaultResponse.ContentType = "text/plain"
	}

	var err error
	p.headerTmpls, err = compileHeaderMap("persona_header", p.Headers)
	if err != nil {
		return nil, err
	}

	for i := range p.Routes {
		rt := &p.Routes[i]
		if rt.Status == 0 {
			rt.Status = 200
		}
		if rt.ContentType == "" {
			rt.ContentType = "text/plain"
		}
		rt.bodyTmpl, err = template.New(fmt.Sprintf("route_%d_body", i)).Parse(rt.Body)
		if err != nil {
			return nil, fmt.Errorf("compile route %q body template: %w", rt.Path, err)
		}
		rt.headerTmpls, err = compileHeaderMap(fmt.Sprintf("route_%d_hdr", i), rt.Headers)
		if err != nil {
			return nil, fmt.Errorf("compile route %q headers: %w", rt.Path, err)
		}
	}

	p.DefaultResponse.bodyTmpl, err = template.New("default_body").Parse(p.DefaultResponse.Body)
	if err != nil {
		return nil, fmt.Errorf("compile default body template: %w", err)
	}
	p.DefaultResponse.headerTmpls, err = compileHeaderMap("default_hdr", p.DefaultResponse.Headers)
	if err != nil {
		return nil, fmt.Errorf("compile default headers: %w", err)
	}

	return &p, nil
}

// Render matches an HTTP method and path against the persona and renders a safe response.
func (p *Persona) Render(method, reqPath string, data TemplateData) RenderedResponse {
	cleanPath := normalizePath(reqPath)
	upperMethod := strings.ToUpper(strings.TrimSpace(method))

	headers := renderHeaderMap(p.headerTmpls, data)

	for i := range p.Routes {
		rt := &p.Routes[i]
		if normalizePath(rt.Path) != cleanPath {
			continue
		}
		if !methodAllowed(rt.Methods, upperMethod) {
			continue
		}
		for k, v := range renderHeaderMap(rt.headerTmpls, data) {
			headers[k] = v
		}
		return RenderedResponse{
			Status:      rt.Status,
			ContentType: rt.ContentType,
			Headers:     headers,
			Body:        execTemplate(rt.bodyTmpl, data, rt.Body),
			Breadcrumbs: append([]string(nil), rt.Breadcrumbs...),
			Matched:     true,
		}
	}

	for k, v := range renderHeaderMap(p.DefaultResponse.headerTmpls, data) {
		headers[k] = v
	}
	return RenderedResponse{
		Status:      p.DefaultResponse.Status,
		ContentType: p.DefaultResponse.ContentType,
		Headers:     headers,
		Body:        execTemplate(p.DefaultResponse.bodyTmpl, data, p.DefaultResponse.Body),
		Matched:     false,
	}
}

func compileHeaderMap(prefix string, headers map[string]string) (map[string]*template.Template, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	out := make(map[string]*template.Template, len(headers))
	for k, v := range headers {
		t, err := template.New(prefix + "_" + k).Parse(v)
		if err != nil {
			return nil, fmt.Errorf("compile header %q: %w", k, err)
		}
		out[k] = t
	}
	return out, nil
}

func renderHeaderMap(tmpls map[string]*template.Template, data TemplateData) map[string]string {
	out := make(map[string]string, len(tmpls))
	for k, t := range tmpls {
		out[k] = execTemplate(t, data, "")
	}
	return out
}

func execTemplate(t *template.Template, data TemplateData, fallback string) string {
	if t == nil {
		return fallback
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return fallback
	}
	return buf.String()
}

func methodAllowed(allowed []string, method string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, m := range allowed {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func isYAML(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
}
