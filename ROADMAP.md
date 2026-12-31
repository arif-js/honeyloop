# Honeyloop Roadmap

This roadmap tracks shipped milestones and planned work for Honeyloop. Every feature keeps the core architectural guarantees: single zero-CGO static Go binary, zero external database dependencies, zero-cost default mode, strict resource bounds, and zero execution of attacker input.

## Shipped

### v1.0.0 (Core Honeypot & Tarpit)
- Isolated public decoy server (`:8080`) and token-protected local admin server (`127.0.0.1:9090`).
- 3-tier request classifier (Tier 1 allowlist + optional FCrDNS crawler verification, Tier 2 quiet noise logging, Tier 3 active trapping and blocklisting).
- 4 built-in YAML personas (`saas-api`, `admin-panel`, `devops-staging`, `mcp-endpoint`) with custom YAML override support.
- Bounded context-aware tarpit with jittered delays, slow-drip writing, and `max_concurrent_tarpits` semaphore.
- Optional cost-guarded LLM fallback (Ollama, OpenAI, Anthropic) with per-IP and daily caps.
- Pure-Go SQLite (`modernc.org/sqlite`) storage in WAL mode, Slack/Discord/JSON webhooks, and CI/CD release pipeline.

### v1.1.0 (Deeper Deception & Defender Integrations)
- Per-session `hlk_*` canary tokens planted across all 4 built-in personas with cross-IP replay detection (`canary_replay`, instant Tier 3 escalation, and `CanaryOriginIP` alert correlation).
- Stateful fake logins (`hl_session` cookie + synthetic decoy JWTs) unlocking deeper authenticated decoy routes.
- Zero-cost infinite labyrinth generator (`/openapi.json`, `/swagger.json`, `/api-docs`, endless cursor-paginated `/api/v1/records`, and depth-capped recursive HTML directories).
- Persistent SQLite `llm_cache` table with TTL pruning across restarts.
- Zero-dependency Prometheus `/metrics` endpoint on `:9090`.
- Edge and firewall exporters (`/blocklist.caddy`, `/blocklist.cloudflare`, `/blocklist.crowdsec`, CLI `--format plain|nginx|caddy|cloudflare|crowdsec|json`) plus optional async Cloudflare Custom IP List sync.
- Pure-Go offline CSV CIDR-to-Country/ASN enrichment (`enrich.cidr_file`) surfaced in the admin UI and webhooks.

## Active Work (v1.2.0)

### Phase 1: Site Polish (v1.1.0 Sync)
- [x] Sync `docs/index.html` with all v1.1.0 capabilities, interactive labyrinth probe, and release link.
- [x] Add Open Graph, Twitter Card, and meta description tags to `docs/index.html`.
- [x] Add a copyable Blocklists & Metrics tab to the deploy section on `docs/index.html`.

### Phase 2: Deception & Multi-Tenant Traps
- [x] **Host-based multi-persona routing:** Map exact and wildcard `Host` headers (`persona.host_map`) to different personas so one Honeyloop binary can impersonate an entire staging environment.
- [x] **Hidden AI-agent honey-links & behavioral tagging:** Plant zero-visibility agent-only links and OpenAPI hints (`/_hl_agent/*`, `/.well-known/agent-verify`), tag hits as `ai_agent_suspected` at Tier 3, and track `honeyloop_ai_agent_hits_total` in Prometheus `/metrics`.
- [x] **Zero-downtime `SIGHUP` & admin reload:** Reload custom YAML personas and `enrich.cidr_file` atomically without restarting or clearing active sessions and canary indices.

## Planned Next

### v1.3.0: Threat Intelligence & Admin Dashboard
- [ ] Pure-Go HTTP header-order fingerprinting (JA4H-style clustering) to group coordinated scanners across rotating IPs and User-Agents.
- [ ] Session search and filtering on `:9090` (by tier, tag, country/ASN, or IP) plus `/events.jsonl` and `/blocklist.stix` SIEM exports.
- [ ] Canary replay correlation view (`Origin IP -> Replaying IP`) on Overview and Transcript pages.

### v1.4.0: Deployment & Operations
- [ ] Optional native TLS (`tls.cert_file` / `tls.key_file`) on the decoy listener for standalone VPS setups.
- [ ] Production deployment templates (`deploy/`): hardened `systemd` unit, Nginx/Caddy reverse-proxy snippets, and Kubernetes manifest.
