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

### v1.2.0 (Deception & Multi-Tenant Traps)
- Host-based multi-persona routing (`persona.host_map`) supporting exact and wildcard (`*.domain`) `Host` matching with fallback to `persona.active`.
- Hidden AI-agent honey-links (`/_hl_agent/*`, `/.well-known/agent-verify`) planted across personas and the labyrinth, tagged as `ai_agent_suspected` at Tier 3 and tracked via `honeyloop_ai_agent_hits_total` on `:9090/metrics`.
- Zero-downtime `SIGHUP` and CSRF-protected `POST /admin/reload` reload for custom YAML personas and `enrich.cidr_file` without clearing active sessions or canary indices.
- Project site (`docs/index.html`) synced with Open Graph/Twitter Card metadata and a copyable Blocklists & Metrics deploy tab.

## Planned Next

### v1.3.0: Threat Intelligence & Admin Dashboard
- [ ] Pure-Go HTTP header-order fingerprinting (JA4H-style clustering) to group coordinated scanners across rotating IPs and User-Agents.
- [ ] Session search and filtering on `:9090` (by tier, tag, country/ASN, or IP) plus `/events.jsonl` and `/blocklist.stix` SIEM exports.
- [ ] Canary replay correlation view (`Origin IP -> Replaying IP`) on Overview and Transcript pages.

### v1.4.0: Deployment & Operations
- [ ] Optional native TLS (`tls.cert_file` / `tls.key_file`) on the decoy listener for standalone VPS setups.
- [ ] Production deployment templates (`deploy/`): hardened `systemd` unit, Nginx/Caddy reverse-proxy snippets, and Kubernetes manifest.
