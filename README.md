<p align="center">
  <img src="assets/logo.png" alt="Honeyloop logo" width="160">
</p>

<h1 align="center">Honeyloop</h1>

Honeyloop is an open-source, self-hosted dynamic HTTP honeypot and tarpit written in Go. Point an unused subdomain at Honeyloop to trap autonomous scanners and AI attackers in stateful decoy loops, waste their time and tokens, receive instant zero-noise webhook alerts, and export confirmed attacker IP blocklists.

## Core Features

- **Single zero-CGO static binary** with pure-Go SQLite (`modernc.org/sqlite`) and an embedded live dashboard.
- **4 built-in decoy personas + multi-tenant host routing:** `saas-api`, `admin-panel`, `devops-staging`, and `mcp-endpoint`, plus custom YAML personas and `persona.host_map` exact/wildcard `Host` routing so one binary can impersonate an entire staging environment.
- **3-tier request filter & AI-agent honey-links:** Allowlist bypass (Tier 1), quiet background noise logging (Tier 2), and full stateful trapping, alerts, and blocklisting (Tier 3). Planted zero-visibility agent honey-links (`/_hl_agent/*`, `/.well-known/agent-verify`) tag hits as `ai_agent_suspected` and increment `honeyloop_ai_agent_hits_total`.
- **Per-session canary tokens & stateful fake logins:** Plants unique `hlk_*` canary tokens per session (instant Tier 3 escalation and cross-IP replay correlation when reused) and issues fake `hl_session` cookies and JWTs on decoy login routes to unlock deeper fake authenticated responses.
- **Zero-cost infinite labyrinth & persistent LLM cache:** Traps crawlers and AI agents in endless OpenAPI specs, paginated JSON feeds, and recursive HTML directory listings at zero LLM cost. Optional AI-adaptive mode (Ollama, OpenAI, Anthropic) caches responses in SQLite across restarts with hard per-IP and daily call caps.
- **Bounded context-aware tarpit:** Holds attacking scanners in configurable jittered delays or slow-drip responses without exhausting host memory or goroutines.
- **Zero-downtime reloads:** Send `SIGHUP` or click **Reload Personas & GeoIP** (`POST /admin/reload`, CSRF-protected) on `:9090` to atomically reload custom YAML files in `persona.custom_dir` and the CSV at `enrich.cidr_file` without restarting or clearing active sessions and canary indices. Changes to `honeyloop.yaml` itself (such as `persona.host_map` or `persona.active`) still require a restart.
- **Observability, enrichment & edge exporters (`127.0.0.1:9090`):** Token-protected live dashboard, Prometheus `/metrics`, offline CSV CIDR GeoIP/ASN enrichment, optional async Cloudflare Custom IP List sync, and `/blocklist.txt`, `/blocklist.nginx`, `/blocklist.caddy`, `/blocklist.cloudflare`, `/blocklist.crowdsec`, and `/blocklist.json` exports.

## Quickstart (Local Binary)

Build and initialize a starter config (`honeyloop init` generates a random `server.admin_token` automatically):

```sh
CGO_ENABLED=0 go build -o honeyloop ./cmd/honeyloop
./honeyloop init
./honeyloop validate -c honeyloop.yaml
./honeyloop up -c honeyloop.yaml
```

Test a simulated Tier 3 probe against the decoy server (use a non-allowlisted IP or temporarily remove `127.0.0.1` from `filter.allowlist_ips` when testing locally):

```sh
curl -i localhost:8080/.env
```

Open the private admin dashboard on `127.0.0.1:9090` (enter any username and the `server.admin_token` from your `honeyloop.yaml` as the password) or fetch the plain-text blocklist:

```sh
curl -H "Authorization: Bearer YOUR_ADMIN_TOKEN" localhost:9090/blocklist.txt
```

## Quickstart (Docker Compose)

Set a strong admin token and start the container directly (no local `honeyloop.yaml` is required; the image ships with the default config, and you can mount a custom `honeyloop.yaml` later if needed):

```sh
export HONEYLOOP_ADMIN_TOKEN="$(openssl rand -hex 24)"
docker compose up --build -d
```

The public decoy listens on `:8080`. The private admin dashboard is bound strictly to `127.0.0.1:9090` on the host.

## CLI Commands

```sh
honeyloop init [-o honeyloop.yaml] [--force]
honeyloop validate [-c honeyloop.yaml]
honeyloop up [-c honeyloop.yaml]
honeyloop blocklist [-c honeyloop.yaml] [--format plain|nginx|caddy|cloudflare|crowdsec|json]
honeyloop version
honeyloop --version
```

## Safety FAQ

**Will real users get trapped?**
No, as long as you deploy Honeyloop on an isolated, unlinked subdomain or forward only dead bait paths (`/.env`, `/.git/config`, `/wp-login.php`) to it. Keep `filter.allowlist_ips` populated with your office and VPN IPs. If you enable `filter.ignore_verified_crawlers: true`, Honeyloop verifies crawler IPs with forward-confirmed reverse DNS before bypassing.

**Can an attacker drain my LLM API bill?**
No. `llm.enabled` is `false` by default. When enabled, Honeyloop waits through the tarpit first so dropped scanners never trigger a call, caches responses, enforces `llm.max_calls_per_ip` (tracked strictly by client IP) and `llm.max_calls_per_day`, and falls back to template responses automatically if a cap or 5-second timeout is reached.

## Verification

```sh
go vet ./...
CGO_ENABLED=0 go test -race ./...
CGO_ENABLED=0 go build ./...
```

## License

MIT
