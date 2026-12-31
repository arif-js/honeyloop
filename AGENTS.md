# AGENTS.md: Honeyloop

<!-- agent-protocol:start -->
> **Maintainer notes.** If a `STATUS.md` file exists in this folder, read it before any change and update it before you finish. It holds private working notes and is not part of this repository: never commit it, and never copy from it into tracked files.
<!-- agent-protocol:end -->

This is the single source of agent instructions for every tool. `CLAUDE.md` and `GEMINI.md` only point here. Edit this file, never those.

## 1. What this is

Honeyloop is an open source, self hosted dynamic honeypot and HTTP tarpit written in Go. It runs an isolated public decoy server (`:8080`) that traps autonomous AI scanners and attackers in stateful adaptive loops, alongside a private admin server (`:9090`, bound to `127.0.0.1` by default) serving an embedded live dashboard (HTML templates + zero-dependency `fetch` polling), JSON API, Prometheus `/metrics`, and plain/Nginx/Caddy/Cloudflare/CrowdSec/JSON IP blocklists. It ships as a single zero-CGO static Go binary and a multi-arch Docker image on GitHub Container Registry (`ghcr.io`). MIT. Stack: Go standard library (`net/http`, `embed`, `html/template`, `log/slog`), pure-Go SQLite (`modernc.org/sqlite`), and `gopkg.in/yaml.v3`.

## 2. Source of truth docs

- `README.md`: user quickstart, safety rules, Docker setup, and configuration overview.
- `honeyloop.example.yaml`: canonical list of every supported YAML setting and `HONEYLOOP_*` environment override.
- Local maintainer `PLAN.md` (when present locally; gitignored and never committed): full milestone and schema spec. If code and docs disagree on behavior, security and resource bounds in Section 5 below win.

## 3. Commands

Setup and build:

```
go mod tidy
CGO_ENABLED=0 go build -o honeyloop ./cmd/honeyloop
```

Run locally:

```
./honeyloop init
./honeyloop validate -c honeyloop.yaml
./honeyloop up -c honeyloop.yaml
```

Verify (vet, lint, race tests):

```
go vet ./...
golangci-lint run
CGO_ENABLED=0 go test -race ./...
```

Docker build and run:

```
HONEYLOOP_ADMIN_TOKEN="$(openssl rand -hex 24)" docker compose up --build -d
```

## 4. Architecture map

- `cmd/honeyloop/`: CLI entrypoint (`init`, `up`, `validate`, `blocklist`, `version` / `--version` / `-v`) with build-time `-ldflags` version injection.
- `internal/config/`: YAML config structs, safe defaults, random token generation (`init`), `HONEYLOOP_*` environment overrides, and validation.
- `internal/filter/`: CIDR allowlist, forward-confirmed reverse DNS crawler verification (opt-in via `ignore_verified_crawlers`), exploit/probe and AI-agent honey-link (`/_hl_agent/*`, `/.well-known/agent-verify`) signature matcher, and 3-tier classification (Tier 1 Allowlist, Tier 2 Noise, Tier 3 Active Attacker).
- `internal/persona/`: YAML persona loader, `//go:embed` built-in personas (`saas-api`, `admin-panel`, `devops-staging`, `mcp-endpoint`), and exact/wildcard `persona.host_map` host resolution.
- `internal/session/`: bounded thread-safe in-memory LRU session store (default max 10,000 active sessions, 2h idle TTL) with per-IP hit/LLM counters, planted breadcrumb tracking, per-session `hlk_*` canary tokens with cross-IP replay detection, and stateful fake login / synthetic JWT tracking.
- `internal/responder/`: deterministic `text/template` engine with thread-safe multi-persona dispatch and atomic `Reload`, zero-cost infinite labyrinth generator (OpenAPI, endless pagination, recursive HTML directories, AI-agent honey-traps), optional LLM clients (Ollama, OpenAI, Anthropic), in-memory + persistent SQLite response cache, per-IP and daily call caps, and context-aware tarpit delay/drip writer.
- `internal/storage/`: pure-Go SQLite schema (`sessions`, `events`, `blocklist`, `llm_cache`), WAL mode setup, idempotent column migrations, UTF-8 safe field truncation, canonical IP validation, async write worker, and startup + periodic retention pruning.
- `internal/metrics/`: zero-dependency atomic Prometheus metrics collector rendered at `/metrics` on `:9090` (including `honeyloop_ai_agent_hits_total`).
- `internal/enrich/`: zero-network offline CSV CIDR-to-Country/ASN lookup with longest-prefix matching.
- `internal/alert/`: buffered non-blocking webhook dispatcher (Slack, Discord, generic JSON) with per-IP cooldown deduplication, plus optional async Cloudflare Custom IP List pusher.
- `internal/server/`: isolated `http.Server` instances for the public decoy (`:8080`, supporting zero-downtime `SIGHUP` reload) and token-protected admin UI/API/Prometheus/exporters (`:9090`) with SHA-256 constant-time token comparison and CSRF checks on state-changing routes (`POST /blocklist/remove`, `POST /admin/reload`).
- `personas/`: built-in YAML decoy definitions and chained breadcrumbs.
- `web/`: embedded `html/template` views and CSS with zero-dependency `fetch` live feed polling (zero Node build pipeline).

## 5. Non negotiable rules

- **Never execute or evaluate attacker input.** Treat every method, path, header, query, and body strictly as untrusted data. Never pass request data to shell commands, never compile attacker strings as `text/template` or `html/template` source, and never proxy decoy traffic to internal networks.
- **Zero CGO (`CGO_ENABLED=0`).** Use `modernc.org/sqlite` and pure-Go packages only so cross-platform static binaries and minimal Alpine Docker images build cleanly without C toolchains.
- **Zero-cost default mode.** `llm.enabled: false` is the default and must work out of the box with zero API keys. When optional LLM mode is enabled, enforce hard `max_calls_per_ip` and `max_calls_per_day` caps keyed by client IP, response caching, strict 5s timeouts with template fallback, and quoted data wrapping so attacker prompts cannot hijack the model.
- **Strict resource bounds against DoS.** Cap request body reads with `io.LimitReader` (64 KB max), enforce `MaxHeaderBytes` and `ReadHeaderTimeout`, truncate stored headers/URLs/bodies safely on UTF-8 rune boundaries, cap concurrent tarpit handlers with a semaphore (`max_concurrent_tarpits`), bound the in-memory session map with LRU eviction, and wait in the tarpit before invoking optional LLM calls (canceling immediately on `r.Context().Done()`).
- **Admin server isolation.** Bind the admin server (`:9090`) to `127.0.0.1` by default, refuse to start on non-loopback addresses with an empty or placeholder token, require `Authorization` (Bearer or Basic) on every dashboard, API, and blocklist endpoint (never query-string tokens), and verify origin + CSRF token on state-changing POST routes. Only trust `X-Forwarded-For` or `CF-Connecting-IP` on `:8080` when the peer IP matches `trusted_proxies`.
- **No secrets or private notes in git.** Never commit real tokens, API keys, `.env*` files, local `honeyloop.yaml` configs with real webhooks/keys, SQLite databases (`data/`), or private maintainer notes (`STATUS.md`, `PLAN.md`).

## 6. Conventions

- Idiomatic Go with `log/slog` structured logging and explicit `context.Context` propagation.
- Escape all attacker-supplied strings in the `:9090` admin dashboard using `html/template` auto-escaping so stored payloads cannot trigger XSS against the defender viewing transcripts.
- Write table-driven Go unit and integration tests (`*_test.go`) alongside each package, including concurrency and context-cancellation tests run with `go test -race ./...`.
- Keep docs and UI copy plain, direct, and free of em dashes. Put shell commands in code blocks without inline comments.

## 7. Release, deploy and store sync

- Releases are cut via git tags (`vX.Y.Z`) pushed to GitHub Actions (`.github/workflows/release.yml`).
- Tagging `vX.Y.Z` runs `go vet ./...` and `go test -race ./...`, builds and packages cross-platform static archives (`.tar.gz` and `.zip`) + `checksums.txt` via a native Go build matrix and `softprops/action-gh-release@v2`, and pushes multi-arch (`linux/amd64`, `linux/arm64`) images to `ghcr.io`.
- Ask the maintainer before changing versions, creating git tags, pushing commits, publishing Docker images or releases, changing repo visibility, or deploying any public demo or docs site.

## 8. Known gaps and hazards

- Deploying a decoy server on the same origin as a real production app can trap real users or legitimate scanners if bait routes collide. Documentation and defaults must steer users toward an isolated subdomain or explicit bait paths, with `allowlist_ips` configured.
- SQLite `BUSY` errors happen under heavy concurrent scans if multiple writers open separate connections without WAL mode and a single serialized write worker; keep writes funneled through the storage worker with `PRAGMA journal_mode=WAL`.

## 9. Definition of done

- `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `golangci-lint run` (when installed), and `CGO_ENABLED=0 go test -race ./...` pass.
- `honeyloop.example.yaml` and `README.md` match any added or changed configuration flags or CLI commands.
- If local `STATUS.md` is present, update it with a session log entry before finishing.
