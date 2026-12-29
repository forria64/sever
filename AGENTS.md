# AGENTS.md

Guidance for AI agents working in this repository.
The module is `github.com/forria64/sever`, a Go recon MCP server for bug bounty target reconnaissance.
Code paths in this file are relative to the workspace root.

## Commands

| Command | Use |
|---|---|
| `make check-full` | The merge gate: build, vet, lint, tidy-check, test, vulncheck, and import-boundary check; linting requires `golangci-lint` on PATH (config in `.golangci.yml`) and `govulncheck` must be on PATH. |
| `make check` | Build, vet, lint, tidy-check, test, and vulncheck; `tidy-check` runs `go mod tidy -diff` and fails if `go.mod` or `go.sum` would change without touching files; `GOTOOLCHAIN=local` is pinned in the Makefile, so Go 1.26 must be installed locally, and `govulncheck` must be on PATH for the vulnerability gate. |
| `make import-boundary` | Enforce the package import rules in Architecture. |
| `make fmt` | Format Go code with gofmt. |
| `go test ./internal/gate/` | Run one package test; no special flags are needed. |

## Architecture

### What this is

sever is a recon MCP server and terminal evidence browser for bug bounty target reconnaissance, written in Go 1.26 and served over stdio using `github.com/modelcontextprotocol/go-sdk`.
The default `sever` process runs enabled services from config: the MCP stdio server and a loopback SSH TUI; `sever tui` runs the same read-only TUI locally.
It exposes eight MCP tools (`scout`, `list_targets`, `target_status`, `view_target`, `logs`, `log_event`, `pull_bundles`, `clear_targets`).
One `scout` tool call starts a multi-stage background run per target; results accumulate in a per-target SQLite database plus content-addressed blob files.
The server performs HTTP GETs, DNS queries, keyless third-party API reads, optional headless rendering, and optional nmap scans only; it takes no credentials and performs no exploitation.
Wordlist enumeration, headless rendering, and port scanning are config-gated and enabled by default in the base config; a missing external dependency makes that lane skip loudly with a run-log warn and a nil stage error.

### Package layers (enforced, not advisory)

```mermaid
flowchart TB
    classDef existing fill:#58a6ff,stroke:#1f6feb,color:#e6edf3,stroke-width:2px

    cmd["cmd/sever: entrypoint, service supervisor, TUI + SSH wiring"]:::existing
    server["internal/server: eight MCP tool handlers"]:::existing
    query["internal/query: shared read model and section catalog"]:::existing
    tui["internal/tui: Bubble Tea evidence browser"]:::existing
    jobs["internal/jobs: run lifecycle"]:::existing
    stages["pipeline stages: discovery, ip, gate, catchall, surface, spec, enum, pulse, takeover, nmap, cve"]:::existing
    render["internal/render: optional headless render lane"]:::existing
    foundations["shared foundations: gate, scope, cidrs, signatures, store, fetch, config"]:::existing

    cmd -->|"wires dependencies"| server
    cmd -->|"wires TUI and SSH service"| tui
    cmd -->|"wires dependencies"| jobs
    server -->|"shared Hosts/IPs/Summary/Logs reads"| query
    tui -->|"shared Hosts/IPs/Summary/Logs reads"| query
    tui -->|"read-only StatusOf"| jobs
    server -->|"MCP tool calls"| jobs
    jobs -->|"drives stages"| stages
    jobs -->|"builds render engine"| render
    stages -->|"uses shared foundations"| foundations
    jobs -->|"uses shared foundations"| foundations
    query -->|"reads targets"| foundations
    render -->|"uses config and fetch"| foundations
```

`spec`, `enum`, and `pulse` are stage packages with their own drivers; `jobs` owns only run lifecycle and orchestration through the shared `internal/stagekit` seam.
The seam between jobs and stages is the `jobs.Runner` interface; tests substitute no-op runners.

| Scope | Import boundary |
|-------|-----------------|
| `internal/jobs` | must NOT import `internal/server` |
| Stage and support packages (`discovery`, `gate`, `ip`, `catchall`, `surface`, `spec`, `enum`, `pulse`, `takeover`, `nmap`, `cve`, `extract`, `pacing`, `stagekit`), `internal/query`, and foundation packages (`cidrs`, `fetch`, `scope`, `store`) | must NOT import `internal/jobs` |
| `internal/query` and `internal/tui` | must NOT import `internal/server`; `internal/tui` may import only `internal/jobs` for read-only status and `internal/query` for the shared read model, and never spawns, cancels, deletes, or recovers |
| `internal/config` and `internal/signatures` | import NOTHING internal |
| `internal/render` | may import only `internal/config` and `internal/fetch` internally |

### Run lifecycle and data flow

A run drives stages in fixed order, each reporting progress through `stagekit.Progress` into the same database:

1. `discovery` - passive fan-out: subdomain enumeration, search-engine dorks, archive URLs, DNS sweep and wildcard baseline, mail posture, RDAP; sources upsert incrementally.
2. `ip` - attribution via PTR, Cymru ASN, Cloudflare fronting, Shodan InternetDB, and RIPEstat expansion; typed NXDOMAIN classifies as `nxdomain`, other failures or empty answers as `error`, and only `resolves` addresses proceed.
3. `gate` - pure classifier maps each host to a class, then the policy layer maps class, config, and scope to an action; the classifier never produces `catchall`.
4. `catchall` - per-zone HTTP content baseline from randomized probes; wall-consistent responses never enter the baseline; matching hosts demote to `catchall` (`record`, never crawled), one representative per zone stays crawlable; the stage fails open.
5. `surface` - crawls crawlable hosts and mines bundles: per-IP dispatch with a tarpit failure ledger and optional retry pass, per-page evidence, optional render lane, truncation accounting, and optional nmap.
   The render lane re-renders crawled HTML in a fresh browser context with service workers blocked; browser HTTP is intercepted and gated to same-host GETs through the shared fetch client, with off-host and non-GET requests aborted and WebSockets closed on open; rendered evidence unions with static evidence and render misses fall back to the static row.
6. `spec` - probes signature-listed API spec and doc paths, parses OpenAPI/Swagger, records only 2xx bodies that parse as the declared kind, and tags the host `api`.
7. `enum` - signature wordlist path enumeration against a calibrated absent-path baseline; differential hits are stored, a dominant repeated answer is suppressed as a blanket block with a warn, 429 stops the pass, a wall stops the host, and scope is rechecked per host.
8. `pulse` - probes archived URLs for liveness, gives unknown-class hosts a fallback probe, and re-tests crawl-failed hosts so dormancy is evidence.
9. `takeover` - one GET per viable fingerprint candidate; `nxdomain` candidates skip the GET and stay unconfirmed.
10. `cve` - paced pass over the merged product inventory, memoized per product.

### Storage

| Area | Contract |
|------|----------|
| Layout | One target directory per domain at `~/.local/share/sever/targets/<domain>/` holding `target.db` (WAL mode, pure-Go SQLite) and content-addressed `blobs/`; machine-local state such as the default SSH host key lives under `~/.local/share/sever/`; legacy flat database layouts migrate on open. |
| Schema | One embedded SQL schema applied in one transaction at open for a fresh target; current schema version is 8 with folded log event text, persisted host columns, normalized host_ips, CVE origins, and expanded provenance stamps; older databases migrate in one transaction and newer stamped versions fail closed. |
| Writers | `Upsert*` and `Replace*` store methods plus blob-aware bundle and source-map writers; a crawled URL is delivered once per crawl pass as either the rendered union row or the static row. |
| Blobs | Temp-plus-rename writes, per-directory serialization, target byte budget, and unreferenced-hash garbage collection. |
| Queries | User-supplied filters escape LIKE wildcards; multi-value fields use `joinPack`; every target database has discovery provenance stamps backing `delta`. |
| Domain safety | Domains are normalized (lowercase, IDNA validation, apex promotion, forbidden-character rejection) before touching the filesystem; an unsafe domain fails loudly. |
| CIDR cache | Dynamic feed caches live under `~/.local/share/sever/cidrs/` with atomic writes and corrupt-cache refetch. |

### Configuration and signatures

| Layer | Ownership and merge |
|-------|---------------------|
| Base layer | The binary owns the base config, theme, and signature tree and rewrites them at every startup; the operator owns everything outside them. |
| Config files | `default.toml` is binary-owned; other `*.toml` files directly under `config/` decode lexicographically on top with field-level replacement (later wins, omitted keys keep base values, arrays replace wholesale). |
| Theme files | `themes/default.toml` is binary-owned; `themes/<theme_name>.toml` is the selected base theme and `themes/<theme_name>/*.toml` decode lexicographically on top with field-level replacement; tokens accept color strings or style tables (`fg`, `bg`, `bold`, `italic`, `underline`, `faint`, `reverse`); a `categories` table pins explicit styles for named column values (log phases by default; unlisted names fall back to a palette hash); `tui.theme_name` selects the theme and unknown keys fail startup. |
| Signature tree | `signatures/base/` is binary-owned, one table type per file; overlays directly under `signatures/` are additive with override-by-name. |
| Relocation | `SEVER_CONFIG` relocates the whole config, theme, and signature tree. |
| Service config | `[mcp] enabled`, `[tui] enabled`, and `ssh_enabled` gate the default supervisor; `theme`, `theme_name`, `ssh_listen`, and `ssh_host_key_path` configure it. SSH listens only on loopback while auth is absent, and `ssh_enabled` defaults to true; loopback does not isolate local users or processes, so any local user or process can read stored targets unless the operator disables it; a configured `ssh_host_key_path` must be absolute and the key file must be a regular owner-only file. The no-arg supervisor treats SSH initialization errors as fatal and skips only runtime TUI bind failures without stopping MCP; the TUI refreshes on navigation and explicit refresh. |

Config loading starts from the embedded default template; adding a config key requires adding it to the template too, and an operator file at `config/default.toml` is intentionally overwritten by the seed rewrite.

Signature tables are data, not code: they carry tech literals, tech regexes, secrets, custom fields, attribution, asset patterns, CIDR sources, non-endpoint hosts, product synonyms, wall markers, API spec paths, enum paths, host tags, endpoint patterns, denial shapes, auth-header hints, route parsers, bundler fingerprints, dedup params, cookie/header/mail fingerprints, sink patterns, and cats.

## Rules and Conventions

| Rule | Contract |
|---|---|
| Product-specific knowledge lives in signatures | Any fix keyed to a specific product belongs in the signature tree (`internal/signatures/base/*.toml`, extendable via operator overlays), not in Go source: spelling equivalences between stored tokens and NVD CPE segments, vendor display-name corrections, asset-tree path ownership, and fingerprint patterns. If a new product gap appears, add a signature entry and a loader guard test where the contract is new; do not grow hardcoded maps in stage packages, and remove any product-keyed map still living in package code. |
| Signature table validation | Malformed or duplicate entries fail startup; all regexes compile under RE2; an entry field and validation details live in `internal/signatures/validate.go`. |
| Signature naming | Table names are singular; vendor names stay out of filenames; license attribution lives in import region headers. |
| Signature overlay merge | Overlays merge lexicographically, duplicate names across overlays fail startup, `default.toml` is reserved for the base seed, and only an overlay may override a base-tier key. |
| Signature tech matching | Entries may carry an inline `product`; aliases fold product spellings for display and CPE matching; bare product words are not valid fingerprint literals. |
| Fail-soft per host, hard-fail only on gate | A stage error is logged and the run continues; only a gate failure aborts; context cancellation stops and keeps partial results. |
| Incremental state | Discovery rows upsert incrementally so resume reads completed rows; derived current-state sets (host tags, mail findings, non-RDAP mail records) replace transactionally only after a clean collection and clean MX sweep, with a warn and previous state kept otherwise; surviving rows preserve first-seen provenance. |
| Scope first | Empty includes use the apex default; non-empty includes must sit under the apex and touch the apex only when named; wildcards cover subdomains only; CIDRs never widen hostname scope; excludes win and cannot name the apex; out-of-scope hosts are recorded and never touched. |
| Gate classifier | Pure and fail-closed with fixed signal order; ASN is logged but never decides; no platform signature on a direct A record means `customer`; only typed NXDOMAIN makes an entry `unknown`; private ranges are recorded and never probed; dynamic proxy CIDR feeds snapshot at run start and stay proxy-edge-only; hosting labels never change class or action. |
| Extraction hygiene | Only path-shaped strings become routes; protocol-relative literals are host references; XML namespaces and non-endpoint hosts never become endpoints; endpoint scope follows the endpoint's own host; off-apex bundles are recorded but never mined; doc attribution follows the link host; dedup strips locale and tracking params; license-banner dependencies never feed npm CVE matching; form reconstructions are distinct from server-rendered forms. |
| Version discovery | Gated tech regexes follow the group-1 capture convention guarded at load; duplicate labels inherit version evidence; product aliases fold spelling variants; CVE inventory reads `tech_versions` first and caps truncate least-precise evidence with a warn; keyword normalization happens at the CVE query boundary only. |
| Dormant hosts | Only DNS absence marks a host dormant; transport and server errors never do; dormant hosts are dropped before crawls restart. |
| Outbound HTTP | All outbound HTTP goes through `internal/fetch`; same-host redirects are followed, cross-host redirects are recorded not followed; attacker-chosen URLs stay pinned to expected hosts; the render lane fences browser traffic with route interception, WebSocket close-on-open, and blocked service workers; researcher headers are stored per target and ride only hosts inside that target's accepted scope. |
| Limits | Every tunable limit is a config key with an embedded default; hardcoded laws stay out of config (RFC 7208 lookup cap, DKIM selector count, secret preview length, wildcard label length, `utm_` prefix, nmap port and NSE set, rate ceilings, RE2-only regex); noise-host lists live in signatures. |
| Coverage budgets | Every cap that leaves discovered work unexamined is counted and emitted as a warn-level run-log event; silent truncation is a defect; a new budget must account, wire its warning, and pin both with a test. |
| Bounded concurrency | Per-query timeouts, atomic shared budgets, mutex-guarded budgets shared with external callbacks, shared context-aware throttles, and cancellation checks prevent runaway or duplicate work. |
| Operational logging | Log through slog as JSON on stderr; never `fmt.Println`; the render engine discards playwright stdout. |
| Target log | `log_events` is the permanent target log: one shared append writer enforces the envelope for both sources. Server rows use phase `scout` and prefix `event` text with `[run N] [stage] [level]`; agent rows use `scout` or a research phase and keep `event` text as written within the character cap; both share ref/target normalization and scope derivation and return the same key shape. No trimming; `logs` and TUI Logs share one all-run/all-source query with cursor paging; only `clear_targets` removes rows. |
| Package docs | Every package starts with a comment explaining its contract and why it exists; inline comments explain why, rarely what. |
| Lint specifics | 120-column limit, exhaustive switches with explicit enum cases, errcheck for every non-deferred-cleanup error, gosec enabled outside tests; `G404` is excluded for pacing jitter; targeted exclusions need a reason comment. |
| Testing | Stdlib `testing` only, small table and helper tests, seams for network stages, no external network in tests, loopback fixtures and env-gated live harnesses only; the server lifecycle test uses a temp store, no-op runner, and the default-config builder. |
| Server version | Version and user agent are constants in `cmd/sever/main.go` and bumped deliberately. |
| RIPEstat Data API | Lives at `stat.ripe.net` (`ripestat.data.ripe.net` is NXDOMAIN). |
| Stage progress | Every stage reports real done/total through `progress.SetStage`; completed runs clear the stage row; new stages wire counters rather than zeros; coverage warnings are not stage counters. |
| TUI behavior | Detail has four tabs ordered Summary, Hosts, IPs, Logs with the target status row always above the tab menu; host/IP detail pages are scrollable grouped evidence; target, Hosts, IPs, and Logs search share an on-demand centered overlay covering full detail groups and log fields; errors and warnings render in a reserved bold-red row below the command hints; theme colors come from the selected theme TOML with operator overlays; narrow widths drop trailing table columns and emit a visible `columns hidden` warning while keeping all data in the model. |
| README | Documents the tools, stage flow, optional lanes, storage, and tuning philosophy; keep it current before changing behavior. |
| Embedded doc resource | `internal/server/doc.md` (served as `doc://sever/usage`) carries usage only: tool semantics, how to read run state, and client-facing boundaries. It is not a second README, design document, or interpretation guide: no implementation internals, config or format mechanics, operator overlay syntax, row-level finding interpretation, or agent-workflow coaching. When adding a feature, add the one or two lines a client needs to use it correctly and delete doctrine lines whose feature the doc outlives; the tripwire test (`internal/server/doc_test.go`) pins the content contract and is extended only when the contract grows, never to bless growth. |
