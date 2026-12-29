```
*******************************************
* ┌╦═══╦┐ ┌╦═══╦┐ ┌╦   ╦┐ ┌╦═══╦┐ ┌╦═══╦┐ *
* └╩═══╦┐ ├╬══    │╚╗ ╔╝│ ├╬══    │╠══╦╩┘ *
* └╩═══╩┘ └╩═══╩┘ └─╚═╝─┘ └╩═══╩┘ └╩  ╚═┘ *
* ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~ *
*  Probe once, and let the sweep unfold,  *
*  Six classes split each kin from mold;  *
*  The bundle leaks are graded gold,      *
*  Go ride the trail the data told.       *
*******************************************
```

<p>
<a href="https://go.dev" title="Go 1.26"><img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white&v=3" alt="Go 1.26"></a>
<a href="https://modelcontextprotocol.io" title="MCP over stdio"><img src="https://img.shields.io/badge/MCP-stdio-000000?logo=modelcontextprotocol&logoColor=white" alt="MCP stdio"></a>
<a href="https://sqlite.org" title="SQLite WAL per target"><img src="https://img.shields.io/badge/SQLite-WAL%20per%20target-003B57?logo=sqlite&logoColor=white" alt="SQLite WAL per target"></a>
<a href="#storage" title="TOML signature overlays"><img src="https://img.shields.io/badge/Signatures-TOML%20overlays-9C4121" alt="TOML signature overlays"></a>
<a href="#license" title="GPL-3.0-only"><img src="https://img.shields.io/badge/License-GPL--3.0--only-blue" alt="GPL-3.0-only"></a>
</p>

Recon starts with too many doors and ends with a notebook that remembers none of them.
You know the inventory: two thousand subdomains, a few staging servers that should have been retired years ago, JavaScript bundles stuffed with routes and the occasional secret, dangling CNAMEs aimed at services nobody claimed, and thousands of archived URLs with maybe one survivor.
The model can drive that search for an afternoon; the next session arrives with the memory of a goldfish and knocks on the same doors again.
I am guilty of the same thing: close the tab and I will ask where the API lives again, so the notebook is not somebody else's job.

*SEVER* is the web security recon MCP server with a memory.
One `scout` tool call starts a multi-stage background run for one target, and the evidence piles up in that target's SQLite database as it arrives.
The same database carries the target log: pipeline events and agent `log_event` entries in one permanent, recent-first timeline, which is more than the chat window can say.
Eight tools over stdio let a client start a run, slice the evidence, and write down what it tried before the shift changes.
And when you want to read the evidence with your own eyes, the same ledger gets a beautiful terminal face: a read-only TUI over loopback SSH (or `sever tui` locally), with themes, clickable links, filters, and the permanent log.

**The model is disposable. The target's history is not.**

The machine has two heads (and one notebook, which is the only part that survives the handoff): the pipeline goes looking, and the ledger remembers what it found.
You bring the authorization and the suspicion; SEVER keeps the receipts.

## Scope: Fear and Greed, Contained

Run sever only against hosts you are authorized to test in web security work: a declared bug bounty scope or an explicit engagement; no exceptions, no loopholes, and no "the staging box looked lonely" defense.
It maps the web surface (HTTP, JavaScript, API specs, forms, endpoints, secrets, DNS, attribution) with GETs, DNS queries, keyless third-party API reads, optional headless rendering, and optional nmap scans; no credentials, no keys, no shells, no exploit payloads, and a local ledger that never phones a platform.
This is a scout with binoculars, not a burglar with a crowbar, and the day it becomes the latter is the day you should build your own automation instead.

## Quickstart: six moves and the target has a memory

**1. Install the binary:** run `go install github.com/forria64/sever/cmd/sever@latest` for the latest release, or clone the repository and run `go install ./cmd/sever`; the binary lands in GOPATH bin as `sever`, so put that directory on PATH.

**2. (Optional) install the render lane's driver:** the lane runs on playwright-go, which needs a driver and browser binary outside the sever binary; install both once with the pinned version, `go run github.com/mxschmitt/playwright-go/cmd/playwright@v0.6401.0 install`.
That lands the driver under `~/.cache/ms-playwright-go/1.64.1` and the browser binaries under `~/.cache/ms-playwright/`; `PLAYWRIGHT_DRIVER_PATH` relocates the driver, `[render] driver_path` pins it in config, and `[render] browser_path` pins an executable such as a system Chrome (empty uses the installed browser).
Skip this step and everything else still works: the render lane skips with a warning in the run log.

**3. (Optional) install nmap for port scanning:** `apt install nmap`, `dnf install nmap`, `brew install nmap`, or the equivalent for your distribution, then leave it on PATH; `[nmap] binary_path` pins a non-PATH location, and without nmap the port scan skips with a warning.

**4. Teach your client about it:** sever speaks MCP over stdio, so it plugs into whatever harness you already drive:

```json
{
  "mcpServers": {
    "sever": {
      "command": "sever",
      "args": []
    }
  }
}
```

**5. Start a run:** point your agent at the target; one prompt sends sever out, one asks where it got to, and one writes the finding down before it wanders off.

To start the scout:

```
Could you please start a scouting run on example.com with sever and keep your hands off the keyboard, love?
```

To check on the status:

```
Spill the tea on example.com recon. Skip the small talk.
```

The first run rewrites the base config and signature tables under `~/.config/sever/config/` and `~/.config/sever/signatures/`; that is the seeding contract working, not a bug.

To log a finding:

```
Log the test finding on staging.example.com: /debug answered 200 over plain HTTP with a stack trace and config dump, no login. Note what you sent so the next session does not repeat the trip.
```

**6. Watch it in another terminal:** the default `sever` process listens on `127.0.0.1:23234`; connect with `ssh -p 23234 localhost` (loopback only, with no SSH authentication, so anyone with local access can read targets; set `[tui] ssh_enabled = false` to turn the listener off).

## The eight tools

Eight tools, one notebook: the first six send the machine out and bring the evidence back or burn it down, and the last two keep the ledger.
The author stopped at eight because a ninth would have required a table of contents.
Every refused or failed call returns `status` (`refused` or `failed`), a closed-vocabulary `reason` (`invalid_domain`, `invalid_scope`, `invalid_headers`, `invalid_dir`, `invalid_input`, `invalid_vocabulary`, `unknown_section`, `invalid_detail_group`, `not_found`, `confirm_required`, `no_runs`, `internal`), and a human-readable `message`; branch on the fields and never parse the prose, because failure messages stay generic while the full cause goes to the server log.
The embedded `doc://sever/usage` MCP resource carries the full client contract: every tool, section, delta kind, filter, and refusal rule.

| Tool | What it does |
|---|---|
| `scout(domain, in_scope, out_of_scope, researcher_headers)` | Starts a background run and returns the run id before the first result exists; `status` is `started` for a new run or `existing` when a duplicate call on an active run returns the existing run id and ignores new arguments. Scope and headers are fixed at run start: `in_scope` takes exact hostnames, `*.wildcard` patterns under the target apex, and CIDRs (non-empty replaces the apex default, so the apex is touched only when an exact entry names it); `out_of_scope` exclusions win and cannot name the apex; both empty reuses the last accepted scope or the apex default. `researcher_headers` stores per-target `{ name, value }` headers that ride only in-scope traffic. Out-of-scope hosts are recorded and never crawled, pulsed, takeover-tested, or scanned. |
| `list_targets()` | Lists stored targets with their latest state (`running`, `interrupted`, `completed`, `no_runs`, `error`) and freshness: the glance that says what the machine remembers and what is still moving. |
| `target_status(domain)` | Reports one target's latest state, current stage, and `done/total`; one domain per call, and this is the polling surface for progress, not a place to spin. |
| `view_target(domain, section, host, ip, group, query, cursor, limit)` | Returns one of four shared detail views: `summary` (default), `hosts`, `ips`, or `logs`. `host` requires section `hosts`; `ip` requires section `ips`; `group` selects one detail group (including `identity` on host detail and `changes` on host and IP detail); `query` filters where supported; `cursor` pages logs or a selected detail group; `limit` caps rows. Detail overview reports exact totals and skipped counts; a selected group returns only that group. Summary contains in-scope evidence counts over the full in-scope sets, researcher headers, accepted scope, latest run, source health, latest-run delta counts, mail findings/records, catch-alls, and cats; `logs` searches all runs and sources with the same `events`, `next_cursor`, `truncated` shape as `logs`. Combining `query` with host/IP detail, or `cursor` without a paged target, is refused with `invalid_input`; unknown groups with `invalid_detail_group`, missing selectors with `not_found`, old section names with `unknown_section`. |
| `pull_bundles(domain, dir, query, limit, overwrite)` | Writes stored JavaScript bundle and source map blobs into `dir` (required, no default, must not itself be a symlink); `query` filters by host or URL substring, `limit` caps rows (`truncated` is true when the cap omits stored assets), maps land beside bundles, and `manifest.json` maps each URL to its local path and hash. Existing output and `manifest.json` are refused unless `overwrite=true`; reads stored blobs only. |
| `clear_targets(domain, confirm)` | Cancels the active run, then deletes the target directory, stored blobs, and target memory (`domain="all"` clears everything); `confirm=true` is required and there is no undo. |
| `logs(domain, ...)` | Reads the target log recent first across `source` (`all` default, `server`, `agent`), `run`, `all_runs`, `phase`, `scope`, `target`, `query`, `since`, and `until`, paged with `cursor`/`limit`; the response shape is `events`, `next_cursor` (null on the last page), and `truncated` (true while another page remains). Defaults to every server and agent entry across all runs; `all_runs=false` with `run=0` returns only the latest run, and explicit `all_runs=true` with a non-zero `run` is refused. A target with no runs still returns agent entries. Events carry `id`, `ts`, `source`, `run_id`, `target`, `phase`, `scope`, `event`, `observed`, and `refs`. Server rows use phase `scout` with `[run N] [stage] [level]` prefixed to `event`; agent rows use research phases and leave `event` as written. |
| `log_event(domain, phase, target, event, observed, refs)` | Appends one agent entry (`phase`: `scout`, `due-diligence`, `capture`, `test`, or `report`; `event` is one short sentence within the configured event character cap (default 75 characters) with findings in `observed`; optional typed `{kind, value}` refs). Scope derives as `in-scope`, `out-of-scope`, or `passive`; the server assigns `id` and `ts`; entries over the log caps are refused with `invalid_input`; rows persist until `clear_targets` deletes the target. |

`view_target` sections:

```
summary  hosts  ips  logs
```

Use `host` with `hosts` or `ip` with `ips` for one record's grouped detail. Delta coloring in the TUI and MCP `delta` fields classify Hosts/IPs inventory rows as `new`, `changed`, or `none` against the latest run, and each detail card includes a Changes group scoped to that entity; `delta_truncated` is true when delta rows are capped. Changes rows carry `Kind`, `Key`, and `Detail`, and Summary `delta_counts` reports latest-run counts grouped by `Kind`. Logs do not carry delta.

## The pipeline: ten stages and one notebook

One `scout` tool call drives ten stages in fixed order, each reporting progress through the shared `done/total` counter; stages fail soft per host (the error is logged and the run keeps going), only a gate failure aborts the run, and cancellation stops it while keeping partial results.

| # | Stage | What it does |
|---|---|---|
| 1 | `discovery` | passive fan-out: subdomain enumeration, search-engine dorks, archive URLs, DNS sweep and wildcard baseline, mail posture, RDAP; sources upsert incrementally. |
| 2 | `ip` | attribution via PTR, Cymru ASN, Cloudflare fronting, Shodan InternetDB, and RIPEstat expansion; typed NXDOMAIN lands as `nxdomain`, other failures or empty answers as `error`, and only `resolves` addresses proceed. |
| 3 | `gate` | maps each host to a class, then maps class, config, and scope to an action; never produces `catchall`. |
| 4 | `catchall` | per-zone HTTP content baseline from randomized probes; wall-consistent responses never enter the baseline, matching hosts demote to `catchall` (`record`, never crawled), one representative per zone stays crawlable, and the stage fails open. |
| 5 | `surface` | crawls crawlable hosts, mines bundles and per-page evidence, and runs the optional render lane and nmap scan with truncation warnings. |
| 6 | `spec` | probes signature-listed API spec and doc paths, parses OpenAPI/Swagger, records only 2xx bodies that parse as the declared kind, and tags the host `api`. |
| 7 | `enum` | signature wordlist path enumeration against a calibrated absent-path baseline; differential hits are stored, a dominant repeated answer is suppressed as a blanket block with a warn, 429 stops the pass, a wall stops the host, and scope is rechecked per host. |
| 8 | `pulse` | probes archived URLs for liveness, gives unknown-class hosts a fallback probe, and re-tests crawl-failed hosts so dormancy is evidence. |
| 9 | `takeover` | one GET per viable fingerprint candidate; `nxdomain` candidates skip the GET and stay unconfirmed. |
| 10 | `cve` | paced pass over the merged product inventory. |

Run states are `running`, `interrupted`, and `completed`; `interrupted` means the process died mid-run and the next `scout` call resumes it, and `done/total` is the active stage's counter that reads zero before work is reported or after completion.

## Optional lanes: three hatches behind config keys

Wordlist enumeration, headless rendering, and port scanning are config-gated and enabled by default in the base config; disabling a lane skips it, and a missing external dependency makes the lane skip with a warning.

- **Wordlist enumeration.** When `[enum] enabled` is on and the `[[enum_path]]` table (`signatures/base/enum-paths.toml`, extendable by operator overlays) holds candidates, the `enum` stage calibrates each crawlable in-scope host with random nonexistent paths, probes the candidates, and stores differential answers in `enum_paths`; a dominant repeated answer is suppressed as a blanket block with a warning, and hosts, requests, and pacing stay bounded by `[enum]`.
- **Headless render.** When `[render] enabled` is on and the playwright driver plus a browser binary are installed, crawled HTML pages are rendered in a local headless browser after the static fetch, and the rendered DOM goes through the same harvest sequence as static HTML (links, bundles, forms, tech labels, custom fields, routes, versions).
  The per-host budget is `[render] max_renders_per_host` (default 50) with pages beyond it staying static-only, and the per-fetch and serialized-DOM cap is `[render] body_bytes_cap` (default 64 MiB).
  Browser traffic is gated to same-host GETs through the shared fetch client: cross-host and non-GET requests are aborted, service workers are blocked, WebSockets are closed, and redirects are not handed to the browser; same-host redirects follow through the fetch client. Set `[render] enabled = false` in an operator config file to disable the lane.
- **Port scanning.** When `[nmap] enabled` is on and nmap is on PATH (or `[nmap] binary_path` is set), eligible customer-owned non-proxied IPs are scanned on 18 pinned ports with three service-detection NSE scripts, and private ranges are never scanned.

## Storage: the ledger and its closets

### Target storage

One directory per target at `~/.local/share/sever/targets/<domain>/` holds `target.db` (SQLite) and a `blobs/` subdirectory for stored JavaScript bundle and source map bodies.
SQLite keeps the metadata, the mined evidence, and the permanent target log: `log_events` is never trimmed, `clear_targets` is the only eraser, and there is no cloud closet and no hidden drawer because the target directory is the whole story.
The blob budget lives under `[storage] max_blob_bytes_per_target`, the source map fetch cap under `[fetch] source_map_body_max_bytes`, and dynamic proxy CIDR feed caches under `~/.local/share/sever/cidrs/`.
The TUI itself is read-only: it opens the same per-target databases alongside the MCP process.

### SSH host key

The default SSH host key for the TUI lane lives at `~/.local/share/sever/ssh_host_ed25519` (or `[tui] ssh_host_key_path`) and must be a regular owner-only (`0600`) file in an existing real directory owned by the current user; `$` and surrounding whitespace are rejected.

### Config files

Config lives under `~/.config/sever/config/` and pattern sets under `~/.config/sever/signatures/`; both follow one ownership contract: the binary owns a base layer and rewrites it unconditionally at every startup, and the operator owns everything outside it.

`config/default.toml` is binary-owned and rewritten at startup; every other `*.toml` directly under `config/` decodes lexicographically on top of the base with field-level replacement (later wins, omitted keys keep the base value), unknown keys or sections fail startup naming the offending file and entries, and an operator file at `config/default.toml` is overwritten by the seed rewrite.

### Theme files

`config/themes/default.toml` is the binary-owned default theme and is rewritten at startup.
Theme tokens accept color strings or style tables, and a `categories` table pins explicit styles for named column values (the log phases by default; unlisted names fall back to a palette hash).
Operator overlays are `*.toml` files directly under `config/themes/<theme_name>/` decoded lexicographically over `config/themes/<theme_name>.toml`, whose base file must declare `name = "<theme_name>"`.
Select a theme with `[tui] theme_name`; unknown theme keys fail startup.

### Signature files

`signatures/base/` is binary-owned, one TOML table per file rewritten at startup; operator overlays are `*.toml` files directly under `signatures/` that add entries and may override a base entry by name, duplicate names across overlays fail startup, and nested directories are ignored in both trees.

### Config relocation

`SEVER_CONFIG` overrides the whole config tree as a directory, relocating `config/` and `signatures/` as a unit under it.

## Tuning: every limit is a config key

Every limit is a config key, shipped with its default and a comment in the base `config/default.toml`; non-finite values (`nan`, `inf`) fail startup, because the machine does not enjoy surprises.

| Config key | Default | What it does |
|---|---|---|
| `mcp.enabled` | `true` | Serve the MCP stdio transport when sever starts with no subcommand. |
| `tui.enabled` | `true` | Serve the SSH TUI in the default supervisor; `sever tui` runs regardless. |
| `tui.theme` | `"auto"` | Theme mode: `auto`, `light`, or `dark`. |
| `tui.theme_name` | `"default"` | Theme file selected from `config/themes/<theme_name>.toml`. |
| `tui.ssh_enabled` | `true` | Serve the loopback SSH TUI listener from the default supervisor; loopback only with no auth, so any local user or process can read targets. |
| `tui.ssh_listen` | `"127.0.0.1:23234"` | Loopback host:port for the SSH TUI. |
| `tui.ssh_host_key_path` | `""` | Absolute SSH host key path; empty uses the data-dir default. |
| `jobs.max_concurrent_jobs` | `1` | Number of targets that can have background runs executing at once. |
| `discovery.max_resolution_queries` | `10000` | Per-stage DNS query budget, one unit per lookup or candidate. |
| `discovery.enum_timeout_seconds` | `120` | Per-source timeout for keyless enumeration fetches. |
| `discovery.archive_timeout_seconds` | `300` | Whole-stage timeout for archive pulls. |
| `discovery.archive_workers` | `16` | Archive fetch fan-out width. |
| `discovery.resolution_workers` | `32` | Worker count for permutation DNS resolution. |
| `discovery.scope_seed_resolution` | `true` | Seed exact in-scope hostnames into the subdomain table for IP resolution. |
| `discovery.dns_query_timeout_seconds` | `10.0` | Timeout for one DNS exchange. |
| `discovery.archive_url_cap` | `1000000` | Sanity cap over merged archive URLs. |
| `discovery.takeover_max_subdomains` | `2000` | Maximum subdomains considered for takeover candidates. |
| `discovery.takeover_max_candidates` | `200` | Maximum takeover candidates tested per run. |
| `discovery.takeover_requests_per_second` | `10.0` | Pacing for takeover confirmation GETs. |
| `discovery.dorks` | `["site:{domain} -site:www.{domain}"]` | Search-engine dork templates; `{domain}` is replaced with the target, and an empty list disables dork sources. |
| `discovery.dork_engines` | `["duckduckgo", "bing", "mojeek", "yandex"]` | Search engines used for dork sources; an empty list runs all registered engines. |
| `discovery.dork_timeout_seconds` | `300` | Per-source timeout budget for each dork source. |
| `discovery.ddg_pace_seconds` | `10.0` | Seconds between DuckDuckGo dork requests. |
| `discovery.bing_pace_seconds` | `15.0` | Seconds between Bing dork requests. |
| `discovery.mojeek_pace_seconds` | `10.0` | Seconds between Mojeek dork requests. |
| `discovery.yandex_pace_seconds` | `15.0` | Seconds between Yandex dork requests. |
| `discovery.dork_max_pages` | `10` | Page cap per dork per engine. |
| `discovery.max_dork_requests` | `100` | Hard per-engine request ceiling per run. |
| `dns.upstream` | `""` | DNS resolver upstream as `host:port`; empty uses the system resolver configuration. |
| `internetdb.requests_per_second` | `1.0` | Shodan InternetDB request pacing. |
| `internetdb.backoff_seconds` | `60` | Backoff after an InternetDB 429 response. |
| `ip.max_unique_ips` | `1000` | Cap on unique IPs attributed, prioritized by subdomain count. |
| `ip.max_reverse_queries` | `20000` | PTR reverse-sweep budget over expanded prefixes. |
| `ip.sweep_deadline_seconds` | `600.0` | Wall-clock cap for one ASN reverse sweep. |
| `ip.resolve_workers` | `32` | Worker count for the per-subdomain resolve pass. |
| `ip.ripestat_pace_seconds` | `1.0` | Delay between RIPEstat ASN expansion requests. |
| `ip.ripestat_timeout_seconds` | `60` | Timeout for one RIPEstat request. |
| `surface.crawl_max_depth` | `10` | Maximum link depth per host crawl. |
| `surface.max_pages_per_host` | `500` | Maximum pages fetched per host; also caps doc paths probed per host. |
| `surface.max_links_per_page` | `500` | Maximum links harvested per page. |
| `surface.max_bundles_per_host` | `100` | Maximum JavaScript bundles fetched per host. |
| `surface.max_chunks_per_bundle` | `200` | Maximum chunk references enqueued per bundle. |
| `surface.max_endpoints_per_source` | `2000` | Maximum endpoints mined per source. |
| `surface.max_secrets_per_source` | `100` | Maximum secret hits kept per source. |
| `surface.max_deps_per_source` | `200` | Maximum dependency hits kept per source. |
| `surface.max_routes_per_source` | `100` | Maximum routes mined per page or bundle source. |
| `surface.max_sitemaps_per_host` | `100` | Maximum sitemap files fetched per host. |
| `surface.max_forms_per_page` | `100` | Maximum server-rendered forms kept per page. |
| `surface.max_form_fields_per_form` | `100` | Maximum unique field names reconstructed per client-rendered form lead. |
| `surface.max_custom_fields` | `100` | Maximum custom-field hits per page; also caps bundle resource leads. |
| `surface.max_custom_field_matches` | `1000` | Per-pattern custom-field match scan cap. |
| `surface.max_asset_versions_per_source` | `1000` | Maximum asset URL version claims mined per page or bundle. |
| `surface.max_map_fetches_per_run` | `100` | Maximum source-map fetches per run. |
| `surface.max_tech_labels_per_page` | `200` | Maximum technology labels kept per page. |
| `surface.max_headers_per_page` | `200` | Maximum response headers stored per page. |
| `surface.max_header_value_bytes` | `8192` | Maximum bytes stored per header value. |
| `surface.max_cookies_per_page` | `200` | Maximum cookies stored per page. |
| `surface.max_params_per_source` | `1000` | Maximum unique parameters extracted per source or spec. |
| `surface.max_id_shapes_per_source` | `1000` | Maximum ID shapes extracted per source. |
| `surface.max_auth_headers_per_source` | `500` | Maximum auth-header hints extracted per source. |
| `surface.max_host_tag_paths_per_host` | `2000` | Maximum host-tag path evidence entries per host. |
| `surface.spec_probe_enabled` | `true` | Enable API spec and doc path probing. |
| `surface.spec_probe_max_hosts` | `1000` | Maximum hosts probed per spec pass. |
| `surface.spec_probe_paths_per_host` | `100` | Maximum signature spec and doc paths tried per host. |
| `surface.spec_body_max_bytes` | `16777216` | Maximum response body size fetched and parsed for a spec document. |
| `surface.max_spec_routes` | `5000` | Maximum routes parsed per spec document. |
| `surface.max_spec_params_per_route` | `100` | Maximum parameters kept per spec route. |
| `surface.max_sinks_per_source` | `200` | Maximum AST sink findings kept per source. |
| `surface.max_sink_snippet_bytes` | `1024` | Maximum preview snippet bytes per sink finding. |
| `surface.crawl_lanes` | `16` | Concurrent host crawl lane width. |
| `surface.max_concurrent_per_ip` | `8` | Maximum concurrent crawl connections per destination IP; ceiling 8. |
| `surface.tarpit_threshold` | `3` | Consecutive timeout-shaped failures per IP before the tarpit verdict. |
| `surface.tarpit_cooldown_seconds` | `300.0` | Park duration before one host re-probes a tarpitted IP. |
| `surface.crawl_retry_pass` | `true` | Re-crawl crawl-failed hosts once after the first pass. |
| `surface.crawl_jitter` | `0.5` | Jitter fraction over crawl token-bucket waits. |
| `surface.pulse_jitter` | `0.2` | Jitter fraction over pulse limiter waits. |
| `surface.pulse_urls_cap` | `1000000` | Sanity ceiling over archived URLs queued for pulse. |
| `surface.max_requests_per_second` | `50.0` | Crawl token-bucket rate; ceiling 50 rps. |
| `surface.burst` | `20` | Crawl token-bucket burst; ceiling 20. |
| `surface.pulse_requests_per_second` | `50.0` | Pulse request rate. |
| `surface.pulse_max_workers` | `64` | Pulse worker count. |
| `surface.pulse_unknown_hosts` | `true` | Run liveness GETs for unknown-class hosts. |
| `surface.pulse_host_cap` | `5000` | Per-queue ceiling over pulse host targets. |
| `fetch.timeout_seconds` | `30.0` | Default outbound HTTP request timeout. |
| `fetch.max_redirect_hops` | `10` | Maximum same-host redirect hops followed. |
| `fetch.max_body_bytes` | `4194304` | Maximum response body bytes per regular fetch. |
| `fetch.bundle_body_max_bytes` | `67108864` | Maximum bundle body bytes per bundle fetch. |
| `fetch.source_map_body_max_bytes` | `67108864` | Maximum source-map body bytes per map fetch. |
| `fetch.default_view_limit` | `50` | Default row cap for views and selected detail groups when omitted. |
| `fetch.default_detail_group_limit` | `20` | Default row cap per host and IP detail group in the overview. |
| `fetch.default_log_tail` | `50` | Default row cap for log pages when omitted. |
| `gate.force_active` | `[]` | Exact hostnames forced to the full crawl action regardless of class. |
| `gate.force_inactive` | `[]` | Exact hostnames forced to record-only regardless of class. |
| `gate.attribution_retry_count` | `5` | DNS retry attempts during attribution resolution. |
| `gate.attribution_retry_backoff_seconds` | `2.0` | Wait between attribution resolution retries. |
| `gate.dynamic_cidrs` | `true` | Refresh dynamic proxy-edge CIDR feeds at gate start. |
| `gate.hosting_asn_orgs` | `[]` | ASN organization name substrings labeled as third-party hosting context only. |
| `catchall.probes` | `6` | Random apex probes per zone for the content catch-all baseline. |
| `catchall.max_workers` | `16` | Concurrent zone baselining workers. |
| `catchall.max_requests_per_second` | `50.0` | Probe and match fetch pacing; ceiling 50 rps. |
| `catchall.burst` | `20` | Catch-all token-bucket burst; ceiling 20. |
| `enum.enabled` | `true` | Enable wordlist path enumeration. |
| `enum.max_hosts` | `500` | Maximum hosts enumerated per run, api/graphql-tagged first. |
| `enum.max_requests` | `50000` | Total request budget per run, baseline probes included. |
| `enum.baseline_probes` | `3` | Random absent-path probes per host to calibrate the baseline; minimum 2. |
| `enum.max_body_bytes` | `2097152` | Response body cap for one enumeration request. |
| `enum.max_requests_per_second` | `50.0` | Baseline and candidate probe pacing; ceiling 50 rps. |
| `enum.burst` | `20` | Enumeration token-bucket burst; ceiling 20. |
| `enum.jitter` | `0.5` | Enumeration limiter jitter fraction. |
| `cve.nvd_pace_seconds` | `6.5` | Delay between NVD requests. |
| `cve.epss_pace_seconds` | `1.0` | Delay between EPSS requests. |
| `cve.max_products_per_pass` | `1000` | Maximum distinct products evaluated per CVE pass; unpinned products are truncated last. |
| `cve.result_cap` | `500` | Maximum CVE findings retained per pass. |
| `cve.epss_batch_size` | `500` | Maximum CVEs per EPSS lookup batch. |
| `cve.memo_ttl_hours` | `168` | Validity window for memoized per-product CVE results. |
| `logs.keep_runs` | `5` | Runs retained per target before older runs are trimmed. |
| `logs.max_entry_bytes` | `8192` | Maximum UTF-8 bytes across an agent entry's target, event, and observed text; over-cap entries are refused. |
| `logs.max_event_chars` | `75` | Maximum characters in an agent entry's event line; over-cap entries are refused. |
| `logs.max_refs` | `50` | Maximum typed evidence references per agent entry. |
| `logs.max_ref_bytes` | `2048` | Maximum UTF-8 bytes for one evidence reference kind or value. |
| `storage.max_section_records` | `5000` | Maximum rows returned by a shared view or section query; also caps bundle pulls. |
| `storage.max_blob_bytes_per_target` | `4294967296` | Total bundle and source-map blob bytes kept per target. |
| `nmap.enabled` | `true` | Enable the optional nmap port-scan lane. |
| `nmap.binary_path` | `""` | nmap executable path; empty searches PATH. |
| `nmap.extra_ports` | `[]` | TCP ports appended to the pinned port set. |
| `nmap.timeout_seconds` | `600.0` | Per-scan wall-clock budget. |
| `nmap.max_ips_per_run` | `500` | Maximum eligible IPs scanned per run. |
| `nmap.scan_type` | `"auto"` | Scan mode: `auto`, `syn`, or `connect`. |
| `render.enabled` | `true` | Enable the optional headless render lane. |
| `render.driver_path` | `""` | Playwright driver directory; empty uses the environment/default cache. |
| `render.browser_path` | `""` | Browser executable path; empty uses the driver default. |
| `render.timeout_seconds` | `600.0` | Per-render navigation and settling timeout; ceiling 600 s. |
| `render.max_renders_per_host` | `50` | Render budget per crawled host. |
| `render.max_concurrent` | `16` | Browser-wide concurrent renders; ceiling 16. |
| `render.max_requests_per_render` | `500` | Maximum fetches serviced per render; ceiling 500. |
| `render.body_bytes_cap` | `67108864` | Per-fetch and serialized-DOM byte cap; ceiling 64 MiB. |

Researcher headers are per-target data: some programs mandate researcher identification (for example HackerOne's `X-HackerOne-Research`), so pass `researcher_headers` as an array of `{ name, value }` objects on the `scout` tool.
The headers are stored with the target, reused when omitted on later runs, and ride only traffic whose host is inside that target's accepted scope, never a third-party API read.
A malformed name or value (field content is printable ASCII, space, or tab), a reserved request header name such as User-Agent, Accept, Cookie, or Host, or a duplicate name is refused with `invalid_headers`.

Hardcoded laws stay out of config (for example the RFC 7208 lookup cap, secret preview length, pinned nmap port/NSE set, and RE2-only regex); operator patterns cannot introduce catastrophic backtracking.

## Development

Before you send a patch into the wild, run the gate that takes seconds: `make check-full` runs build, vet, lint, tidy check, tests, vulncheck, and import boundaries.
It expects Go 1.26, `golangci-lint`, and `govulncheck` on PATH, and it does not care how confident you feel.

## The tree

A tour of the building, one package per floor:

```
sever/
├── go.mod, go.sum, Makefile, README.md
├── cmd/sever/         main.go entry point, service supervisor, local TUI, loopback SSH TUI, wiring.go
└── internal/
    ├── server/        eight MCP tools, target log handlers, lifecycle test, embedded doc resource
    ├── query/         shared read model: section catalog, summaries, log defaults
    ├── tui/           Bubble Tea evidence browser, themes, links, filters, sanitizer
    ├── jobs/          run lifecycle: one run per target, cancel/resume/recovery
    ├── discovery/     stage 1: subdomains, archives, DNS, mail, RDAP, search dorks
    ├── ip/            stage 2: PTR, ASN, fronting, InternetDB, RIPEstat
    ├── gate/          stage 3: classifier, six classes, scope overlay on the action
    ├── catchall/      stage 4: per-zone catch-all baselines and wall markers
    ├── surface/       stage 5: paced crawl, IP dispatch, bundle mining, doc-path probing
    ├── extract/       stateless HTML, header, and JavaScript extraction
    ├── spec/          API spec probing and parsing
    ├── enum/          signature wordlist probing
    ├── pulse/         URL and host liveness checking
    ├── pacing/        shared per-host token-bucket throttle
    ├── stagekit/      shared stage seam: progress interface and host/error helpers
    ├── render/        optional headless render lane bridged through fetch
    ├── takeover/      stage 9: one GET per candidate; dangling CNAMEs skip
    ├── nmap/          optional port scanner: 18 pinned ports, three NSE scripts
    ├── cve/           stage 10: NVD, OSV, KEV-first
    ├── fetch/         the single outbound HTTP client
    ├── scope/         pure scope matcher
    ├── cidrs/         proxy-edge CIDR feeds, cached, fail-soft
    ├── signatures/    signature tables and overlays
    ├── config/        paths, seeding, layered decode
    └── store/         per-target SQLite, permanent log, content-addressed blobs
```

## License

GPL-3.0-only.
The technology signature tables are a derived work of the Wappalyzer fingerprints, maintained upstream by [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) under GPL-3.0, and derivatives inherit the license.
The bulk secret-shape corpus comes from [gitleaks](https://github.com/gitleaks/gitleaks)' detection rules (MIT), and the embedded attribution in [NOTICE](NOTICE) carries the required notice.
The headless render lane links against playwright-go (MIT; https://github.com/mxschmitt/playwright-go); [NOTICE](NOTICE) carries the required notice.
Design also draws on the ProjectDiscovery toolset (https://github.com/projectdiscovery), courtesy rather than license, since no verbatim upstream material is knowingly included from it.
See [LICENSE](LICENSE) and [NOTICE](NOTICE) for the attribution details.
