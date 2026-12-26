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
You know the shape of it: two thousand subdomains, a few staging servers that should have been retired years ago, JavaScript bundles stuffed with routes and the occasional secret, dangling CNAMEs pointing at services nobody claimed, and thousands of archived URLs with maybe one survivor.
The model can drive that search for an afternoon; the next session remembers nothing about the afternoon.

*SEVER* is a web security recon MCP server with a memory: one `scout` call starts a multi-stage background run for one target, and the evidence piles up in that target's SQLite database as it arrives.
The same database carries the target log: pipeline events and agent `log_event` entries in one permanent, recent-first timeline.

**The model is disposable. The target's history is not.**

The machine has two heads: the pipeline that goes looking, and the ledger that remembers what it found.
It speaks eight tools over stdio, so a client can start a run, slice the evidence, and write down what it tried without pretending that a chat window is a filing cabinet.

## Scope: Fear and Greed, Contained

Run sever only against hosts you are authorized to test in web security work: a declared bug bounty scope or an explicit engagement; no exceptions, no loopholes, and no "the staging box looked lonely" defense.
It maps the web surface (HTTP, JavaScript, API specs, forms, endpoints, secrets, DNS, attribution) with GETs, DNS queries, keyless third-party API reads, optional headless rendering, and optional nmap scans; no credentials, no keys, no shells, no exploit payloads, and a local ledger that never phones a platform.
This is a scout with binoculars, not a burglar with a crowbar, and the day it becomes the latter is the day you should build your own automation instead.

## Quickstart: five moves and the target has a memory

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

The first run rewrites the base config and signature tables under `~/.config/sever/`; that is the seeding contract working, not a bug.

To log a finding:

```
Log the test finding on staging.example.com: /debug answered 200 over plain HTTP with a stack trace and config dump, no login. Note what you sent so the next session does not repeat the trip.
```

## The eight tools

Eight tools, one notebook: the first six send the machine out and bring the evidence back or burn it down, and the last two keep the ledger.
The author stopped at eight because a ninth would have required a table of contents.
Every refused or failed call returns `status` (`refused` or `failed`), a closed-vocabulary `reason` (`invalid_domain`, `invalid_scope`, `invalid_headers`, `invalid_dir`, `invalid_input`, `invalid_vocabulary`, `unknown_section`, `confirm_required`, `no_runs`, `internal`), and a human-readable `message`; branch on the fields and never parse the prose, because failure messages stay generic while the full cause goes to the server log.
The embedded `doc://sever/usage` MCP resource carries the full client contract: every tool, section, delta kind, filter, and refusal rule.

| Tool | What it does |
|---|---|
| `scout(domain, in_scope, out_of_scope, researcher_headers)` | Starts a background run and returns the run id before the first result exists; `status` is `started` for a new run or `existing` when a duplicate call on an active run returns the existing run id and ignores new arguments. Scope and headers are fixed at run start: `in_scope` takes exact hostnames, `*.wildcard` patterns under the target apex, and CIDRs (non-empty replaces the apex default, so the apex is touched only when an exact entry names it); `out_of_scope` carves exclusions, exclusion wins, and an apex exclusion is refused; both empty reuses the last accepted scope or the apex default. `researcher_headers` stores per-target `{ name, value }` headers that ride only in-scope traffic. Out-of-scope hosts are recorded and never crawled, pulsed, takeover-tested, or scanned. |
| `list_targets()` | Lists stored targets with their latest state (`running`, `interrupted`, `completed`, `no_runs`, `error`) and freshness: the glance that says what the machine remembers and what is still moving. |
| `target_status(domain)` | Reports one target's latest state, current stage, and `done/total`; one domain per call, and this is the polling surface for progress, not a place to spin. |
| `view_target(domain, section, query, limit)` | Returns SQL-backed slices; `summary` is the default, `query` filters rows where supported, and `limit` caps rows. `scope` lists accepted allowlist entries with mode (`include`, `exclude`) and setter run (no rows means the apex default); `researcher_headers` lists stored names, values, and setter run; `delta` reports what appeared or changed in the latest run and optional `kind` narrows it to one delta kind (unknown kind returns empty rows). |
| `pull_bundles(domain, dir, query, limit, overwrite)` | Writes stored JavaScript bundle and source map blobs into `dir` (required, no default, may not itself be a symlink while symlinked ancestors resolve); `query` filters by host or URL substring, `limit` caps rows, maps land beside bundles when pulled together, and `manifest.json` maps each URL to its local path and hash. Existing output and `manifest.json` are refused unless `overwrite=true`; reads stored blobs only. |
| `clear_targets(domain, confirm)` | Cancels the active run, then deletes the target directory, stored blobs, and target memory (`domain="all"` clears everything); `confirm=true` is required and there is no undo. |
| `logs(domain, ...)` | Reads the target log recent first across `source` (`all` default, `server`, `agent`), `run`, `all_runs`, `phase`, `stage`, `level`, `scope`, `target`, `query`, `since`, and `until`, paged with `cursor`/`limit` and `next_cursor` in the response. Defaults to latest-run server events plus every agent entry; a target with no runs still returns agent entries, and an empty list only when no server or agent rows match. Common keys are `id`, `ts`, `source`, `run_id`, `target`, `event`, and `observed` (`stage`/`level` on server rows, `phase`/`scope`/`refs` on agent rows); server rows are curated outcomes and warnings while live progress lives in `target_status`. |
| `log_event(domain, phase, target, event, observed, refs)` | Appends one agent entry (`phase`: `due-diligence`, `capture`, `test`, or `report`; optional typed `{kind, value}` refs). Scope derives as `in-scope`, `out-of-scope`, or `passive`; the server assigns `id` and `ts`; entries over the `[logs]` byte, ref-count, or ref-field caps are refused with `invalid_input`; rows persist until `clear_targets` deletes the target. |

`view_target` sections, laid out so you can find one without a machete:

```
summary  subdomains  urls  dns  ips  pages  docs  bundles  endpoints
secrets  maps  routes  deps  forms  fields  versions  pulse  takeover
ports  mail  mail_records  cves  scope  researcher_headers  source_health
catch_all  crawl_health  delta  specs  spec_routes  api_versions  params
id_shapes  host_tags  grammar  resolution  headers  cookies  auth_headers
sinks  cats  enum_paths
```

Delta kinds:

```
subdomain  live  page_new  page_changed  bundle_new  bundle_changed
secret  endpoint  takeover_new  takeover_changed  pulse_new  pulse_changed
spec_new  param_new  id_shape_new  tag_new  auth_header_new  sink_new
cat_new  enum_path_new
```

## The pipeline: ten stages and one notebook

One `scout` call drives ten stages in fixed order, each writing into the same database and reporting progress through the same `done/total` counter; stages fail soft per host (the error is logged and the run keeps walking), only a gate failure aborts the run, and cancellation stops it while keeping every partial result already on disk.

| # | Stage | What it does |
|---|---|---|
| 1 | `scout` | passive fan-out: subdomain enumeration, search-engine dorks, archive URLs, DNS sweep and wildcard baseline, mail posture, RDAP; sources upsert incrementally. |
| 2 | `ip` | attribution via PTR, Cymru ASN, Cloudflare fronting, Shodan InternetDB, and RIPEstat expansion; typed NXDOMAIN lands as `nxdomain`, other failures or empty answers as `error`, and only `resolves` addresses proceed. |
| 3 | `gate` | a pure, fail-closed classifier maps each host to a class, then the policy layer maps class, config, and scope to an action; the classifier never produces `catchall`. |
| 4 | `catchall` | per-zone HTTP content baseline from randomized probes; wall-consistent responses never enter the baseline, matching hosts demote to `catchall` (`record`, never crawled), one representative per zone stays crawlable, and the stage fails open. |
| 5 | `surface` | crawls crawlable hosts and mines bundles through per-IP dispatch with a tarpit failure ledger and optional retry pass, per-page evidence, optional render lane, truncation accounting, and optional nmap. |
| 6 | `spec` | probes signature-listed API spec and doc paths, parses OpenAPI/Swagger, records only 2xx bodies that parse as the declared kind, and tags the host `api`. |
| 7 | `enum` | signature wordlist path enumeration against a calibrated absent-path baseline; differential hits are stored, a dominant repeated answer is suppressed as a blanket block with a warn, 429 stops the pass, a wall stops the host, and scope is rechecked per host. |
| 8 | `pulse` | probes archived URLs for liveness, gives unknown-class hosts a fallback probe, and re-tests crawl-failed hosts so dormancy is evidence. |
| 9 | `takeover` | one GET per viable fingerprint candidate; `nxdomain` candidates skip the GET and stay unconfirmed. |
| 10 | `cve` | paced pass over the merged product inventory, memoized per product. |

Run states are `running`, `interrupted`, and `completed`; `interrupted` means the process died mid-run and the next `scout` resumes it, and `done/total` is the active stage's counter that reads zero before work is reported or after completion.

## Optional lanes: three hatches behind config keys

Wordlist enumeration, headless rendering, and port scanning are config-gated and enabled by default in the base config; disabling a lane skips it, and a missing external dependency makes the lane skip loudly with a run-log warn and a nil stage error.

- **Wordlist enumeration.** When `[enum] enabled` is on and the `[[enum_path]]` table (`signatures/base/enum-paths.toml`, extendable by operator overlays) holds candidates, the `enum` stage runs after the crawl: each crawlable in-scope host is calibrated with random nonexistent paths to learn its absent-path baseline, candidates are probed against that baseline, answers that differ land in `enum_paths` with status, content type, body size, and baseline status, and a dominant repeated answer is suppressed as a blanket block and logged as a warning while hosts, requests, and pacing stay bounded by the `[enum]` config section.
- **Headless render.** When `[render] enabled` is on and the playwright driver plus a browser binary are installed, crawled HTML pages are rendered in a local headless browser after the static fetch, and the rendered DOM goes through the same harvest sequence as static HTML (links, bundles, forms, tech labels, custom fields, routes, versions).
  The per-host budget is `[render] max_renders_per_host` (default 50) with pages beyond it staying static-only, and the per-fetch and serialized-DOM cap is `[render] body_bytes_cap` (default 64 MiB).
  Browser HTTP is intercepted at the context level: same-host GETs are serviced through the shared fetch client, requests to another host or port and non-GET requests are aborted, service workers are blocked, WebSockets are closed on open, and redirect responses are never handed to the browser; the browser's same-host Cookie header is replayed on bridged GETs, WebRTC and WebTransport are disabled, background networking is disabled at launch, and same-host redirects are followed inside the fetch client with a re-navigation to the terminal URL.
  Rendered pages carry a `Rendered` flag on their `pages` row; set `[render] enabled = false` in an operator config file to disable the lane.
- **Port scanning.** When `[nmap] enabled` is on and nmap is on PATH (or `[nmap] binary_path` is set), eligible customer-owned non-proxied IPs are scanned on 18 pinned ports with three service-detection NSE scripts, and private ranges are never scanned.

## Storage: the ledger and its closets

One directory per target at `~/.local/share/sever/targets/<domain>/` holds `target.db` (WAL mode, pure-Go SQLite) and a content-addressed `blobs/` subdirectory for the newest in-scope JavaScript bundle and source map bodies per URL; legacy flat database layouts migrate on open.
SQLite keeps the metadata, the mined evidence, and the permanent target log: `log_events` is never trimmed, `clear_targets` is the only eraser, and there is no cloud closet and no hidden drawer because the target directory is the whole story.
The blob budget lives under `[storage] max_blob_bytes_per_target`, the source map fetch cap under `[fetch] source_map_body_max_bytes`, and dynamic proxy CIDR feed caches under `~/.local/share/sever/cidrs/` with atomic writes and corrupt-cache refetch.

Config lives under `~/.config/sever/config/` and pattern sets under `~/.config/sever/signatures/`; both follow one ownership contract: the binary owns a base layer and rewrites it unconditionally at every startup, and the operator owns everything outside it.

- `config/default.toml` is binary-owned and rewritten at startup, while every other `*.toml` directly under `config/` is an operator file decoded in lexicographic order on top of the base with field-level replacement (later wins, omitted keys keep the base value, arrays replace wholesale); unknown keys or sections fail startup and name the offending entries, and an operator file at `config/default.toml` is overwritten by the seed rewrite.
- `signatures/base/` is binary-owned, one TOML table per file rewritten at startup; operator overlays are `*.toml` files directly under `signatures/` that add entries and may override a base entry by name, duplicate names across overlays fail startup, and nested directories are ignored in both trees.
- `SEVER_CONFIG` overrides the whole config tree as a directory, relocating `config/` and `signatures/` as a unit under it.

## Tuning: every limit is a config key

Every limit is a config key, shipped with its default and a comment in the base `config/default.toml`; non-finite values (`nan`, `inf`) fail startup, because the machine does not enjoy surprises.

Researcher headers are per-target data: some programs mandate researcher identification (for example HackerOne's `X-HackerOne-Research`), so pass `researcher_headers` as an array of `{ name, value }` objects on `scout`.
The headers are stored with the target, reused when omitted on later runs, and ride only traffic whose host is inside that target's accepted scope, never a third-party API read.
A malformed name or value (field content is printable ASCII, space, or tab), a reserved request header name such as User-Agent, Accept, Cookie, or Host, or a duplicate name is refused with `invalid_headers`.

Hardcoded laws stay out of config: the RFC 7208 10-lookup cap, the 20 DKIM selector probes, the 12-character secret preview truncation, the wildcard baseline label length, the pinned nmap port set and NSE scripts, the `utm_` dedup prefix, and the RE2-only regex rule; operator patterns cannot introduce catastrophic backtracking.

## Development

Before you send a patch into the wild, run the gate that takes seconds: `make check-full` runs build, vet, lint, tidy check, tests, and import boundaries.
It expects Go 1.26 and `golangci-lint` on PATH, and it does not care how confident you feel.

## The tree

A tour of the building, one package per floor:

```
sever/
├── go.mod, go.sum, Makefile, README.md
├── cmd/sever/         main.go entry point (paths, seeding, recovery, stdio server), wiring.go composition root
└── internal/
    ├── server/        eight MCP tools, target log handlers, lifecycle test, embedded doc resource
    ├── jobs/          run lifecycle: one run per target, cancel/resume/recovery
    ├── scout/         stage 1: subdomains, archives, DNS, mail, RDAP, search dorks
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
