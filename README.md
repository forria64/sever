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

Two thousand subdomains, a few staging servers that should have been retired years ago.
JavaScript bundles stuffed with routes and the occasional secret.
Dangling CNAMEs pointing at services nobody claimed.
Thousands of archived URLs, maybe one of which still answers.
The model can drive that search for an afternoon; the next session remembers nothing about the afternoon.

*SEVER* is a recon MCP server with a memory.
One `scout` call starts a multi-stage background run for one target, and the evidence piles up in that target's SQLite database as it arrives.
The same database carries the target log: pipeline events and agent `log_event` entries in one permanent, recent-first timeline.
The model is disposable.
The target's history is not.

The machine has two heads: the pipeline that goes looking, and the ledger that remembers what it found.
It speaks eight tools over stdio, so a client can start a run, slice the evidence, and write down what it tried without pretending that a chat window is a filing cabinet.

## Scope: authorized testing only

Run sever only against hosts you are authorized to test.
No exceptions.

The server performs GET requests, DNS queries, optional nmap scans, optional headless rendering, and keyless third-party API reads.
When the render lane is enabled, the browser's same-host GET requests are serviced by the same fetch client as the static crawl, share its per-host pacing and identity headers, and use the render-specific body cap; other requests are aborted.
No credentials, no keys, no shells, and no exploit payloads are involved.
The log is a local ledger on your own disk; it never submits, comments, or talks to a platform.

## Tools

The first six tools send the machine out and bring the evidence back; the last two keep the ledger.

### Recon

- `scout(domain, in_scope, out_of_scope, researcher_headers)`: starts a background run for the target and returns the run id before the first result exists.
  A duplicate call on an active run returns the existing run id and ignores new arguments; scope and headers are fixed when a run starts.
  Both scope arguments are optional, and both empty reuses the target's last accepted scope or the apex default (the target apex and its subdomains) when no scope is stored.
  `in_scope` accepts exact hostnames, `*.wildcard` patterns under the target apex, and CIDR ranges.
  A non-empty include list replaces the apex default and touches the apex only when an exact entry names it.
  `out_of_scope` carves exclusions out of either scope; exclusion always wins, accepts any shape, and an exclude naming the apex is refused.
  Out-of-scope hosts are recorded and never crawled, pulsed, takeover-tested, or scanned.
  `researcher_headers` is an optional list of `{ name, value }` identification headers stored with the target; a non-empty list replaces the stored set, while omitting it reuses the last stored set.
  They ride only requests whose host is inside the target's accepted scope.

- `list_targets()`: lists every stored target with its latest run state (`running`, `interrupted`, `completed`, `no_runs`, `error`) and freshness.
  The glance that says what the machine remembers and what is still moving.

- `target_status(domain)`: reports one target's latest run state, current stage, and the stage's `done/total` counter.
  One domain per call; this is the polling surface for progress.

- `view_target(domain, section, query, limit)`: returns SQL-backed slices over the target database.
  Sections: `summary` (default), `subdomains`, `urls`, `dns`, `ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`, `maps`, `routes`, `deps`, `forms`, `fields`, `versions`, `pulse`, `takeover`, `ports`, `mail`, `mail_records`, `cves`, `scope`, `researcher_headers`, `source_health`, `catch_all`, `crawl_health`, `delta`, `specs`, `spec_routes`, `api_versions`, `params`, `id_shapes`, `host_tags`, `grammar`, `resolution`, `headers`, `cookies`, `auth_headers`, `sinks`, `cats`, and `enum_paths`.
  The `scope` section lists accepted allowlist entries with their mode (`include`, `exclude`) and the run that set them; no rows means the apex default was in effect.
  The `researcher_headers` section lists stored header names, values, and the run that set them.
  `delta` reports what appeared or changed in the latest run, with an optional `kind` narrowing it to one kind.
  Where supported, `query` filters rows by field substring; `limit` caps the row count.

- `pull_bundles(domain, dir, query, limit, overwrite)`: writes stored JavaScript bundle and source map blobs into the local directory named by `dir` (required, no default).
  Optional `query` filters by host or URL substring and `limit` caps rows; maps land beside their bundles when the bundle is part of the same pull, and `manifest.json` maps each URL to its local path and hash.
  Existing output files and `manifest.json` are refused unless `overwrite=true`; `dir` may not contain symlink components.
  Reads stored blobs only.

- `clear_targets(domain, confirm)`: cancels the active run, then deletes the target directory, its stored blobs, and the target's memory.
  `confirm=true` is required, and `domain="all"` clears everything.
  There is no undo.

### Target log

- `logs(domain, ...)`: reads the target log, recent first.
  Filters cover `source` (`all` default, `server`, `agent`), `run`, `all_runs`, `phase`, `stage`, `level`, `scope`, `target`, `query`, `since`, and `until`; `cursor` and `limit` page the result, with `next_cursor` in the response.
  The default is the latest run's server events plus every agent entry; a target with no runs still returns its agent entries, and an empty list only when no server or agent rows match.
  Common event keys are `id`, `ts`, `source`, `run_id`, `target`, `event`, and `observed`, with `stage`/`level` on server rows and `phase`/`scope`/`refs` on agent rows.
  Server rows are curated stage outcomes and warnings; live stage progress is in `target_status`.

- `log_event(domain, phase, target, event, observed, refs)`: appends one agent entry to the target log.
  `phase` is one of due-diligence, capture, test, or report; `refs` is an optional typed `{kind, value}` evidence list.
  Scope is derived from the accepted target scope as `in-scope`, `out-of-scope`, or `passive`, and the server assigns `id` and `ts`.
  Entries over the `[logs]` byte, ref-count, or ref-field caps are refused with `invalid_input`.
  Log rows persist until `clear_targets` deletes the target.

## Optional lanes

Three optional lanes are bolted on behind config keys: wordlist enumeration, the headless render lane, and port scanning.
Disabling a lane skips it.
The render lane and port scanning also fail soft when their external dependency is missing: the run log carries a warning and the rest of the run proceeds.

- **Wordlist enumeration.** When `[enum] enabled` is on and the `[[enum_path]]` table (`signatures/base/enum-paths.toml`, extendable by operator overlays) holds candidates, the `enum` stage runs after the crawl.
  Each crawlable in-scope host is calibrated with random nonexistent paths to learn its absent-path baseline, then the candidate paths are probed against that baseline.
  Answers that differ from the baseline land in the `enum_paths` section with status, content type, body size, and baseline status.
  A dominant repeated answer is suppressed as a blanket block and logged as a warning.
  Hosts, requests, and pacing stay bounded by the `[enum]` config section.

- **Headless render.** When `[render] enabled` is on and the playwright driver plus a browser binary are installed, crawled HTML pages are rendered in a local headless browser after the static fetch.
  The rendered DOM goes through the same harvest sequence as static HTML: links, bundles, forms, tech labels, custom fields, routes, and versions.
  The per-host render budget is `[render] max_renders_per_host` (default 50), and pages beyond it stay static-only.
  Browser HTTP requests are intercepted at the context level: same-host GETs are serviced through the shared fetch client, requests to another host or another port and non-GET requests are aborted, service workers are blocked, WebSockets are closed on open, and redirect responses are never handed to the browser.
  The render lane's per-fetch and serialized-DOM cap is `[render] body_bytes_cap` (default 64 MiB).
  The browser's same-host Cookie header is replayed on bridged GETs so cookie-gated hydration sees the session the browser holds.
  WebRTC and WebTransport are disabled in the page environment, background networking is disabled at browser launch, and same-host redirects are followed inside the fetch client with a re-navigation to the terminal URL.
  Rendered pages carry a `Rendered` flag on their `pages` row.
  The lane is on by default; a missing driver or browser logs a warning and skips the lane.
  Set `[render] enabled = false` in an operator config file to disable it.

- **Port scanning.** When `[nmap] enabled` is on and nmap is on PATH (or `[nmap] binary_path` is set), eligible customer-owned non-proxied IPs are scanned on 18 pinned ports with three service-detection NSE scripts.
  Private ranges are never scanned.
  Missing nmap logs a warning and skips the lane.

## Quickstart

Five moves, no ceremony, and the target ends up with a memory.

**1. Install the binary.**

Install the latest release from GitHub:

```
go install github.com/forria64/sever/cmd/sever@latest
```

The binary lands in your GOPATH bin as `sever`.
Put that directory on PATH.

Or install from a local checkout:

```
git clone https://github.com/forria64/sever.git
cd sever
go install ./cmd/sever
```

**2. (Optional) install the render lane's driver.**

The render lane uses playwright-go, which needs a playwright driver and browser binary installed outside the sever binary.
Install the driver once with the version pinned by this repository:

```
go run github.com/mxschmitt/playwright-go/cmd/playwright@v0.6401.0 install
```

This places the driver under `~/.cache/ms-playwright-go/1.64.1` and the matching browser binaries under `~/.cache/ms-playwright/`.
`PLAYWRIGHT_DRIVER_PATH` relocates the driver, and `[render] driver_path` pins it in config.
With `[render] browser_path` empty, the lane launches the browser binary downloaded by that install; set `browser_path` to pin another executable such as a system Chrome.
Skipping this step leaves everything else working; the render lane skips with a warning in the run log.

**3. (Optional) install nmap for port scanning.**

Install nmap through your package manager (`apt install nmap`, `dnf install nmap`, `brew install nmap`, or the equivalent for your distribution) and put it on PATH.
`[nmap] binary_path` pins a non-PATH location.
Without nmap the port scan is skipped with a warning in the run log.

**4. Teach your client about it.**

Sever speaks MCP over stdio, so it plugs into whatever harness you already drive.
Add it to your client's server list:

```
{
  "mcpServers": {
    "sever": {
      "command": "sever",
      "args": []
    }
  }
}
```

**5. Start a run.**

Ask your agent to run `scout` against the target:

```
Use the sever MCP server to scout example.com for me.
```

Poll `target_status("example.com")` to watch the counter move, `logs("example.com")` for the target log, and `view_target("example.com")` for the summary when the run completes.
When something deserves to be remembered, `log_event` writes it into the same target memory; `logs` reads it back.
The next session starts from that memory instead of from zero.

The first run rewrites the base config and signature tables under `~/.config/sever/`.
That is the seeding contract working.
Operator overrides belong in separate files; see Storage below.

## Storage

One directory per target at `~/.local/share/sever/targets/<domain>/`, holding `target.db` (WAL mode) and a content-addressed `blobs/` subdirectory for the newest in-scope JavaScript bundle and source map bodies per URL.
SQLite keeps the metadata, the mined evidence, and the permanent target log.
`log_events` is never trimmed; `clear_targets` is the only eraser.
There is no cloud closet and no hidden drawer: the target directory is the whole story.
The blob budget lives under `[storage] max_blob_bytes_per_target` and the source map fetch cap under `[fetch] source_map_body_max_bytes`.

Config lives under `~/.config/sever/config/`; pattern sets live under `~/.config/sever/signatures/`.
Both follow one ownership contract: the binary owns a base layer and rewrites it unconditionally at every startup, and the operator owns everything outside it.

- `config/default.toml` is binary-owned and rewritten at startup.
  Every other `*.toml` directly under `config/` is an operator file, decoded in lexicographic order on top of the base with field-level replacement.
  A later file wins on conflicting keys, omitted keys keep the base value, and arrays replace wholesale rather than append.
  Unknown keys or sections fail startup and name the offending entries.
  An operator file placed at `config/default.toml` is overwritten by the seed rewrite.

- `signatures/base/` is binary-owned, one TOML table per file, each rewritten at startup.
  Operator overlays are `*.toml` files directly under `signatures/`; they add entries and may override a base entry by name.
  Duplicate names across overlays fail startup.
  Nested directories are ignored in both trees.

- `SEVER_CONFIG` overrides the whole config tree as a directory: `config/` and `signatures/` relocate as a unit under it.

## Tuning

Every limit is a config key, shipped with its default and a comment in the base `config/default.toml`.
Non-finite values (`nan`, `inf`) fail startup.

Researcher headers are per-target data.
Some programs mandate researcher identification (for example HackerOne's `X-HackerOne-Research`); pass `researcher_headers` as an array of `{ name, value }` objects on `scout`.
The headers are stored with the target, reused when omitted on later runs, and ride only traffic whose host is inside that target's accepted scope, never a third-party API read.
A malformed name or value (field content is printable ASCII, space, or tab), a reserved request header name such as User-Agent, Accept, Cookie, or Host, or a duplicate name is refused with `invalid_headers`.

Hardcoded laws stay out of config: the RFC 7208 10-lookup cap, the 20 DKIM selector probes, the 12-character secret preview truncation, the wildcard baseline label length, the pinned nmap port set and NSE scripts, the `utm_` dedup prefix, and the RE2-only regex rule.
Operator patterns cannot introduce catastrophic backtracking.

## Development

```
make check-full        # build, vet, lint, tidy check, tests, import boundaries
```

## The tree

```
sever/
├── go.mod               Module manifest and dependency pins.
├── go.sum               Module checksums.
├── Makefile             Check, format, and import-boundary targets.
├── README.md            This document.
├── cmd/
│   └── sever/
│       ├── main.go      Entry point: paths, seeding, recovery, stdio server.
│       └── wiring.go    Composition root.
└── internal/
    ├── server/          Eight MCP tools, target log handlers, lifecycle test, embedded doc resource.
    ├── jobs/            Run lifecycle: one run per target, cancel/resume/recovery.
    ├── scout/           Stage 1: subdomains, archives, DNS, mail, RDAP, search dorks.
    ├── ip/              Stage 2: PTR, ASN, fronting, InternetDB, RIPEstat.
    ├── gate/            Stage 3: the classifier. Six classes, scope overlay on the action.
    ├── catchall/        Stage 4: per-zone catch-all baselines and wall markers.
    ├── surface/         Stage 5: paced crawl and IP dispatch, mining bundles through extract, doc-path probing.
    ├── extract/         Stateless HTML, header, and JavaScript extraction transforms.
    ├── spec/            API spec probing and parsing with the spec stage driver.
    ├── enum/            Signature wordlist probing with the enum stage driver.
    ├── pulse/           URL and host liveness checking with the pulse stage driver.
    ├── pacing/          Shared per-host token-bucket throttle.
    ├── render/          Optional headless render lane: playwright pages bridged through fetch.
    ├── takeover/        Stage 9: one GET per candidate; dangling CNAMEs skip.
    ├── nmap/            Optional port scanner: 18 pinned ports, three NSE scripts.
    ├── cve/             Stage 10: NVD, OSV, KEV-first.
    ├── fetch/           The single outbound HTTP client.
    ├── scope/           Pure scope matcher.
    ├── cidrs/           Proxy-edge CIDR feeds, cached, fail-soft to last-good.
    ├── signatures/      Signature data: patterns, secrets, attribution, spec paths, enum paths, route parsers, bundler fingerprints, sink patterns, cat sightings.
    ├── config/          Paths, seeding, layered decode. Unknown keys fail loud.
    └── store/           One target directory per domain: SQLite DB, permanent target log, and content-addressed blobs.
```

## License

GPL-3.0-only.
The technology signature tables are a derived work of the Wappalyzer fingerprints, maintained upstream by [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) under GPL-3.0, and derivatives inherit the license.
The bulk secret-shape corpus comes from [gitleaks](https://github.com/gitleaks/gitleaks)' detection rules (MIT), and the embedded attribution in NOTICE carries the required notice.
The headless render lane links against playwright-go (MIT; https://github.com/mxschmitt/playwright-go); NOTICE carries the required notice.
Design also draws on the ProjectDiscovery toolset (https://github.com/projectdiscovery), courtesy rather than license, since no verbatim upstream material is knowingly included from it.
See LICENSE and NOTICE for the attribution details.
