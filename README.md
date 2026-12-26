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

A recon engagement starts with a large, noisy surface.

Two thousand subdomains, some staging servers that should have been retired years ago.
JavaScript bundles full of routes, endpoints, and occasionally secrets.
Dangling CNAMEs pointing at services nobody claimed.
Thousands of archived URLs, maybe one of which still answers.

Digging through that with disconnected CLI tools loses state between steps, produces tens of thousands of lines of raw output, and buries the finding in the noise.

*SEVER* exists to collect that evidence in one place.

It is a recon MCP server: seven tools over stdio.
One `scout` call starts a multi-stage background run per target, and results accumulate incrementally in a per-target SQLite database.
The model spends its context on analysis instead of tool orchestration, and the operator reads structured slices instead of raw stdout.

## Scope: authorized testing only

Run sever only against hosts you are authorized to test.
No exceptions.

The server performs GET requests, DNS queries, optional nmap scans, optional headless rendering, and keyless third-party API reads.
When the render lane is enabled, the browser's same-host GET requests are serviced by the same fetch client as the static crawl, share its per-host pacing and identity headers, and use the render-specific body cap; other requests are aborted.
No credentials, no keys, no shells, and no exploit payloads are involved.

## The seven tools

- `scout(domain, in_scope, out_of_scope)`: starts a background run for the target and returns the run id before the first result exists.
  A duplicate call on an active run returns the existing run id and ignores new scope arguments; scope is fixed when a run starts.
  Both scope arguments are optional, and both empty reuses the target's last accepted scope or the apex default (the target apex and its subdomains) when no scope is stored.
  `in_scope` accepts exact hostnames, `*.wildcard` patterns under the target apex, and CIDR ranges.
  A non-empty include list replaces the apex default and touches the apex only when an exact entry names it.
  `out_of_scope` carves exclusions out of either scope; exclusion always wins, accepts any shape, and an exclude naming the apex is refused.
  Out-of-scope hosts are recorded and never crawled, pulsed, takeover-tested, or scanned.

- `list_targets()`: lists every stored target with its latest run state (`running`, `interrupted`, `completed`) and freshness.

- `target_status(domain)`: reports one target's latest run state, current stage, and the stage's `done/total` counter.
  One domain per call; this is the polling surface for progress.

- `view_target(domain, section, query, limit)`: returns SQL-backed slices over the target database.
  Sections: `summary` (default), `subdomains`, `urls`, `dns`, `ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`, `maps`, `routes`, `deps`, `forms`, `fields`, `versions`, `pulse`, `takeover`, `ports`, `mail`, `mail_records`, `cves`, `scope`, `source_health`, `catch_all`, `crawl_health`, `delta`, `specs`, `spec_routes`, `api_versions`, `params`, `id_shapes`, `host_tags`, `grammar`, `resolution`, `headers`, `cookies`, `auth_headers`, `sinks`, `cats`, and `enum_paths`.
  The `scope` section lists accepted allowlist entries with their mode (`include`, `exclude`) and the run that set them; no rows means the apex default was in effect.
  `delta` reports what appeared or changed in the latest run, with an optional `kind` narrowing it to one kind.
  Where supported, `query` filters rows by field substring; `limit` caps the row count.

- `logs(domain, run, stage, level, tail)`: returns run log events with filters for run, stage, and level.
  Tail defaults to the newest 50 events.

- `pull_bundles(domain, dir, query, limit)`: writes stored JavaScript bundle and source map blobs into the local directory named by `dir` (required, no default).
  Optional `query` filters by host or URL substring and `limit` caps rows; maps land beside their bundles when the bundle is part of the same pull, and `manifest.json` maps each URL to its local path and hash.
  Reads stored blobs only.

- `clear_targets(domain, confirm)`: cancels the active run, then deletes the target directory and its stored blobs.
  `confirm=true` is required, and `domain="all"` clears everything.
  There is no undo.

## Optional lanes

Three lanes are config-gated: wordlist enumeration, the headless render lane, and port scanning.
Disabling a lane skips it.
The render lane and port scanning also fail soft when their external dependency is missing: the run log carries a warning and the rest of the run proceeds.

- **Wordlist enumeration.** When `[enum] enabled` is on and the `[[enum_path]]` table (`signatures/base/enum-paths.toml`, extendable by operator overlays) holds candidates, the `enum` stage runs after the crawl.
  Each crawlable in-scope host is calibrated with random nonexistent paths to learn its absent-path baseline, then the candidate paths are probed against that baseline.
  Answers that differ from the baseline land in the `enum_paths` section with status, content type, body size, and baseline status.
  A dominant repeated answer is suppressed as a blanket block and logged as a warning.
  Hosts, requests, and pacing stay bounded by the `[enum]` config section.

- **Headless render.** When `[render] enabled` is on and the playwright driver plus a browser binary are installed, crawled HTML pages are rendered in a local headless browser after the static fetch.
  The rendered DOM goes through the same harvest sequence as static HTML: links, bundles, forms, tech labels, custom fields, routes, and versions.
  The per-host render budget is `[render] max_renders_per_host` (default 5), and pages beyond it stay static-only.
  Browser HTTP requests are intercepted at the context level: same-host GETs are serviced through the shared fetch client, requests to another host or another port and non-GET requests are aborted, service workers are blocked, WebSockets are closed on open, and redirect responses are never handed to the browser.
  The render lane's per-fetch and serialized-DOM cap is `[render] body_bytes_cap` (default 16 MiB).
  The browser's same-host Cookie header is replayed on bridged GETs so cookie-gated hydration sees the session the browser holds.
  WebRTC and WebTransport are disabled in the page environment, background networking is disabled at browser launch, and same-host redirects are followed inside the fetch client with a re-navigation to the terminal URL.
  Rendered pages carry a `Rendered` flag on their `pages` row.
  The lane is on by default; a missing driver or browser logs a warning and skips the lane.
  Set `[render] enabled = false` in an operator config file to disable it.

- **Port scanning.** When `[nmap] enabled` is on and nmap is on PATH (or `[nmap] binary_path` is set), eligible customer and proxy IPs are scanned on 18 pinned ports with three service-detection NSE scripts.
  Private ranges are never scanned.
  Missing nmap logs a warning and skips the lane.

## Quickstart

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

Poll `target_status("example.com")` to watch the counter move, `logs("example.com")` for run log events, and `view_target("example.com")` for the summary when the run completes.

The first run rewrites the base config and signature tables under `~/.config/sever/`.
That is the seeding contract working.
Operator overrides belong in separate files; see Storage below.

## Storage

One directory per target at `~/.local/share/sever/targets/<domain>/`, holding `target.db` (WAL mode) and a content-addressed `blobs/` subdirectory for the newest in-scope JavaScript bundle and source map bodies per URL.
SQLite keeps the metadata and mined evidence.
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

Identity headers are an operator concern.
Some programs mandate researcher identification (for example HackerOne's `X-HackerOne-Research`), and the config takes an array of `{ name, value }` tables under `[identity] headers` in a separate operator file.
The headers ride only traffic whose host belongs to a live target apex, never a third-party API read.
A malformed name or value, control characters in the value, or a non-token name fails startup.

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
    ├── server/          Seven MCP tools, lifecycle test, embedded doc resource.
    ├── jobs/            Run lifecycle: one run per target, cancel/resume/recovery.
    ├── scout/           Stage 1: subdomains, archives, DNS, mail, RDAP, search dorks.
    ├── ip/              Stage 2: PTR, ASN, fronting, InternetDB, RIPEstat.
    ├── gate/            Stage 3: the classifier. Six classes, scope overlay on the action.
    ├── catchall/        Stage 4: per-zone catch-all baselines and wall markers.
    ├── surface/         Stage 5: crawl and mine bundles, secrets, forms, specs, and tags; API spec probing; wordlist enumeration; pulse.
    ├── render/          Optional headless render lane: playwright pages bridged through fetch.
    ├── takeover/        Stage 9: one GET per candidate; dangling CNAMEs skip.
    ├── nmap/            Optional port scanner: 18 pinned ports, three NSE scripts.
    ├── cve/             Stage 10: NVD, OSV, KEV-first.
    ├── fetch/           The single outbound HTTP client.
    ├── scope/           Pure scope matcher.
    ├── cidrs/           Proxy-edge CIDR feeds, cached, fail-soft to last-good.
    ├── signatures/      Signature data: patterns, secrets, attribution, spec paths, enum paths, route parsers, bundler fingerprints, sink patterns, cat sightings.
    ├── config/          Paths, seeding, layered decode. Unknown keys fail loud.
    └── store/           One target directory per domain: SQLite DB plus content-addressed blobs.
```

## License

GPL-3.0-only.
The technology signature tables are a derived work of the Wappalyzer fingerprints, maintained upstream by [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) under GPL-3.0, and derivatives inherit the license.
The bulk secret-shape corpus comes from [gitleaks](https://github.com/gitleaks/gitleaks)' detection rules (MIT), and the embedded attribution in NOTICE carries the required notice.
The headless render lane links against playwright-go (MIT; https://github.com/mxschmitt/playwright-go); NOTICE carries the required notice.
Design also draws on the ProjectDiscovery toolset (https://github.com/projectdiscovery), courtesy rather than license, since no verbatim upstream material is knowingly included from it.
See LICENSE and NOTICE for the attribution details.
