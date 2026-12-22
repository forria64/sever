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

Every bug bounty starts the same way.

You pick a target, and the target immediately buries you.

Two thousand subdomains, half of them staging servers that should have died in 2019,
a JavaScript bundle the size of a phone book leaking half a password, 
a dangling CNAME pointing at a service somebody forgot to claim, 
and four thousand lines of archive URLs where maybe, *maybe*, 
one path still answers.

The old workflow for digging through this was seventeen tools chained with
pipes, grep, and prayers: run subfinder, pipe to httpx, pipe to
something else, lose the output of step two, re-run everything, and
twelve hours later you have forty thousand lines of raw stdout and a
headache, and the actual finding was in line 38,113.

*SEVER* exists because that workflow is *insane*.

It is a recon MCP server: seven tools over stdio, one call starts a
multi-stage background run per target, and the machine does the
bleeding and sweating while the agent sleeps. Then it hands it a database of
organized evidence.

A faucet instead of a firehose. The model driving it spends its
budget on judgment instead of tool-call choreography. You spend yours
on the finding instead of swarm management.

## Scope: Fear and Greed, Contained

I begin with this, because it matters:
run only against hosts you are authorized to test. No exceptions.

The server performs GET requests, DNS queries, optional nmap scans,
and keyless third-party API reads.

This is a scout with binoculars, not a burglar with a crowbar, 
and the day it becomes the latter is the day you should
build your own automation instead.

## The seven tools

Everything you will ever need. Nothing else exists. Seven is a
feature; the tools your agent can't remember are the tools it will not use.

- `scout(domain)`: one call and the thing is already moving. The run
  id comes back before a single result exists, which reads like a con
  the first time. It is not a con. Results pile up in the dark while
  you do something that pays better, and the machine does not care
  whether you are watching. A duplicate call on an active run returns
  the run id you already had, and its scope arguments go in the bin;
  scope is fixed when the run starts, so cancel it first if you want
  it different. Both scope arguments are optional, and both empty
  reuses the target's last accepted scope, or the apex default (the
  target apex and all its subdomains) when nothing is stored.

- `scout(domain, in_scope)`: the allowlist. Exact hostnames and
  `*.wildcard` patterns must live under the target apex, because an
  allowlist that can widen past the target is not an allowlist, it is
  a rumor with a wildcard in it. CIDR ranges may name any range. A
  narrow include trades breadth for precision: everything under the
  apex that you did not name stops existing as far as touching goes,
  and the record keeps the receipt.
  The apex itself is touched only when an exact entry names it.

- `scout(domain, out_of_scope)`: the carve-out. Holes punched out of
  the allowlist or the apex default, and exclusion always wins - the
  shape every real program publishes is a wildcard on the scope line
  and six subdomains scratched off it by hand. Anything out-of-scope
  is recorded and never touched: no crawl, no pulse, no takeover
  test, no port scan, and no synthesized probe under an excluded
  wildcard branch. Excludes accept any shape, because they can only
  shrink the blast radius; trust that the way you trust a locked
  door you have tested yourself: once, hard, and then stop worrying.

- `list_targets()`: every stored target with its latest run state
  (`running`, `interrupted`, `completed`) and freshness. The glance
  that says which targets exist and which need polling.

- `target_status(domain)`: one target's latest run status: state,
  stage, and the stage's `done/total` counter. One domain per call;
  the polling surface for progress, at a fraction of the context cost
  of listing everything.

- `view_target(domain, section, query, limit)`: SQL-backed slices over
  the target database: `summary` (default), `subdomains`, `urls`,
  `dns`, `ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`,
  `maps`, `routes`, `deps`, `forms`, `fields`, `versions`, `pulse`,
  `takeover`, `ports`, `mail`, `mail_records`, `cves`, `scope`,
  `source_health`, `catch_all`, `crawl_health`, `delta`, `specs`,
  `spec_routes`, `api_versions`, `params`, `id_shapes`, `host_tags`,
  `grammar`, `resolution`, `headers`, `cookies`, `auth_headers`,
  `sinks`, `cats`, `enum_paths`. The `scope`
  section lists the accepted allowlist entries with their mode
  (`include`, `exclude`) and the run that set them; no rows means the
  apex default was running, which is worth knowing before you
  promise anybody the sweep was scoped. `delta` reports what appeared
  or changed in the latest run, with an optional `kind` narrowing it
  to one kind. Start with the summary; drill when it earns it.

- `logs(domain, run, stage, level, tail)`: run log events with
  filters. The gate decisions, the degradations, the stalls, all in
  here. Tail defaults to the newest 50.

- `pull_bundles(domain, dir, query, limit)`: writes stored JavaScript
  bundle and source map blobs into the local directory named by `dir`
  (required, no default). Optional `query` filters by host or URL
  substring and `limit` caps rows; maps land beside their bundles when
  the bundle is part of the same pull, and `manifest.json` maps each
  URL to its local path and hash. Reads stored blobs only.

- `clear_targets(domain, confirm)`: cancels the active run, then
  deletes the target directory and its stored blobs. `confirm=true`
  required, `domain="all"` clears everything. There is no undo, no
  trash can, no heartfelt apology.
  Think first.

The wordlist lane is signature data, not a tool argument: `scout`
runs an `enum` stage after the crawl when `[enum] enabled` is on and
the `[[enum_path]]` table (`signatures/base/enum-paths.toml`, extended
by operator overlays) holds candidates. Each crawlable in-scope host
is probed against a calibrated absent-path baseline, and answers that
differ from the baseline land in the `enum_paths` section; hosts,
requests, and pacing stay bounded by the `[enum]` config section.

## Quickstart

The whole affair takes three moves.

**1. Get the thing.**

One line, straight off GitHub. No clone, no ceremony:

```
go install github.com/forria/sever/cmd/sever@latest
```

The binary lands in your GOPATH bin as `sever`. Make sure that
directory is on PATH, or the next step is talking to a ghost.

The long way, if you like your source where you can see it:

```
git clone https://github.com/forria/sever.git
cd sever
go install ./cmd/sever
```

**2. Teach your client about it.**

Sever speaks MCP over stdio, so it plugs into whatever harness you
already drive. Add it to your client's server list:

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

**3. Point it at your target and let go of the wheel.**

Tell your agent something to this extent:

```
`Ello there, love. Could you please use sever mcp to scout example.com for me?
```

Let your agent poll `target_status("example.com")` to watch the
counter move, `logs("example.com")` when you want the gory details, and
`view_target("example.com")` for the summary when it's done.

First run rewrites the base config and signature tables under
`~/.config/sever/`. That is the seeding working, not somebody rooting
your machine. You do not need to touch it. You should never need to
touch it. The day you want operator overrides, read the Storage section
below and edit the dirs with a steady hand.

## Storage

One directory per target at
`~/.local/share/sever/targets/<domain>/`, holding `target.db` (WAL mode)
and a content-addressed `blobs/` subdirectory for the newest in-scope
JavaScript bundle and source map bodies per URL. SQLite keeps the
metadata and mined evidence, queryable, sliced, yours; the blob budget
lives under `[storage] max_blob_bytes_per_target` and the source map
fetch cap under `[fetch] source_map_body_max_bytes`.

Config lives under `~/.config/sever/config/`; pattern sets under
`~/.config/sever/signatures/`. Both follow one ownership contract: the
binary owns a base layer and rewrites it unconditionally at every
startup, the operator owns everything outside it.

- `config/default.toml` is binary-owned and rewritten at startup.
  Every other `*.toml` directly under `config/` is an operator file,
  decoded in lexicographic order on top of the base with field-level
  replacement: a later file wins on conflicting keys, keys it omits
  keep the base value, and arrays replace wholesale rather than
  append. An operator file placed at `config/default.toml` is silently
  overwritten. That is the base contract working, not a bug.

- `signatures/base/` is binary-owned, one TOML table per file, 
  each rewritten at startup. Operator overlays are `*.toml` files 
  directly under `signatures/`: they add entries and may override 
  a base entry by name, duplicate names across overlays fail startup.
  Nested directories are ignored in both trees.

- `SEVER_CONFIG` overrides the whole config tree as a directory:
  `config/` and `signatures/` relocate as a unit under it.

## Tuning

Every limit is a config key, shipped with its default and a comment in
the base `config/default.toml`. Non-finite values (`nan`, `inf`) fail
startup.

Identity headers are an operator concern, and the honest kind: some
platforms mandate researcher identification (HackerOne's
`X-HackerOne-Research` is the one everybody meets first), and the
config takes an array of `{ name, value }` tables under
`[identity] headers` in a separate operator file. The base
`config/default.toml` is rewritten at every startup, so an operator
file placed at `config/default.toml` is silently overwritten; name
yours anything else. The headers ride only traffic whose host belongs
to a live target apex, never a third-party API read. Your name
follows your own probes and nothing else, which is the entire point
of the arrangement. A malformed name or value, control characters in
the value, a non-token name, fails startup, loudly, because a header
that corrupts a request line is the sort of thing you want to find
out about before the run, not during it.

Hardcoded laws stay out of config: the RFC 7208 10-lookup cap, the 20
DKIM selector probes, the 12-character secret preview truncation, the
wildcard baseline label length, the pinned nmap port set and NSE
scripts, the `utm_` dedup prefix, and the RE2-only regex rule
(operator patterns cannot introduce catastrophic backtracking). These
are physics, not preferences. Every hardcoded law in this file earned
its place the same way: somebody measured the cost of not having it.

## Development

```
make check-full        # the quality gate
```

Everything in the Makefile was written to outlive its author. The least you can
do is read it.

## The tree

```
sever/
├── go.mod               The manifest. Everything this animal eats, in pins.
├── go.sum               Checksums. Trust nobody. Verify every stranger.
├── Makefile             Four commands keeping the circus from eating itself.
├── README.md            This document. You are reading it.
├── cmd/
│   └── sever/
│       ├── main.go      The ignition switch: paths, seeding, recovery, stdio.
│       └── wiring.go    The composition root. Wired once, wired right.
└── internal/
    ├── server/          Seven tools. SEVEN. Handlers plus the lifecycle test and the embedded doc resource.
    ├── jobs/            Lifecycle: one run per target, cancel/resume/recovery.
    ├── scout/           Stage 1: subdomains, archives, DNS, mail, RDAP, search dorks. Ears.
    ├── ip/              Stage 2: PTR, ASN, fronting, InternetDB, RIPEstat.
    ├── gate/            Stage 3: the classifier. Six classes, scope overlay on the action.
    ├── catchall/        Stage 4: per-zone catch-all baselines; hall of mirrors filtered.
    ├── surface/         Stage 5: crawl, mine bundles, secrets, forms, specs, and tags; probe API specs; wordlist enumeration; pulse archives.
    ├── takeover/        Stage 7: one GET per candidate; dangling CNAMEs skip.
    ├── nmap/            Optional lane C: 18 pinned ports, three NSE scripts.
    ├── cve/             Stage 8: NVD, OSV, KEV-first. Where the bodies are.
    ├── fetch/           The one door for outbound HTTP. No side doors. Ever.
    ├── scope/           The pure scope matcher. The bouncer does not take bribes.
    ├── cidrs/           Proxy-edge CIDR feeds, cached, fail-soft to last-good.
    ├── signatures/      The data layer: patterns, secrets, attribution, spec paths, enum paths, route parsers, bundler fingerprints, sink patterns, cat sightings.
    ├── config/          Paths, seeding, layered decode. Unknown keys fail loud.
    └── store/           One target directory per domain: SQLite DB plus content-addressed blobs.
```

## License

GPL-3.0-only, and not as a fashion choice. The technology signature
tables are a derived work of the Wappalyzer fingerprints, maintained
upstream by [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer)
under GPL-3.0. Derivatives inherit the license. Forks of sever stay
open; that is the deal the upstream data came with, and sever keeps
it. The bulk secret-shape corpus comes from
[gitleaks](https://github.com/gitleaks/gitleaks)' detection rules
(MIT); the embedded attribution in NOTICE carries the required notice.
Design also draws on the ProjectDiscovery toolset
(https://github.com/projectdiscovery), courtesy rather than license,
since no verbatim upstream material is knowingly included from it.
See LICENSE and NOTICE for the attribution details.

## Roadmap

Got a few tricks left up my sleeve. :b

1. **Headless JS render lane.** The crawl parses static HTML, and a
   SPA that builds its navigation client-side is a locked door to it.
   Bundle mining compensates (routes, endpoints, form leads pulled
   out of the JavaScript) but nothing executes the page and watches
   the links appear. A config-gated lane modeled on the nmap pattern:
   browser binary missing means the lane skips loudly, off unless
   enabled. Heaviest item on the list, new dependency class, ships
   last. Some doors you leave shut until you are sure you want to open
   them.