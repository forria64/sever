```
*******************************************
* ┌╦═══╦┐ ┌╦═══╦┐ ┌╦   ╦┐ ┌╦═══╦┐ ┌╦═══╦┐ *
* └╩═══╦┐ ├╬══    │╚╗ ╔╝│ ├╬══    │╠══╦╩┘ *
* └╩═══╩┘ └╩═══╩┘ └─╚═╝─┘ └╩═══╩┘ └╩  ╚═┘ *
* ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~ *
*  Probe once, and let the sweep unfold,  *
*  Five classes split all kin from mold;  *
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

It is a recon MCP server: five tools over stdio, one call starts a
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

## The five tools

Everything you will ever need. Nothing else exists. Five is a
feature; the tools your agent can't remember are the tools it will not use.

- `probe(domain)`: starts a background run for the target and returns
  the run id immediately, before a single result exists. That is the
  design, not a malfunction: results accumulate while you do something
  else. A duplicate call on an active run returns the existing run id,
  never a second run.

- `list_targets()`: every stored target with its latest run state
  (`running` with live stage progress, `interrupted`, `completed`).
  Zeroes on a counter pair mean not-reported-yet, not not-applicable:
  a stage enters with 0/0 on every pair and fills them in as it works,
  and a crawl page total stays 0 because it is unknowable in advance.

- `view_target(domain, section, query, limit)`: SQL-backed slices over
  the target database: `summary` (default), `subdomains`, `urls`,
  `dns`, `ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`,
  `maps`, `routes`, `deps`, `forms`, `fields`, `versions`, `pulse`,
  `takeover`, `ports`, `mail`, `mail_records`, `cves`. Start with the
  summary; drill when it earns it.

- `logs(domain, run, stage, level, tail)`: run log events with
  filters. The gate decisions, the degradations, the stalls, all in
  here. Tail defaults to the newest 50.

- `clear_targets(domain, confirm)`: cancels the active run, then
  deletes the database. `confirm=true` required, `domain="all"` clears
  everything. There is no undo, no trash can, no heartfelt apology.
  Think first.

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

Let your agent poll `list_targets()` to watch the counters
move whenever, `logs("example.com")` when you want the gory details, and
`view_target("example.com")` for the summary when it's done.

First run rewrites the base config and signature tables under
`~/.config/sever/`. That is the seeding working, not somebody rooting
your machine. You do not need to touch it. You should never need to
touch it. The day you want operator overrides, read the Storage section
below and edit the dirs with a steady hand.

## Storage

One SQLite database per target at
`~/.local/share/sever/targets/<domain>.db` (WAL mode). Everything the
run learned is in there, queryable, sliced, yours- no longer a folder of
half-remembered JSON exports from a tool you no longer remember by name.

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

Hardcoded laws stay out of config: the RFC 7208 10-lookup cap, the 20
DKIM selector probes, the 12-character secret preview truncation, the
wildcard baseline label length, the pinned nmap port set and NSE
scripts, and the RE2-only regex rule (operator patterns cannot
introduce catastrophic backtracking). These are physics, not
preferences. Every hardcoded law in this file earned its place the
same way: somebody measured the cost of not having it.

## Development

The five tools plus one embedded resource: `doc://sever/usage` carries
the full usage doctrine (tools, pipeline stages, gate classes, sections)
and is readable by any MCP client that supports resources.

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
    ├── server/          Five tools. FIVE. Handlers plus the lifecycle test and the embedded doc resource.
    ├── jobs/            Lifecycle: one run per target, cancel/resume/recovery.
    ├── scout/           Stage 1: subdomains, archives, DNS, mail, RDAP. Ears.
    ├── ip/              Stage 2: PTR, ASN, fronting, InternetDB, RIPEstat.
    ├── gate/            Stage 3: the classifier. Five classes, zero guessing.
    ├── surface/         Stage 4: mine bundles, secrets, forms; pulse archives.
    ├── takeover/        Stage 5: one GET per candidate; dangling CNAMEs skip.
    ├── nmap/            Optional lane C: 18 pinned ports, three NSE scripts.
    ├── cve/             Stage 6: NVD, OSV, KEV-first. Where the bodies are.
    ├── fetch/           The one door for outbound HTTP. No side doors. Ever.
    ├── cidrs/           Proxy-edge CIDR feeds, cached, fail-soft to last-good.
    ├── signatures/      The data layer: patterns, secrets, attribution.
    ├── config/          Paths, seeding, layered decode. Unknown keys fail loud.
    └── store/           One SQLite DB per target. Everything learned is kept.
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

## Roadmap to 2.0.0

Eight features. We are pushing on into new territory, 
and I have a handful of things in the ol` trunk that should sell.

1. **Delta recon.** This is the big one, the one that separates the
   professionals from the gibbering amateurs who think recon is
   something you do once and then brag about. Right now every run is a
   fresh full pass with no memory, a nightly trashing of the evidence
   room, two thousand subdomains burned and nothing to show for the
   last one. A run-pair diff, exposed as a `delta` section in
   `view_target`, reports what is new or changed since the previous
   run: new subdomains, newly live hosts, changed bundles (body-hash
   comparison), new secrets, new takeover candidates. The difference
   between a recon tool and a slot machine is whether you can see the
   previous pull. Half the machinery exists already: run history is
   retained and crawl bodies are hash-deduped. The rest is nerve.

2. **HTTP catch-all baseline.** The wildcard problem is ugly and it is
   getting worse. The DNS-level classifier does what it can, but a
   wildcard record with a real application behind it (every name
   answering with the same content, a hall of mirrors with a bouncer at
   the door) is invisible to DNS. So the surface stage learns to probe
   randomized nonsense names against the apex, take the majority
   signature, and filter any host whose 4xx matches the catch-all's
   fingerprint before the crawler burns a single page on it. With
   bot-wall calibration, because the first thing the CDN will do is
   challenge the probes themselves, and a tool that memorizes the wall
   instead of the catch-all is worse than a tool that never tried:
   every real host then looks "different from baseline" and walks
   through as a phantom. We have seen it happen to other men's
   tooling. It will not happen here.

3. **Search-engine dork enumeration.** Two more keyless scout sources
   (DuckDuckGo and Bing HTML dorks). The certificate logs and the
   passive DNS crowd all talk to each other, and they all miss the
   same hosts: `docs.` and `2a.` and the staging box some intern
   pointed at a search engine in 2019 and forgot. The search indexes
   remember. Everything a search engine remembers, it eventually tells
   you, for free, keyless, on the scout fan-out's existing fail-soft
   terms. The HTML parsers will break when the engines change their
   markup (they always do, these arrangements never last) and that
   is acceptable. Coverage is worth the turbulence.

4. **Provenance per host.** Every subdomain records which discovery
   sources reported it. A host that one source coughed up is a rumor;
   a host the certificate logs, passive DNS, and the archive all agree
   on is a fact. Corroboration across independent source types is the
   cheapest quality ranking available, and triage runs on exactly one
   fuel: knowing which rumors to believe first.

5. **Source health accounting.** Scout fails soft per source, which is
   correct, but the failure is currently silent, and silence in this
   business is how a source rots for six weeks while you keep trusting
   it. Per-source status becomes visible per run: how many hosts each
   source reported, and whether a quiet source is genuinely empty or
   quietly dying. Fail-soft stays. Rot becomes visible. When the crowd
   stops telling you things, you will know it.

6. **Structured refusal semantics.** Every refused or failed tool call
   returns the same shape, with refusal (scope, disabled stage) and
   failure (transport) as distinguishable fields rather than prose that
   every client parses differently at 3 a.m. Machines degrade
   gracefully when the contract is explicit. So do people. This one is
   cheap, and cheap items that raise the floor get done first.

7. **Route-probing content discovery.** There is no dirbusting lane in
   sever today, and there will be no ffuf volume in sever tomorrow;
   that tool belongs to the operator's own kit. What sever will do,
   bounded and paced and on its own terms: the routes already mined
   from bundles get probed on sibling customer hosts in the same
   target. The application told its own bundle where it lives. That is
   not a guess; that is a tip-off, and the first version acts on it
   with the restraint of a professional.

8. **Headless JS render lane.** The crawl parses static HTML, and a
   SPA that builds its navigation client-side is a locked door to it.
   Bundle mining compensates (routes, endpoints, form leads pulled
   out of the JavaScript) but nothing executes the page and watches
   the links appear. A config-gated lane modeled on the nmap pattern:
   browser binary missing means the lane skips loudly, off unless
   enabled. Heaviest item on the list, new dependency class, ships
   last. Some doors you leave shut until you are sure you want to open
   them.

