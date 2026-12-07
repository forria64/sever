# sever usage doctrine

RECON TARGET ONLY: run against hosts you are authorized to test
(declared bug bounty program scope). The server performs GET requests,
DNS queries, and keyless third-party API reads only. It takes no
credentials, stores no keys, and performs no exploitation. Port
scanning is optional and off unless nmap is present and enabled in
config.

## The five tools

- `probe` - start a background recon run for one target domain.
  Returns the run id immediately; results accumulate in the target
  database. A duplicate call on an active run returns the existing
  run id.
- `list_targets` - list stored target databases with the latest run's
  status (running with stage progress, interrupted, completed) and
  freshness.
- `view_target` - read one target database. `section` picks the
  slice, `query` is a substring filter, `limit` caps the rows.
- `logs` - read run log events for one target: filter by run, stage,
  level; `tail` caps the newest events returned (default 50).
- `clear_targets` - delete one target database, or all with
  domain `all`. An active run is cancelled first, then the file is
  deleted. `confirm=true` is required.

## The reading loop

1. `probe` once for the domain, then move on to other work.
2. `list_targets` to check state. `running` includes the current
   stage name (`scout`, `ip`, `gate`, `surface`, `takeover`, `cve` -
   also the filter value for `logs`) and live counters:
   `hosts_done/hosts_total` for host work, `pages_done/pages_total`
   for crawl pages (the total stays 0 during crawl - a page total is
   unknowable in advance), `urls_done/urls_total` for URL work. The
   cve stage carries the previous stage's final counters forward.
   `interrupted` means the process died mid-run; probing again
   resumes the run. `completed` means all stages finished. Stages
   fail soft per host: an error is logged and the run continues; a
   cancelled run keeps everything written so far, and resumption
   never re-crawls dead hosts.
3. `view_target` with no section returns the compact summary: row
   counts per section plus the latest run state. Start there; drill
   into sections only when the summary earns it.
4. `logs` is the debugging surface: gate decisions appear as
   `classified` events with class, signal, and allowed action;
   pacing problems and degradations appear as warn-level events.

## view_target sections

`section` takes one of: `summary`, `subdomains`, `urls`, `dns`,
`ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`, `maps`,
`routes`, `deps`, `forms`, `fields`, `versions`, `pulse`,
`takeover`, `ports`, `mail`, `mail_records`, `cves`,
`source_health`, `delta`. The `query`
parameter is a substring filter applied to the section's natural
key; `limit` caps the rows. Column notes: `endpoints` rows carry an
`in_scope` flag; `secrets` rows carry a `confidence` grade; `docs`
attribute to the doc's own host, never the containing page;
`bundles` attribute to the bundle URL's own host; `dns` includes
rtype `redirect` rows carrying cross-host redirect targets. Counters
read zero before their stage has run: that means not reported yet,
not a verified absence.

`delta` reads the latest run only and reports what appeared or
changed during it: one row per finding with `kind`, `key`, and
`detail`. Kinds: `subdomain` (first seen), `live` (first resolved),
`page_new`, `page_changed` (body hash or status moved),
`bundle_new`, `bundle_changed`, `secret` (first found; key is the
bundle URL), `endpoint` (first mined), `takeover_new`,
`takeover_changed` (viability or confirmation moved). The optional
`kind` input narrows to one kind and is a plain filter: an unknown
value returns empty rows, not an error. A host discovered and
resolved in the same run may appear under both `subdomain` and
`live`. Rows written before this tracking existed are never
reported; a target's first tracked run reports its own finds.

`source_health` reads the latest run only: one row per discovery
source, `kind` separating enum from archive sources, `reported` the
in-scope contribution, `status` one of `ok`, `empty`, `error`.
A source that errors still shows its partial count; a quiet source
without an error is genuinely empty, not broken.

## Destructive actions

`clear_targets` is the only destructive tool. It refuses to run
without `confirm=true`. A run that is active when its database is
cleared is cancelled first; the deletion happens only after the run
has exited. Cancel means stop-and-keep: everything written before
the cancel survives.

## Refusals and failures

A refused or failed call returns one shape: `status` (`refused` when
the server understood the call and declined it, `failed` when it
tried and something broke), `reason` (`invalid_domain`,
`unknown_section`, `confirm_required`, `no_runs`, `transport`), and
a human-readable `message`. Branch on the fields; never parse the
message.

## Boundaries

- The server never takes API keys and has no exploit behavior.
- Config and signature edits require a server restart.
- The crawler never fetches an attacker-chosen URL.
- Port scanning only runs when nmap is present and enabled.
- A multi-hour run is normal: poll with `list_targets` rather than
  re-probing or spin-waiting.
