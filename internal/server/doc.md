# sever usage doctrine

DISCLAIMER: Run only against authorized targets. Point this thing anywhere else and the wreckage is yours; we will not answer the door when the lawyers knock, and we will claim to have never met you.

The server performs GET requests,
DNS queries, and keyless third-party API reads only. It takes no
credentials, stores no keys, and performs no exploitation. Port
scanning is optional and off unless nmap is present and enabled in
config.

## The eight tools

- `scout` - start a background recon run for one target domain.
  Returns the run id immediately; results accumulate in the target
  database. `status` is `started` for a new run and `existing` when a
  duplicate call on an active run returns the existing run id and
  ignores new arguments. An optional `in_scope`
  array carries the in-scope allowlist
  (hostnames and `*.wildcard` subdomains must be within the target
  apex; CIDR ranges may name any range), and an optional
  `out_of_scope` array carves out-of-scope holes out of the allowlist
  or the apex default: exclusion always wins over inclusion.
  A non-empty `in_scope` list replaces the apex default; the apex is touched only when an exact entry names it.
  Out-of-scope hosts are recorded but never touched: no crawl, pulse,
  takeover, scan, and no synthesized catch-all probes under an
  excluded wildcard branch; a force list cannot override scope. Both
  arrays empty reuses the target's last accepted scope, or the apex
  default when none is stored. An optional `researcher_headers` array
  carries `{ name, value }` identification headers stored with the
  target; a non-empty list replaces the stored set and omitting it
  reuses the stored set. Headers ride only hosts inside the accepted
  scope, and reserved request headers are refused.
- `list_targets` - list stored target databases with the latest run's
  state (running, interrupted, completed) and freshness. Returns
  `{"targets": [...]}`. The glance that says which targets exist and
  which are running.
- `target_status` - read one target's latest run status: state, stage,
  and the stage's `done/total` counter. One domain per call; poll this
  rather than `list_targets` for progress.
- `view_target` - read one target database. `section` picks the
  slice, `query` is a substring filter, `limit` caps the rows.
- `logs` - read the target log, server run events and agent entries,
  recent first. Filters: `source` (`all` default, `server`, `agent`),
  `run`, `all_runs`, `phase`, `stage`, `level`, `scope`, `target`,
  `query`, `since`, and `until`; `cursor` is the last seen event id,
  `limit` caps the page, and `next_cursor` is null on the last page.
  With no `run` the default is the latest run's server events plus
  every agent entry; a target with no runs still returns its agent
  entries, and an empty list only when no server or agent rows match.
  Common event keys are `id`, `ts`, `source`, `run_id`, `target`,
  `event`, and `observed`, with `stage`/`level` on server rows and
  `phase`/`scope`/`refs` on agent rows; empty keys are omitted.
  Server rows are curated stage outcomes and warnings; live stage
  progress is in `target_status`.
- `log_event` - append one agent entry to the target log: `phase`,
  `target`, `event`, `observed`, and optional `refs` as `{kind, value}`
  objects. `phase` is one of due-diligence, capture, test, or report. Scope is derived from the accepted
  target scope as `in-scope`, `out-of-scope`, or `passive`; the server
  assigns `id` and `ts`. Entries over the `[logs]` byte, ref-count, or
  ref-field caps are refused with `invalid_input`. Log rows persist
  until `clear_targets` deletes the target.
- `pull_bundles` - write stored JavaScript bundle and source map blobs
  for one target into a named local directory. `dir` is required with
  no default; optional `query` filters by host or URL substring and
  `limit` caps rows. Maps land beside their bundles when the bundle is
  part of the same pull, and `manifest.json` maps each URL to its
  local path and hash. Reads stored blobs only.
- `clear_targets` - delete one stored target directory and its stored
  blobs, or all with domain `all`. An active run is cancelled first,
  then the target directory and its stored blobs are deleted.
  `confirm=true` is required. Returns `deleted` as an array of target
  domains.

## The reading loop

1. `scout` once for the domain, then move on to other work.
2. `list_targets` to see which targets exist and which are running;
   `target_status` for one target's progress. `running` includes the
   current stage name (`scout`, `ip`, `gate`, `catchall`, `surface`,
   `spec`, `enum`, `pulse`, `takeover`, `cve` - also the filter value
   for `logs`) and one reusable counter: `done/total` whose meaning
   follows the stage (scout: subdomains, ip: resolutions, gate:
   classifications, catchall: zones, surface: crawl hosts, spec: hosts
   probed, enum: hosts probed, pulse: urls and hosts pulsed, takeover:
   fingerprint candidates, cve: products).
   Counters read zero before their work is reported, and a completed
   run reads zero. `interrupted` means the process died mid-run;
   probing again resumes the run. `completed` means all stages
   finished. Stages fail soft per host: an error is logged and the
   run continues; a cancelled run keeps everything written so far,
   and resumption never re-crawls dead hosts.
3. `view_target` with no section returns the compact summary: row
   counts per section plus the latest run state. Start there; drill
   into sections only when the summary earns it.
4. `logs` is both the run debugging surface and the agent ledger:
   gate decisions appear as `classified` events with class, signal,
   and allowed action; pacing problems and degradations appear as
   warn-level events; `log_event` entries share the same recent-first
   stream.

## view_target sections

`section` takes one of: `summary`, `subdomains`, `urls`, `dns`,
`ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`, `maps`,
`routes`, `deps`, `forms`, `fields`, `versions`, `pulse`,
`takeover`, `ports`, `mail`, `mail_records`, `cves`, `scope`,
`researcher_headers`, `source_health`, `catch_all`, `crawl_health`,
`delta`, `specs`, `spec_routes`, `api_versions`, `params`,
`id_shapes`, `host_tags`, `grammar`, `resolution`, `headers`,
`cookies`, `auth_headers`, `sinks`, `cats`, `enum_paths`. The `query`
parameter is a substring filter applied to the section's natural
key; `limit` caps the rows. Column notes: `endpoints` rows carry an
`InScope` flag; `secrets` rows carry a `Confidence` grade; `docs`
attribute to the doc's own host, never the containing page;
`bundles` attribute to the bundle URL's own host and carry
`BlobHash` and `SizeBytes`; `maps` rows carry the same blob and size
fields, and only newest in-scope bodies per URL are stored; `dns`
includes rtype `redirect` rows carrying cross-host redirect targets. The
`scope` section lists the accepted allowlist entries with their
mode (`include`, `exclude`) and the run that set them; no rows means
the apex default. `researcher_headers` lists stored header names,
values, and set run. New evidence sections: `specs` rows carry kind,
format, spec_version, api_version, and route_count; `spec_routes`
rows carry the route x method table with packed params and auth
scheme names; `params` rows carry name, location (`query`, `path`,
`form`, `header`, `cookie`, `body`), hostname, and source_url;
`id_shapes` rows carry shape and an optional prefix; `host_tags` rows
carry signature-driven tag names and sources; `grammar` is a derived
summary of host tokens, path prefixes, parameter vocabulary, and ID
shapes; `api_versions` is a derived per-host version-prefix count;
`resolution` rows carry per-host DNS status (`resolves`, `nxdomain`,
`error`) and IPs; `headers` and `cookies` rows carry response basics
(cookies store attributes only, never values); `auth_headers` rows
carry bundle-mined custom auth header names; `sinks` rows carry the
sink name, receiver, a truncated source preview of the assigned or
called expression, and bundle attribution - evidence of a dangerous
receiver, never a claim of exploitability; `cats` rows count cat
sightings per page: pattern name, match count, page attribution;
`pages` rows carry a `Rendered` flag set when the headless render
lane's DOM was merged with the static row; `enum_paths` rows are wordlist
enumeration hits: hostname, path, URL, `kind` (`content`, `route` for
401/403/405 route-existence evidence, or `redirect`), the answering
status and content type, body bytes, `redirect_to` (the followed final
URL for a same-host redirect, or the target host when the redirect
changed host; empty for other kinds), and `baseline_status` of the
calibrated absent-path baseline. A blanket block (dominant repeated
candidate answers on one host) is suppressed from `enum_paths` and
logged as a warning. `secrets` rows carry a confidence grade (`fixed`,
`likely`, `speculative`, `public`; `public` marks vendor-public
tokens). Counters read zero before their stage has run: that means not
reported yet, not a verified absence.

`delta` reads the latest run only and reports what appeared or
changed during it: one row per finding with `kind`, `key`, and
`detail`. Kinds: `subdomain` (first seen), `live` (first resolved),
`page_new`, `page_changed` (body hash or status moved),
`bundle_new`, `bundle_changed`, `secret` (first found; key is the
bundle URL), `endpoint` (first mined), `takeover_new`,
`takeover_changed` (viability or confirmation moved), `pulse_new`
(first URL classified by the pulse stage), `pulse_changed`
(classification moved since the previous run), `spec_new`,
`param_new`, `id_shape_new`, `tag_new`, `auth_header_new`, `sink_new`,
`cat_new`, `enum_path_new`. The optional `kind` input narrows to one
kind and is a plain filter: an unknown value returns empty rows, not
an error. A host discovered and resolved in the same run may appear
under both `subdomain` and `live`. Rows written before this tracking
existed are never reported; a target's first tracked run reports its
own finds.

`source_health` reads the latest run only: one row per discovery
source, `kind` separating enum from archive sources, `reported` the
in-scope contribution, `status` one of `ok`, `empty`, `error`.
A source that errors still shows its partial count; a quiet source
without an error is genuinely empty, not broken.

`catch_all` reads the latest run only: one row per wildcarded zone
where the content catch-all baseline ran. `has_baseline` separates a
tested fingerprint from a no-baseline verdict (probe disagreement,
bot walls, DNS absence); `matched_hosts` is the count of
hall-of-mirror hosts recorded as class `catchall`, and
`representative` names the one host per zone kept fully crawlable so
the wildcard app still enters the page, tech, and CVE inventory.

`crawl_health` reads the latest run only: one row per crawled IP.
`outcome` distinguishes `ok`, `tarpitted` (the crawl parked the IP
behind a cooldown after repeated timeout-shaped fetch failures), and
`failed` (every host erroring); `hosts_recovered` counts hosts the
second pass re-crawled successfully, and `fetch_timeouts`,
`park_events`, and `cooldown_retries` carry the tarpit ledger's
evidence.

## Destructive actions

`clear_targets` is the only destructive tool. It refuses to run
without `confirm=true`. A run that is active when its target is
cleared is cancelled first; the deletion happens only after the run
has exited. Cancel means stop-and-keep: everything written before
the cancel survives.

## Refusals and failures

A refused or failed call returns one shape: `status` (`refused` when
the server understood the call and declined it, `failed` when it
tried and something broke), `reason` (`invalid_domain`,
`invalid_scope`, `invalid_headers`, `invalid_dir`, `invalid_input`,
`invalid_vocabulary`, `unknown_section`, `confirm_required`, `no_runs`,
`transport`), and a human-readable `message`.
Branch on the fields; never parse the message.

## Boundaries

- The server never takes API keys and has no exploit behavior.
- Config and signature edits require a server restart.
- The crawler never fetches an attacker-chosen URL.
- `pull_bundles` reads stored blobs only and confines output paths
  under the named directory.
- Out-of-scope hosts are recorded, never crawled, probed,
  takeover-tested, or scanned; exclusion also follows the resolved
  addresses, so a host inside an excluded CIDR range stays untouched.
  Researcher headers are per-target, stored with the target, and ride
  in-scope traffic only.
- Port scanning only runs when nmap is present and enabled.
- Headless rendering runs only when the render lane is enabled in
  config and a playwright driver plus browser binary are present;
  a configured lane that cannot start skips with a run-log note.
- A multi-hour run is normal: poll `target_status` rather than
  re-probing or spin-waiting.
