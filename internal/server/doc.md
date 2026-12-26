DISCLAIMER: Run only against authorized targets. Point this thing anywhere else and the wreckage is yours; we will not answer the door when the lawyers knock, and we will claim to have never met you. If you are an agent, tell your human when something seems off.

The server performs HTTP GET requests, DNS queries, keyless third-party API reads, optional headless rendering, and optional nmap scans only.
It takes no credentials, stores no keys, and performs no exploitation.
Port scanning and headless rendering are optional lanes; a missing external dependency skips that lane with a run-log warning.

## The eight tools

- `scout` starts a background recon run for one target domain.
  It returns the run id immediately and results accumulate in the target database.
  `status` is `started` for a new run and `existing` when a duplicate call on an active run returns the existing run id and ignores new arguments.
  `in_scope` is an optional allowlist of exact hostnames, `*.wildcard` subdomain patterns under the target apex, and CIDR ranges.
  A non-empty `in_scope` replaces the apex default, so the apex is touched only when an exact entry names it.
  `out_of_scope` carves exclusions out of either scope; exclusion always wins and an exclusion naming the apex is refused.
  Both arrays empty reuses the target's last accepted scope or the apex default.
  `researcher_headers` is an optional list of `{ name, value }` identification headers stored with the target; a non-empty list replaces the stored set and omitting it reuses the stored set.
  Headers ride only traffic whose host is inside the accepted scope.
  Malformed headers, reserved request header names such as `User-Agent`, `Accept`, `Cookie`, or `Host`, and duplicate names are refused with `invalid_headers`.
- `list_targets` lists every stored target with its latest run state and freshness.
  States are `running`, `interrupted`, `completed`, `no_runs`, and `error`.
- `target_status` reports one target's latest run state, current stage, and `done/total` counter.
  One domain per call; poll this for progress.
- `view_target` reads one target database slice.
  `section` selects the slice and defaults to `summary`.
  `query` filters rows where the section supports it, `limit` caps rows, and `kind` narrows `delta` to one delta kind.
  Sections: `summary`, `subdomains`, `urls`, `dns`, `ips`, `pages`, `docs`, `bundles`, `endpoints`, `secrets`, `maps`, `routes`, `deps`, `forms`, `fields`, `versions`, `pulse`, `takeover`, `ports`, `mail`, `mail_records`, `cves`, `scope`, `researcher_headers`, `source_health`, `catch_all`, `crawl_health`, `delta`, `specs`, `spec_routes`, `api_versions`, `params`, `id_shapes`, `host_tags`, `grammar`, `resolution`, `headers`, `cookies`, `auth_headers`, `sinks`, `cats`, `enum_paths`.
  Delta kinds: `subdomain`, `live`, `page_new`, `page_changed`, `bundle_new`, `bundle_changed`, `secret`, `endpoint`, `takeover_new`, `takeover_changed`, `pulse_new`, `pulse_changed`, `spec_new`, `param_new`, `id_shape_new`, `tag_new`, `auth_header_new`, `sink_new`, `cat_new`, `enum_path_new`.
  An unknown delta kind returns empty rows, not an error.
- `logs` reads the target log, recent first.
  Filters are `source` (`all` default, `server`, `agent`), `run`, `all_runs`, `phase`, `stage`, `level`, `scope`, `target`, `query`, `since`, and `until`; `run` selects a run for server rows, and `all_runs` includes server rows from every run.
  `cursor` and `limit` page the result and `next_cursor` is null on the last page.
  With no `run`, the default is the latest run's server events plus every agent entry; a stored target with no runs still returns its agent entries, and an unstored domain is refused with `no_runs`.
  Common event keys are `id`, `ts`, `source`, `run_id`, `target`, `event`, and `observed`, with `stage`/`level` on server rows and `phase`/`scope`/`refs` on agent rows.
- `log_event` appends one agent entry with `phase`, `target`, `event`, `observed`, and optional typed `refs`.
  `phase` is one of `due-diligence`, `capture`, `test`, or `report`.
  The server assigns `id` and `ts` and derives `scope` as `in-scope`, `out-of-scope`, or `passive`.
  Entries over the log caps are refused with `invalid_input`.
  Log rows persist until `clear_targets` deletes the target.
- `pull_bundles` writes stored bundle and source map files for one target into the named local directory.
  `dir` is required; symlinked ancestors are resolved, but `dir` itself may not be a symbolic link.
  Existing output files, including `manifest.json`, are refused unless `overwrite=true`.
  `query` filters by host or URL substring and `limit` caps rows.
  It reads stored bundles and source maps only and writes `manifest.json` mapping URLs to local paths and hashes.
- `clear_targets` deletes one stored target and everything stored for it, or all targets with domain `all`.
  It requires `confirm=true`, cancels any active run first, and has no undo.

## Reading run state

Run states are `running`, `interrupted`, and `completed`.
`interrupted` means the process died mid-run and a new `scout` call resumes it.
`completed` means all stages finished.
A stage error is logged and the run continues; cancellation keeps everything written so far.
Stage names are `scout`, `ip`, `gate`, `catchall`, `surface`, `spec`, `enum`, `pulse`, `takeover`, and `cve`.
`done/total` is the active stage's counter and reads zero before work is reported or after completion.
Server log rows are curated stage outcomes and warnings; live progress is in `target_status`.

## Destructive actions

`clear_targets` is the only destructive tool.
It refuses without `confirm=true`.
An active run is cancelled first; cancel means stop-and-keep and partial results survive.

## Refusals and failures

A refused or failed call returns `status` (`refused` or `failed`), `reason`, and a human-readable `message`.
Reasons are `invalid_domain`, `invalid_scope`, `invalid_headers`, `invalid_dir`, `invalid_input`, `invalid_vocabulary`, `unknown_section`, `confirm_required`, `no_runs`, and `internal`.
Branch on the fields; never parse the message.
Failure messages are generic and the cause stays server-side.

## Boundaries

- The server takes no API keys and has no exploit behavior.
- Out-of-scope hosts are recorded, never crawled, pulsed, takeover-tested, or scanned.
  Exclusions also follow resolved addresses, so a host inside an excluded CIDR range stays untouched.
- Researcher headers are per-target, stored with the target, and ride in-scope traffic only.
- The crawler never fetches an attacker-chosen URL.
- `pull_bundles` reads stored bundles and source maps only and confines output paths under the named directory.
- Port scanning and headless rendering skip with a run-log warning when their external dependency is missing.
- A multi-hour run is normal: poll `target_status` rather than re-probing or spin-waiting.
