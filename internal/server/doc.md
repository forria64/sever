DISCLAIMER: Run only against authorized targets. Point this thing anywhere else and the wreckage is yours; we will not answer the door when the lawyers knock, and we will claim to have never met you. If you are an agent, tell your human when something seems off.

The server performs HTTP GET requests, DNS queries, keyless third-party API reads, optional headless rendering, and optional nmap scans only.
It takes no credentials, stores no keys, and performs no exploitation.
Port scanning and headless rendering may be unavailable when their external dependency is missing.

## The eight tools

- `scout` starts a background recon run for one target domain.
  It returns the run id immediately and results accumulate for that target.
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
- `view_target` reads one of four shared target detail views: `hosts`, `ips`, `summary`, or `logs`.
  `section` defaults to `summary`; `query` filters or searches the supported views; `cursor` pages the logs view or a selected detail group; `limit` caps rows.
  `host` selects one host detail page with section `hosts`; `ip` selects one IP detail page with section `ips`; `group` selects one detail group key and allows paging that group with `cursor` (`identity` is selectable on a host detail and `changes` on host and IP detail); setting a parameter the selected section does not support, combining `query` with `host` or `ip` detail, or using `cursor` without a paged target is refused with `invalid_input`.
  Overview detail caps each group and reports exact `total` and `skipped` counts; a selected group returns only that group and may page with `cursor` and `next_cursor`.
  Host and IP detail responses carry group keys, Changes rows built from the latest run delta, truncation metadata (including `delta_truncated`), and latest-run delta statuses (`new`, `changed`, or `none`).
  Hosts and IP inventories list only in-scope rows; out-of-scope hosts and addresses are excluded from both TUI and MCP inventories. Direct detail lookups still report the recorded `scope` (`in-scope` or `out-of-scope`), and an unknown host or IP selector is refused with `not_found`.
  Summary carries in-scope evidence counts over the full in-scope host and IP sets, researcher headers, complete scope, latest run status, source health rows, latest-run delta counts by kind, mail findings and records, catch-alls, and cat sightings.
  Logs returns all-run all-source log rows newest first with all-field substring search in the same page shape as the `logs` tool (`events`, `next_cursor`, `truncated`).
  Old section names are refused with `unknown_section` and unknown detail group keys with `invalid_detail_group`.
- `logs` reads the target log, recent first.
  Filters are `source` (`all` default, `server`, `agent`), `run`, `all_runs`, `phase`, `scope`, `target`, `query`, `since`, and `until`.
  When `run` is non-zero it narrows server rows to that run; `all_runs=false` with `run=0` returns the latest run; the omitted flag and `all_runs=true` cover every run, and explicit `all_runs=true` with a non-zero `run` is refused.
  `cursor` and `limit` page the result and `next_cursor` is null on the last page; `truncated` is true while another page remains.
  The default is all source rows across every run, newest first; a stored target with no runs still returns its agent entries, and an unstored domain is refused with `no_runs`.
  Every event carries the same keys: `id`, `ts`, `source`, `run_id`, `target`, `phase`, `scope`, `event`, `observed`, and `refs` (empty fields stay present). Server rows use phase `scout` and prefix their free-form `event` text with `[run N] [stage] [level]`; agent rows use `scout` or a research phase and keep their `event` text as written within the character cap.
  `scope` is derived from the accepted scope: hostname targets match the host rules; IP targets are `out-of-scope` only inside an explicit CIDR exclusion, `in-scope` inside an explicit CIDR include, and `passive` otherwise.
- `log_event` appends one agent entry with `phase`, `target`, `event`, `observed`, and optional typed `refs`.
  `phase` is one of `scout`, `due-diligence`, `capture`, `test`, or `report`.
  `event` states what was done in one short sentence within the configured event character cap (default 75 characters); findings and returned data belong in `observed`.
  The server assigns `id` and `ts` and derives `scope` as `in-scope`, `out-of-scope`, or `passive`.
  Entries over the log caps are refused with `invalid_input`.
  Log rows persist until `clear_targets` deletes the target.
- `pull_bundles` writes stored bundle and source map files for one target into the named local directory.
  `dir` is required; symlinked ancestors are resolved, but `dir` itself may not be a symbolic link.
  Existing output files, including `manifest.json`, are refused unless `overwrite=true`.
  `query` filters by host or URL substring and `limit` caps rows; `truncated` is true when the cap omits stored assets.
  It reads stored bundles and source maps only and writes `manifest.json` mapping URLs to local paths and hashes.
- `clear_targets` deletes one stored target and everything stored for it, or all targets with domain `all`.
  It requires `confirm=true`, cancels any active run first, and has no undo.

## Reading run state

Run states are `running`, `interrupted`, and `completed`.
`interrupted` means the process died mid-run and a new `scout` call resumes it.
`completed` means all stages finished.
A stage error is logged and the run continues; cancellation keeps everything written so far.
Stage names are `discovery`, `ip`, `gate`, `catchall`, `surface`, `spec`, `enum`, `pulse`, `takeover`, and `cve`.
`done/total` is the active stage's counter and reads zero before work is reported or after completion.
Server log rows are curated stage outcomes and warnings; live progress is in `target_status`.

## Destructive actions

`clear_targets` is the only destructive tool.
It refuses without `confirm=true`.
An active run is cancelled first; cancel means stop-and-keep and partial results survive.

## Refusals and failures

A refused or failed call returns `status` (`refused` or `failed`), `reason`, and a human-readable `message`.
Reasons are `invalid_domain`, `invalid_scope`, `invalid_headers`, `invalid_dir`, `invalid_input`, `invalid_vocabulary`, `unknown_section`, `invalid_detail_group`, `not_found`, `confirm_required`, `no_runs`, and `internal`.
Branch on the fields; never parse the message.
Failure messages are generic and the cause stays server-side.

## Boundaries

- The server takes no API keys and has no exploit behavior.
- Out-of-scope hosts are recorded, never crawled, pulsed, takeover-tested, or scanned.
  Exclusions also follow resolved addresses, so a host inside an excluded CIDR range stays untouched.
- Researcher headers are per-target, stored with the target, and ride in-scope traffic only.
- The crawler never fetches an attacker-chosen URL.
- `pull_bundles` reads stored bundles and source maps only and confines output paths under the named directory.
- Port scanning and headless rendering may be unavailable when their external dependency is missing.
- A run can take hours; `target_status` reports its current state.
