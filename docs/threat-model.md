# Threat model and design boundaries

## What this tool is

A read-only analyst over posture data you already collected. It parses JSON,
builds a graph, and computes. It has no network code, no authentication, no
credential handling and no exploitation capability.

## What it is not

* Not an exploitation framework. It never contacts a host, never authenticates,
  never replays a credential.
* Not a scanner. It consumes scanner output rather than producing it.
* Not a source of truth. A missing export produces a missing edge; the tool will
  not fill the gap with an assumption.
* Not a compliance attestation. A clean report means "the feed describes a
  posture without the modelled problems", not "the environment is secure".

## Input trust

Feeds are untrusted: they come from spreadsheets, SQL exports, scanner vendors
and hand edits. The parser assumes hostile input:

| Risk | Control |
| --- | --- |
| Memory exhaustion from a huge file | 64 MiB cap checked before parsing, 250,000 entity cap |
| Parser bombs / deeply nested JSON | standard library `json` only; no custom recursion over input |
| Infinite traversal | group nesting must be acyclic (`E_GROUP_CYCLE`), paths are cycle-free |
| Exponential path explosion | per-path node cap, per-start path cap, global expansion budget; truncation is reported |
| Oversized output | sample paths and evidence lists are capped |
| Treating a typo as an empty environment | unknown top-level keys and empty sections warn |
| Ambiguous identity | ids are case-insensitive, collisions are errors |
| Dangling references | reported as warnings, promotable to errors with `--strict` |
| Injection | no shell, no `eval`, no dynamic import, no SQL; only `json` and file I/O |

## Execution trust

* No network access anywhere in the package.
* Reads only the feed and profile paths you pass, plus stdin for `-`.
* Writes only the `--output` path you pass (creating its parent directory).
* Never mutates the feed, profile or any other file.
* No environment variables are read for behavior or credentials.

## Output sensitivity

Reports describe your environment: account names, hostnames, share paths,
memberships and exposures. Treat them as confidential.

* `.gitignore` excludes `out/`, `reports/`, `*.sarif`, `*.report.*` and
  `posture.local.json`.
* Never commit a real feed. The examples in this repository are fictional.
* SARIF and Markdown outputs are meant for internal pipelines; publishing them
  publishes your inventory.

## Model limitations (read before trusting a number)

1. **Reachability is only as good as `reachable_accounts`.** If that list is
   incomplete, real routes are invisible. If it is too broad, blast radius is
   overstated.
2. **Static, not temporal.** A path exists in the described configuration; the
   tool does not know whether the account can log on today.
3. **No credential material is modelled beyond flags.** `reused_credentials` and
   `local_admin_accounts` stand in for secret reuse; the tool never sees hashes.
4. **Tiers are yours.** `tier` values come from your classification; the model
   does not infer trust boundaries.
5. **Scores are ranking aids.** They are not probabilities, and they are not
   comparable across organizations with different profiles.
6. **Bounded search.** At very large scale, deep paths beyond the configured
   depth or budget are not enumerated — the report says so explicitly.

## Responsible use

Use it only against environments you are authorized to assess, with exports you
are authorized to hold. The value of the output is proportionate to the honesty
of the feed, so treat "I don't have that data" as a finding in itself.
