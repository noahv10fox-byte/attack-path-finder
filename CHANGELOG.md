# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-12-07

First packaged release. The reachability model, scoring and diff are now stable
enough to gate a pipeline.

### Added

* **Package layout.** `attack_path_finder` importable from `src/`, with an `apf`
  console script and `python -m attack_path_finder`; `python apf.py` still works
  straight from a checkout. Zero runtime dependencies.
* **Feed validation** (`apf validate`): id presence, whitespace, case-insensitive
  collisions, dangling references, self-membership, group-nesting cycles, field
  types, unknown sections, empty sections. Warnings become errors with
  `--strict`.
* **Feed-driven reachability.** `hosts[].reachable_accounts` is the only source of
  host reach edges; nothing is inferred from account type or domain membership.
* **Accurate share modelling.** Group ACLs (`allowed_groups`) resolve through
  membership edges, and only a host's local administrators inherit its shares
  (`admin_access_share`). A user who can merely reach a file server no longer
  gains every share on it.
* **Explained scoring.** Every score is a sum of named factors, returned in the
  report. Weights, thresholds and limits live in an optional JSON profile
  (`apf profile --write`), and `ScoringProfile.score_account` / `score_host` are
  the single code-level override points.
* **Eight finding categories:** `excessive_privilege`, `credential_reuse`
  (explicit flags plus shared local-admin detection), `host_posture`,
  `tier_violations` (both directions), `sensitive_resource_reachability`,
  `blast_radius`, `attack_paths`, `choke_points`.
* **Choke points.** Path-participation analysis reports the edges whose removal
  closes the most routes, including whether one edge closes every route for a
  given identity.
* **Four-layer diff** (`apf diff`): edges added/removed/changed, per-node score
  movement with the factors that moved, findings added/resolved/changed, and
  paths opened/closed per identity — ending in an
  `improved` / `regressed` / `mixed` / `unchanged` verdict.
* **Four output formats:** aligned text, JSON, GitHub Markdown, and SARIF 2.1.0
  for code scanning.
* **CI contract:** exit `0` clean, `1` threshold or regression met, `2` unusable
  input. `--fail-on` and `--fail-on-regression` gate a pipeline.
* **Bounded by design:** 64 MiB feed cap, 250k entity cap, cycle-free traversal,
  per-start path cap and a global expansion budget; truncation is reported, never
  hidden.
* **Documentation:** feed format with every validation code, scoring model,
  real-export mapping (AD/CMDB/scanner → feed), threat model.
* **Tooling:** 149 tests, ruff, GitHub Actions CI across Python 3.9–3.13, a
  composite `action.yml`, and two fictional example feeds (baseline and
  remediated).

### Changed

* `member_of` edges on privileged groups carry weight 2.0 instead of 0.5, and
  privilege-escalation edges were folded into that flag. This removes duplicate
  edges from reports and makes a membership change visible as a single diff line.
* Scores are clamped to 0–10 with documented risk bands
  (`medium ≥ 4`, `high ≥ 7`, `critical ≥ 9`).
* Missing or unknown `mfa` is scored as absent, and the reason says so.

### Fixed

* A missing subcommand crashed with `AttributeError`; it now shows help and
  exits `2`.
* Reports redirected to a file were not reliably UTF-8; stdout is reconfigured and
  file output is written with explicit UTF-8 and `\n`.
* Choke-point attribution iterated edge keys as if they were start identities.
* A node sequence justified by two edges kept whichever edge was discovered
  first; the higher-risk variant now wins, so ranking no longer depends on
  traversal order.
* Duplicate `main()` definitions and dead helpers from the single-file prototype
  are gone.

### Removed

* `host_exposes_share` edges. Administrative access is modelled per account,
  which was the intent and is the accurate reading.

## [0.1.0] — 2026-11-30

Prototype: single-file `attack_path_finder.py`, four finding categories, edge and
score diff. Kept in the repository history for reference.
