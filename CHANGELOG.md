# Changelog

## [1.11.0] - 2026-12-15

### Added
- `MobilityGraph.minimum_node_cut`: smallest set of intermediate nodes whose removal disconnects every start from every target.
- JSON reports include `minimum_node_cut` alongside findings.

## [1.10.0] - 2026-12-14

### Added
- `MobilityGraph.node_choke_points`: rank intermediate nodes whose removal closes the most paths.
- JSON reports include `node_choke_points` (and `choke_points`) alongside findings.


All notable changes are recorded here.

## [1.9.0] — 2026-12-14

### Added

* `MobilityGraph.shortest_path` now accepts `avoid`, a list of node ids the
  route must not cross. Useful to check reachability after an object is
  compromised or removed.

## [1.8.0] — 2026-12-13

### Added

* `MobilityGraph.shortest_path(start, target)` returns one shortest route in
  linear time, covering empty graphs, isolated nodes and one-hop routes.

## [1.7.0] — 2026-12-13

### Added

* JSON analysis output now includes the actual attack paths grouped by start identity, plus `schema_version` (1.0).
* Diff JSON output includes `schema_version` (1.0).

## [1.5.1] — 2026-12-07

### Added

* 16 tests covering the 1.5.0 features (interactive graph HTML export, crown jewels,
  assumed-breach scenario modeling) in `tests/test_features_15.py`.

### Changed

* Assumed-breach scope in analysis output now records the user-supplied identifiers
  (resolved identities are kept in `starts`).
* README documents interactive graph, crown jewels and assumed-breach scenarios and
  the four graph export formats.

### Fixed

* Lint/import ordering in the new feature tests.

## [1.5.0] — 2026-12-07

### Added

* **Interactive graph visualization** (`apf graph --format html`): self-contained HTML
  with SVG + vanilla JS pan/zoom and click-to-highlight neighbourhood. No external
  assets, works offline.
* **Crown jewels**: tag hosts/shares/groups/accounts as crown jewels (feed field
  `crown_jewel: true` or `--crown-jewel ID`); new finding category
  `crown_jewel_reachability` reports identities reaching them with boosted score.
* **Assumed-breach scenario modeling**: `--assume-breach ID` (repeatable) models
  a scenario starting from compromised identities/hosts and overrides the start
  set; scope recorded in analysis output.
* New flags `--crown-jewel`/`--crown-jewels` and `--assume-breach`/`--breach` on
  `run`, `diff`, `plan`, `simulate`, `explain`.

## [1.4.3] — 2026-12-07

### Fixed

* Tolerate UTF-8 BOM in every input reader (CLI, waivers, scoring profile, converter)
  — files exported from Excel/Windows no longer fail to parse.

### Changed

* README now documents `--baseline`, `apf convert csv`, and MITRE ATT&CK labels.
* GitHub Action (`action.yml`) exposes a `baseline` input for the regression gate.

## [1.4.2] — 2026-12-07

### Added

* **`apf convert csv`** — turn a CMDB/scanner CSV export into a feed; auto-detects
  common column aliases, mixes kinds in one file.
* **`--baseline FILE`** on `apf run` — gate on new findings vs a previous run.
* 724 tests (was 723).

## [1.4.1] — 2026-12-07

Patch release: converter CLI integration, explain --all, shell completions,
MITRE ATT&CK labels, build metadata cleanup.

### Added

* **`apf explain --all`** — one pass over every high/critical identity.
* **`apf completions`** — bash/zsh/fish completion scripts.
* MITRE ATT&CK technique labels on every finding (JSON + markdown report).
* 722 tests (was 721).

## [1.4.0] — 2026-12-07

Usability, discoverability and release readiness.

### Added

* **`apf convert bloodhound`** — turns a SharpHound/BloodHound JSON export into a
  posture feed, mapping MemberOf, AdminTo, CanRDP, CanSMB onto the feed's edge
  types and reporting dropped ACL edges (GenericAll, WriteDacl, ...) honestly
  instead of inventing reachability.
* **`apf init`** — writes a commented starter feed you can fill in, passing
  `apf validate --strict` out of the box.
* **`apf merge A.json B.json`** — combine two feeds (accounts, hosts, groups,
  shares) into one, so multi-domain or multi-site postures can be analysed
  together.
* **`--format html`** for `plan` and `explain`, matching `run` and `diff`.
* **`docs/feed.schema.json`** — JSON Schema for the feed format, so editors and
  pipelines can validate before the tool runs.
* **`.github/workflows/release.yml`** — builds sdist+wheel, publishes to PyPI
  with trusted publishing (OIDC) and creates a GitHub Release on a `v*` tag.
* **Public API expansion**: `ValidationResult`, `Waiver`, `WaiverOutcome`,
  `plan_removals`, `plan_summary`, `apply_waivers`, `load_waivers`,
  `parse_waivers` are now exported from the package, matching the library-use
  promise in the README.

### Changed

* `__init__.py` now re-exports everything the CHANGELOG has advertised since
  1.1.0, so `from attack_path_finder import ...` works for the whole documented
  surface.

### Tests

* 721 tests (was 718): starter feed validates, merge combines, html renders for
  plan and explain, bloodhound conversion.
 The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] — 2026-12-07

The graph becomes something you can look at, and the tool starts testing its own
claims on random input instead of only on examples.

### Added

* **`apf graph`** — export the posture graph as **DOT** (Graphviz), **Mermaid**
  (renders inline in a GitHub README, issue or PR) or **JSON**. Node shape
  encodes the kind, accounts and hosts carry their score, high/critical nodes are
  highlighted, labels and identifiers are escaped, and `--focus ID --depth N`
  keeps the output to a neighbourhood. `--max-nodes` (default 400) refuses an
  unreadable diagram with a message instead of drawing a hairball.
* **Randomised invariant suite** (`tests/test_properties.py`, 60 generated feeds
  per invariant, 420 cases): paths must be contiguous and cycle-free, scores
  bounded, every renderer must produce output, a feed diffed against itself must
  be `unchanged`, and — the important one — **a plan must survive materialisation**:
  applying `plan_removals()` to the feed has to leave exactly the residual path
  count the plan reported. That invariant is what caught the parallel-route bug
  in 1.2.0; it now runs on every commit over input nobody hand-wrote.
* `plan_removals()` is public and shared by `apf plan --apply` and the tests, so
  the CLI and the invariant cannot drift apart.

### Changed

* `apf graph` collects every entity, not only the scored ones: `snapshot_scores`
  contains accounts and hosts, and drawing only those silently dropped groups and
  shares — exactly the relationships worth showing.

### Tests

* 713 tests (was 274), 0.97 s, no network.

## [1.2.0] — 2026-12-07

Risk acceptance that expires, a report you can hand to someone, and a plan that
proves itself.

### Added

* **Dated risk acceptance** (`apf run --suppress FILE`): a waiver names an id
  pattern, a reason (mandatory), an owner, a ticket and an expiry date. Live
  waivers annotate the report and are excluded from `--fail-on`; **expired ones
  stop applying**, so the finding is active again and the gate fails again.
  Unused waivers are reported. No wildcard without a reason, no silent filtering,
  and the suppressed count is always in the output.
* **`apf waivers FILE [--fail-on-expired]`** for waiver hygiene in CI.
* **SARIF suppressions**: suppressed findings are emitted with
  `suppressions[kind=external, status=accepted, justification=…]`, which GitHub
  code scanning understands natively, plus `suppressedFindings`, `expiredWaivers`
  and `unusedWaivers` on the run properties.
* **`--format html`** for `run` and `diff`: one self-contained file, no
  JavaScript, no remote assets, every feed-derived value escaped, deterministic
  output. Summary cards, per-category tables, choke points, waiver table.
* **`apf plan --apply PATH`** materialises every step into a feed and then
  re-analyses it to check the prediction: `plan verification failed` if the
  patched feed does not yield the residual path count the plan promised.

### Fixed

* **Parallel relationships are distinct routes.** Path enumeration keyed on the
  node sequence, so an ACL grant and a local admin right into the same share
  collapsed into one path: choke-point coverage claimed to close a route that
  stayed open, and a plan could report `complete` while a way in remained. Routes
  are now keyed on the edge sequence (`Path.signature`), and the same node
  sequence reached by different relationships counts twice — which is the truth.
* `plan --apply` no longer tries to remove `admin_access_share` edges that the
  local-admin removal already disposed of, and a `local_admin` step now reports
  the local admin right itself as the cause alongside its consequences.

### Tests

* 274 tests (was 239): waiver parsing, expiry boundaries, matching precedence,
  gate behaviour with active and expired waivers, SARIF suppressions, HTML
  escaping of hostile feed text, determinism, diff HTML, and plan application
  verified against the patched feed.

## [1.1.0] — 2026-12-07

From *what is wrong* to *what do I change*. Planning, what-if simulation and
per-node dossiers, all computed through the same feed-driven model as the report.

### Added

* **`apf plan`** — an ordered remediation plan built by greedy set cover over
  *remediation units*: one local admin removal owns every `admin_access_share`
  edge on that host, so a host with three shares is one step, not three. Every
  step reports the paths it closes and what remains, `--max-steps` bounds the
  work, and `--fail-if-residual` exits 1 when routes survive.
* **`apf simulate`** — apply MFA enforcement, service disabling, membership
  removal or edge removal to a *copy* of the feed and diff the result
  (`text`, `json`, `markdown`, `sarif`). Rejected changes are reported loudly and
  exit 2 instead of silently doing nothing; `--require-improvement` gates on the
  verdict; `--save-patched` writes the simulated posture as the next baseline.
* **`apf explain`** — a dossier for one account, host, group or share: score with
  named factors and reasons, groups, inbound/outbound edges with protocol and
  permission, reach in both directions, top routes, cheapest cuts and the controls
  that apply.
* **`Plan`, `PlanStep`, `Simulation`, `Change`, `PatchError`** exported from the
  package, alongside `build_plan`, `simulate`, `explain` and `controls_for` for
  library use.

### Changed

* `graph._protocols_for` is now the public `MobilityGraph.protocols_for`, shared
  by the graph builder and the simulator so both agree on what a host exposes.
* `metadata` is validated: `E_METADATA_TYPE` for a non-object and
  `E_METADATA_TOO_DEEP` beyond 8 levels, because reports serialise it.
  A non-object `metadata` is preserved during parsing so it is reported instead
  of silently dropped.
* Disabling the last modelled service on a host now clears that host's
  reachability, since an edge to a host with no way in is a contradiction.
* `enforce_mfa` says so when MFA was already enforced instead of claiming a change.

### Fixed

* Deeply nested JSON raises a clean `FeedError` rather than a `RecursionError`
  traceback, and metadata depth is bounded iteratively.

### Tests

* 239 tests (was 185): planning (grouping, budget, determinism, residual paths),
  simulation (every patch type, rejection paths, feed immutability), dossiers
  (all four node kinds, own-group exclusion, renderers), the new CLI contract and
  the metadata hardening.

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
