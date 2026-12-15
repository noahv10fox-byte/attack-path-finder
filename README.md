# Attack Path Finder

**If an attacker controls this account, what can they reach?**

Attack Path Finder turns authorized Active Directory, asset-inventory and scan
exports into a lateral-movement graph, scores what each identity and host is
worth to an attacker, and tells you which single change closes the most routes.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)
![Tests](https://img.shields.io/badge/tests-pytest-blue)
![Output](https://img.shields.io/badge/output-text%20%7C%20json%20%7C%20markdown%20%7C%20sarif%20%7C%20html-lightgrey)

---

## Showcase

![Showcase](docs/showcase.gif)

> Animated walkthrough of the CLI tools in this workspace (Attack Path Finder,
> Beacon Hunter, DepDrift, Idle Hours, Fortnite Tuner).

## What it does

It models **posture, not exploitation**. Every edge in the graph is a relationship
your own exports assert — a group membership, a host the feed says an account can
reach, a share ACL, a local admin assignment. The tool never guesses that "every
domain user can touch every server", never touches the network, and never runs a
single exploitation technique.

From that graph it answers four practical questions:

| Question | Answer |
| --- | --- |
| Which identities are over-privileged or over-exposed? | `excessive_privilege`, `credential_reuse` |
| Which hosts carry lateral surface? | `host_posture` |
| What can each identity actually reach? | `sensitive_resource_reachability`, `blast_radius`, `attack_paths` |
| What do I fix first? | `choke_points` — single edges whose removal closes the most routes |
| In what order, and how far does it get me? | `apf plan` — an ordered plan with the paths each step closes |
| Is this change worth doing? | `apf simulate` — apply it to a copy and read the diff before touching anything |
| Why is this identity critical? | `apf explain feed.json u-admin` — one dossier, every factor |
| Did the change help? | `apf diff before.json after.json` |
| Can I accept this risk, for now? | `apf run --suppress waivers.json` — dated, attributed, and it expires |

Findings are emitted in nine categories, each with a score, the reasons behind
it, and the controls that would close it.

## Install

Nothing to install for a quick look:

```bash
git clone https://github.com/noahv10fox-byte/attack-path-finder.git
cd attack-path-finder
python apf.py run examples/posture.json
```

As a command on your PATH (no runtime dependencies):

```bash
pipx install .
# or
pip install .
apf --help
```

Requires Python 3.9+. There is no third-party runtime dependency, no network
access, and no telemetry.

## Quickstart

```bash
# 0a. Convert a BloodHound export into a feed
apf convert bloodhound sharphound.json -o posture.json

# 0b. Or start from a template
apf init -o posture.json

# 1. Validate an export before trusting its conclusions
apf validate examples/posture.json --strict

# 2. Inventory and graph shape
apf stats examples/posture.json

# 3. Full analysis
apf run examples/posture.json

# 4. One identity, two crown jewels
apf run examples/posture.json --start u-maria --target s-finance --target s-hr

# 5. What changed since last week, and did it help?
apf diff examples/posture.json examples/posture-improved.json

# 6. A report for the ticket / the PR
apf run examples/posture.json --format markdown -o reports/posture.md

# 7. SARIF for GitHub code scanning
apf run examples/posture.json --format sarif -o reports/posture.sarif

# 8. Fail CI when something critical is reachable
apf run examples/posture.json --fail-on critical

# 9. The ordered fix list, with the cost of every step
apf plan examples/posture.json

# 10. "What if we enforce MFA here?" — ask before you change anything
apf simulate examples/posture.json --mfa u-admin --save-patched /tmp/next.json

# 11. One identity, end to end
apf explain examples/posture.json u-admin

# 11b. Or every high/critical identity at once
apf explain examples/posture.json --all --format json

# 12. Materialise the plan and prove it closes what it promised
apf plan examples/posture.json --apply /tmp/next.json

# 13. Accept a risk with a deadline, and a report for the review
apf run examples/posture.json --suppress examples/waivers.json --format html -o reports/posture.html

# 14. Draw the graph: Graphviz, Mermaid or JSON
apf graph examples/posture.json --focus u-admin --depth 2
apf graph examples/posture.json --format mermaid > docs/graph.md
```

## What the output looks like

```
==============================================================================
ATTACK PATH FINDER — posture reachability report
==============================================================================
feed            : examples\posture.json
inventory       : 6 accounts, 4 hosts, 4 groups, 4 shares
graph           : 29 edges
                  member_of=5  can_reach_host=9  local_admin_on=4
                  can_access_share=5  admin_access_share=6
scoring profile : default
starts / targets: 6 identities -> 5 resources
risk            : CRITICAL (critical 1, high 7, medium 11, low 13)

Choke points (fix these first)
------------------------------
RISK  SCORE  SUBJECT                         WHY
----  -----  ------------------------------  ---------------------------------------------
LOW   3.4    FINANCE -> \\FILE01\finance     Removing this edge closes 2 of 11 paths (18%)
LOW   3.2    helpdesk -> SERVER ADMINS       Removing this edge closes 1 of 11 paths (9%)
LOW   2.7    admin_desa -> DOMAIN ADMINS     Removing this edge closes 1 of 11 paths (9%)
```

Every finding carries machine-readable detail too:

```json
{
  "id": "APF-CHOKE-can_access_share-g-finance--s-finance",
  "category": "choke_points",
  "risk_level": "low",
  "score": 3.43,
  "summary": "Removing this edge closes 2 of 11 paths (18%)",
  "controls": [{ "id": "CHOKE:can_access_share", "action": "Tighten the ACL to a dedicated group ..." }],
  "evidence": {
    "paths_closed": 2,
    "total_paths": 11,
    "path_coverage": 0.182,
    "max_path_risk": 4.5,
    "cuts_all_paths_for": []
  }
}
```

The JSON document (`--format json`) also carries `schema_version` (currently `1.0`)
and a `paths` object keyed by start identity, so automation can read the actual
routes without re-running the search.

## How reachability is decided

Five edge types, all feed-driven:

| Edge | From → to | Source field |
| --- | --- | --- |
| `member_of` | account → group | `groups[].members` |
| `nested_group` | group → group | `groups[].members` (group id) |
| `can_reach_host` | account → host | `hosts[].reachable_accounts` (+ `reachable_via`) |
| `local_admin_on` | account → host | `hosts[].local_admin_accounts` |
| `can_access_share` | account/group → share | `shares[].allowed_accounts` / `allowed_groups` |
| `admin_access_share` | account → share | derived: local admin of `shares[].host` |

Two deliberate design choices matter more than the rest:

* **No blanket reachability.** A host is reachable only by the accounts the feed
  lists for it. If your reachability export is missing, you get an empty result —
  which is the conversation you want, and why `apf validate` reports dangling ids
  instead of silently dropping them.
* **Reaching a host is not owning its data.** Only a *local administrator* of a
  host inherits the shares it serves (`admin_access_share`). A plain SMB user
  who can reach `FILE01` does not automatically read every share on it.

## Scoring

Scores are 0–10 and fully explained: every point is attributed to a named factor,
and `--format json` returns the factor breakdown so a reviewer can audit the
number without reading the code.

```
account = privileged + no_mfa + high_privilege_group + credential_reuse
        + delegation + tier0 + service_account          (clamped to 10)
host    = local_admin_accounts + rdp + smb + winrm
        + stored_creds_files + gpo_weaknesses + tier0   (clamped to 10)
path    = sum(edge weights) + 0.5 × best node score      (clamped to 10)
```

Weights, thresholds and search limits live in a JSON profile, so tuning never
means editing code:

```bash
apf profile --write scoring.json     # a documented starting point
apf run examples/posture.json --profile scoring.json
```

When a field is not expressible as a weight — "adminCount set but no logon in 90
days", say — override exactly one method:

```python
from attack_path_finder import MobilityGraph, ScoringProfile, analyze


class MyProfile(ScoringProfile):
    def score_account(self, account_id, account, graph):
        score = super().score_account(account_id, account, graph)
        if account.get("adminCount") and account.get("stale_days", 0) > 90:
            return Score(10.0, score.reasons + ("stale admin",), score.factors)
        return score


analysis = analyze(feed, MyProfile.default())
```

## Before/after diff

`apf diff` compares four layers, cheapest to most meaningful:

1. **Edges** added, removed, or changed strength (`read` → `read_write`).
2. **Scores** per node, with the exact factors that moved (`no_mfa: 2.0 → 0.0`).
3. **Findings** added, resolved, or changed severity.
4. **Paths** opened and closed, per start identity.

It ends with a verdict — `improved`, `regressed`, `mixed`, `unchanged` — computed
from a risk index over finding severities, so a pipeline can gate on it:

```bash
apf diff before.json after.json --fail-on-regression
```

## Regression gate (`--baseline`)

`apf run` can compare the current feed against a saved previous run and gate on
*new* findings — the ones that did not exist in the baseline:

```bash
apf run today.json --baseline last-week.json
apf run today.json --baseline last-week.json --fail-on-new high
```

Findings are matched by their stable id, so a finding that was already present
in the baseline never counts as new even if its severity changed. The exit code
is `1` when at least one finding at or above the threshold is new, `0`
otherwise. This is the recommended gate for nightly pipelines: it ignores
accepted risk and surfaces only regressions.

## From findings to a plan

A choke point ranks one edge. A plan answers the question an operator actually
asks: *what do I do on Monday, in what order, and when can I stop?*

```
$ apf plan examples/posture.json
paths    : 11 initially, 11 closed (100%), 0 remaining
complete : yes

Steps
-----
1. [local_admin       ] svc-backup -> h-file01   closes 3 path(s), 8 left
   affects 3 edges on the same object
   Remove the local admin right for this identity on the host, rotate the
   shared secret, and use per-host LAPS
2. [local_admin       ] u-juan -> h-file01   closes 3 path(s), 5 left
...
```

Three decisions make the planner different from a ranked list:

* **It groups by real change, not by edge.** Removing one local admin right owns
  every `admin_access_share` edge on that host, so the plan shows one step, not
  three. A plan you cannot execute is a plan nobody follows.
* **It re-measures after every step.** Each step reports how many routes it
  closed and how many remain, so the marginal value of step 5 is visible before
  you pay for it.
* **It is greedy set cover, and says so.** It produces a small, explainable plan
  quickly; it does not claim to be minimal. `--max-steps` bounds the work and
  `--fail-if-residual` turns "routes survived" into an exit code.

`apf simulate` is the same model in reverse: patch a *copy* of the feed and diff
it against the original, with no file written unless you ask.

```bash
apf simulate posture.json --mfa u-admin --disable-service h-file01:smb \
                          --remove local_admin_on:u-juan->h-file01 \
                          --require-improvement
```

Every requested change is reported as applied or rejected — a rejected patch is
a usage error (exit 2), never a silent no-op — and `--save-patched` writes the
simulated posture so it can become the next iteration's baseline.

`apf explain` closes the loop for the person holding the ticket: score and the
factors behind it, groups, inbound and outbound edges, what the node can reach,
the routes, the cheapest cuts, and the controls that apply.

## Drawing the graph

The report explains; sometimes you need the graph. `apf graph` exports it in four
dependency-free formats:

```bash
apf graph posture.json                            # DOT for Graphviz
apf graph posture.json --format mermaid            # renders in a GitHub README
apf graph posture.json --format json -o graph.json
apf graph posture.json --format html -o graph.html # interactive, offline
apf graph posture.json --focus u-maria --depth 2   # the neighbourhood, not the hairball
```

Shapes encode the kind (account, host, group, share), accounts and hosts carry
their score, high and critical nodes are highlighted, identifiers are sanitised
and escaped, and the output is byte-identical across runs. `--max-nodes` refuses
an unreadable diagram instead of drawing one. See
[docs/visualisation.md](docs/visualisation.md).

## Interactive graph (`--format html`)

`apf graph` can now emit a self-contained HTML file with an interactive SVG:
pan with drag, zoom with the wheel, click a node to highlight its neighbourhood
and see its details. No external fonts, images or scripts — it works offline and
can be emailed or attached to a ticket like the rest of the reports.

```bash
apf graph posture.json --format html -o graph.html
apf graph posture.json --format html --focus u-maria --depth 2 -o neighbourhood.html
```

## Crown jewels

Not every asset hurts equally. Tag the ones that matter most (domain controllers,
payment systems, code repositories) as crown jewels and `apf` reports every
identity that can reach them, with a boosted score so they surface above generic
sensitive-resource reachability:

```json
{"id": "h-dc01", "name": "DC01", "crown_jewel": true}
{"id": "s-finance", "path": "\\\\FILE\\finance", "crown_jewel": true}
```

```bash
apf run posture.json --crown-jewel h-dc01 --crown-jewel s-finance
```

Crown jewels can be declared in the feed (`crown_jewel: true` on any account,
host, group or share) or passed on the command line. The scope is recorded in
the JSON output under `scope.crown_jewels`.

## Assumed-breach scenarios

Model "what if the attacker already controls X?" by overriding the start set:

```bash
apf run posture.json --assume-breach u-contractor
apf run posture.json --assume-breach h-jump01   # expands to the accounts that can reach that host
apf plan posture.json --assume-breach u-contractor --fail-if-residual
```

Accounts, hosts and groups are accepted; hosts and groups expand to the identities
that already have access to them. The assumed entry points are recorded under
`scope.assumed_breach` and override the default start set for that run.

## Risk acceptance that expires

A finding nobody is fixing this quarter should not be deleted from the report, and
"temporarily accepted" should not mean forever:

```json
{"waivers": [
  {"id": "APF-EXCESS-u-admin", "reason": "MFA lands with the Q1 identity project",
   "owner": "noah", "expires": "2027-03-31", "ticket": "SEC-412"}
]}
```

```bash
apf run posture.json --fail-on critical --suppress waivers.json   # gate on what is active
apf waivers waivers.json --fail-on-expired                       # CI hygiene: the due date collects
```

* The first matching waiver wins; `APF-CHOKE-*` patterns are supported.
* A waiver is valid through the end of its expiry day. **After that it stops
  applying**: the finding is active again and the gate fails again.
* Unused and expired waivers are reported, because both are almost always a
  mistake worth seeing.
* SARIF output uses native `suppressions`, so GitHub code scanning keeps the
  alert visible but out of the failing set, with the justification attached.
* Nothing is hidden: the report states the suppressed count, who accepted it and
  until when. See [docs/waivers.md](docs/waivers.md).

## MITRE ATT&CK labels

Every finding carries a MITRE ATT&CK technique id and name (e.g. `T1550.002` —
Use Alternate Authentication Material: Pass the Hash). Labels appear in the JSON
and markdown reports and are stable across runs, so they can be used to group
findings by technique in a SIEM or ticket system. The mapping lives in
`attack_path_finder.models.MITRE_TECHNIQUES`.

## CI integration

Exit codes are part of the contract:

| Code | Meaning |
| ---: | --- |
| `0` | analysis completed, nothing met the threshold |
| `1` | findings met `--fail-on`, or a regression was detected |
| `2` | feed, profile or arguments were unusable |

```yaml
- name: Posture gate
  run: |
    pipx install .
    apf validate posture.json --strict
    apf run posture.json --fail-on high --format sarif -o posture.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: posture.sarif
```

`--strict` promotes every validation warning to an error, which is what CI
should use: a reference to a principal that no longer exists means the export and
the analysis disagree about the environment.

## Repository layout

```
src/attack_path_finder/
├── feed.py        load + validate (size caps, id collisions, cycles, dangling refs)
├── convert.py     third-party export converters (BloodHound today)
├── graph.py       edge construction, bounded path search, choke points, tiers
├── scoring.py     weights, thresholds, the single scoring override point
├── findings.py    the nine finding categories
├── analysis.py    one run: graph + findings + provenance
├── diffing.py     four-layer before/after comparison
├── plan.py        greedy set cover over remediation units, with residual risk
├── simulate.py    patch a copy of the feed, then diff it
├── explain.py     one-node dossier: score, edges, reach, paths, cuts, controls
├── waivers.py     dated risk acceptance: matching, expiry, active findings
├── graph_export.py DOT / Mermaid / JSON export with focus and size limits
├── report.py      text / json / markdown / sarif renderers
├── html_report.py one self-contained, fully escaped HTML report
└── cli.py         subcommands and exit codes
tests/             724 tests, no network, no fixtures from a real environment
examples/          fictional feeds: a baseline and its remediated version
docs/              feed format, scoring model, real-export mapping, threat model
```

## Safety and ethics

* Only analyze environments you are authorized to assess.
* The tool is read-only by design: no network connection, no authentication, no
  exploitation, no credential use. It parses JSON and computes.
* Exports contain sensitive inventory. `.gitignore` excludes generated reports;
  never commit a real `posture.json`.
* Untrusted input is bounded: 64 MiB file cap, 250k entity cap, acyclic nesting
  required, and every traversal has an expansion budget. See
  [docs/threat-model.md](docs/threat-model.md).

## Documentation

* [Feed format](docs/feed-format.md) — every field, every validation code.
* [Scoring model](docs/scoring.md) — weights, formulas, profiles, overrides.
* [Mapping real exports](docs/mapping.md) — AD/CMDB/scanner → feed, field by field.
* [Converting BloodHound and CSV](docs/convert.md) — SharpHound/BloodHound JSON
  and CMDB/scanner CSV → feed, including column alias auto-detection.
* [Planning and simulation](docs/planning.md) — how `plan`, `simulate` and
  `explain` decide, and where their limits are.
* [Risk acceptance](docs/waivers.md) — dated waivers, expiry, SARIF suppressions.
* [Drawing the graph](docs/visualisation.md) — DOT, Mermaid, focus, escaping.
* [Threat model](docs/threat-model.md) — what this tool is and is not.

## Shell completions

```bash
apf completions bash > ~/.bash_completion.d/apf
apf completions zsh > ~/.zfunc/_apf
apf completions fish > ~/.config/fish/completions/apf.fish
```

## Shortest path between two nodes

For a large graph, use `MobilityGraph.shortest_path(start, target)` to get one
shortest route (fewest hops) in linear time instead of enumerating every path:

```python
from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph

feed = Feed.from_file("posture.json")
graph = MobilityGraph(feed)
path = graph.shortest_path("u-admin", "s-data")
print(path.nodes if path else "no route")
```

It returns `None` for an empty graph, an isolated node or an unreachable target,
and a one-hop route such as `("u-user", "h-file")` when the edge exists.

Pass `avoid` to keep the route away from an object that is already compromised
or removed:

```python
path = graph.shortest_path("u-admin", "s-data", avoid=["u-shared"])
print(path.nodes if path else "no route without u-shared")
```

Limits: `avoid` only removes nodes from the search; it does not remove edges.
Unknown node ids in `avoid` are ignored. If `start` or `target` is in `avoid`,
the result is `None`.

## Node choke points

To move from "a route exists" to "which node to remove first", rank the
intermediate nodes that close the most paths:

```python
choke_nodes = graph.node_choke_points(["u-user"], {"s-data"})
print(choke_nodes[0]["node"] if choke_nodes else "no bottleneck")
```

It returns `[]` for an empty graph, an unreachable target, a direct one-hop
route with no intermediate node, or a cycle that never reaches the target.
Only nodes between a start and a target are considered.

## Minimum node cut

When a single choke point is not enough, ask for the smallest set of nodes whose
removal disconnects every start from every target:

```python
minimum = graph.minimum_node_cut(["u-user"], {"s-data"})
print(minimum if minimum else "already disconnected")
```

It returns `[]` for an empty graph, an unreachable target, a direct one-hop
route with no intermediate node, a cycle that never reaches the target, or when
the target equals the origin. Unlike `node_choke_points`, which ranks nodes by
how many paths they close, this returns an actual cut: removing every node in
the result leaves no route from any start to any target.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
ruff check .
```

## Publicar una versión

1. Actualiza la versión en `pyproject.toml` y en `src/attack_path_finder/_version.py`.
2. Actualiza `CHANGELOG.md`.
3. Ejecuta las comprobaciones: `ruff check .`, `ruff format --check .`, `mypy src`,
   `pytest --cov=attack_path_finder --cov-fail-under=85`.
4. Commit y push a `main`.
5. Crea y sube el tag: `git tag v<version> && git push origin v<version>`.
6. El workflow `release.yml` comprueba la versión contra `pyproject.toml`,
   construye wheel y sdist, y crea la release de GitHub con ambos artefactos.

## License

MIT. See [LICENSE](LICENSE).
