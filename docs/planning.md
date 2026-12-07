# Planning, simulation and explanation

The report answers *what is wrong*. These three commands answer the questions
that follow: *what do I change, in what order, what happens if I do, and why is
this thing critical in the first place?*

They all share one rule that runs through the whole project: **the model never
invents a relationship the feed does not state**. A plan can only remove edges
the feed asserted, a simulation only edits fields the feed declares, and a dossier
only shows reachability that a `member_of`, `can_reach_host`, `local_admin_on` or
ACL edge actually produces.

---

## `apf plan` — the ordered fix list

```bash
apf plan posture.json
apf plan posture.json --start u-maria --target s-finance s-hr
apf plan posture.json --max-steps 5 --fail-if-residual --format markdown -o plan.md
```

### How a step is chosen

Steps are ordered by **remediation unit**, not by edge. A unit is the real-world
change that owns one or more edges:

| Unit | Owns | Example |
| --- | --- | --- |
| `local_admin(account, host)` | `local_admin_on` **and every** `admin_access_share` on that host | one removed admin right closes access to every share the host serves |
| `member_of(account, group)` | `member_of` | one membership removal |
| `nested_group(group, group)` | `nested_group` | one nested membership |
| `can_reach_host(account, host)` | `can_reach_host` | one reachability entry |
| `can_access_share(principal, share)` | `can_access_share` | one ACL entry |

This is the difference between a plan and a ranked list: the sample feed has
eleven paths, and the planner closes them in six steps because two local admin
removals own three edges each. Reporting eleven steps would be technically
correct and practically useless.

The algorithm is **greedy set cover**:

1. Collect every remaining path and the units that appear on it.
2. Pick the unit that appears on the most paths; break ties with the riskiest
   path touched, then the unit name, so two runs produce byte-identical output.
3. Remove every path that contains that unit, record `paths_closed` and
   `paths_remaining`, and repeat until nothing remains or `--max-steps` is spent.

It is not a minimal solution and does not pretend to be. Greedy set cover is
`O(log n)`-approximate, and exact cover is NP-hard; for a review tool, an
explainable plan in milliseconds beats an optimal one nobody can audit.

### Reading the output

```
paths    : 11 initially, 11 closed (100%), 0 remaining
complete : yes

1. [local_admin       ] svc-backup -> h-file01   closes 3 path(s), 8 left
   affects 3 edges on the same object
```

* `complete: yes` means every path is closed. `no` means either the step budget
  ran out or paths survived — the residual paths are printed so you can see what
  is left and decide whether step *n+1* is worth its cost.
* `--fail-if-residual` exits `1` when routes survive, which is how a CI job gates
  on "the plan actually closes everything".

The plan is a proposal over the model. Removing a membership in the feed does not
remove it in Active Directory — that is the operator's job, and the step text
names the control that maps to it (`LAPS`, `ACL`, `GROUP_CLEANUP`, …).

---

## `apf simulate` — what-if, without touching anything

```bash
apf simulate posture.json --mfa u-admin
apf simulate posture.json --disable-service h-file01:smb
apf simulate posture.json --remove member_of:u-helpdesk->g-server-admins
apf simulate posture.json --remove-member u-juan:g-finance
apf simulate posture.json --mfa u-admin --require-improvement --save-patched next.json
```

Simulation **copies the feed dict**, applies the requested patches to the copy,
and runs the same four-layer diff used by `apf diff`. Nothing on disk changes
unless `--save-patched` is given.

### Patch types

| Flag | Spec | Effect on the copy |
| --- | --- | --- |
| `--mfa ACCOUNT` | account id | sets `mfa: true` |
| `--disable-service HOST:SERVICE` | `rdp`, `smb`, `winrm` | clears the exposure flag and updates `reachable_via` |
| `--remove-member PRINCIPAL:GROUP` | both ids | removes one direct membership |
| `--remove TYPE:SRC->DST` | any modelled edge type | removes that relationship |

`--remove` understands every edge type, including `local_admin_on` (which also
strips the derived `admin_access_share` edges) and `admin_access_share` (which
edits the host's `local_admin_accounts`).

### Semantics worth knowing

* **A replica, not a guess.** The patched feed is a normal feed: it is
  re-validated, re-scored and re-analysed through the same code path as any other
  input. A simulation cannot produce an answer the analysis could not.
* **Rejected changes are loud.** Unknown ids, unknown services, malformed specs
  and impossible removals are reported as rejected and make the command exit `2`.
  A silently ignored patch would describe a different scenario than the one that
  was asked for.
* **Disabling the last service clears reachability.** If `smb` was the only
  modelled way into a host, `--disable-service` clears its `reachable_accounts`
  too, and says so in the change detail: an edge to a host with no service is a
  contradiction, not a posture improvement.
* **`--require-improvement`** exits `1` unless the verdict is `improved`, which is
  the honest way to ask "is this change worth it?" in a script.
* **`--save-patched`** writes the simulated posture as a feed you can re-run,
  review or commit as the next baseline.

Reachability changes do not materialise from scoring: enforcing MFA on one
identity moves its score (and any path through it), but it does not rewrite the
graph. Edges only change when a patch changes an edge source.

---

## `apf explain` — one node, everything

```bash
apf explain posture.json u-admin
apf explain posture.json s-finance --target s-finance --format markdown -o dossier.md
```

The dossier contains:

* **Score and factors** — the same numbers the report uses, with the reasons in
  words (`privileged identity; no MFA; member of high-privilege group(s)`).
* **Attributes** — a readable subset of the feed row, not the whole object.
* **Groups** — direct and nested membership, for an identity.
* **Inbound and outbound edges** — with the protocol or permission that carries
  them.
* **Reach** — for an identity, the sensitive targets it can reach and how many
  hops away; for a resource, the identities that can reach it, ranked by their
  own score.
* **Top routes and cheapest cuts** — the paths through this node and the single
  edges that close most of them.
* **Controls** — the concrete mitigations for this kind of node (`MFA`,
  `LEAST_PRIVILEGE`, `LAPS`, `ACL`, `SEGMENTATION`, …).

Two deliberate omissions:

* An identity does not "reach" a group it is already a member of. Membership is
  privilege, not reachability, and the score already describes it; listing it as
  reach would only inflate the dossier.
* Unknown ids are a usage error (exit `2`) with the id in the message, not an
  empty dossier that looks like "nothing to see here".

---

## Exit codes

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `plan` | plan produced | `--fail-if-residual` and routes survived | feed/profile/arguments unusable |
| `simulate` | simulation ran, every change applied | `--require-improvement` and the verdict was not `improved` | a change was rejected, or the feed was unusable |
| `explain` | dossier produced | — | unknown id, or the feed was unusable |

## Limits

* Planning and dossiers reuse the bounded path search: `max_depth` 8,
  `max_paths_per_start` 250, `max_expansions` 200 000. A plan can therefore be
  incomplete on a very large environment; `complete: no` plus the residual paths
  says so rather than pretending otherwise.
* `plan` reports at most 20 residual paths and `explain` at most 50 edges per
  direction, 5 routes and 25 reachers. The JSON output keeps the same bounds so a
  report never becomes a memory problem.
* Simulation patches are declarative and idempotent: applying `--mfa` twice
  changes the posture once and reports the second attempt as already enforced.
