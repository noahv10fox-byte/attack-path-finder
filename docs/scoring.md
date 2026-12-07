# Scoring model

Three numbers exist, and all of them are explainable:

* an **account score** and a **host score** (0–10, the target's own posture),
* an **edge weight** (how much leverage one hop gives),
* a **path risk** (0–10, the accumulated leverage of a route).

None of them is a probability, a CVSS score, or a prediction. They rank work.

## Account score

| Factor | Default weight | Set when |
| --- | ---: | --- |
| `privileged` | 3.0 | `is_admin` or `ticket_granting` |
| `no_mfa` | 2.0 | `mfa` is `false`, absent, or not confirmed |
| `high_privilege_group` | 2.0 | direct member of a group with `is_high_privilege: true` |
| `credential_reuse` | 2.0 | `reused_credentials: true` |
| `delegation` | 1.0 | `can_delegate: true` |
| `tier0` | 2.0 | `tier: 0` and not read-only |
| `service_account` | 1.0 | `type: "service_account"` |
| `no_recent_logon` | 0.0 | reserved extension hook |

Total is clamped to 10. A missing `mfa` field scores as no MFA on purpose: a
control nobody proved should not reduce risk.

## Host score

| Factor | Default weight | Set when |
| --- | ---: | --- |
| `local_admin_accounts` | 2.0 | any local admin principal listed |
| `exposed_rdp` | 2.0 | RDP exposed |
| `exposed_smb` | 1.0 | SMB exposed |
| `exposed_winrm` | 1.0 | WinRM exposed |
| `stored_creds_files` | 2.0 | authorized scan found credential-like material |
| `gpo_weaknesses` | 1.0 | policy findings present |
| `tier0` | 2.0 | `tier: 0` |
| `many_reachable_accounts` | 0.0 | three or more reachable accounts (extension hook) |

## Edge weights

| Edge | Weight |
| --- | ---: |
| `member_of` (normal group) | 0.5 |
| `member_of` (privileged group) | 2.0 |
| `nested_group` | 0.5 |
| `can_reach_host` | RDP 2.0 · SMB 1.5 · WinRM 1.5 · other 1.0 |
| `local_admin_on` | 3.0 |
| `can_access_share` | read 1.0 · none 0.2 · anything else 1.5 |
| `can_access_share` on a sensitive share | +0.5 bonus |
| `admin_access_share` | 2.0 |

When a host declares several protocols, the reach edge takes the **cheapest**
one; a path is as easy as its easiest route.

## Path risk

```
path_risk = min(10, Σ edge weights + 0.5 × max(node scores on the path))
```

So a two-hop route authenticated with no MFA (`member_of` 0.5 + share 2.0, start
score 9 → 0.9) reads about 6.4: real leverage, not a certainty.

Paths are ranked by risk descending, then length, then node order. Two runs over
the same feed always print the same order.

## Finding thresholds

| Finding | Appears when |
| --- | --- |
| `excessive_privilege` | account score ≥ `thresholds.account_finding` (5.0) |
| `host_posture` | host score ≥ `thresholds.host_finding` (3.0) |
| `credential_reuse` | `reused_credentials`, or the same account is local admin on ≥2 hosts |
| `tier_violations` | an access edge joins two different tiers |
| `sensitive_resource_reachability` | ≥2 reachers, or one reacher at/above the account threshold |
| `blast_radius` | one identity reaches ≥2 sensitive targets |
| `attack_paths` | at least one ranked route exists |
| `choke_points` | at least one path exists |

`account_finding` and `host_finding` are *reporting gates*: they decide whether
an identity or host is reported at all. Risk **bands** are a property of the
score: `low < 4`, `medium ≥ 4`, `high ≥ 7`, `critical ≥ 9`. All four are
configurable, so a host that just crosses the reporting gate reads `low` rather
than being inflated to `medium`.

## Profiles

```bash
apf profile --write scoring.json
```

```json
{
  "version": 1,
  "name": "our-baseline",
  "weights": {
    "account": { "no_mfa": 4.0, "tier0": 3.0 },
    "host":    { "exposed_rdp": 3.0 }
  },
  "edge_weights": { "local_admin_on": 4.0 },
  "thresholds": {
    "account_finding": 4.0,
    "host_finding": 3.0,
    "medium": 3.0,
    "high": 6.0,
    "critical": 8.0
  },
  "limits": { "max_depth": 8, "max_paths_per_start": 250, "max_expansions": 200000, "choke_points": 10 }
}
```

Only the keys you set are overridden; everything else keeps the default. Unknown
top-level keys and negative weights are rejected (`ProfileError`) rather than
silently ignored — a typo in a profile is a scoring bug.

## Code-level override

Two methods are the whole extension surface:

```python
class MyProfile(ScoringProfile):
    def score_account(self, account_id, account, graph): ...
    def score_host(self, host_id, host, graph): ...
```

Return a `Score(value, reasons, factors)`. Keep factor names stable: the diff
reports `factors_changed` by name, and that is what makes a score movement
explainable in a review.
