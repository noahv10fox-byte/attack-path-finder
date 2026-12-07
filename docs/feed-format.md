# Feed format

A posture feed is one JSON object with four arrays. Everything the tool reports
is derived from them; there is no hidden default and no inferred reachability.

```json
{
  "metadata": { "organization": "Example Corp", "collected_at": "2026-11-30" },
  "accounts": [ ... ],
  "hosts":    [ ... ],
  "groups":   [ ... ],
  "shares":   [ ... ]
}
```

`metadata` is free-form provenance and is echoed in reports. It must be a JSON
object nested at most 8 levels deep (`E_METADATA_TYPE`, `E_METADATA_TOO_DEEP`):
reports serialise it, so a pathological document would move the stack problem
from parsing to reporting. Every other
top-level key is ignored with a warning, because a misspelled section
(`"acounts"`) would otherwise analyse as an empty environment.

## Ids

* Required on every entity, non-empty string, no leading/trailing whitespace.
* Resolved **case-insensitively** everywhere: `JSmith`, `jsmith` and `JSMITH`
  are the same principal, exactly like AD.
* Two entities whose ids differ only by case are an error (`E_ID_DUPLICATE`).
* Keep ids stable across snapshots — a renamed id looks like a removed object
  plus a new one in `apf diff`.

## accounts

| Field | Type | Effect |
| --- | --- | --- |
| `id` | string | required |
| `name` | string | display label (falls back to `id`) |
| `type` | string | `domain_user`, `domain_admin`, `service_account`, …; `service_account` adds weight |
| `tier` | int 0–3 | 0 is most trusted; enables tier-boundary findings |
| `is_admin` | bool | privileged factor |
| `ticket_granting` | bool | treated as privileged |
| `mfa` | bool | **absent or `false` scores as no MFA.** An unproven control is not a control |
| `reused_credentials` | bool | credential-reuse factor; set only from a concrete finding |
| `can_delegate` | bool | delegation factor |
| `is_readonly` | bool | excluded from the default start set |

Any extra keys are preserved and are available to a custom
`ScoringProfile.score_account`.

## groups

| Field | Type | Effect |
| --- | --- | --- |
| `id` | string | required |
| `name` | string | display label |
| `members` | list of ids | accounts → `member_of`; groups → `nested_group` |
| `is_high_privilege` | bool | marks `member_of` edges as privileged (weight 2.0 instead of 0.5) and makes the group a default target |

Nesting is walked as edges, so `user → group → parent group → share` is a real
path. Cycles are rejected (`E_GROUP_CYCLE`) because traversal would not
terminate.

## hosts

| Field | Type | Effect |
| --- | --- | --- |
| `id` | string | required |
| `name` | string | display label |
| `os` | string | reported only |
| `tier` | int 0–3 | tier-boundary findings; `tier: 0` adds host weight |
| `exposed_rdp` / `exposed_smb` / `exposed_winrm` | bool | protocol weight for reach edges |
| `reachable_accounts` | list of account ids | **the only source of `can_reach_host`** |
| `reachable_via` | list: `rdp`, `smb`, `winrm`, `other` | overrides the protocol list derived from the flags |
| `local_admin_accounts` | list of account ids | `local_admin_on` edges, plus share access for those accounts |
| `stored_creds_files` | bool | score factor |
| `gpo_weaknesses` | bool | score factor |
| `sensitive` / `crown_jewel` | bool | makes the host a default target |

`reachable_accounts` is the field that decides most of the graph. Populate it
from evidence — permitted firewall rules, VPN/subnet membership, successful-auth
scan output, SMB/RDP session inventory — never from "all users".

## shares

| Field | Type | Effect |
| --- | --- | --- |
| `id` | string | required |
| `path` | string | display label (UNC path) |
| `host` | host id | enables `admin_access_share` for that host's local admins |
| `allowed_accounts` | list of account ids | `can_access_share` edges |
| `allowed_groups` | list of group ids | `can_access_share` edges from the group |
| `permissions` | `read`, `write`, `read_write`, `change`, `full_control`, `none` | weight |
| `sensitive` | bool | adds weight and makes the share a default target |

Group ACLs are modelled as `group → share`, so membership changes propagate
automatically and show up correctly in a diff.

## Validation

`apf validate feed.json [--strict]` reports issues without analysing. Warnings
become errors under `--strict`, which is the right setting for CI.

| Code | Severity | Meaning |
| --- | --- | --- |
| `E_ID_MISSING` | error | entity without a non-empty string `id` |
| `E_ID_WHITESPACE` | error | id has leading/trailing spaces |
| `E_ID_DUPLICATE` | error | ids collide, including case-only collisions |
| `E_ENTITY_TYPE` | error | a section entry is not an object |
| `E_SECTION_TYPE` | error | a section is not a list |
| `E_FIELD_TYPE` | error | wrong type for a known field (bool, tier, permission, protocol) |
| `E_FIELD_MISSING` | error | a required field is absent |
| `E_SELF_MEMBER` | error | a group lists itself as a member |
| `E_GROUP_CYCLE` | error | group nesting loop |
| `E_UNKNOWN_REF` | error (strict only) | reference to a principal that does not exist |
| `W_UNKNOWN_REF` | warning | same, non-strict |
| `W_UNKNOWN_SECTION` | warning | unknown top-level key |
| `W_SECTION_EMPTY` | warning | a section is missing or empty |
| `W_SHARE_NO_PRINCIPALS` | warning | share with no accounts and no groups produces no edges |
| `W_FIELD_TYPE` | warning | non-fatal type oddity (for example `name` not a string) |
| `E_TOO_LARGE` | error | more than 250,000 entities |

## Limits

| Limit | Value |
| --- | --- |
| Feed size | 64 MiB |
| Entities | 250,000 |
| Nesting | must be acyclic |
| Path depth | 8 nodes (configurable) |
| Paths per start | 250 (configurable) |
| Node expansions per run | 200,000 (configurable) |

A truncated search is reported, never silently ignored:
`summary.path_exploration_truncated` in JSON, and a `NOTE` line in text output.
