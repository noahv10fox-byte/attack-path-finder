# Risk acceptance that expires

Every posture tool meets the finding nobody is going to fix this quarter. There
are two classic failure modes:

* the finding is quietly deleted or filtered out, so the next reviewer never
  learns it existed, and
* the exception is granted "temporarily" and nobody ever looks again.

A waiver here is a **dated, attributed exception** with a deadline. When the
deadline passes, the waiver stops applying: the finding is active again, the
gate fails again, and the report says which waiver expired and when.

There is no "ignore everything" switch, no waiver without a reason, and no
silent filtering. The report always states how many findings are suppressed and
by whom.

---

## The file

```json
{
  "waivers": [
    {
      "id": "APF-EXCESS-u-admin",
      "reason": "MFA rollout lands with the Q1 identity project",
      "owner": "noah",
      "expires": "2027-03-31",
      "ticket": "SEC-412"
    },
    {
      "id": "APF-CHOKE-can_access_share-g-finance--s-finance",
      "reason": "finance share is being migrated off FILE01",
      "owner": "infra",
      "expires": "2026-02-28"
    }
  ]
}
```

A bare list (`[ {...}, {...} ]`) is also accepted.

| Key | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Exact finding id or an `fnmatch` pattern (`APF-CHOKE-*`) |
| `reason` | yes | Why this risk is accepted. An exception without a reason is noise |
| `owner` | no | Who to ask when it expires |
| `expires` | no | `YYYY-MM-DD`. Omit for "until further notice", which the report labels *never* |
| `ticket` | no | Change/ticket reference, echoed in the report |
| `added` | no | When the exception was granted (`YYYY-MM-DD`) |

Unknown keys are rejected rather than ignored: a typo in `expires` would
otherwise turn a three-month exception into a permanent one.

---

## How it is applied

```bash
apf run posture.json --fail-on critical --suppress waivers.json
apf run posture.json --format sarif --suppress waivers.json -o posture.sarif
apf waivers waivers.json                    # what is live, what has expired
apf waivers waivers.json --fail-on-expired  # CI hygiene: expired acceptance fails
```

Matching rules:

* `APF-EXCESS-u-admin` matches one finding; `APF-CHOKE-*` matches every choke
  point; `*` matches everything, which is why a reason is mandatory.
* The **first** matching waiver wins, so a specific id listed before a broad
  pattern overrides it.
* A waiver is valid **through the end of its expiry day** (inclusive).
* An **expired** waiver is not applied. Its findings count as active, and the
  waiver is listed as expired with its date.
* An **unused** live waiver (a pattern that matches nothing) is reported too: it
  is almost always a stale id or a typo.

Semantics that matter:

* Waivers never change the analysis, the graph or a score. They change what the
  gate fails on and how the report annotates itself.
* `--fail-on` compares the worst **active** finding. Suppressing the only
  critical finding drops the gate to the next severity that is still active.
* JSON output gains `summary.suppressed`, `summary.risk_levels_active` and a
  `waivers` block; each suppressed finding carries its `suppressed` object.
* SARIF output uses native `suppressions` (`kind: external`,
  `status: accepted`, `justification`), so GitHub code scanning keeps the alert
  visible but out of the failing set, with the reason attached.

## Exit codes

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `run --suppress` | gate satisfied by what is still active | an active finding met `--fail-on` | the waiver file is unreadable or invalid |
| `waivers` | file parsed | `--fail-on-expired` and something expired | the waiver file is unreadable or invalid |

## Why not a baseline file?

A baseline ("ignore everything that was already there") answers a different
question: it hides new findings until the next baseline and never asks anyone to
revisit the old ones. A waiver names one finding, one reason and one due date, so
the backlog shrinks or the gate keeps failing. `apf diff` already covers the
"what changed since last week" case without silencing anything.

## Limits

* Waiver files are capped at 1 MiB and 1000 entries: they are review artifacts,
  not datasets.
* `id` patterns use `fnmatch` syntax (`*`, `?`, `[abc]`), matched
  case-sensitively against the stable `APF-…` id.
* Expiry uses the local date of the machine running the command. In CI that is
  the runner's clock; pin the runner's timezone if a waiver expiring "today"
  would flip a pipeline mid-day.
