"""Risk acceptance that expires.

Every posture tool eventually meets the finding nobody is going to fix this
quarter. The two failure modes are well known: the finding is quietly deleted
from the report (and the next reviewer never learns it exists), or it is
"accepted" forever and nobody revisits it.

A waiver here is a *dated, attributed* exception:

* an **id pattern** (`APF-CHOKE-*` or one exact id),
* a **reason** — required, because an exception without a reason is just noise,
* an **owner**, so the exception has someone to ask,
* an optional **expiry date**. When it passes, the waiver stops applying and the
  finding is reported again as active, with the expired waiver listed.

That last property is the whole point: acceptance is a loan against the backlog,
and the tool collects on the due date. There is no "suppress everything" flag,
no wildcard waiver without a reason, and no silent filtering: the report always
states how many findings are suppressed and by whom.

Waivers never change the analysis, the graph or the score. They change what a
gate fails on and how a report annotates itself.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set

from .errors import ApfError
from .models import Finding

MAX_WAIVER_BYTES = 1024 * 1024
"""A waiver file is a short list, not a dataset."""

MAX_WAIVERS = 1000

_ALLOWED_KEYS = {"id", "reason", "owner", "expires", "ticket", "added"}


class WaiverError(ApfError):
    """The waiver file could not be read or does not make sense."""


@dataclass(frozen=True)
class Waiver:
    """One dated exception for one finding id pattern."""

    id: str
    reason: str
    owner: str = ""
    expires: Optional[str] = None
    ticket: str = ""
    added: Optional[str] = None

    def matches(self, finding_id: str) -> bool:
        return fnmatch.fnmatchcase(finding_id, self.id)

    def expiry_date(self) -> Optional[date]:
        if not self.expires:
            return None
        try:
            return date.fromisoformat(self.expires)
        except ValueError:  # pragma: no cover - validated on load
            return None

    def is_expired(self, today: date) -> bool:
        """A waiver is valid through the end of its expiry day."""
        moment = self.expiry_date()
        return moment is not None and today > moment

    def days_left(self, today: date) -> Optional[int]:
        moment = self.expiry_date()
        return None if moment is None else (moment - today).days

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "id": self.id,
            "reason": self.reason,
        }
        if self.owner:
            payload["owner"] = self.owner
        payload["expires"] = self.expires
        if self.ticket:
            payload["ticket"] = self.ticket
        if self.added:
            payload["added"] = self.added
        return payload


@dataclass
class WaiverOutcome:
    """What the waiver file did to one analysis."""

    waived: Dict[str, Waiver] = field(default_factory=dict)
    expired: List[Waiver] = field(default_factory=list)
    unused: List[Waiver] = field(default_factory=list)
    today: str = ""

    @property
    def suppressed(self) -> int:
        return len(self.waived)

    def is_suppressed(self, finding_id: str) -> bool:
        return finding_id in self.waived

    def to_dict(self) -> Dict[str, Any]:
        return {
            "today": self.today,
            "suppressed": self.suppressed,
            "waived": {
                finding_id: waiver.to_dict()
                for finding_id, waiver in sorted(self.waived.items())
            },
            "expired": [waiver.to_dict() for waiver in self.expired],
            "unused": [waiver.to_dict() for waiver in self.unused],
        }


def _require_text(entry: Mapping[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise WaiverError("{}: '{}' must be a non-empty string".format(where, key))
    return value.strip()


def _parse_date(value: Any, where: str) -> Optional[str]:
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise WaiverError("{}: 'expires' must be a YYYY-MM-DD string".format(where))
    try:
        date.fromisoformat(value)
    except ValueError:
        raise WaiverError(
            "{}: 'expires' must be YYYY-MM-DD, got {!r}".format(where, value)
        ) from None
    return value


def parse_waivers(payload: Any, source: str = "<memory>") -> List[Waiver]:
    """Turn already-parsed JSON into waivers, with a message for every mistake."""
    if isinstance(payload, dict):
        entries = payload.get("waivers")
    else:
        entries = payload
    if entries is None:
        raise WaiverError("{}: expected a list of waivers or an object with 'waivers'".format(source))
    if not isinstance(entries, list):
        raise WaiverError("{}: 'waivers' must be a list".format(source))
    if len(entries) > MAX_WAIVERS:
        raise WaiverError(
            "{}: {} waivers, above the {} allowed".format(source, len(entries), MAX_WAIVERS)
        )

    waivers: List[Waiver] = []
    seen: Set[str] = set()
    for index, entry in enumerate(entries, start=1):
        where = "{} waiver #{}".format(source, index)
        if not isinstance(entry, dict):
            raise WaiverError("{}: must be an object".format(where))
        unknown = sorted(set(entry) - _ALLOWED_KEYS)
        if unknown:
            raise WaiverError(
                "{}: unknown key(s) {}".format(where, ", ".join(unknown))
            )
        pattern = _require_text(entry, "id", where)
        if pattern in seen:
            raise WaiverError("{}: duplicate id pattern {!r}".format(where, pattern))
        seen.add(pattern)
        waiver = Waiver(
            id=pattern,
            reason=_require_text(entry, "reason", where),
            owner=str(entry.get("owner") or ""),
            expires=_parse_date(entry.get("expires"), where),
            ticket=str(entry.get("ticket") or ""),
            added=_parse_date(entry.get("added"), where),
        )
        waivers.append(waiver)
    return waivers


def load_waivers(path: str | Path) -> List[Waiver]:
    """Read a waiver file (JSON). ``ValueError``-free: every failure is a WaiverError."""
    file_path = Path(path)
    if not file_path.exists():
        raise WaiverError("waiver file not found: {}".format(file_path))
    if not file_path.is_file():
        raise WaiverError("waiver file is not a regular file: {}".format(file_path))
    if file_path.stat().st_size > MAX_WAIVER_BYTES:
        raise WaiverError("waiver file is larger than 1 MiB")
    raw = file_path.read_text(encoding="utf-8-sig")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WaiverError(
            "{} is not valid JSON (line {}, column {}): {}".format(
                file_path.name, exc.lineno, exc.colno, exc.msg
            )
        ) from exc
    return parse_waivers(payload, str(file_path))


def apply_waivers(
    findings: Sequence[Finding],
    waivers: Sequence[Waiver],
    *,
    today: Optional[date] = None,
) -> WaiverOutcome:
    """Match waivers against findings; expired ones keep the finding active."""
    moment = today or date.today()
    outcome = WaiverOutcome(today=moment.isoformat())
    matched: Set[str] = set()

    for waiver in waivers:
        if waiver.is_expired(moment):
            outcome.expired.append(waiver)
            continue
        hits = [finding.id for finding in findings if waiver.matches(finding.id)]
        if not hits:
            outcome.unused.append(waiver)
            continue
        matched.add(waiver.id)
        for finding_id in hits:
            # The first matching waiver wins, so a specific id can override a
            # broader pattern by appearing earlier in the file.
            outcome.waived.setdefault(finding_id, waiver)
    return outcome


def active_findings(
    findings: Sequence[Finding], outcome: Optional[WaiverOutcome]
) -> List[Finding]:
    """Findings a gate should still fail on."""
    if outcome is None:
        return list(findings)
    return [finding for finding in findings if not outcome.is_suppressed(finding.id)]


def worst_active(
    findings: Sequence[Finding], outcome: Optional[WaiverOutcome]
) -> Optional[str]:
    from .scoring import RISK_LEVELS

    levels = [finding.severity_index for finding in active_findings(findings, outcome)]
    if not levels:
        return None
    return RISK_LEVELS[max(levels)]


def describe(waivers: Iterable[Waiver], today: Optional[date] = None) -> List[Dict[str, Any]]:
    """Status rows for the ``apf waivers`` command."""
    moment = today or date.today()
    rows: List[Dict[str, Any]] = []
    for waiver in waivers:
        rows.append(
            {
                "id": waiver.id,
                "reason": waiver.reason,
                "owner": waiver.owner,
                "expires": waiver.expires,
                "expired": waiver.is_expired(moment),
                "days_left": waiver.days_left(moment),
            }
        )
    return rows
