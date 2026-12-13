"""Finding and control types shared by every analysis stage."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .scoring import RISK_LEVELS

CATEGORIES: Tuple[str, ...] = (
    "excessive_privilege",
    "credential_reuse",
    "host_posture",
    "tier_violations",
    "sensitive_resource_reachability",
    "crown_jewel_reachability",
    "blast_radius",
    "attack_paths",
    "choke_points",
)

# MITRE ATT&CK techniques most relevant to each finding category. These are
# *labels*, not assertions: a finding is evidence that the technique is
# plausibly in play, not proof that it was used. Keep the list short and
# canonical (https://attack.mitre.org/techniques/).
MITRE_TECHNIQUES: Dict[str, Tuple[str, ...]] = {
    "excessive_privilege": ("T1078", "T1098"),
    "credential_reuse": ("T1550.002", "T1110"),
    "host_posture": ("T1210", "T1021"),
    "tier_violations": ("T1078.002", "T1558"),
    "sensitive_resource_reachability": ("T1021.002", "T1039"),
    "crown_jewel_reachability": ("T1005", "T1039", "T1021.002"),
    "blast_radius": ("T1087", "T1069"),
    "attack_paths": ("T1021.001", "T1021.002", "T1570"),
    "choke_points": ("T1078", "T1550"),
}

CATEGORY_CODES = {
    "excessive_privilege": "EXCESS",
    "credential_reuse": "CRED",
    "host_posture": "HOST",
    "tier_violations": "TIER",
    "sensitive_resource_reachability": "SENS",
    "crown_jewel_reachability": "CROWN",
    "blast_radius": "BLAST",
    "attack_paths": "PATH",
    "choke_points": "CHOKE",
}

_SLUG_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def slug(value: str, limit: int = 64) -> str:
    """Make an id fragment that is stable and safe for SARIF/GitHub."""
    cleaned = _SLUG_RE.sub("-", str(value)).strip("-")
    return (cleaned or "unknown")[:limit]


def finding_id(category: str, target: str) -> str:
    return "APF-{}-{}".format(CATEGORY_CODES.get(category, "GEN"), slug(target))


@dataclass(frozen=True)
class Control:
    """One concrete mitigation, with a stable id so tracking is possible."""

    id: str
    action: str
    effort: str = "medium"

    def to_dict(self) -> Dict[str, str]:
        return {"id": self.id, "action": self.action, "effort": self.effort}


# Reusable controls. Keeping them in one place means the same mitigation is
# worded identically in every finding, which is what makes them trackable.
CONTROLS: Dict[str, Control] = {
    "MFA": Control("MFA", "Enforce phishing-resistant MFA for this identity", "medium"),
    "LEAST_PRIVILEGE": Control(
        "LEAST_PRIVILEGE",
        "Remove standing privilege; grant the minimum role only while it is needed",
        "medium",
    ),
    "TIER0": Control(
        "TIER0", "Move the identity out of tier 0 and enforce tier boundaries", "high"
    ),
    "LAPS": Control(
        "LAPS",
        "Rotate the shared local admin secret and deploy per-host unique passwords (LAPS)",
        "medium",
    ),
    "CRED_ROTATE": Control(
        "CRED_ROTATE", "Rotate the credential and remove every stored copy", "low"
    ),
    "DELEGATION": Control(
        "DELEGATION",
        "Remove unconstrained delegation; scope constrained delegation to one service",
        "high",
    ),
    "ACL": Control(
        "ACL", "Tighten the ACL to a dedicated group with the minimum permission", "low"
    ),
    "SEGMENTATION": Control(
        "SEGMENTATION",
        "Segment the resource so general user networks cannot reach it",
        "high",
    ),
    "RDP": Control(
        "RDP", "Restrict RDP to an authenticated jump host and disable it where unused", "low"
    ),
    "SMB": Control(
        "SMB", "Restrict SMB to management subnets, disable SMBv1 and anonymous access", "medium"
    ),
    "WINRM": Control("WINRM", "Restrict WinRM to the management plane only", "low"),
    "GPO": Control(
        "GPO",
        "Fix the policy finding: enforce LSA protection and remove legacy remote management",
        "medium",
    ),
    "SECRETS": Control(
        "SECRETS", "Remove credential material from files and rotate anything it contained", "low"
    ),
    "GROUP_CLEANUP": Control(
        "GROUP_CLEANUP", "Prune the membership and review the group's owner quarterly", "low"
    ),
    "ACCOUNT_REVIEW": Control(
        "ACCOUNT_REVIEW", "Confirm the account is still needed; disable it if not", "low"
    ),
}


@dataclass
class Finding:
    """One risk statement about one target."""

    category: str
    target: str
    subject: str
    risk_level: str
    score: float
    summary: str
    reasons: Sequence[str] = ()
    controls: Sequence[Control] = ()
    evidence: Mapping[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return finding_id(self.category, self.target)

    @property
    def mitre(self) -> Tuple[str, ...]:
        return MITRE_TECHNIQUES.get(self.category, ())

    @property
    def severity_index(self) -> int:
        return RISK_LEVELS.index(self.risk_level)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "target": self.target,
            "subject": self.subject,
            "risk_level": self.risk_level,
            "score": round(float(self.score), 2),
            "summary": self.summary,
            "reasons": list(self.reasons),
            "controls": [control.to_dict() for control in self.controls],
            "evidence": dict(self.evidence),
            "mitre": list(self.mitre),
        }

    def __str__(self) -> str:  # pragma: no cover - display only
        return "{} {} ({})".format(self.risk_level.upper(), self.id, self.summary)


class FindingSet:
    """Findings grouped by category, in a fixed order."""

    def __init__(self) -> None:
        self._by_category: Dict[str, List[Finding]] = {c: [] for c in CATEGORIES}

    def add(self, finding: Finding) -> None:
        if finding.category not in self._by_category:
            raise KeyError("unknown finding category {!r}".format(finding.category))
        self._by_category[finding.category].append(finding)

    def extend(self, findings: Iterable[Finding]) -> None:
        for finding in findings:
            self.add(finding)

    def get(self, category: str) -> List[Finding]:
        """Findings in a category, worst first."""
        return sorted(
            self._by_category.get(category, []),
            key=lambda f: (-f.severity_index, -float(f.score), f.target),
        )

    def categories(self) -> Tuple[str, ...]:
        return CATEGORIES

    def flat(self) -> List[Finding]:
        return [f for category in CATEGORIES for f in self._by_category[category]]

    def sorted(self) -> List[Finding]:
        """Worst first, then by category order and target for stable reports."""
        order = {c: i for i, c in enumerate(CATEGORIES)}
        return sorted(
            self.flat(),
            key=lambda f: (-f.severity_index, order[f.category], f.target),
        )

    def counts(self) -> Dict[str, int]:
        counts = {level: 0 for level in RISK_LEVELS}
        for finding in self.flat():
            counts[finding.risk_level] += 1
        counts["total"] = sum(counts[level] for level in RISK_LEVELS)
        return counts

    def worst(self) -> Optional[str]:
        """Highest risk level present, or None when the set is empty."""
        present = [f.severity_index for f in self.flat()]
        if not present:
            return None
        return RISK_LEVELS[max(present)]

    def total_score(self) -> float:
        return round(sum(float(f.score) for f in self.flat()), 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            category: [finding.to_dict() for finding in self._by_category[category]]
            for category in CATEGORIES
        }

    def __len__(self) -> int:
        return sum(len(items) for items in self._by_category.values())
