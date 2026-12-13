"""Before/after comparison of two posture feeds.

A diff answers the only question a change review really has: *did this make the
environment safer, and what exactly moved?* Four layers, from cheapest to most
meaningful:

1. **Edges** — relationships that appeared, disappeared, or changed strength.
2. **Scores** — per-node movement, with the exact factors that moved.
3. **Findings** — what is new, what is gone, what changed severity.
4. **Paths** — routes that opened or closed between the two snapshots.

Edges and scores explain *why*; findings and paths explain *what it means*.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ._version import __version__
from .analysis import Analysis, analyze
from .feed import Feed, ValidationResult
from .models import CATEGORIES
from .scoring import RISK_LEVELS, ScoringProfile

MAX_LISTED = 100
MAX_SAMPLE_PATHS = 5


@dataclass
class DiffResult:
    """The comparison, ready to render."""

    before: Analysis
    after: Analysis
    edges: Dict[str, Any] = field(default_factory=dict)
    scores: List[Dict[str, Any]] = field(default_factory=list)
    findings: Dict[str, Any] = field(default_factory=dict)
    paths: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "1.0",
            "tool": {"name": "attack-path-finder", "version": self.after.version},
            "before": _feed_provenance(self.before),
            "after": _feed_provenance(self.after),
            "summary": self.summary,
            "edges": self.edges,
            "score_changes": self.scores,
            "findings": self.findings,
            "paths": self.paths,
        }

    @property
    def regressed(self) -> bool:
        return self.summary.get("verdict") == "regressed"


def _feed_provenance(analysis: Analysis) -> Dict[str, Any]:
    return {
        "source": analysis.feed.source,
        "metadata": dict(analysis.feed.metadata),
        "counts": analysis.feed.counts(),
        "worst_risk": analysis.findings.worst(),
    }


def _risk_index(analysis: Analysis) -> int:
    """Sum of severity ranks: a single number that moves with real risk."""
    return sum(RISK_LEVELS.index(finding.risk_level) + 1 for finding in analysis.findings.flat())


def _edge_map(analysis: Analysis) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    return {
        (edge["type"], edge["src"], edge["dst"]): edge for edge in analysis.graph.snapshot_edges()
    }


def _diff_edges(before: Analysis, after: Analysis) -> Dict[str, Any]:
    old = _edge_map(before)
    new = _edge_map(after)

    changed: List[Dict[str, Any]] = []
    for key in sorted(old.keys() & new.keys()):
        old_edge, new_edge = old[key], new[key]
        if abs(
            float(old_edge.get("weight", 0)) - float(new_edge.get("weight", 0))
        ) > 1e-9 or old_edge.get("via") != new_edge.get("via"):
            changed.append({"before": old_edge, "after": new_edge})

    return {
        "added": [new[k] for k in sorted(new.keys() - old.keys())][:MAX_LISTED],
        "removed": [old[k] for k in sorted(old.keys() - new.keys())][:MAX_LISTED],
        "changed": changed[:MAX_LISTED],
        "counts": {
            "added": len(new.keys() - old.keys()),
            "removed": len(old.keys() - new.keys()),
            "changed": len(changed),
        },
    }


def _diff_scores(before: Analysis, after: Analysis) -> List[Dict[str, Any]]:
    old = before.graph.snapshot_scores()
    new = after.graph.snapshot_scores()
    changes: List[Dict[str, Any]] = []
    for node in sorted(old.keys() | new.keys()):
        old_entry = old.get(node)
        new_entry = new.get(node)
        if old_entry is None or new_entry is None:
            changes.append(
                {
                    "node": node,
                    "kind": (new_entry or old_entry or {}).get("kind", "unknown"),
                    "before": None if old_entry is None else old_entry["score"],
                    "after": None if new_entry is None else new_entry["score"],
                    "delta": None
                    if (old_entry is None or new_entry is None)
                    else round(new_entry["score"] - old_entry["score"], 2),
                    "reason": "appeared in the feed" if old_entry is None else "left the feed",
                    "factors_changed": [],
                }
            )
            continue
        if abs(new_entry["score"] - old_entry["score"]) < 1e-9:
            continue
        factors_changed: List[Dict[str, Any]] = []
        old_factors = old_entry.get("factors") or {}
        new_factors = new_entry.get("factors") or {}
        for factor in sorted(old_factors.keys() | new_factors.keys()):
            old_value = float(old_factors.get(factor, 0.0))
            new_value = float(new_factors.get(factor, 0.0))
            if abs(old_value - new_value) > 1e-9:
                factors_changed.append(
                    {
                        "factor": factor,
                        "before": round(old_value, 2),
                        "after": round(new_value, 2),
                    }
                )
        changes.append(
            {
                "node": node,
                "kind": new_entry.get("kind", "unknown"),
                "before": old_entry["score"],
                "after": new_entry["score"],
                "delta": round(new_entry["score"] - old_entry["score"], 2),
                "reason": _score_reason(old_entry, new_entry),
                "factors_changed": factors_changed,
            }
        )
    changes.sort(key=lambda item: (-abs(float(item["delta"] or 0)), item["node"]))
    return changes


def _score_reason(old_entry: Mapping[str, Any], new_entry: Mapping[str, Any]) -> str:
    old_reasons = set(old_entry.get("reasons") or [])
    new_reasons = set(new_entry.get("reasons") or [])
    added = sorted(new_reasons - old_reasons)
    removed = sorted(old_reasons - new_reasons)
    parts: List[str] = []
    if added:
        parts.append("new: {}".format("; ".join(added)))
    if removed:
        parts.append("cleared: {}".format("; ".join(removed)))
    return " | ".join(parts) or "weights changed"


def _finding_state(finding: Mapping[str, Any]) -> Dict[str, Any]:
    evidence = finding.get("evidence") or {}
    state: Dict[str, Any] = {
        "risk_level": finding.get("risk_level"),
        "score": finding.get("score"),
    }
    for field_name in ("paths_count", "paths_closed", "path_coverage", "reachable_count"):
        if field_name in evidence:
            state[field_name] = evidence[field_name]
    accounts = evidence.get("reachable_accounts")
    if isinstance(accounts, (list, tuple)):
        state["reachable_accounts"] = sorted(accounts)
    return state


def _diff_findings(before: Analysis, after: Analysis) -> Dict[str, Any]:
    old = {f.id: f.to_dict() for f in before.findings.flat()}
    new = {f.id: f.to_dict() for f in after.findings.flat()}
    result: Dict[str, Any] = {}
    for category in CATEGORIES:
        old_cat = {k: v for k, v in old.items() if v["category"] == category}
        new_cat = {k: v for k, v in new.items() if v["category"] == category}
        changed = []
        for key in sorted(old_cat.keys() & new_cat.keys()):
            old_state = _finding_state(old_cat[key])
            new_state = _finding_state(new_cat[key])
            if old_state == new_state:
                continue
            changed.append(
                {
                    "id": key,
                    "target": new_cat[key]["target"],
                    "subject": new_cat[key]["subject"],
                    "before": old_state,
                    "after": new_state,
                }
            )
        result[category] = {
            "added": [new_cat[k] for k in sorted(new_cat.keys() - old_cat.keys())],
            "removed": [old_cat[k] for k in sorted(old_cat.keys() - new_cat.keys())],
            "changed": changed,
            "counts": {
                "added": len(new_cat.keys() - old_cat.keys()),
                "removed": len(old_cat.keys() - new_cat.keys()),
                "changed": len(changed),
            },
        }
    return result


def _path_entries(result: Any) -> Dict[Tuple[str, ...], Dict[str, Any]]:
    return {path.signature: path.to_dict() for path in result.paths}


def _diff_paths(before: Analysis, after: Analysis) -> Dict[str, Any]:
    starts = sorted(set(before.path_results) | set(after.path_results))
    per_start: Dict[str, Any] = {}
    total_closed = 0
    total_opened = 0

    for start in starts:
        old = _path_entries(before.path_results.get(start) or _EmptyResult())
        new = _path_entries(after.path_results.get(start) or _EmptyResult())
        closed = [old[k] for k in sorted(old.keys() - new.keys())]
        opened = [new[k] for k in sorted(new.keys() - old.keys())]
        total_closed += len(closed)
        total_opened += len(opened)
        if not closed and not opened:
            continue
        per_start[start] = {
            "subject": after.graph.label(start)
            if start in after.graph.accounts
            else before.graph.label(start),
            "closed": closed[:MAX_SAMPLE_PATHS],
            "opened": opened[:MAX_SAMPLE_PATHS],
            "closed_count": len(closed),
            "opened_count": len(opened),
            "persisted_count": len(old.keys() & new.keys()),
        }

    return {
        "total_closed": total_closed,
        "total_opened": total_opened,
        "by_start": per_start,
    }


class _EmptyResult:
    paths: Sequence[Any] = ()


def diff_feeds(
    before: Feed,
    after: Feed,
    profile: Optional[ScoringProfile] = None,
    *,
    starts: Optional[Sequence[str]] = None,
    targets: Optional[Sequence[str]] = None,
    crown_jewels: Optional[Sequence[str]] = None,
    assumed_breach: Optional[Sequence[str]] = None,
    strict: bool = False,
    validation: Optional[Tuple[ValidationResult, ValidationResult]] = None,
    version: str = __version__,
) -> DiffResult:
    """Analyse two feeds and compare them layer by layer."""
    before_validation = validation[0] if validation else None
    after_validation = validation[1] if validation else None

    before_analysis = analyze(
        before,
        profile,
        starts=starts,
        targets=targets,
        crown_jewels=crown_jewels,
        assumed_breach=assumed_breach,
        validation=before_validation,
        strict=strict,
        version=version,
    )
    after_analysis = analyze(
        after,
        profile,
        starts=starts,
        targets=targets,
        crown_jewels=crown_jewels,
        assumed_breach=assumed_breach,
        validation=after_validation,
        strict=strict,
        version=version,
    )

    edges = _diff_edges(before_analysis, after_analysis)
    scores = _diff_scores(before_analysis, after_analysis)
    findings = _diff_findings(before_analysis, after_analysis)
    paths = _diff_paths(before_analysis, after_analysis)

    risk_before = _risk_index(before_analysis)
    risk_after = _risk_index(after_analysis)
    score_delta = round(sum(float(change["delta"] or 0) for change in scores), 2)
    findings_added = sum(entry["counts"]["added"] for entry in findings.values())
    findings_removed = sum(entry["counts"]["removed"] for entry in findings.values())

    if (
        not any(count for count in edges["counts"].values())
        and not scores
        and not findings_added
        and not findings_removed
        and not paths["total_opened"]
        and not paths["total_closed"]
    ):
        verdict = "unchanged"
    elif risk_after < risk_before:
        verdict = "improved"
    elif risk_after > risk_before:
        verdict = "regressed"
    else:
        verdict = "mixed"

    summary = {
        "verdict": verdict,
        "risk_index_before": risk_before,
        "risk_index_after": risk_after,
        "risk_index_delta": risk_after - risk_before,
        "score_delta": score_delta,
        "edges_added": edges["counts"]["added"],
        "edges_removed": edges["counts"]["removed"],
        "edges_changed": edges["counts"]["changed"],
        "findings_added": findings_added,
        "findings_removed": findings_removed,
        "paths_opened": paths["total_opened"],
        "paths_closed": paths["total_closed"],
        "worst_risk_before": before_analysis.findings.worst(),
        "worst_risk_after": after_analysis.findings.worst(),
    }

    return DiffResult(
        before=before_analysis,
        after=after_analysis,
        edges=edges,
        scores=scores,
        findings=findings,
        paths=paths,
        summary=summary,
    )
