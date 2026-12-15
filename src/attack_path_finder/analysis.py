"""One analysis run: graph, findings, coverage and provenance."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from ._version import __version__
from .feed import Feed, ValidationResult, validate_feed
from .findings import (
    build_findings,
    resolve_assumed_breach,
    resolve_crown_jewels,
    resolve_starts,
    resolve_targets,
)
from .graph import MobilityGraph, PathResult
from .scoring import ScoringProfile


@dataclass
class Analysis:
    """Everything one feed produces, ready to render or diff."""

    feed: Feed
    graph: MobilityGraph
    findings: Any  # FindingSet
    validation: ValidationResult
    starts: List[str]
    targets: List[str]
    path_results: Dict[str, PathResult]
    crown_jewels: List[str] = field(default_factory=list)
    assumed_breach: List[str] = field(default_factory=list)
    version: str = __version__

    @property
    def profile(self) -> ScoringProfile:
        return self.graph.profile

    def counts(self) -> Dict[str, Any]:
        return self.findings.counts()

    def exit_severity(self) -> Optional[str]:
        return self.findings.worst()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "1.0",
            "tool": {"name": "attack-path-finder", "version": self.version},
            "feed": {
                "source": self.feed.source,
                "metadata": dict(self.feed.metadata),
                "counts": self.feed.counts(),
            },
            "scoring_profile": {
                "name": self.profile.name,
                "thresholds": dict(self.profile.thresholds),
                "limits": dict(self.profile.limits),
            },
            "graph": self.graph.stats(),
            "scope": {
                "starts": self.starts,
                "targets": sorted(self.targets),
                "crown_jewels": sorted(self.crown_jewels),
                "assumed_breach": list(self.assumed_breach),
            },
            "validation": self.validation.to_dict(),
            "summary": {
                "risk_levels": self.counts(),
                "worst_risk": self.findings.worst(),
                "score_total": self.findings.total_score(),
                "paths_found": sum(len(r.paths) for r in self.path_results.values()),
                "path_exploration_truncated": any(r.truncated for r in self.path_results.values()),
            },
            "paths": {
                start: {
                    "truncated": result.truncated,
                    "paths": [path.to_dict() for path in result.paths],
                }
                for start, result in self.path_results.items()
            },
            "choke_points": self.graph.choke_points(
                self.starts, set(self.targets), results=self.path_results
            ),
            "node_choke_points": self.graph.node_choke_points(
                self.starts, set(self.targets), results=self.path_results
            ),
            "minimum_node_cut": self.graph.minimum_node_cut(self.starts, set(self.targets)),
            "findings": self.findings.to_dict(),
        }


def analyze(
    feed: Feed,
    profile: Optional[ScoringProfile] = None,
    *,
    starts: Optional[Sequence[str]] = None,
    targets: Optional[Sequence[str]] = None,
    crown_jewels: Optional[Sequence[str]] = None,
    assumed_breach: Optional[Sequence[str]] = None,
    validation: Optional[ValidationResult] = None,
    strict: bool = False,
    version: str = __version__,
) -> Analysis:
    """Run the full analysis over one feed.

    Validation is not repeated when the caller already has a result, which keeps
    ``diff`` and ``run`` consistent on what they consider a usable feed.
    """
    profile = profile or ScoringProfile.default()
    result = validation if validation is not None else validate_feed(feed, strict=strict)
    result.raise_for_errors()

    graph = MobilityGraph(feed, profile)
    resolved_targets = resolve_targets(graph, targets)
    breach_starts = resolve_assumed_breach(graph, assumed_breach)
    if breach_starts:
        resolved_starts = breach_starts
    else:
        resolved_starts = resolve_starts(graph, starts)
    resolved_crown = resolve_crown_jewels(graph, crown_jewels)
    path_results = graph.all_paths(resolved_starts, resolved_targets)
    findings = build_findings(
        graph,
        profile,
        resolved_starts,
        sorted(resolved_targets),
        crown_jewels=sorted(resolved_crown),
        path_results=path_results,
    )

    return Analysis(
        feed=feed,
        graph=graph,
        findings=findings,
        validation=result,
        starts=resolved_starts,
        targets=sorted(resolved_targets),
        crown_jewels=sorted(resolved_crown),
        assumed_breach=list(assumed_breach or []),
        path_results=path_results,
        version=version,
    )
