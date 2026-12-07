"""Remediation planning: the smallest set of changes that closes the routes.

Choke points rank single edges. A plan answers the next question — *in what
order, and how far does that get me?* — by repeatedly closing the change that
cuts the most remaining paths and recomputing against what is left.

Steps are grouped by **remediation unit**, not by edge, because one real change
often owns several edges: removing ``svc-backup`` as a local administrator of
``FILE01`` also removes its administrative access to every share on that host.
Planning per edge would report three steps for one fix, which is exactly the kind
of list nobody executes.

The algorithm is greedy set cover, and it is documented as such: it produces a
small, explainable plan quickly, not a provably minimal one. Every step records
how many routes it closes and what remains, so a human can stop early when the
cost of the next step is not worth it.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .graph import EDGE_ADMIN_SHARE, EDGE_LOCAL_ADMIN, Edge, MobilityGraph, Path, PathResult
from .scoring import ScoringProfile

DEFAULT_MAX_STEPS = 10

Unit = Tuple[str, str, str]


@dataclass
class PlanStep:
    """One proposed change (possibly several edges) and its measured effect."""

    index: int
    unit: str
    source: str
    destination: str
    action: str
    edges: List[Dict[str, Any]] = field(default_factory=list)
    paths_closed: int = 0
    paths_remaining: int = 0
    cumulative_closed: int = 0
    starts_affected: List[str] = field(default_factory=list)
    targets_affected: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step": self.index,
            "unit": self.unit,
            "source": self.source,
            "destination": self.destination,
            "action": self.action,
            "edges": list(self.edges),
            "paths_closed": self.paths_closed,
            "paths_remaining": self.paths_remaining,
            "cumulative_closed": self.cumulative_closed,
            "starts_affected": list(self.starts_affected),
            "targets_affected": list(self.targets_affected),
        }


@dataclass
class Plan:
    """An ordered remediation proposal with its residual risk."""

    starts: List[str]
    targets: List[str]
    initial_paths: int
    steps: List[PlanStep] = field(default_factory=list)
    residual_paths: List[Dict[str, Any]] = field(default_factory=list)
    truncated: bool = False

    @property
    def remaining_paths(self) -> int:
        return max(0, self.initial_paths - sum(step.paths_closed for step in self.steps))

    @property
    def closed_fraction(self) -> float:
        if not self.initial_paths:
            return 1.0
        return round(1.0 - (self.remaining_paths / self.initial_paths), 3)

    @property
    def complete(self) -> bool:
        return self.remaining_paths == 0 and not self.truncated

    def to_dict(self) -> Dict[str, Any]:
        return {
            "starts": list(self.starts),
            "targets": list(self.targets),
            "initial_paths": self.initial_paths,
            "remaining_paths": self.remaining_paths,
            "closed_fraction": self.closed_fraction,
            "complete": self.complete,
            "truncated": self.truncated,
            "steps": [step.to_dict() for step in self.steps],
            "residual_paths": list(self.residual_paths),
        }


def remediation_unit(edge: Edge) -> Unit:
    """The real-world change that owns this edge."""
    if edge.type in (EDGE_LOCAL_ADMIN, EDGE_ADMIN_SHARE):
        host = edge.dst if edge.type == EDGE_LOCAL_ADMIN else str(edge.detail.get("host", ""))
        return ("local_admin", edge.src, host)
    return (edge.type, edge.src, edge.dst)


def _unit_edges(graph: MobilityGraph) -> Dict[Unit, List[Edge]]:
    grouped: Dict[Unit, List[Edge]] = defaultdict(list)
    for edge in graph.edges:
        grouped[remediation_unit(edge)].append(edge)
    return grouped


def _worst_risk(paths: Sequence[Path]) -> float:
    return max((path.risk for path in paths), default=0.0)


def _pick_unit(unit_paths: Mapping[Unit, List[Path]]) -> Unit:
    """Best next change: most paths closed, then riskiest route, then name."""
    return min(
        unit_paths,
        key=lambda unit: (
            -len(unit_paths[unit]),
            -_worst_risk(unit_paths[unit]),
            unit,
        ),
    )


def build_plan(
    graph: MobilityGraph,
    starts: Sequence[str],
    targets: Set[str],
    *,
    max_steps: int = DEFAULT_MAX_STEPS,
    profile: Optional[ScoringProfile] = None,
    results: Optional[Mapping[str, PathResult]] = None,
) -> Plan:
    """Greedily choose remediation units until no path remains (or budget ends)."""
    profile = profile or graph.profile
    if results is None:
        results = graph.all_paths(starts, targets)

    paths: List[Path] = [path for result in results.values() for path in result.paths]
    plan = Plan(starts=sorted(starts), targets=sorted(targets), initial_paths=len(paths))
    plan.truncated = any(getattr(result, "truncated", False) for result in results.values())
    if not paths:
        return plan

    edges_by_unit = _unit_edges(graph)
    remaining: List[Path] = list(paths)
    cumulative = 0

    for step_index in range(1, max_steps + 1):
        unit_paths: Dict[Unit, List[Path]] = defaultdict(list)
        for path in remaining:
            for unit in {remediation_unit(edge) for edge in path.edges}:
                unit_paths[unit].append(path)
        if not unit_paths:
            break

        best = _pick_unit(unit_paths)
        closed = unit_paths[best]
        closed_signatures = {path.signature for path in closed}
        remaining = [path for path in remaining if path.signature not in closed_signatures]
        cumulative += len(closed)

        closed_keys = {edge.key for path in closed for edge in path.edges}
        involved = [
            edge for edge in edges_by_unit.get(best, []) if edge.key in closed_keys
        ]
        if best[0] == "local_admin":
            # The cause is the local admin right; the admin_access_share edges are
            # its consequence. Report and apply the cause, so one removal does not
            # look like N unrelated ACL changes.
            causes = [
                edge
                for edge in edges_by_unit.get(best, [])
                if edge.type == EDGE_LOCAL_ADMIN and edge not in involved
            ]
            involved = causes + involved
        if best[0] == "local_admin":
            action = (
                "Remove the local admin right for this identity on the host, rotate "
                "the shared secret, and use per-host LAPS"
            )
        else:
            action = graph.edge_action(involved[0]) if involved else ""

        plan.steps.append(
            PlanStep(
                index=step_index,
                unit=best[0],
                source=best[1],
                destination=best[2],
                action=action,
                edges=[edge.to_dict() for edge in involved],
                paths_closed=len(closed),
                paths_remaining=len(remaining),
                cumulative_closed=cumulative,
                starts_affected=sorted({path.start for path in closed}),
                targets_affected=sorted({path.target for path in closed}),
            )
        )
        if not remaining:
            break
    else:
        plan.truncated = plan.truncated or bool(remaining)
    plan.truncated = plan.truncated or bool(remaining)

    plan.residual_paths = [path.to_dict() for path in remaining[:20]]
    return plan


def plan_removals(plan: Plan) -> List[str]:
    """Edge specs that implement the plan, in the form ``TYPE:SRC->DST``.

    Two rules matter for the result to be applicable:

    * A ``local_admin`` step is implemented by removing the local admin right.
      The ``admin_access_share`` edges it implies disappear with it, so asking
      for them again would be rejected by the patcher.
    * A step whose unit owns several edges removes each of them exactly once.
    """
    edges = [edge for step in plan.steps for edge in step.edges]
    stripped_hosts = {edge["dst"] for edge in edges if edge["type"] == EDGE_LOCAL_ADMIN}
    specs: List[str] = []
    for edge in edges:
        if edge["type"] == EDGE_ADMIN_SHARE and edge.get("detail", {}).get(
            "host"
        ) in stripped_hosts:
            continue
        spec = "{}:{}->{}".format(edge["type"], edge["src"], edge["dst"])
        if spec not in specs:
            specs.append(spec)
    return specs


def plan_summary(plan: Plan) -> Dict[str, Any]:
    """Compact summary suitable for headers and logs."""
    return {
        "initial_paths": plan.initial_paths,
        "remaining_paths": plan.remaining_paths,
        "closed_fraction": plan.closed_fraction,
        "complete": plan.complete,
        "steps": len(plan.steps),
    }
