"""Per-node dossier.

A report ranks findings; this answers "tell me everything about this identity"
for the person who has to fix it. One node, its score and the factors behind it,
its relationships in both directions, what it can reach, how it gets there, and
what would cut those routes.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

from .findings import default_targets, resolve_targets
from .graph import (
    KIND_ACCOUNT,
    KIND_GROUP,
    KIND_HOST,
    KIND_SHARE,
    MobilityGraph,
    Path,
)
from .models import CONTROLS, Control
from .scoring import ScoringProfile

MAX_LISTED_EDGES = 50
MAX_LISTED_PATHS = 5
MAX_LISTED_REACHERS = 25


def controls_for(graph: MobilityGraph, node_id: str) -> List[Dict[str, str]]:
    """Mitigations that make sense for whatever kind of node this is."""
    kind = graph.kind_of(node_id)
    controls: List[Control] = []
    if kind == KIND_ACCOUNT:
        account = graph.accounts.get(node_id, {})
        if not account.get("mfa"):
            controls.append(CONTROLS["MFA"])
        if account.get("is_admin") or account.get("ticket_granting"):
            controls.append(CONTROLS["LEAST_PRIVILEGE"])
        if graph.high_privilege_groups_for(node_id):
            controls.append(CONTROLS["GROUP_CLEANUP"])
        if account.get("reused_credentials"):
            controls.append(CONTROLS["CRED_ROTATE"])
            controls.append(CONTROLS["LAPS"])
        if account.get("can_delegate"):
            controls.append(CONTROLS["DELEGATION"])
        if account.get("tier") == 0:
            controls.append(CONTROLS["TIER0"])
    elif kind == KIND_HOST:
        host = graph.hosts.get(node_id, {})
        if host.get("local_admin_accounts"):
            controls.append(CONTROLS["LAPS"])
        if host.get("exposed_rdp"):
            controls.append(CONTROLS["RDP"])
        if host.get("exposed_smb"):
            controls.append(CONTROLS["SMB"])
        if host.get("exposed_winrm"):
            controls.append(CONTROLS["WINRM"])
        if host.get("stored_creds_files"):
            controls.append(CONTROLS["SECRETS"])
        if host.get("gpo_weaknesses"):
            controls.append(CONTROLS["GPO"])
        if host.get("tier") == 0:
            controls.append(CONTROLS["TIER0"])
    elif kind == KIND_GROUP:
        controls.append(CONTROLS["GROUP_CLEANUP"])
        if graph.groups.get(node_id, {}).get("is_high_privilege"):
            controls.append(CONTROLS["LEAST_PRIVILEGE"])
    elif kind == KIND_SHARE:
        controls.append(CONTROLS["ACL"])
        if graph.shares.get(node_id, {}).get("sensitive"):
            controls.append(CONTROLS["SEGMENTATION"])

    seen: Dict[str, Control] = {}
    for control in controls:
        seen.setdefault(control.id, control)
    return [control.to_dict() for control in seen.values()]


def _own_groups(graph: MobilityGraph, account_id: str) -> Set[str]:
    """Every group this identity already belongs to, including nested ones.

    Membership is privilege, not reachability: a domain admin "reaching" the
    DOMAIN ADMINS group is not a route they could lose, it is the privilege the
    score already describes. Listing it as reach would just inflate the dossier.
    """
    seen: Set[str] = set()
    frontier = [account_id]
    while frontier:
        current = frontier.pop()
        for edge in graph.outgoing(current):
            if edge.type not in ("member_of", "nested_group") or edge.dst in seen:
                continue
            seen.add(edge.dst)
            frontier.append(edge.dst)
    return seen


def _edge_list(graph: MobilityGraph, edges: Sequence[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for edge in list(edges)[:MAX_LISTED_EDGES]:
        payload = edge.to_dict()
        payload["peer"] = edge.dst
        payload["peer_label"] = graph.label(edge.dst)
        payload["peer_kind"] = graph.kind_of(edge.dst)
        out.append(payload)
    return out


def _inbound(graph: MobilityGraph, node_id: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for edge in list(graph.incoming(node_id))[:MAX_LISTED_EDGES]:
        payload = edge.to_dict()
        payload["peer"] = edge.src
        payload["peer_label"] = graph.label(edge.src)
        payload["peer_kind"] = graph.kind_of(edge.src)
        out.append(payload)
    return out


def _attribute_summary(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """A readable subset of the feed object, not the whole row."""
    keys = (
        "name",
        "type",
        "os",
        "tier",
        "mfa",
        "is_admin",
        "ticket_granting",
        "can_delegate",
        "reused_credentials",
        "is_readonly",
        "exposed_rdp",
        "exposed_smb",
        "exposed_winrm",
        "stored_creds_files",
        "gpo_weaknesses",
        "is_high_privilege",
        "permissions",
        "path",
        "sensitive",
    )
    return {key: payload[key] for key in keys if key in payload}


def explain(
    graph: MobilityGraph,
    node_id: str,
    *,
    profile: Optional[ScoringProfile] = None,
    targets: Optional[Sequence[str]] = None,
    max_paths: int = MAX_LISTED_PATHS,
) -> Dict[str, Any]:
    """Build the dossier for one node. Unknown ids raise ``KeyError``."""
    kind = graph.kind_of(node_id)
    if kind is None:
        raise KeyError(node_id)

    profile = profile or graph.profile
    payload = (
        graph.accounts.get(node_id)
        or graph.hosts.get(node_id)
        or graph.groups.get(node_id)
        or graph.shares.get(node_id)
        or {}
    )
    score = graph.score(node_id)
    resolved_targets: Set[str] = (
        resolve_targets(graph, targets) if targets else default_targets(graph)
    )

    paths: List[Path] = []
    if kind == KIND_ACCOUNT and node_id not in resolved_targets:
        result = graph.paths_from(node_id, resolved_targets, max_paths=max_paths)
        paths = list(result.paths)

    reachable_targets: List[Dict[str, Any]] = []
    if kind == KIND_ACCOUNT:
        hops = graph.reachable_from(node_id)
        own_groups = _own_groups(graph, node_id)
        for target in sorted(resolved_targets):
            if target == node_id or target in own_groups:
                continue
            if target in hops:
                reachable_targets.append(
                    {
                        "target": target,
                        "label": graph.label(target),
                        "kind": graph.kind_of(target),
                        "hops": hops[target],
                    }
                )
    else:
        # For a resource, the interesting direction is who can reach it.
        reachers = graph.reachable_to(node_id)
        accounts = [
            (account, distance)
            for account, distance in reachers.items()
            if graph.kind_of(account) == KIND_ACCOUNT
        ]
        accounts.sort(key=lambda item: (-graph.score(item[0]).score, item[0]))
        for account, distance in accounts[:MAX_LISTED_REACHERS]:
            reachable_targets.append(
                {
                    "account": account,
                    "label": graph.label(account),
                    "score": round(graph.score(account).score, 2),
                    "hops": distance,
                }
            )

    chokes = []
    if paths:
        chokes = graph.choke_points(
            [node_id],
            {path.target for path in paths},
            top=5,
        )

    groups = []
    if kind == KIND_ACCOUNT:
        groups = [
            {"id": group_id, "name": graph.label(group_id)}
            for group_id, group in graph.groups.items()
            if any(
                isinstance(member, str) and member.lower() == node_id.lower()
                for member in group.get("members") or []
            )
        ]

    return {
        "node": node_id,
        "kind": kind,
        "label": graph.label(node_id),
        "attributes": _attribute_summary(payload),
        "score": dict(score.to_dict(), risk_level=profile.risk_level(score.score, kind=kind)),
        "groups": groups,
        "tier": graph.tier_of(node_id),
        "inbound": _inbound(graph, node_id),
        "outbound": _edge_list(graph, graph.outgoing(node_id)),
        "reach": reachable_targets,
        "own_groups": sorted(_own_groups(graph, node_id)) if kind == KIND_ACCOUNT else [],
        "paths": [path.to_dict() for path in paths],
        "choke_points": chokes,
        "controls": controls_for(graph, node_id),
        "stats": {
            "inbound_edges": len(graph.incoming(node_id)),
            "outbound_edges": len(graph.outgoing(node_id)),
            "paths_found": len(paths),
        },
    }
