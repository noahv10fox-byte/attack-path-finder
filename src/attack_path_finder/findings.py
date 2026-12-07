"""Finding builders.

Each builder answers a different question about the same graph, and all of them
speak in the same vocabulary: a score, the reasons behind it, and the controls
that would close it. Nothing here re-derives reachability on its own — it uses
:class:`~attack_path_finder.graph.MobilityGraph` so a run and a diff always
agree, and reverse traversal is used wherever possible so cost scales with the
number of sensitive targets instead of the number of identities.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .errors import FeedError
from .graph import (
    EDGE_ACCESS_SHARE,
    EDGE_ACL_CONTROL,
    EDGE_ADMIN_SHARE,
    EDGE_LOCAL_ADMIN,
    EDGE_MEMBER_OF,
    EDGE_NESTED_GROUP,
    EDGE_REACH_HOST,
    KIND_ACCOUNT,
    KIND_GROUP,
    KIND_HOST,
    KIND_SHARE,
    MobilityGraph,
)
from .models import CONTROLS, Control, Finding, FindingSet
from .scoring import ScoringProfile

MIN_BLAST_RADIUS_TARGETS = 2
"""Reaching this many sensitive resources is reported as a blast radius."""

MAX_EVIDENCE_ACCOUNTS = 25
MAX_SAMPLE_PATHS = 5

_EDGE_CONTROLS: Dict[str, Tuple[str, ...]] = {
    EDGE_MEMBER_OF: ("GROUP_CLEANUP",),
    EDGE_NESTED_GROUP: ("GROUP_CLEANUP",),
    EDGE_REACH_HOST: ("RDP", "SMB"),
    EDGE_LOCAL_ADMIN: ("LAPS",),
    EDGE_ACCESS_SHARE: ("ACL",),
    EDGE_ADMIN_SHARE: ("SEGMENTATION", "LAPS"),
    EDGE_ACL_CONTROL: ("ACL",),
}


def _plural(count: int, singular: str, plural: Optional[str] = None) -> str:
    """Readable counts: '1 identity', '4 identities'."""
    word = singular if count == 1 else (plural or singular + "s")
    return "{} {}".format(count, word)


def level_for_score(profile: ScoringProfile, score: float) -> str:
    """Map an arbitrary 0-10 score onto the shared risk vocabulary."""
    return profile.risk_level(score)


def default_targets(graph: MobilityGraph) -> Set[str]:
    """Sensitive resources and privileged groups worth reaching."""
    targets: Set[str] = set()
    for share_id, share in graph.shares.items():
        if share.get("sensitive") or share.get("crown_jewel"):
            targets.add(share_id)
    for host_id, host in graph.hosts.items():
        if host.get("sensitive") or host.get("crown_jewel"):
            targets.add(host_id)
    for group_id, group in graph.groups.items():
        if group.get("is_high_privilege"):
            targets.add(group_id)
    return targets


def resolve_ids(graph: MobilityGraph, kind: str, raw: Sequence[str]) -> List[str]:
    """Canonicalise and deduplicate a list of ids, dropping unknown ones."""
    seen: List[str] = []
    for item in raw:
        canonical = graph.resolve(kind, item)
        if canonical is not None and canonical not in seen:
            seen.append(canonical)
    return seen


def default_starts(graph: MobilityGraph) -> List[str]:
    """Every interactive identity: read-only service identities excluded."""
    return sorted(
        account_id
        for account_id, account in graph.accounts.items()
        if not account.get("is_readonly")
    )


def resolve_targets(graph: MobilityGraph, targets: Optional[Sequence[str]]) -> Set[str]:
    """Canonical target ids, falling back to the feed's own sensitive resources."""
    if not targets:
        return default_targets(graph)
    resolved: Set[str] = set()
    unknown: List[str] = []
    for raw in targets:
        canonical = graph.resolve(KIND_SHARE, raw)
        if canonical is not None:
            resolved.add(canonical)
        canonical = graph.resolve(KIND_HOST, raw)
        if canonical is not None:
            resolved.add(canonical)
        canonical = graph.resolve(KIND_GROUP, raw)
        if canonical is not None:
            resolved.add(canonical)
        if graph.resolve(KIND_SHARE, raw) is None and graph.resolve(KIND_HOST, raw) is None and graph.resolve(KIND_GROUP, raw) is None:
            unknown.append(raw)
    if unknown:
        raise FeedError("unknown target id(s): {}".format(", ".join(unknown)))
    if not resolved:
        raise FeedError("target ids resolved to nothing: {}".format(", ".join(targets)))
    return resolved


def resolve_starts(graph: MobilityGraph, starts: Optional[Sequence[str]]) -> List[str]:
    """Canonical start ids, defaulting to every interactive identity."""
    if not starts:
        return default_starts(graph)
    resolved = resolve_ids(graph, KIND_ACCOUNT, starts)
    unknown = [raw for raw in starts if graph.resolve(KIND_ACCOUNT, raw) is None]
    if unknown:
        raise FeedError("unknown start id(s): {}".format(", ".join(unknown)))
    if not resolved:
        raise FeedError("start ids resolved to nothing: {}".format(", ".join(starts)))
    return resolved


def resolve_assumed_breach(graph: MobilityGraph,
                           raw: Optional[Sequence[str]]) -> List[str]:
    """Resolve assumed-breach entry points to canonical start identities.

    Accepts account ids directly. Host ids expand to the accounts that can
    reach them (local admins / reachable accounts) because controlling a host
    means controlling the identities that already have access to it; if none
    are known, the host itself is not a valid traversal start so it is
    skipped with no error (the caller can validate separately).
    """
    if not raw:
        return []
    starts: List[str] = []
    seen: Set[str] = set()
    visited_groups: Set[str] = set()

    def _add(account_id: str) -> None:
        if account_id not in seen:
            seen.add(account_id)
            starts.append(account_id)

    def _expand_group(group_id: str) -> None:
        if group_id in visited_groups:
            return
        visited_groups.add(group_id)
        group_obj = graph.groups.get(group_id, {})
        for raw_member in group_obj.get("members") or []:
            acct = graph.resolve(KIND_ACCOUNT, raw_member)
            if acct is not None:
                _add(acct)
                continue
            nested = graph.resolve(KIND_GROUP, raw_member)
            if nested is not None:
                _expand_group(nested)

    unknown: List[str] = []
    for item in raw:
        account = graph.resolve(KIND_ACCOUNT, item)
        if account is not None:
            _add(account)
            continue
        host = graph.resolve(KIND_HOST, item)
        if host is not None:
            host_obj = graph.hosts.get(host, {})
            for raw_acct in host_obj.get("local_admin_accounts") or []:
                acct = graph.resolve(KIND_ACCOUNT, raw_acct)
                if acct is not None:
                    _add(acct)
            for raw_acct in host_obj.get("reachable_accounts") or []:
                acct = graph.resolve(KIND_ACCOUNT, raw_acct)
                if acct is not None:
                    _add(acct)
            continue
        group = graph.resolve(KIND_GROUP, item)
        if group is not None:
            _expand_group(group)
            continue
        share = graph.resolve(KIND_SHARE, item)
        if share is not None:
            share_obj = graph.shares.get(share, {})
            for raw_acct in share_obj.get("allowed_accounts") or []:
                acct = graph.resolve(KIND_ACCOUNT, raw_acct)
                if acct is not None:
                    _add(acct)
            for raw_grp in share_obj.get("allowed_groups") or []:
                grp = graph.resolve(KIND_GROUP, raw_grp)
                if grp is not None:
                    _expand_group(grp)
            continue
        unknown.append(item)
    if unknown:
        raise FeedError("unknown assumed-breach id(s): {}".format(", ".join(unknown)))
    if raw and not starts:
        raise FeedError("assumed breach resolved to no accounts: {}".format(", ".join(raw)))
    return starts


def resolve_crown_jewels(graph: MobilityGraph,
                         raw: Optional[Sequence[str]]) -> Set[str]:
    """Canonical crown-jewel node ids (hosts, shares, groups, accounts).

    Falls back to the feed's own ``crown_jewel``-tagged entities when no
    explicit list is given, so a feed can declare its own crown jewels without
    CLI help.
    """
    resolved: Set[str] = set()
    for item in raw or []:
        for kind in (KIND_HOST, KIND_SHARE, KIND_GROUP, KIND_ACCOUNT):
            canonical = graph.resolve(kind, item)
            if canonical is not None:
                resolved.add(canonical)
                break
    if resolved:
        return resolved
    # Fall back to feed-declared crown jewels.
    for host_id, host in graph.hosts.items():
        if host.get("crown_jewel"):
            resolved.add(host_id)
    for share_id, share in graph.shares.items():
        if share.get("crown_jewel"):
            resolved.add(share_id)
    for group_id, group in graph.groups.items():
        if group.get("crown_jewel"):
            resolved.add(group_id)
    for account_id, account in graph.accounts.items():
        if account.get("crown_jewel"):
            resolved.add(account_id)
    return resolved


def _account_controls(graph: MobilityGraph, account_id: str,
                      account: Mapping[str, Any]) -> List[Control]:
    controls: List[Control] = []
    if not account.get("mfa"):
        controls.append(CONTROLS["MFA"])
    if account.get("is_admin") or account.get("ticket_granting"):
        controls.append(CONTROLS["LEAST_PRIVILEGE"])
    if graph.high_privilege_groups_for(account_id):
        controls.append(CONTROLS["GROUP_CLEANUP"])
    if account.get("reused_credentials"):
        controls.append(CONTROLS["CRED_ROTATE"])
    if account.get("can_delegate"):
        controls.append(CONTROLS["DELEGATION"])
    if account.get("tier") == 0:
        controls.append(CONTROLS["TIER0"])
    if account.get("type") == "service_account":
        controls.append(CONTROLS["ACCOUNT_REVIEW"])
    return controls


def _host_controls(host: Mapping[str, Any]) -> List[Control]:
    controls: List[Control] = []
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
    return controls


def _dedupe_controls(controls: Sequence[Control]) -> List[Control]:
    seen: Dict[str, Control] = {}
    for control in controls:
        seen.setdefault(control.id, control)
    return list(seen.values())


# ---------------------------------------------------------------------------
# Identity findings
# ---------------------------------------------------------------------------


def excessive_privilege(graph: MobilityGraph, profile: ScoringProfile) -> List[Finding]:
    """Identities whose own posture is already a problem."""
    threshold = float(profile.thresholds["account_finding"])
    findings: List[Finding] = []
    for account_id in sorted(graph.accounts):
        account = graph.accounts[account_id]
        score = graph.score(account_id)
        if score.score < threshold:
            continue
        findings.append(
            Finding(
                category="excessive_privilege",
                target=account_id,
                subject=graph.label(account_id),
                risk_level=profile.risk_level(score.score, kind="account"),
                score=score.score,
                summary=(
                    "{} holds more privilege and exposure than its role needs "
                    "({} / 10)".format(graph.label(account_id), round(score.score, 1))
                ),
                reasons=score.reasons,
                controls=_account_controls(graph, account_id, account),
                evidence={
                    "factors": {k: round(v, 2) for k, v in score.factors.items()},
                    "account_type": account.get("type"),
                    "tier": account.get("tier"),
                    "high_privilege_groups": graph.high_privilege_groups_for(account_id),
                },
            )
        )
    return findings


def credential_reuse(graph: MobilityGraph, profile: ScoringProfile) -> List[Finding]:
    """Shared secrets: the same password pattern on several principals.

    Two independent signals are reported. ``reused_credentials`` comes straight
    from the feed (an authorized scan or identity-protection finding). The
    second is derived: the same domain account is a local administrator on
    several hosts, which only works if the secret is shared.
    """
    findings: List[Finding] = []
    hosts_by_account: Dict[str, List[str]] = {}
    for host_id in sorted(graph.hosts):
        host = graph.hosts[host_id]
        for raw in host.get("local_admin_accounts") or []:
            account_id = graph.resolve(KIND_ACCOUNT, raw)
            if account_id is not None:
                hosts_by_account.setdefault(account_id, []).append(host_id)

    for account_id in sorted(graph.accounts):
        account = graph.accounts[account_id]
        shared_hosts = hosts_by_account.get(account_id, [])
        flagged = bool(account.get("reused_credentials"))
        if not flagged and len(shared_hosts) < 2:
            continue
        privileged = bool(
            account.get("is_admin")
            or account.get("ticket_granting")
            or graph.high_privilege_groups_for(account_id)
        )
        score = 9.0 if privileged else 7.0
        reasons: List[str] = []
        if flagged:
            reasons.append("feed reports credential reuse for this identity")
        if len(shared_hosts) >= 2:
            reasons.append(
                "local administrator on {} with a shared secret".format(
                    _plural(len(shared_hosts), "host")
                )
            )
        if privileged:
            reasons.append("the shared secret belongs to a privileged identity")
        findings.append(
            Finding(
                category="credential_reuse",
                target=account_id,
                subject=graph.label(account_id),
                risk_level=profile.risk_level(score, kind="account"),
                score=score,
                summary=(
                    "{} shares credential material, so one host compromise yields "
                    "several".format(graph.label(account_id))
                ),
                reasons=reasons,
                controls=[CONTROLS["LAPS"], CONTROLS["CRED_ROTATE"]]
                + ([CONTROLS["LEAST_PRIVILEGE"]] if privileged else []),
                evidence={
                    "shared_local_admin_hosts": shared_hosts[:MAX_EVIDENCE_ACCOUNTS],
                    "reported_by_feed": flagged,
                    "privileged": privileged,
                },
            )
        )
    return findings


def host_posture(graph: MobilityGraph, profile: ScoringProfile) -> List[Finding]:
    """Hosts that carry lateral surface."""
    threshold = float(profile.thresholds["host_finding"])
    findings: List[Finding] = []
    for host_id in sorted(graph.hosts):
        host = graph.hosts[host_id]
        score = graph.score(host_id)
        if score.score < threshold:
            continue
        findings.append(
            Finding(
                category="host_posture",
                target=host_id,
                subject=graph.label(host_id),
                risk_level=profile.risk_level(score.score, kind="host"),
                score=score.score,
                summary="{} exposes lateral-movement surface ({} / 10)".format(
                    graph.label(host_id), round(score.score, 1)
                ),
                reasons=score.reasons,
                controls=_host_controls(host),
                evidence={
                    "factors": {k: round(v, 2) for k, v in score.factors.items()},
                    "reachable_account_count": len(host.get("reachable_accounts") or []),
                    "os": host.get("os"),
                    "tier": host.get("tier"),
                },
            )
        )
    return findings


def tier_violations(graph: MobilityGraph, profile: ScoringProfile) -> List[Finding]:
    """Edges that cross a tier boundary, in either direction."""
    findings: List[Finding] = []
    for violation in graph.tier_violations():
        level = violation["risk_level"]
        score = {"critical": 9.0, "high": 7.0, "medium": 4.0}.get(level, 2.0)
        source = violation["source"]
        target = violation["target"]
        direction = violation["direction"]
        if direction == "credential_exposure":
            summary = (
                "A tier-{} identity authenticates to the tier-{} resource {}, exposing the "
                "credential to a less-trusted host".format(
                    violation["source_tier"], violation["target_tier"], graph.label(target)
                )
            )
            controls = [CONTROLS["SEGMENTATION"], CONTROLS["TIER0"]]
        else:
            summary = (
                "A tier-{} identity can reach the tier-{} resource {}, which is a direct "
                "privilege-escalation route".format(
                    violation["source_tier"], violation["target_tier"], graph.label(target)
                )
            )
            controls = [CONTROLS["TIER0"], CONTROLS["LEAST_PRIVILEGE"]]
        findings.append(
            Finding(
                category="tier_violations",
                target="{}->{}".format(source, target),
                subject=graph.label(source),
                risk_level=level,
                score=score,
                summary=summary,
                reasons=[
                    "{} is tier {} and {} is tier {}".format(
                        graph.label(source),
                        violation["source_tier"],
                        graph.label(target),
                        violation["target_tier"],
                    )
                ],
                controls=controls,
                evidence={
                    "source": source,
                    "target": target,
                    "edge": violation["edge"],
                    "direction": direction,
                },
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Reachability findings
# ---------------------------------------------------------------------------


def _reach_map(graph: MobilityGraph, targets: Set[str]) -> Dict[str, Dict[str, int]]:
    """accounts that can reach each target -> hops."""
    reach: Dict[str, Dict[str, int]] = {}
    for target in sorted(targets):
        reachers = graph.reachable_to(target)
        reach[target] = {
            node: hops
            for node, hops in reachers.items()
            if graph.kind_of(node) == KIND_ACCOUNT
        }
    return reach


def sensitive_reachability(graph: MobilityGraph, profile: ScoringProfile,
                           targets: Set[str],
                           reach: Optional[Dict[str, Dict[str, int]]] = None) -> List[Finding]:
    """Which identities can reach a sensitive resource, and how exposed it is."""
    reach = reach if reach is not None else _reach_map(graph, targets)
    findings: List[Finding] = []
    for target in sorted(targets):
        reachers = reach.get(target) or {}
        if not reachers:
            continue
        ordered = sorted(reachers, key=lambda a: (-graph.score(a).score, a))
        best = max((graph.score(a).score for a in ordered), default=0.0)
        # One account that genuinely owns the data is not a finding; broad or
        # privileged access is.
        if len(ordered) < 2 and best < float(profile.thresholds["account_finding"]):
            continue
        score = min(10.0, 3.0 + 0.5 * (len(ordered) - 1) + 0.5 * best)
        # The mitigation depends on what the target is: a share ACL is not a
        # group membership, and a host is not either.
        kind = graph.kind_of(target)
        if kind == KIND_GROUP:
            controls = [CONTROLS["GROUP_CLEANUP"], CONTROLS["LEAST_PRIVILEGE"]]
        elif kind == KIND_HOST:
            controls = [CONTROLS["SEGMENTATION"], CONTROLS["TIER0"]]
        else:
            controls = [CONTROLS["ACL"]]
            if len(ordered) >= 3:
                controls.append(CONTROLS["SEGMENTATION"])
        findings.append(
            Finding(
                category="sensitive_resource_reachability",
                target=target,
                subject=graph.label(target),
                risk_level=level_for_score(profile, score),
                score=round(score, 2),
                summary="{} can reach {}".format(
                    _plural(len(ordered), "identity", "identities"), graph.label(target)
                ),
                reasons=[
                    "reachable by {}".format(_plural(len(ordered), "account")),
                    "highest-scoring reacher: {} ({}/10)".format(
                        graph.label(ordered[0]), round(graph.score(ordered[0]).score, 1)
                    )
                    if ordered
                    else "",
                ],
                controls=controls,
                evidence={
                    "reachable_accounts": ordered[:MAX_EVIDENCE_ACCOUNTS],
                    "reachable_count": len(ordered),
                    "productive": [
                        {"account": account, "hops": reachers[account]}
                        for account in ordered[:MAX_EVIDENCE_ACCOUNTS]
                    ],
                    "sensitive": True,
                },
            )
        )
    return findings


def crown_jewel_reachability(graph: MobilityGraph, profile: ScoringProfile,
                              crown_jewels: Set[str],
                              reach: Optional[Dict[str, Dict[str, int]]] = None) -> List[Finding]:
    """Which identities can reach a crown-jewel asset, and how exposed it is.

    Crown jewels are the assets whose compromise hurts most. Reaching one is a
    finding on its own, regardless of how many other resources are reachable,
    and the score is boosted so it surfaces above generic sensitive-resource
    reachability.
    """
    if not crown_jewels:
        return []
    reach = reach if reach is not None else _reach_map(graph, crown_jewels)
    findings: List[Finding] = []
    for target in sorted(crown_jewels):
        reachers = reach.get(target) or {}
        if not reachers:
            continue
        ordered = sorted(reachers, key=lambda a: (-graph.score(a).score, a))
        best = max((graph.score(a).score for a in ordered), default=0.0)
        # A single legitimate owner is not a finding; broad or privileged access is.
        if len(ordered) < 2 and best < float(profile.thresholds["account_finding"]):
            continue
        score = min(10.0, 5.0 + 0.6 * (len(ordered) - 1) + 0.5 * best)
        kind = graph.kind_of(target)
        if kind == KIND_GROUP:
            controls = [CONTROLS["GROUP_CLEANUP"], CONTROLS["LEAST_PRIVILEGE"]]
        elif kind == KIND_HOST:
            controls = [CONTROLS["SEGMENTATION"], CONTROLS["TIER0"]]
        else:
            controls = [CONTROLS["ACL"], CONTROLS["SEGMENTATION"]]
        findings.append(
            Finding(
                category="crown_jewel_reachability",
                target=target,
                subject=graph.label(target),
                risk_level=level_for_score(profile, score),
                score=round(score, 2),
                summary="{} can reach crown jewel {}".format(
                    _plural(len(ordered), "identity", "identities"), graph.label(target)
                ),
                reasons=[
                    "reachable by {}".format(_plural(len(ordered), "account")),
                    "highest-scoring reacher: {} ({}/10)".format(
                        graph.label(ordered[0]), round(graph.score(ordered[0]).score, 1)
                    )
                    if ordered
                    else "",
                ],
                controls=controls,
                evidence={
                    "reachable_accounts": ordered[:MAX_EVIDENCE_ACCOUNTS],
                    "reachable_count": len(ordered),
                    "productive": [
                        {"account": account, "hops": reachers[account]}
                        for account in ordered[:MAX_EVIDENCE_ACCOUNTS]
                    ],
                    "crown_jewel": True,
                },
            )
        )
    return findings


def blast_radius(graph: MobilityGraph, profile: ScoringProfile, targets: Set[str],
                 reach: Optional[Dict[str, Dict[str, int]]] = None) -> List[Finding]:
    """Identities from which several sensitive resources are reachable."""
    reach = reach if reach is not None else _reach_map(graph, targets)
    reached_by: Dict[str, List[str]] = {}
    for target in sorted(reach):
        for account in reach[target]:
            reached_by.setdefault(account, []).append(target)

    findings: List[Finding] = []
    for account_id in sorted(reached_by):
        reached = reached_by[account_id]
        if len(reached) < MIN_BLAST_RADIUS_TARGETS:
            continue
        account_score = graph.score(account_id).score
        score = min(10.0, 2.0 + 1.2 * len(reached) + 0.3 * account_score)
        controls = [CONTROLS["LEAST_PRIVILEGE"]]
        if not graph.accounts.get(account_id, {}).get("mfa"):
            controls.append(CONTROLS["MFA"])
        controls.append(CONTROLS["SEGMENTATION"])
        findings.append(
            Finding(
                category="blast_radius",
                target=account_id,
                subject=graph.label(account_id),
                risk_level=level_for_score(profile, score),
                score=round(score, 2),
                summary="Compromising {} reaches {}".format(
                    graph.label(account_id),
                    _plural(len(reached), "sensitive resource"),
                ),
                reasons=["reachable sensitive targets: {}".format(", ".join(
                    graph.label(t) for t in reached[:5]
                ))],
                controls=_dedupe_controls(
                    controls + _account_controls(graph, account_id,
                                                 graph.accounts.get(account_id, {}))
                ),
                evidence={
                    "reachable_targets": reached[:MAX_EVIDENCE_ACCOUNTS],
                    "target_count": len(reached),
                },
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Path findings
# ---------------------------------------------------------------------------


def attack_paths(graph: MobilityGraph, profile: ScoringProfile,
                 starts: Sequence[str], targets: Set[str],
                 results: Optional[Mapping[str, Any]] = None) -> List[Finding]:
    """Ranked routes from each start identity toward a target."""
    path_results = results if results is not None else graph.all_paths(starts, targets)
    findings: List[Finding] = []
    for start in sorted(path_results):
        result = path_results[start]
        if not result.paths:
            continue
        top = result.paths[0]
        controls: List[Control] = []
        for path in result.paths[:MAX_SAMPLE_PATHS]:
            for edge in path.edges:
                for control_id in _EDGE_CONTROLS.get(edge.type, ()):
                    controls.append(CONTROLS[control_id])
        findings.append(
            Finding(
                category="attack_paths",
                target=start,
                subject=graph.label(start),
                risk_level=level_for_score(profile, top.risk),
                score=top.risk,
                summary="{} has {} to sensitive resources; highest risk {}".format(
                    graph.label(start), _plural(len(result.paths), "route"), round(top.risk, 1)
                ),
                reasons=[
                    "shortest route: {}".format(" -> ".join(graph.label(n) for n in top.nodes)),
                    "targets reachable: {}".format(
                        ", ".join(sorted({graph.label(p.target) for p in result.paths}))
                    ),
                ],
                controls=_dedupe_controls(controls)[:5],
                evidence={
                    "paths_count": len(result.paths),
                    "truncated": result.truncated,
                    "sample_paths": [p.to_dict() for p in result.paths[:MAX_SAMPLE_PATHS]],
                },
            )
        )
    return findings


def choke_points(graph: MobilityGraph, profile: ScoringProfile,
                 starts: Sequence[str], targets: Set[str],
                 results: Optional[Mapping[str, Any]] = None) -> List[Finding]:
    """Single edges whose removal closes the most routes."""
    findings: List[Finding] = []
    for choke in graph.choke_points(starts, targets, results=results):
        coverage = float(choke["path_coverage"])
        cuts = list(choke["cuts_all_paths_for"])
        max_risk = float(choke.get("max_path_risk", 0.0))
        # Breadth (how much of the path set it closes), severity (how dangerous
        # those paths are) and completeness (does it close everything for
        # somebody) all matter to "fix this first".
        score = min(
            10.0,
            1.0
            + 2.5 * coverage
            + 2.0 * (max_risk / 10.0)
            + (1.0 if cuts else 0.0)
            + 0.2 * float(choke["paths_closed"]),
        )
        edge = choke["edge"]
        findings.append(
            Finding(
                category="choke_points",
                target="{}:{}->{}".format(edge["type"], edge["src"], edge["dst"]),
                subject="{} -> {}".format(graph.label(edge["src"]), graph.label(edge["dst"])),
                risk_level=level_for_score(profile, score),
                score=round(score, 2),
                summary="Removing this edge closes {} of {} paths ({:.0%})".format(
                    choke["paths_closed"], choke.get("total_paths", 0), coverage
                ),
                reasons=[
                    "edge type: {}".format(edge["type"]),
                    "cuts every path for: {}".format(", ".join(cuts)) if cuts else
                    "does not fully close any single start",
                ],
                controls=[
                    Control(
                        id="CHOKE:{}".format(edge["type"]),
                        action=choke["action"],
                        effort="low",
                    )
                ],
                evidence=choke,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def build_findings(graph: MobilityGraph, profile: Optional[ScoringProfile] = None,
                   starts: Optional[Sequence[str]] = None,
                   targets: Optional[Sequence[str]] = None,
                   crown_jewels: Optional[Sequence[str]] = None,
                   path_results: Optional[Mapping[str, Any]] = None) -> FindingSet:
    """Every finding category for one graph."""
    profile = profile or graph.profile
    resolved_targets = resolve_targets(graph, targets)
    resolved_starts = resolve_starts(graph, starts)
    resolved_crown = resolve_crown_jewels(graph, crown_jewels)

    reach = _reach_map(graph, resolved_targets)
    crown_reach = _reach_map(graph, resolved_crown) if resolved_crown else {}

    findings = FindingSet()
    findings.extend(excessive_privilege(graph, profile))
    findings.extend(credential_reuse(graph, profile))
    findings.extend(host_posture(graph, profile))
    findings.extend(tier_violations(graph, profile))
    findings.extend(sensitive_reachability(graph, profile, resolved_targets, reach))
    findings.extend(crown_jewel_reachability(graph, profile, resolved_crown, crown_reach))
    findings.extend(blast_radius(graph, profile, resolved_targets, reach))
    findings.extend(
        attack_paths(graph, profile, resolved_starts, resolved_targets, path_results)
    )
    findings.extend(
        choke_points(graph, profile, resolved_starts, resolved_targets, path_results)
    )
    return findings
