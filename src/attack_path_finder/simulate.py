"""What-if simulation.

The most common question after a report is "would this actually help?" —
removing one membership, enforcing MFA, disabling RDP on a jump host. Simulating
means applying the change to a copy of the feed, re-running the whole analysis,
and diffing it against the current posture, so the answer is measured with the
same model and never hand-waved.

Changes are expressed as feed edits, not as graph surgery: the simulation must
obey the same edge-construction rules as a real export, otherwise it would prove
something the environment cannot be.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ._version import __version__
from .diffing import DiffResult, diff_feeds
from .errors import ApfError, FeedError
from .feed import Feed, validate_feed
from .graph import MobilityGraph
from .scoring import ScoringProfile

SERVICES = ("rdp", "smb", "winrm")


class PatchError(ApfError):
    """A simulation patch could not be applied as written."""


@dataclass
class Change:
    """One applied (or rejected) feed edit."""

    kind: str
    target: str
    detail: str
    before: Any = None
    after: Any = None
    applied: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "detail": self.detail,
            "before": self.before,
            "after": self.after,
            "applied": self.applied,
        }


@dataclass
class Simulation:
    """Applied changes plus the diff they produce."""

    changes: List[Change] = field(default_factory=list)
    diff: Optional[DiffResult] = None
    patched_feed: Optional[Feed] = None

    @property
    def rejected(self) -> List[Change]:
        return [change for change in self.changes if not change.applied]

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "tool": {"name": "attack-path-finder", "version": __version__},
            "changes": [change.to_dict() for change in self.changes],
            "rejected": [change.to_dict() for change in self.rejected],
        }
        if self.diff is not None:
            payload["diff"] = self.diff.to_dict()
        return payload


# ---------------------------------------------------------------------------
# Patch primitives
# ---------------------------------------------------------------------------


def _find(items: Iterable[Dict[str, Any]], ident: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(ident, str):
        return None
    wanted = ident.strip().lower()
    for item in items:
        current = item.get("id")
        if isinstance(current, str) and current.lower() == wanted:
            return item
    return None


def _require(items: Sequence[Dict[str, Any]], ident: str, kind: str) -> Dict[str, Any]:
    item = _find(items, ident)
    if item is None:
        raise PatchError("no {} with id {!r}".format(kind, ident))
    return item


def enforce_mfa(feed: Dict[str, Any], account_id: str) -> Change:
    account = _require(feed["accounts"], account_id, "account")
    before = account.get("mfa")
    account["mfa"] = True
    return Change(
        kind="enforce_mfa",
        target=account["id"],
        detail=(
            "MFA now treated as enforced for this identity"
            if not before
            else "MFA was already enforced; the posture does not change"
        ),
        before=before,
        after=True,
    )


def disable_service(feed: Dict[str, Any], host_id: str, service: str) -> Change:
    service = service.strip().lower()
    if service not in SERVICES:
        raise PatchError(
            "unknown service {!r}; expected one of {}".format(service, ", ".join(SERVICES))
        )
    host = _require(feed["hosts"], host_id, "host")
    flag = "exposed_" + service
    before = bool(host.get(flag))
    protocols = MobilityGraph.protocols_for(host)
    host[flag] = False

    remaining = [p for p in protocols if p != service]
    if remaining:
        host["reachable_via"] = remaining
        detail = "{} disabled; remaining modelled protocol(s): {}".format(
            service.upper(), ", ".join(p.upper() for p in remaining)
        )
    else:
        # No modelled service is left, so the host can no longer be reached in
        # this model. Clearing reachability keeps the simulation honest instead
        # of leaving an edge to a host with no way in.
        host["reachable_via"] = []
        host["reachable_accounts"] = []
        detail = "{} was the last modelled service; reachability cleared for this host".format(
            service.upper()
        )
    return Change(
        kind="disable_service",
        target="{}:{}".format(host["id"], service),
        detail=detail,
        before=before,
        after=False,
    )


def remove_membership(feed: Dict[str, Any], account_id: str, group_id: str) -> Change:
    group = _require(feed["groups"], group_id, "group")
    member = _find(feed["accounts"], account_id) or _find(feed["groups"], account_id)
    if member is None:
        raise PatchError("no account or group with id {!r}".format(account_id))
    members = group.setdefault("members", [])
    remaining = [m for m in members if str(m).lower() != member["id"].lower()]
    before = len(members) - len(remaining)
    if not before:
        raise PatchError("{} is not a direct member of {}".format(member["id"], group["id"]))
    group["members"] = remaining
    return Change(
        kind="remove_membership",
        target="{}:{}".format(member["id"], group["id"]),
        detail="direct membership removed",
        before=before,
        after=0,
    )


def remove_share_access(feed: Dict[str, Any], principal_id: str, share_id: str) -> Change:
    share = _require(feed["shares"], share_id, "share")
    principal = _find(feed["accounts"], principal_id) or _find(feed["groups"], principal_id)
    if principal is None:
        raise PatchError("no account or group with id {!r}".format(principal_id))
    field_name = (
        "allowed_accounts"
        if _find(feed["accounts"], principal.get("id")) is not None
        else "allowed_groups"
    )
    entries = share.get(field_name) or []
    remaining = [e for e in entries if str(e).lower() != principal["id"].lower()]
    if len(remaining) == len(entries):
        raise PatchError("{} has no direct access to {}".format(principal["id"], share["id"]))
    share[field_name] = remaining
    return Change(
        kind="remove_share_access",
        target="{}:{}".format(principal["id"], share["id"]),
        detail="direct ACL entry removed from {}".format(field_name),
        before=True,
        after=False,
    )


def remove_edge(feed: Dict[str, Any], spec: str) -> Change:
    """Remove one specific edge by ``type:src->dst``.

    The edit is translated back into the feed field that produced the edge, so
    the simulation cannot remove more (or less) than the export would.
    """
    raw = spec.strip()
    if ":" not in raw or "->" not in raw:
        raise PatchError("edge spec must look like type:source->destination, got {!r}".format(spec))
    edge_type, rest = raw.split(":", 1)
    source, _, destination = rest.partition("->")
    edge_type = edge_type.strip().lower()
    source, destination = source.strip(), destination.strip()
    if not source or not destination:
        raise PatchError("edge spec needs a source and a destination: {!r}".format(spec))

    if edge_type in ("member_of", "nested_group"):
        return remove_membership(feed, source, destination)
    if edge_type == "can_reach_host":
        host = _require(feed["hosts"], destination, "host")
        entries = host.get("reachable_accounts") or []
        remaining = [e for e in entries if str(e).lower() != source.lower()]
        if len(remaining) == len(entries):
            raise PatchError("{} is not listed as reachable for {}".format(source, host["id"]))
        host["reachable_accounts"] = remaining
        return Change(
            kind="remove_edge",
            target=spec,
            detail="removed from reachable_accounts",
            before=True,
            after=False,
        )
    if edge_type == "local_admin_on":
        host = _require(feed["hosts"], destination, "host")
        entries = host.get("local_admin_accounts") or []
        remaining = [e for e in entries if str(e).lower() != source.lower()]
        if len(remaining) == len(entries):
            raise PatchError("{} is not a local admin on {}".format(source, host["id"]))
        host["local_admin_accounts"] = remaining
        return Change(
            kind="remove_edge",
            target=spec,
            detail="local admin right removed",
            before=True,
            after=False,
        )
    if edge_type == "can_access_share":
        return remove_share_access(feed, source, destination)
    if edge_type == "acl_control":
        # Remove the controlling principal from the controlled entity's grants.
        target = None
        for section in ("accounts", "hosts", "groups", "shares"):
            target = _find(feed[section], destination)
            if target is not None:
                break
        if target is None:
            raise PatchError("no entity with id {!r}".format(destination))
        grants = target.get("controlled_by") or target.get("acl") or []
        if isinstance(grants, list):
            new_grants = []
            removed = False
            for g in grants:
                if isinstance(g, str) and g.lower() == source.lower():
                    removed = True
                    continue
                if isinstance(g, dict) and any(
                    str(g.get(key, "")).lower() == source.lower()
                    for key in ("principal", "src", "account", "id")
                ):
                    removed = True
                    continue
                new_grants.append(g)
            if not removed:
                raise PatchError("{} does not control {}".format(source, destination))
            if "controlled_by" in target:
                target["controlled_by"] = new_grants
            if "acl" in target:
                target["acl"] = new_grants
        return Change(
            kind="remove_edge",
            target=spec,
            detail="ACL control removed",
            before=True,
            after=False,
        )
    if edge_type == "admin_access_share":
        share = _require(feed["shares"], destination, "share")
        host_id = share.get("host")
        if not isinstance(host_id, str):
            raise PatchError("share {} has no host to edit".format(share["id"]))
        host = _require(feed["hosts"], host_id, "host")
        entries = host.get("local_admin_accounts") or []
        remaining = [e for e in entries if str(e).lower() != source.lower()]
        if len(remaining) == len(entries):
            raise PatchError(
                "{} is not a local admin on the host of {}".format(source, share["id"])
            )
        host["local_admin_accounts"] = remaining
        return Change(
            kind="remove_edge",
            target=spec,
            detail="removed the host local-admin right behind this share access",
            before=True,
            after=False,
        )
    raise PatchError("cannot simulate removal of edge type {!r}".format(edge_type))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def apply_patches(
    feed: Feed,
    *,
    remove_edges: Sequence[str] = (),
    enforce_mfa_accounts: Sequence[str] = (),
    disabled_services: Sequence[str] = (),
    removed_memberships: Sequence[Any] = (),
    strict: bool = False,
) -> Tuple[Feed, List[Change]]:
    """Apply every patch to a copy of the feed, collecting applied and rejected changes."""
    payload = copy.deepcopy(feed.to_dict())
    changes: List[Change] = []

    def attempt(call, *args) -> None:
        try:
            changes.append(call(payload, *args))
        except PatchError as exc:
            changes.append(
                Change(kind=call.__name__, target=str(args[0]), detail=str(exc), applied=False)
            )

    for account_id in enforce_mfa_accounts:
        attempt(enforce_mfa, account_id)
    for spec in disabled_services:
        if ":" not in spec:
            changes.append(
                Change(
                    kind="disable_service",
                    target=spec,
                    detail="expected host:service, for example jump01:rdp",
                    applied=False,
                )
            )
            continue
        host_id, _, service = spec.partition(":")
        attempt(disable_service, host_id, service)
    for membership in removed_memberships:
        if isinstance(membership, tuple):
            if len(membership) != 2 or not all(isinstance(x, str) for x in membership):
                changes.append(
                    Change(
                        kind="remove_membership",
                        target=str(membership),
                        detail="expected principal:group",
                        applied=False,
                    )
                )
                continue
            principal, group = membership
        else:
            principal, _, group = str(membership).partition(":")
            if not group:
                changes.append(
                    Change(
                        kind="remove_membership",
                        target=str(membership),
                        detail="expected principal:group",
                        applied=False,
                    )
                )
                continue
        if not group:
            changes.append(
                Change(
                    kind="remove_membership",
                    target=str(membership),
                    detail="expected principal:group",
                    applied=False,
                )
            )
            continue
        attempt(remove_membership, principal, group)
    for spec in remove_edges:
        attempt(remove_edge, spec)

    patched = Feed.from_dict(payload, source=(feed.source or "<memory>") + " (simulated)")
    patched.metadata = dict(feed.metadata)
    patched.metadata["simulation"] = {
        "changes": [change.to_dict() for change in changes if change.applied]
    }
    # Only structural problems invalidate a simulation; warnings describe the
    # new posture (for example a share with no principal left), which is exactly
    # what the user asked to try.
    validation = validate_feed(patched)
    if not validation.ok:
        raise FeedError(
            "the simulated feed is invalid; the change would not produce a representative posture",
            issues=validation,
        )
    return patched, changes


def simulate(
    feed: Feed,
    profile: Optional[ScoringProfile] = None,
    *,
    remove_edges: Sequence[str] = (),
    enforce_mfa_accounts: Sequence[str] = (),
    disabled_services: Sequence[str] = (),
    removed_memberships: Sequence[Any] = (),
    starts: Optional[Sequence[str]] = None,
    targets: Optional[Sequence[str]] = None,
    strict: bool = False,
) -> Simulation:
    """Apply the patches and diff the resulting posture against the current one."""
    patched, changes = apply_patches(
        feed,
        remove_edges=remove_edges,
        enforce_mfa_accounts=enforce_mfa_accounts,
        disabled_services=disabled_services,
        removed_memberships=removed_memberships,
        strict=strict,
    )
    result = diff_feeds(
        feed,
        patched,
        profile,
        starts=starts,
        targets=targets,
        strict=strict,
    )
    return Simulation(changes=changes, diff=result, patched_feed=patched)
