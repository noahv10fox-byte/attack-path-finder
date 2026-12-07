"""Convert third-party exports into an attack-path-finder feed."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .feed import Feed


@dataclass
class ConversionReport:
    """What a converter did, and what it could not do."""

    source: str
    accounts: int = 0
    hosts: int = 0
    groups: int = 0
    shares: int = 0
    edges: int = 0
    dropped: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "counts": {
                "accounts": self.accounts,
                "hosts": self.hosts,
                "groups": self.groups,
                "shares": self.shares,
                "edges": self.edges,
            },
            "dropped": list(self.dropped),
            "notes": list(self.notes),
        }


def _node_id(raw: Any) -> Optional[str]:
    if not isinstance(raw, dict):
        return None
    for key in ("ObjectIdentifier", "objectid", "id", "name"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _node_kind(raw: Any) -> str:
    label = ""
    if isinstance(raw, dict):
        props = raw.get("Properties") or raw.get("properties") or {}
        if isinstance(props, dict):
            label = str(props.get("name") or "").lower()
        kinds = raw.get("Kinds") or raw.get("kinds") or raw.get("kind") or []
        if isinstance(kinds, str):
            kinds = [kinds]
        if isinstance(kinds, list) and kinds:
            label = " ".join(str(k).lower() for k in kinds)
    text = label.lower()
    if "computer" in text or "host" in text:
        return "host"
    if "group" in text:
        return "group"
    if "user" in text:
        return "account"
    return "account"


def _coerce_nodes(value: Any) -> List[Any]:
    """Normalise a ``nodes`` value into a list of node objects.

    BloodHound exports may express ``nodes`` either as a list of objects or as
    an object/map keyed by the node identifier. Accept both forms and use the
    map key as a fallback source of identity when the value lacks an id.
    """
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        result: List[Any] = []
        for key, val in value.items():
            if isinstance(val, dict):
                node = dict(val)
                if _node_id(node) is None and isinstance(key, str) and key.strip():
                    # Fall back to the map key as the node identity.
                    node.setdefault("id", key.strip())
                    # BloodHound-style exports key identity off ObjectIdentifier.
                    node.setdefault("ObjectIdentifier", key.strip())
                result.append(node)
            elif val is None:
                if isinstance(key, str) and key.strip():
                    result.append({"ObjectIdentifier": key.strip()})
            else:
                result.append(val)
        return result
    return []


def _coerce_edges(value: Any) -> List[Any]:
    """Normalise an ``edges``/``links`` value into a list."""
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        result: List[Any] = []
        for key, val in value.items():
            if isinstance(val, dict):
                edge = dict(val)
                if key and "id" not in edge:
                    edge.setdefault("id", key)
                result.append(edge)
            elif val is not None:
                result.append(val)
        return result
    return []


def from_bloodhound(payload: Any) -> Tuple[Feed, ConversionReport]:
    report = ConversionReport(source="bloodhound")

    nodes: List[Any] = []
    edges: List[Any] = []
    if isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                nodes.extend(_coerce_nodes(item.get("nodes")))
                edges.extend(_coerce_edges(item.get("edges") or item.get("links")))
    elif isinstance(payload, dict):
        if "nodes" in payload or "edges" in payload or "links" in payload:
            nodes = _coerce_nodes(payload.get("nodes"))
            edges = _coerce_edges(payload.get("edges") or payload.get("links"))
        elif "data" in payload and isinstance(payload["data"], list):
            for item in payload["data"]:
                if isinstance(item, dict):
                    nodes.extend(_coerce_nodes(item.get("nodes")))
                    edges.extend(_coerce_edges(item.get("edges") or item.get("links")))
    if not nodes and not edges:
        raise ValueError("bloodhound export has no nodes or edges")

    accounts: List[Dict[str, Any]] = []
    hosts: List[Dict[str, Any]] = []
    groups: List[Dict[str, Any]] = []
    shares: List[Dict[str, Any]] = []

    seen_ids = set()
    id_kind = {}

    for raw in nodes:
        nid = _node_id(raw)
        if not nid or nid in seen_ids:
            continue
        seen_ids.add(nid)
        kind = _node_kind(raw)
        props: Dict[str, Any] = {}
        if isinstance(raw, dict):
            props = raw.get("Properties") or raw.get("properties") or {}
            if not isinstance(props, dict):
                props = {}
        name = props.get("name") or props.get("Name") or nid
        if kind == "host":
            hosts.append({"id": nid, "name": name, "tier": 1, "exposed_smb": True})
            id_kind[nid] = "host"
        elif kind == "group":
            groups.append({"id": nid, "name": name, "is_high_privilege": False, "members": []})
            id_kind[nid] = "group"
        else:
            accounts.append(
                {"id": nid, "name": name, "type": "domain_user", "tier": 2, "mfa": False}
            )
            id_kind[nid] = "account"

    acl_pending: List[Tuple[str, str, str, str]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        kind_raw = str(edge.get("Kind") or edge.get("kind") or edge.get("type") or "")
        kind = kind_raw.lower()
        src_raw = edge.get("StartNode") or edge.get("source") or edge.get("src") or edge.get("from")
        dst_raw = edge.get("EndNode") or edge.get("target") or edge.get("dst") or edge.get("to")
        src = _node_id(src_raw) if not isinstance(src_raw, str) else src_raw
        dst = _node_id(dst_raw) if not isinstance(dst_raw, str) else dst_raw
        if not src or not dst:
            report.dropped.append(
                "dropped edge without source or destination: {}".format(kind_raw)
            )
            continue
        if src not in id_kind or dst not in id_kind:
            report.dropped.append(
                "edge with unknown endpoint: {} -> {} ({})".format(src, dst, kind_raw)
            )
            continue
        if kind in ("memberof", "member_of", "members") and id_kind.get(dst) == "group":
            group = next((g for g in groups if g["id"] == dst), None)
            if group is not None and src not in group["members"]:
                group["members"].append(src)
        elif (
            kind in ("adminto", "admin_to", "localadmin")
            and id_kind.get(src) == "account"
            and id_kind.get(dst) == "host"
        ):
            host = next((h for h in hosts if h["id"] == dst), None)
            if host is not None:
                host.setdefault("local_admin_accounts", [])
                if src not in host["local_admin_accounts"]:
                    host["local_admin_accounts"].append(src)
        elif (
            kind in ("canrdp", "can_rdp")
            and id_kind.get(src) == "account"
            and id_kind.get(dst) == "host"
        ):
            host = next((h for h in hosts if h["id"] == dst), None)
            if host is not None:
                host.setdefault("reachable_accounts", [])
                if src not in host["reachable_accounts"]:
                    host["reachable_accounts"].append(src)
                host.setdefault("reachable_via", [])
                if "rdp" not in host["reachable_via"]:
                    host["reachable_via"].append("rdp")
        elif (
            kind in ("cansmb", "can_smb", "executedcom", "execute_dcom")
            and id_kind.get(src) == "account"
            and id_kind.get(dst) == "host"
        ):
            host = next((h for h in hosts if h["id"] == dst), None)
            if host is not None:
                host.setdefault("reachable_accounts", [])
                if src not in host["reachable_accounts"]:
                    host["reachable_accounts"].append(src)
                host.setdefault("reachable_via", [])
                if "smb" not in host["reachable_via"]:
                    host["reachable_via"].append("smb")
        elif kind in (
            "genericall",
            "generic_all",
            "genericwrite",
            "generic_write",
            "writedacl",
            "write_dacl",
            "writeowner",
            "write_owner",
            "forcechangepassword",
            "force_change_password",
            "dcsync",
            "getchanges",
            "getchangesall",
        ):
            # Modelled as a first-class acl_control edge instead of being dropped.
            acl_pending.append((kind, src, dst, kind_raw))
        else:
            report.dropped.append("unmapped edge: {} -> {} ({})".format(src, dst, kind_raw))

    # Apply deferred ACL/control grants onto the controlled entities.
    all_entities = accounts + hosts + groups + shares
    by_id = {e.get("id"): e for e in all_entities if isinstance(e.get("id"), str)}
    acl_count = 0
    for kind, src, dst, kind_raw in acl_pending:
        target = by_id.get(dst)
        if target is None:
            report.dropped.append(
                "edge with unknown endpoint: {} -> {} ({})".format(src, dst, kind_raw)
            )
            continue
        target.setdefault("controlled_by", [])
        if not any(
            isinstance(g, dict)
            and g.get("principal") == src
            and g.get("permission") == kind
            or (isinstance(g, str) and g == src)
            for g in target["controlled_by"]
        ):
            target["controlled_by"].append({"principal": src, "permission": kind})
            acl_count += 1

    report.accounts = len(accounts)
    report.hosts = len(hosts)
    report.groups = len(groups)
    report.shares = len(shares)
    report.edges = (
        sum(len(g.get("members", [])) for g in groups)
        + sum(
            len(h.get("reachable_accounts", [])) + len(h.get("local_admin_accounts", []))
            for h in hosts
        )
        + acl_count
    )
    if acl_count:
        report.notes.append(
            "BloodHound ACL edges (GenericAll, GenericWrite, WriteDacl, WriteOwner, "
            "ForceChangePassword, DCSync, ...) are now modelled as first-class 'acl_control' edges."
        )

    feed = Feed(
        accounts=accounts,
        hosts=hosts,
        groups=groups,
        shares=shares,
        metadata={"source": "bloodhound", "converted": True},
        source="bloodhound",
    )
    return feed, report


SUPPORTED_SOURCES = ("bloodhound", "csv")


def convert(source: str, payload: Any) -> Tuple[Feed, ConversionReport]:
    if source == "bloodhound":
        return from_bloodhound(payload)
    if source == "csv":
        from .convert_csv import from_csv

        text = payload if isinstance(payload, str) else str(payload)
        return from_csv(text)
    raise ValueError("unsupported conversion source: {!r}".format(source))
