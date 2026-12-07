"""Convert CSV exports into an attack-path-finder feed.

Many CMDBs, scanner exports and identity dumps are CSV, not JSON. This
converter reads a single CSV whose rows describe entities of different kinds
(account, host, group, share) and turns them into a feed. The ``kind`` column
selects the section; common column aliases are accepted so most exports work
without renaming (see ``COLUMN_ALIASES``).
"""

from __future__ import annotations

import csv
import io
from typing import Any, Dict, List, Optional, Tuple

from .convert import ConversionReport
from .feed import Feed

COLUMN_ALIASES: Dict[str, List[str]] = {
    "kind": ["kind", "type", "section", "entity"],
    "id": ["id", "uid", "identifier", "name_id", "objectid"],
    "name": ["name", "label", "display_name", "displayname", "cn"],
    "tier": ["tier", "criticality", "sensitivity"],
    "mfa": ["mfa", "multifactor", "mfa_enabled"],
    "is_admin": ["is_admin", "admin", "privileged"],
    "reused_credentials": ["reused_credentials", "reused", "shared_password"],
    "is_readonly": ["is_readonly", "readonly", "service_account"],
    "exposed_smb": ["exposed_smb", "smb", "exposed_smb_share"],
    "exposed_rdp": ["exposed_rdp", "rdp"],
    "exposed_winrm": ["exposed_winrm", "winrm"],
    "stored_creds_files": ["stored_creds_files", "stored_creds", "creds_in_files"],
    "sensitive": ["sensitive", "crown_jewel", "critical"],
    "is_high_privilege": ["is_high_privilege", "high_privilege", "privileged_group"],
    "members": ["members", "member", "member_of", "members_list"],
    "host": ["host", "hostname", "computer"],
    "allowed_accounts": ["allowed_accounts", "allowed", "readers"],
    "allowed_groups": ["allowed_groups", "allowedgroups"],
    "permissions": ["permissions", "permission", "access"],
    "path": ["path", "share_path", "sharepath", "unc"],
    "local_admin_accounts": ["local_admin_accounts", "local_admins", "admins"],
    "reachable_accounts": ["reachable_accounts", "reachable", "can_reach"],
    "reachable_via": ["reachable_via", "via", "protocol"],
    "controlled_by": ["controlled_by", "acl", "controls", "controlled_by_accounts"],
}


def _first(row: Dict[str, str], key: str) -> Optional[str]:
    for alias in COLUMN_ALIASES.get(key, [key]):
        if alias in row and row[alias] not in (None, ""):
            return row[alias]
    return None


def _to_bool(value: Optional[str]) -> bool:
    if value is None:
        return False
    return str(value).strip().lower() in ("1", "true", "yes", "y", "t")


def _to_int(value: Optional[str], default: int = 2) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        return int(float(str(value).strip()))
    except (ValueError, TypeError):
        return default


def _split_list(value: Optional[str]) -> List[str]:
    if not value:
        return []
    out: List[str] = []
    for part in str(value).replace(";", ",").split(","):
        part = part.strip()
        if part:
            out.append(part)
    return out


def from_csv(text: str) -> Tuple[Feed, ConversionReport]:
    report = ConversionReport(source="csv")
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValueError("csv has no header row")

    accounts: List[Dict[str, Any]] = []
    hosts: List[Dict[str, Any]] = []
    groups: List[Dict[str, Any]] = []
    shares: List[Dict[str, Any]] = []

    for row in reader:
        if not row:
            continue
        kind = (_first(row, "kind") or "").strip().lower()
        # Infer kind from column presence if not given.
        if not kind:
            if _first(row, "host") and _first(row, "reachable_accounts"):
                kind = "host"
            elif _first(row, "members"):
                kind = "group"
            elif _first(row, "path"):
                kind = "share"
            else:
                kind = "account"
        rid = _first(row, "id")
        if not rid:
            report.dropped.append("row without id skipped: {}".format(row))
            continue
        name = _first(row, "name") or rid
        if kind in ("account", "user", "identity"):
            accounts.append(
                {
                    "id": rid,
                    "name": name,
                    "type": _first(row, "type") or "domain_user",
                    "tier": _to_int(_first(row, "tier"), 2),
                    "mfa": _to_bool(_first(row, "mfa")),
                    "is_admin": _to_bool(_first(row, "is_admin")),
                    "reused_credentials": _to_bool(_first(row, "reused_credentials")),
                    "is_readonly": _to_bool(_first(row, "is_readonly")),
                    "controlled_by": _split_list(_first(row, "controlled_by")),
                }
            )
        elif kind in ("host", "computer", "server"):
            hosts.append(
                {
                    "id": rid,
                    "name": name,
                    "tier": _to_int(_first(row, "tier"), 1),
                    "exposed_smb": _to_bool(_first(row, "exposed_smb")),
                    "exposed_rdp": _to_bool(_first(row, "exposed_rdp")),
                    "exposed_winrm": _to_bool(_first(row, "exposed_winrm")),
                    "stored_creds_files": _to_bool(_first(row, "stored_creds_files")),
                    "sensitive": _to_bool(_first(row, "sensitive")),
                    "local_admin_accounts": _split_list(_first(row, "local_admin_accounts")),
                    "reachable_accounts": _split_list(_first(row, "reachable_accounts")),
                    "reachable_via": _split_list(_first(row, "reachable_via")),
                    "controlled_by": _split_list(_first(row, "controlled_by")),
                }
            )
        elif kind in ("group",):
            groups.append(
                {
                    "id": rid,
                    "name": name,
                    "is_high_privilege": _to_bool(_first(row, "is_high_privilege")),
                    "members": _split_list(_first(row, "members")),
                    "controlled_by": _split_list(_first(row, "controlled_by")),
                }
            )
        elif kind in ("share",):
            shares.append(
                {
                    "id": rid,
                    "path": _first(row, "path") or rid,
                    "host": _first(row, "host"),
                    "sensitive": _to_bool(_first(row, "sensitive")),
                    "allowed_accounts": _split_list(_first(row, "allowed_accounts")),
                    "allowed_groups": _split_list(_first(row, "allowed_groups")),
                    "permissions": _first(row, "permissions") or "read",
                    "controlled_by": _split_list(_first(row, "controlled_by")),
                }
            )
        else:
            report.dropped.append("unknown kind {!r} for id {!r}".format(kind, rid))

    report.accounts = len(accounts)
    report.hosts = len(hosts)
    report.groups = len(groups)
    report.shares = len(shares)
    report.edges = sum(len(g.get("members", [])) for g in groups) + sum(
        len(h.get("reachable_accounts", [])) + len(h.get("local_admin_accounts", [])) for h in hosts
    )

    feed = Feed(
        accounts=accounts,
        hosts=hosts,
        groups=groups,
        shares=shares,
        metadata={"source": "csv", "converted": True},
        source="csv",
    )
    return feed, report
