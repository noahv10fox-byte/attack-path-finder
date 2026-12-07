"""Shared fixtures.

Feeds are tiny and hand-built so each test states exactly which posture fact it
is about; the only fixture that mirrors a real export is ``rich_feed``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest

from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.scoring import ScoringProfile


@pytest.fixture
def base_feed() -> Dict[str, Any]:
    """One tier-0 admin, one tier-2 user, one exposed file server, one group."""
    return {
        "accounts": [
            {
                "id": "u-admin",
                "name": "admin",
                "type": "domain_admin",
                "tier": 0,
                "mfa": False,
                "is_admin": True,
            },
            {
                "id": "u-user",
                "name": "user",
                "type": "domain_user",
                "tier": 2,
                "mfa": True,
            },
        ],
        "hosts": [
            {
                "id": "h-dc",
                "name": "DC",
                "tier": 0,
                "exposed_smb": True,
                "reachable_accounts": ["u-admin"],
            },
            {
                "id": "h-file",
                "name": "FILE",
                "tier": 1,
                "exposed_smb": True,
                "local_admin_accounts": ["u-user"],
                "reachable_accounts": ["u-user"],
            },
        ],
        "groups": [
            {
                "id": "g-da",
                "name": "DOMAIN ADMINS",
                "is_high_privilege": True,
                "members": ["u-admin"],
            }
        ],
        "shares": [
            {
                "id": "s-data",
                "path": "\\\\FILE\\data",
                "host": "h-file",
                "allowed_accounts": ["u-user"],
                "permissions": "read_write",
                "sensitive": True,
            }
        ],
    }


@pytest.fixture
def graph(base_feed: Dict[str, Any]) -> MobilityGraph:
    return MobilityGraph(Feed.from_dict(base_feed))


@pytest.fixture
def profile() -> ScoringProfile:
    return ScoringProfile.default()


@pytest.fixture
def write_feed(tmp_path: Path):
    """Serialise a feed dict to a temporary file and return its path."""

    def _write(data: Dict[str, Any], name: str = "posture.json") -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    return _write


@pytest.fixture
def rich_feed() -> Dict[str, Any]:
    """A feed with enough relationships to exercise paths and choke points."""
    return {
        "accounts": [
            {"id": "a-admin", "name": "admin", "tier": 0, "is_admin": True, "mfa": False},
            {"id": "a-ops", "name": "ops", "tier": 1, "mfa": False},
            {"id": "a-user", "name": "user", "tier": 2, "mfa": True},
        ],
        "groups": [
            {"id": "g-t0", "name": "TIER0", "is_high_privilege": True, "members": ["a-admin"]},
            {"id": "g-ops", "name": "OPS", "is_high_privilege": True, "members": ["a-ops"]},
        ],
        "hosts": [
            {
                "id": "h-jump",
                "name": "JUMP",
                "tier": 1,
                "exposed_rdp": True,
                "reachable_accounts": ["a-ops", "a-user"],
            },
            {
                "id": "h-db",
                "name": "DB",
                "tier": 1,
                "exposed_smb": True,
                "local_admin_accounts": ["a-ops"],
                "reachable_accounts": ["a-ops"],
            },
        ],
        "shares": [
            {
                "id": "s-payroll",
                "path": "\\\\DB\\payroll",
                "host": "h-db",
                "allowed_groups": ["g-ops"],
                "permissions": "read_write",
                "sensitive": True,
            }
        ],
    }
