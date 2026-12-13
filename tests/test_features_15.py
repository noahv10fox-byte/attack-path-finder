"""Tests for the 1.5.0 features: interactive graph, crown jewels, assumed breach."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from attack_path_finder.analysis import analyze
from attack_path_finder.cli import main
from attack_path_finder.feed import Feed
from attack_path_finder.findings import (
    default_targets,
    resolve_assumed_breach,
    resolve_crown_jewels,
)
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.graph_export import FORMATS
from attack_path_finder.graph_export import render as render_graph

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "posture.json"


@pytest.fixture
def base_feed():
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
            {"id": "u-user", "name": "user", "type": "domain_user", "tier": 2, "mfa": True},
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
                "reachable_accounts": ["u-user", "u-admin"],
                "crown_jewel": True,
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
                "allowed_accounts": ["u-user", "u-admin"],
                "permissions": "read_write",
                "sensitive": True,
                "crown_jewel": True,
            }
        ],
    }


# ---------------------------------------------------------------------------
# Crown jewels
# ---------------------------------------------------------------------------


def test_feed_declared_crown_jewels_are_default_targets(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    targets = default_targets(graph)
    assert "h-file" in targets
    assert "s-data" in targets


def test_resolve_crown_jewels_from_feed(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    resolved = resolve_crown_jewels(graph, None)
    assert resolved == {"h-file", "s-data"}


def test_resolve_crown_jewels_explicit(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    resolved = resolve_crown_jewels(graph, ["h-dc", "nope"])
    assert resolved == {"h-dc"}


def test_crown_jewel_finding_present(base_feed):
    analysis = analyze(Feed.from_dict(base_feed))
    crown = analysis.findings.get("crown_jewel_reachability")
    assert crown, "expected at least one crown-jewel finding"
    assert any("crown jewel" in f.summary.lower() for f in crown)


def test_cli_crown_jewel_flag(tmp_path):
    out = tmp_path / "out.json"
    code = main(["run", str(EXAMPLE), "--crown-jewel", "h-file01", "-o", str(out), "-f", "json"])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["scope"]["crown_jewels"] == ["h-file01"]
    ids = [f["id"] for c in data["findings"].values() for f in c]
    assert any("CROWN" in i for i in ids)


# ---------------------------------------------------------------------------
# Assumed breach
# ---------------------------------------------------------------------------


def test_resolve_assumed_breach_account(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert resolve_assumed_breach(graph, ["u-user"]) == ["u-user"]


def test_resolve_assumed_breach_host_expands(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    starts = resolve_assumed_breach(graph, ["h-file"])
    assert "u-user" in starts


def test_resolve_assumed_breach_group_expands(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    starts = resolve_assumed_breach(graph, ["g-da"])
    assert "u-admin" in starts


def test_cli_assume_breach_scope(tmp_path):
    out = tmp_path / "out.json"
    code = main(["run", str(EXAMPLE), "--assume-breach", "u-admin", "-o", str(out), "-f", "json"])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["scope"]["assumed_breach"] == ["u-admin"]
    assert data["scope"]["starts"] == ["u-admin"]


def test_cli_assume_breach_host(tmp_path):
    out = tmp_path / "out.json"
    code = main(["run", str(EXAMPLE), "--assume-breach", "h-file01", "-o", str(out), "-f", "json"])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    # host expands to reachable accounts
    assert data["scope"]["starts"], "expected at least one start from host expansion"


# ---------------------------------------------------------------------------
# Interactive graph HTML
# ---------------------------------------------------------------------------


def test_html_format_advertised():
    assert "html" in FORMATS


def test_graph_html_renders(tmp_path):
    out = tmp_path / "graph.html"
    code = main(["graph", str(EXAMPLE), "--format", "html", "-o", str(out)])
    assert code == 0
    html = out.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert html.rstrip().endswith("</html>")
    assert "<svg" in html
    assert "NODES" in html and "EDGES" in html


def test_graph_html_self_contained(tmp_path):
    out = tmp_path / "graph.html"
    main(["graph", str(EXAMPLE), "--format", "html", "-o", str(out)])
    html = out.read_text(encoding="utf-8")
    assert "https://" not in html
    assert "<link" not in html.lower()
    assert "<script src" not in html.lower()
    assert "cdn" not in html.lower()


def test_graph_html_deterministic():
    a = render_graph(MobilityGraph(Feed.from_dict(json.loads(EXAMPLE.read_text()))), "html")
    b = render_graph(MobilityGraph(Feed.from_dict(json.loads(EXAMPLE.read_text()))), "html")
    assert a == b


def test_graph_html_max_nodes_enforced():
    import pytest as _pytest

    from attack_path_finder.graph_export import render as r

    g = MobilityGraph(Feed.from_dict(json.loads(EXAMPLE.read_text())))
    with _pytest.raises(ValueError):
        r(g, "html", max_nodes=1)


def test_graph_html_focus():
    import io

    io.StringIO()
    # just ensure focus path doesn't error
    code = main(["graph", str(EXAMPLE), "--format", "html", "--focus", "u-admin", "--depth", "2"])
    assert code == 0
