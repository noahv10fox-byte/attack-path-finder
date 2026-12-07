"""Graph export: DOT, Mermaid and JSON."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from attack_path_finder.cli import EXIT_OK, EXIT_USAGE, main
from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.graph_export import (
    FORMATS,
    render,
    to_dot,
    to_json,
    to_mermaid,
)


def mixed_feed() -> dict:
    """One account that is a member, a local admin and an ACL principal."""
    return {
        "accounts": [
            {"id": "u-a", "name": "alice", "is_admin": True, "tier": 0},
            {"id": "u-z", "name": "unconnected"},  # proves focus pruning
        ],
        "groups": [
            {"id": "g-a", "name": "DOMAIN ADMINS", "is_high_privilege": True, "members": ["u-a"]}
        ],
        "hosts": [
            {
                "id": "h-a",
                "name": "FILE01",
                "tier": 0,
                "exposed_smb": True,
                "reachable_accounts": ["u-a"],
                "local_admin_accounts": ["u-a"],
            }
        ],
        "shares": [
            {
                "id": "s-a",
                "path": "\\\\FILE01\\data",
                "host": "h-a",
                "allowed_accounts": ["u-a"],
                "sensitive": True,
            }
        ],
    }


@pytest.fixture
def graph():
    return MobilityGraph(Feed.from_dict(mixed_feed()))


@pytest.fixture
def example_feed():
    return Path(__file__).resolve().parents[1] / "examples" / "posture.json"


def test_formats_are_advertised():
    assert FORMATS == ("dot", "mermaid", "json", "html")


def test_dot_shape(graph):
    document = to_dot(graph)
    assert document.startswith("digraph attack_path_finder {")
    assert document.rstrip().endswith("}")
    assert '"u-a" -> "g-a"' in document
    assert "member_of" in document
    assert "admin_access_share" in document


def test_dot_uses_a_shape_per_kind(graph):
    document = to_dot(graph)
    assert "shape=box3d" in document  # host
    assert "shape=folder" in document  # group
    assert "shape=cylinder" in document  # share
    assert "shape=box," in document  # account


def test_dot_escapes_backslashes_and_quotes():
    feed = Feed.from_dict(
        {
            "accounts": [{"id": 'u-"x"', "name": 'name "quoted"', "is_admin": True}],
            "hosts": [{"id": "h-a", "name": "A", "reachable_accounts": ['u-"x"']}],
            "shares": [
                {
                    "id": "s-a",
                    "path": "\\\\HOST\\data",
                    "host": "h-a",
                    "allowed_accounts": ['u-"x"'],
                }
            ],
        }
    )
    document = to_dot(MobilityGraph(feed))
    assert '\\"' in document
    assert "\\\\HOST\\\\data" in document


def test_mermaid_shape(graph):
    document = to_mermaid(graph)
    assert document.startswith("graph LR")
    assert "-->|member_of|" in document
    assert '[("' in document  # share cylinder
    assert '[["' in document  # host subroutine


def test_mermaid_ids_are_safe():
    feed = Feed.from_dict(
        {
            "accounts": [
                {"id": "u a", "name": "a"},
                {"id": "u_a", "name": "b"},  # collides after sanitising
            ],
            "hosts": [{"id": "h-1", "reachable_accounts": ["u a", "u_a"]}],
        }
    )
    document = to_mermaid(MobilityGraph(feed))
    lines = [line for line in document.splitlines() if "-->" in line]
    assert len(lines) == 2
    sources = {line.strip().split(" ")[0] for line in lines}
    assert len(sources) == 2  # distinct ids, not merged


def test_json_payload(graph):
    payload = to_json(graph)
    assert payload["counts"]["nodes"] == 5
    ids = {node["id"] for node in payload["nodes"]}
    assert ids == {"u-a", "u-z", "g-a", "h-a", "s-a"}
    for node in payload["nodes"]:
        assert set(node) == {"id", "kind", "label", "tier", "score", "risk_level"}
    for edge in payload["edges"]:
        assert {"type", "src", "dst"} <= set(edge)


def test_groups_and_shares_show_no_bogus_score(graph):
    document = to_dot(graph)
    assert "(group) · 0.0" not in document
    assert "DOMAIN ADMINS (group)" in document


def test_output_is_deterministic(graph):
    assert to_dot(graph) == to_dot(graph)
    assert to_mermaid(graph) == to_mermaid(graph)
    assert to_json(graph) == to_json(graph)


def test_focus_limits_the_neighbourhood(graph):
    full = to_json(graph)
    around = to_json(graph, focus="u-a", depth=1)
    assert around["counts"]["nodes"] < full["counts"]["nodes"]
    assert "u-a" in {node["id"] for node in around["nodes"]}
    assert around["depth"] == 1


def test_focus_depth_zero_is_only_the_node(graph):
    payload = to_json(graph, focus="u-a", depth=0)
    assert payload["counts"]["nodes"] == 1
    assert payload["counts"]["edges"] == 0


def test_unknown_focus_raises_key_error(graph):
    with pytest.raises(KeyError):
        to_json(graph, focus="ghost")


def test_node_cap_is_enforced(graph):
    with pytest.raises(ValueError):
        to_json(graph, max_nodes=1)


def test_render_dispatches(graph):
    assert render(graph, "dot").startswith("digraph")
    assert render(graph, "mermaid").startswith("graph LR")
    assert json.loads(render(graph, "json"))["counts"]["nodes"] == 5
    # Unknown formats fall back to DOT rather than emitting nothing.
    assert render(graph, "bogus").startswith("digraph")


# --- CLI ------------------------------------------------------------------


def test_cli_writes_a_dot_file(example_feed, tmp_path):
    target = tmp_path / "graph.dot"
    assert main(["graph", str(example_feed), "-o", str(target)]) == EXIT_OK
    assert target.read_text(encoding="utf-8").startswith("digraph")


def test_cli_mermaid(example_feed, capsys):
    assert main(["graph", str(example_feed), "--format", "mermaid"]) == EXIT_OK
    assert capsys.readouterr().out.startswith("graph LR")


def test_cli_json_focus(example_feed, capsys):
    assert (
        main(
            [
                "graph",
                str(example_feed),
                "--format",
                "json",
                "--focus",
                "u-admin",
                "--depth",
                "1",
            ]
        )
        == EXIT_OK
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["focus"] == "u-admin"


def test_cli_unknown_focus_is_a_usage_error(example_feed, capsys):
    assert main(["graph", str(example_feed), "--focus", "ghost"]) == EXIT_USAGE
    assert "ghost" in capsys.readouterr().err


def test_cli_node_cap_is_a_usage_error(example_feed, capsys):
    assert main(["graph", str(example_feed), "--max-nodes", "1"]) == EXIT_USAGE
    assert "limit" in capsys.readouterr().err
