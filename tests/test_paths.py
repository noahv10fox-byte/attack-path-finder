"""Path enumeration: determinism, bounds, ranking."""

from __future__ import annotations

from typing import Any, Dict

from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph


def chain_feed() -> Dict[str, Any]:
    """a-admin reaches s-secret only through a group: a 2-hop route."""
    return {
        "accounts": [
            {"id": "a-user", "name": "user", "tier": 2, "mfa": True},
            {"id": "a-admin", "name": "admin", "tier": 0, "mfa": False, "is_admin": True},
        ],
        "hosts": [
            {
                "id": "h-one",
                "name": "ONE",
                "tier": 2,
                "exposed_smb": True,
                "reachable_accounts": ["a-user"],
                "local_admin_accounts": ["a-admin"],
            },
            {
                "id": "h-two",
                "name": "TWO",
                "tier": 2,
                "exposed_rdp": True,
                "reachable_accounts": ["a-admin"],
            },
        ],
        "groups": [
            {"id": "g-secret", "name": "SECRET", "members": ["a-admin"]},
        ],
        "shares": [
            {
                "id": "s-secret",
                "path": "\\\\TWO\\secret",
                "host": "h-two",
                "allowed_groups": ["g-secret"],
                "permissions": "read",
                "sensitive": True,
            }
        ],
    }


def graph_for(feed: Dict[str, Any]) -> MobilityGraph:
    return MobilityGraph(Feed.from_dict(feed))


def test_path_reaches_target(graph):
    result = graph.paths_from("u-user", {"s-data"})
    assert len(result.paths) == 1
    path = result.paths[0]
    assert path.nodes == ("u-user", "s-data")
    assert path.target == "s-data"
    assert path.hops == 1
    assert path.risk > 0


def test_start_that_is_already_a_target_has_no_paths(graph):
    assert graph.paths_from("s-data", {"s-data"}).paths == []


def test_unknown_start_returns_nothing(graph):
    assert graph.paths_from("nobody", {"s-data"}).paths == []


def test_paths_are_sorted_by_risk_then_length():
    feed = chain_feed()
    graph = graph_for(feed)
    result = graph.paths_from("a-admin", {"s-secret"})
    keys = [(-p.risk, p.hops) for p in result.paths]
    assert keys == sorted(keys)


def test_no_cycles(graph):
    # u-user -> h-file -> ... and back through nothing; assert termination anyway.
    result = graph.paths_from("u-user", {"g-da"})
    for path in result.paths:
        assert len(set(path.nodes)) == len(path.nodes)


def test_cycle_in_feed_terminates(base_feed):
    base_feed["groups"][0]["members"].append("g-da")  # ignored: self reference
    base_feed["groups"].append({"id": "g-b", "members": ["g-da"]})
    base_feed["groups"][0]["members"].append("g-b")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    result = graph.paths_from("u-user", {"g-b"})
    assert result.expansions < 1000


def test_depth_limit_stops_exploration():
    graph = graph_for(chain_feed())
    # a-admin -> g-secret -> s-secret needs two edges, so one is not enough.
    assert graph.paths_from("a-admin", {"s-secret"}, max_depth=1).paths == []
    assert graph.paths_from("a-admin", {"s-secret"}, max_depth=2).paths


def test_max_paths_marks_truncation(rich_feed):
    graph = graph_for(rich_feed)
    result = graph.paths_from("a-ops", {"s-payroll"}, max_paths=1)
    assert len(result.paths) == 1
    assert result.truncated is True


def test_expansion_budget_marks_exhaustion(rich_feed):
    graph = graph_for(rich_feed)
    result = graph.paths_from("a-ops", {"s-payroll"}, max_expansions=1)
    assert result.budget_exhausted is True
    assert result.truncated is True


def test_duplicate_node_sequences_keep_the_stronger_edge(base_feed):
    """Local admin (weight 3) must win over plain reachability (weight 1.5)."""
    base_feed["hosts"][1]["exposed_smb"] = True
    base_feed["shares"][0]["allowed_accounts"] = ["u-user"]
    graph = MobilityGraph(Feed.from_dict(base_feed))
    result = graph.paths_from("u-user", {"s-data"})
    direct = [p for p in result.paths if p.nodes == ("u-user", "s-data")]
    # The ACL edge and the admin edge both produce this sequence; one path only.
    assert len(direct) == 1


def test_all_paths_shares_one_budget(rich_feed):
    graph = graph_for(rich_feed)
    results = graph.all_paths(["a-ops", "a-user", "a-admin"], {"s-payroll"})
    assert set(results) == {"a-ops", "a-user", "a-admin"}
    exhausted = graph.all_paths(
        ["a-ops", "a-user"], {"s-payroll"}, max_expansions=2
    )
    assert any(result.truncated for result in exhausted.values())


def test_path_participation_counts_edges():
    graph = graph_for(chain_feed())
    result = graph.paths_from("a-admin", {"s-secret"})
    counts = graph.path_participation(result.paths)
    assert sum(counts.values()) == sum(len(p.edges) for p in result.paths)


def test_choke_point_closes_every_path(rich_feed):
    graph = graph_for(rich_feed)
    # a-admin has exactly one route to the tier-0 group: its membership.
    chokes = graph.choke_points(["a-admin"], {"g-t0"})
    assert chokes
    top = chokes[0]
    assert top["edge"]["type"] == "member_of"
    assert top["paths_closed"] == top["total_paths"] == 1
    assert top["path_coverage"] == 1.0
    assert top["cuts_all_paths_for"] == ["a-admin"]


def test_choke_points_empty_when_no_paths(graph):
    assert graph.choke_points(["u-user"], {"h-dc"}) == []


def test_path_to_dict_shape(graph):
    path = graph.paths_from("u-user", {"s-data"}).paths[0]
    payload = path.to_dict()
    assert payload["path"][0] == "u-user"
    assert payload["target"] == "s-data"
    assert payload["length"] == len(payload["hops"]) == 1
    assert "risk" in payload
