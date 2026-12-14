"""Graph construction and traversal."""

from __future__ import annotations

import pytest

from attack_path_finder.feed import Feed
from attack_path_finder.graph import (
    EDGE_ACCESS_SHARE,
    EDGE_ADMIN_SHARE,
    EDGE_LOCAL_ADMIN,
    EDGE_MEMBER_OF,
    EDGE_REACH_HOST,
    MobilityGraph,
)


def edge_keys(graph):
    return {(edge.type, edge.src, edge.dst) for edge in graph.edges}


def test_membership_edges(graph):
    assert (EDGE_MEMBER_OF, "u-admin", "g-da") in edge_keys(graph)
    member_edge = next(e for e in graph.edges if e.type == EDGE_MEMBER_OF)
    assert member_edge.privileged is True
    assert member_edge.weight == pytest.approx(2.0)


def test_reachability_is_feed_driven(graph):
    keys = edge_keys(graph)
    assert (EDGE_REACH_HOST, "u-admin", "h-dc") in keys
    # u-user is not listed for h-dc, so no edge may be invented.
    assert (EDGE_REACH_HOST, "u-user", "h-dc") not in keys


def test_unknown_reachable_account_creates_no_edge(base_feed):
    base_feed["hosts"][0]["reachable_accounts"] = ["ghost"]
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert not any(e.type == EDGE_REACH_HOST and e.dst == "h-dc" for e in graph.edges)


def test_references_resolve_case_insensitively(base_feed):
    base_feed["hosts"][1]["local_admin_accounts"] = ["U-USER"]
    base_feed["shares"][0]["allowed_accounts"] = ["U-USer"]
    graph = MobilityGraph(Feed.from_dict(base_feed))
    keys = edge_keys(graph)
    assert (EDGE_LOCAL_ADMIN, "u-user", "h-file") in keys
    assert (EDGE_ACCESS_SHARE, "u-user", "s-data") in keys


def test_protocol_weight_uses_the_cheapest_path(base_feed):
    base_feed["hosts"][1]["exposed_rdp"] = True
    base_feed["hosts"][1]["exposed_smb"] = True
    graph = MobilityGraph(Feed.from_dict(base_feed))
    edge = next(e for e in graph.edges if e.type == EDGE_REACH_HOST and e.dst == "h-file")
    assert edge.via == "RDP/SMB"
    assert edge.weight == pytest.approx(1.5)  # smb is cheaper than rdp
    assert edge.detail["protocols"] == ["rdp", "smb"]


def test_explicit_protocols_override_exposure_flags(base_feed):
    base_feed["hosts"][1].pop("exposed_smb")
    base_feed["hosts"][1]["reachable_via"] = ["winrm"]
    graph = MobilityGraph(Feed.from_dict(base_feed))
    edge = next(e for e in graph.edges if e.type == EDGE_REACH_HOST and e.dst == "h-file")
    assert edge.via == "WINRM"


def test_share_access_through_a_group(base_feed):
    base_feed["shares"][0].pop("allowed_accounts")
    base_feed["shares"][0]["allowed_groups"] = ["g-da"]
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert (EDGE_ACCESS_SHARE, "g-da", "s-data") in edge_keys(graph)

    result = graph.paths_from("u-admin", {"s-data"})
    assert result.paths
    assert result.paths[0].nodes == ("u-admin", "g-da", "s-data")


def test_local_admin_gains_share_access(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert (EDGE_ADMIN_SHARE, "u-user", "s-data") in edge_keys(graph)


def test_reaching_a_host_without_admin_does_not_grant_every_share(base_feed):
    """A plain SMB user must not inherit shares just by reaching the host."""
    base_feed["hosts"][1]["local_admin_accounts"] = []
    base_feed["shares"][0]["allowed_accounts"] = ["u-admin"]
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert not any(e.type == EDGE_ADMIN_SHARE for e in graph.edges)
    result = graph.paths_from("u-user", {"s-data"})
    assert result.paths == []


def test_reachable_from_distances(graph):
    distances = graph.reachable_from("u-user")
    assert distances["h-file"] == 1
    assert distances["s-data"] == 1


def test_reachable_to_is_the_reverse(graph):
    reachers = graph.reachable_to("s-data")
    assert set(reachers) == {"u-user"}
    assert reachers["u-user"] == 1


def test_reachable_from_unknown_node_is_empty(graph):
    assert graph.reachable_from("nobody") == {}
    assert graph.reachable_to("nothing") == {}


def test_tier_violations_report_both_directions(base_feed):
    base_feed["hosts"][1]["reachable_accounts"].append("u-admin")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    violations = {v["source"]: v for v in graph.tier_violations()}
    # tier 0 -> tier 1: the privileged credential is exposed downward.
    assert violations["u-admin"]["direction"] == "credential_exposure"
    # tier 2 -> tier 1: a less-trusted identity reaches upward.
    assert violations["u-user"]["direction"] == "privilege_escalation"


def test_no_tier_fields_means_no_violation(base_feed):
    for account in base_feed["accounts"]:
        account.pop("tier")
    for host in base_feed["hosts"]:
        host.pop("tier")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert graph.tier_violations() == []


def test_nested_groups_produce_group_edges(base_feed):
    base_feed["groups"].append({"id": "g-child", "members": ["u-user"]})
    base_feed["groups"][0]["members"].append("g-child")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    keys = edge_keys(graph)
    assert ("nested_group", "g-child", "g-da") in keys
    assert (EDGE_MEMBER_OF, "u-user", "g-child") in keys
    # u-user can now reach the tier-0 group through nesting.
    assert graph.paths_from("u-user", {"g-da"}).paths


def test_stats_shape(graph):
    stats = graph.stats()
    assert stats["accounts"] == 2
    assert stats["edges"] == len(graph.edges)
    assert set(stats["edges_by_type"]) >= {EDGE_MEMBER_OF, EDGE_REACH_HOST}
    assert stats["scoring_profile"] == "default"


def test_isolated_nodes_are_reported(base_feed):
    base_feed["accounts"].append({"id": "u-ghost", "name": "ghost"})
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert "u-ghost" in graph.stats()["isolated_nodes"]


def test_edges_are_sorted_and_deterministic(base_feed):
    first = [e.key for e in MobilityGraph(Feed.from_dict(base_feed)).edges]
    second = [e.key for e in MobilityGraph(Feed.from_dict(base_feed)).edges]
    assert first == second
    assert first == sorted(first)


def test_labels_prefer_display_name(graph):
    assert graph.label("h-file") == "FILE"
    assert graph.label("s-data") == "\\\\FILE\\data"
    assert graph.label("missing") == "missing"


def test_kind_of(graph):
    assert graph.kind_of("u-admin") == "account"
    assert graph.kind_of("h-dc") == "host"
    assert graph.kind_of("g-da") == "group"
    assert graph.kind_of("s-data") == "share"
    assert graph.kind_of("nope") is None


def test_self_referencing_group_member_is_skipped(base_feed):
    base_feed["groups"][0]["members"].append("g-da")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert not any(e.type == EDGE_MEMBER_OF and e.src == "g-da" for e in graph.edges)


def test_host_sensitive_flag_marks_default_target(base_feed):
    base_feed["hosts"][1]["sensitive"] = True
    graph = MobilityGraph(Feed.from_dict(base_feed))
    from attack_path_finder.findings import default_targets

    assert "h-file" in default_targets(graph)


def test_shortest_path_empty_graph():
    from attack_path_finder.feed import Feed

    feed = Feed.from_dict({"accounts": [], "hosts": [], "groups": [], "shares": []})
    graph = MobilityGraph(feed)
    assert graph.shortest_path("a", "b") is None


def test_shortest_path_isolated_node(base_feed):
    base_feed["accounts"].append({"id": "u-ghost", "name": "ghost"})
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert graph.shortest_path("u-ghost", "s-data") is None


def test_shortest_path_length_one(graph):
    path = graph.shortest_path("u-user", "h-file")
    assert path is not None
    assert path.nodes == ("u-user", "h-file")
    assert path.hops == 1


def test_shortest_path_unknown_node(graph):
    assert graph.shortest_path("nobody", "s-data") is None
    assert graph.shortest_path("u-user", "nothing") is None


def test_shortest_path_large_graph_performance():
    import time

    accounts = [{"id": f"u-{i}", "name": f"U{i}"} for i in range(2000)]
    hosts = [
        {"id": f"h-{i}", "name": f"H{i}", "reachable_accounts": [f"u-{i}"]} for i in range(2000)
    ]
    feed = Feed.from_dict({"accounts": accounts, "hosts": hosts, "groups": [], "shares": []})
    graph = MobilityGraph(feed)
    start = time.perf_counter()
    path = graph.shortest_path("u-0", "h-1999")
    elapsed = time.perf_counter() - start
    # h-1999 is only reachable from u-1999; no path from u-0.
    assert path is None
    assert elapsed < 2.0


def test_shortest_path_avoid_node(graph):
    # u-user -> h-file direct; avoiding h-file gives None
    assert graph.shortest_path("u-user", "h-file", avoid=["h-file"]) is None


def test_shortest_path_avoid_intermediate(graph):
    path = graph.shortest_path("u-user", "s-data")
    assert path is not None
    # avoid a node on the path
    mid = path.nodes[1]
    assert (
        graph.shortest_path("u-user", "s-data", avoid=[mid]) is None
        or graph.shortest_path("u-user", "s-data", avoid=[mid]).nodes != path.nodes
    )


def test_shortest_path_avoid_empty_graph():
    from attack_path_finder.feed import Feed

    feed = Feed.from_dict({"accounts": [], "hosts": [], "groups": [], "shares": []})
    graph = MobilityGraph(feed)
    assert graph.shortest_path("a", "b", avoid=["x"]) is None


def test_shortest_path_avoid_same_node(graph):
    assert graph.shortest_path("u-user", "u-user", avoid=["u-user"]) is None


def test_shortest_path_avoid_cycle():
    from attack_path_finder.feed import Feed

    feed = Feed.from_dict(
        {
            "accounts": [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}],
            "hosts": [{"id": "h", "name": "H", "reachable_accounts": ["a", "b"]}],
            "groups": [],
            "shares": [],
        }
    )
    graph = MobilityGraph(feed)
    # a and b both reach h; avoiding h yields no route to h
    assert graph.shortest_path("a", "h", avoid=["h"]) is None
