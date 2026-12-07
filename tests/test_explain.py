"""Per-node dossier."""

from __future__ import annotations

import json

import pytest

from attack_path_finder.explain import controls_for, explain
from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.report import render_explain


@pytest.fixture
def graph(base_feed):
    return MobilityGraph(Feed.from_dict(base_feed))


def test_account_dossier_shape(graph):
    dossier = explain(graph, "u-admin")
    assert dossier["node"] == "u-admin"
    assert dossier["kind"] == "account"
    assert dossier["label"] == "admin"
    assert dossier["score"]["risk_level"] == "critical"
    assert dossier["score"]["factors"]["privileged"] == pytest.approx(3.0)
    assert dossier["groups"] == [{"id": "g-da", "name": "DOMAIN ADMINS"}]
    assert dossier["tier"] == 0
    json.dumps(dossier)


def test_account_dossier_lists_outbound_edges(graph):
    dossier = explain(graph, "u-admin")
    outbound = {(e["type"], e["peer"]) for e in dossier["outbound"]}
    assert ("can_reach_host", "h-dc") in outbound
    assert ("member_of", "g-da") in outbound
    assert dossier["stats"]["outbound_edges"] >= 2


def test_group_dossier_lists_its_members_as_inbound(graph):
    dossier = explain(graph, "g-da")
    inbound = {(e["type"], e["peer"]) for e in dossier["inbound"]}
    assert ("member_of", "u-admin") in inbound
    assert dossier["stats"]["inbound_edges"] == 1


def test_account_dossier_lists_routes_and_cuts(graph):
    dossier = explain(graph, "u-user")
    assert dossier["paths"]
    assert dossier["paths"][0]["path"][0] == "u-user"
    assert dossier["choke_points"]
    assert dossier["choke_points"][0]["paths_closed"] >= 1


def test_reaching_your_own_group_is_not_listed(graph):
    dossier = explain(graph, "u-admin")
    targets = {entry["target"] for entry in dossier["reach"]}
    assert "g-da" not in targets


def test_share_dossier_lists_who_can_reach_it(graph):
    dossier = explain(graph, "s-data")
    assert dossier["kind"] == "share"
    reachers = {entry["account"] for entry in dossier["reach"]}
    assert "u-user" in reachers
    assert dossier["reach"][0]["score"] == pytest.approx(graph.score("u-user").score)


def test_host_dossier_lists_reachers(graph):
    dossier = explain(graph, "h-file")
    assert dossier["kind"] == "host"
    assert {entry["account"] for entry in dossier["reach"]} == {"u-user"}


def test_group_dossier(graph):
    dossier = explain(graph, "g-da")
    assert dossier["kind"] == "group"
    assert any(control["id"] == "GROUP_CLEANUP" for control in dossier["controls"])


def test_unknown_node_raises(graph):
    with pytest.raises(KeyError):
        explain(graph, "ghost")


def test_targets_argument_narrows_the_reach_list(graph):
    narrow = explain(graph, "u-user", targets=["s-data"])
    wide = explain(graph, "u-user")
    assert {entry["target"] for entry in narrow["reach"]} == {"s-data"}
    assert len(wide["reach"]) >= len(narrow["reach"])


def test_controls_depend_on_the_node_kind(graph):
    assert any(c["id"] == "MFA" for c in controls_for(graph, "u-admin"))
    assert any(c["id"] == "ACL" for c in controls_for(graph, "s-data"))
    assert controls_for(graph, "nobody") == []


def test_renderers(graph):
    dossier = explain(graph, "u-admin")
    text = render_explain(dossier, "text")
    assert "node dossier" in text
    assert "Controls" in text

    markdown = render_explain(dossier, "markdown")
    assert markdown.startswith("# admin")

    payload = json.loads(render_explain(dossier, "json"))
    assert payload["node"] == "u-admin"


def test_unknown_format_is_text(graph):
    assert "node dossier" in render_explain(explain(graph, "u-admin"), "bogus")
