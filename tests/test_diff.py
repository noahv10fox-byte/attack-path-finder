"""Before/after comparison."""

from __future__ import annotations

import copy

import pytest

from attack_path_finder.diffing import diff_feeds
from attack_path_finder.feed import Feed


def feeds(**changes) -> tuple:
    before = copy.deepcopy(changes["before"])
    after = copy.deepcopy(changes["after"])
    return Feed.from_dict(before), Feed.from_dict(after)


def test_identical_feeds_are_unchanged(base_feed):
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(base_feed))
    assert result.summary["verdict"] == "unchanged"
    assert result.summary["edges_added"] == 0
    assert result.summary["edges_removed"] == 0
    assert result.scores == []
    assert result.summary["paths_opened"] == 0
    assert result.summary["paths_closed"] == 0


def test_mfa_improvement_shows_as_a_factor_change(base_feed):
    after = copy.deepcopy(base_feed)
    after["accounts"][0]["mfa"] = True
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))

    assert result.summary["verdict"] in ("improved", "mixed")
    change = next(c for c in result.scores if c["node"] == "u-admin")
    assert change["delta"] == pytest.approx(-2.0)
    assert change["factors_changed"] == [
        {"factor": "no_mfa", "before": 2.0, "after": 0.0}
    ]


def test_removing_a_membership_removes_an_edge_and_paths(base_feed):
    after = copy.deepcopy(base_feed)
    after["groups"][0]["members"] = []
    before_feed, after_feed = Feed.from_dict(base_feed), Feed.from_dict(after)
    result = diff_feeds(before_feed, after_feed)

    removed = {(e["type"], e["src"], e["dst"]) for e in result.edges["removed"]}
    assert ("member_of", "u-admin", "g-da") in removed
    assert result.summary["edges_removed"] >= 1
    assert result.summary["verdict"] == "improved"


def test_new_reachability_is_a_regression(base_feed):
    after = copy.deepcopy(base_feed)
    after["hosts"][0]["reachable_accounts"].append("u-user")
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))

    added = {(e["type"], e["src"], e["dst"]) for e in result.edges["added"]}
    assert ("can_reach_host", "u-user", "h-dc") in added
    assert result.summary["verdict"] == "regressed"


def test_new_sensitive_share_creates_a_new_finding(base_feed):
    after = copy.deepcopy(base_feed)
    after["shares"].append(
        {
            "id": "s-new",
            "path": "\\\\FILE\\new",
            "host": "h-file",
            "allowed_accounts": ["u-user", "u-admin"],
            "permissions": "read_write",
            "sensitive": True,
        }
    )
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    added_ids = {
        finding["id"]
        for category in result.findings
        for finding in result.findings[category]["added"]
    }
    assert any("s-new" in identifier for identifier in added_ids)
    assert result.summary["findings_added"] >= 1


def test_clearing_a_share_acl_closes_paths(base_feed):
    after = copy.deepcopy(base_feed)
    after["shares"][0]["allowed_accounts"] = []
    after["hosts"][1]["local_admin_accounts"] = []
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    assert result.summary["paths_closed"] >= 1
    assert "u-user" in result.paths["by_start"]
    assert result.paths["by_start"]["u-user"]["closed"]


def test_edge_weight_change_is_reported(base_feed):
    after = copy.deepcopy(base_feed)
    after["shares"][0]["permissions"] = "read"
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    assert result.summary["edges_changed"] >= 1
    changed = result.edges["changed"][0]
    assert changed["before"]["weight"] > changed["after"]["weight"]


def test_node_leaving_the_feed_is_reported(base_feed):
    after = copy.deepcopy(base_feed)
    after["accounts"] = [a for a in after["accounts"] if a["id"] != "u-user"]
    after["hosts"][1]["reachable_accounts"] = []
    after["hosts"][1]["local_admin_accounts"] = []
    after["shares"][0]["allowed_accounts"] = []
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    entry = next(c for c in result.scores if c["node"] == "u-user")
    assert entry["after"] is None
    assert entry["reason"] == "left the feed"


def test_summary_counts_are_internally_consistent(base_feed):
    after = copy.deepcopy(base_feed)
    after["accounts"][0]["mfa"] = True
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    summary = result.summary
    assert summary["risk_index_delta"] == (
        summary["risk_index_after"] - summary["risk_index_before"]
    )
    assert result.to_dict()["summary"] == summary
    assert summary["worst_risk_after"] == result.after.findings.worst()


def test_diff_is_deterministic(base_feed):
    after = copy.deepcopy(base_feed)
    after["accounts"][0]["mfa"] = True
    first = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after)).to_dict()
    second = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after)).to_dict()
    assert first == second


def test_missing_section_on_one_side_is_handled(base_feed):
    after = copy.deepcopy(base_feed)
    after.pop("shares")
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    assert result.summary["edges_removed"] >= 1
    assert isinstance(result.findings, dict)
