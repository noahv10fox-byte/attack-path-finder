"""Remediation planning."""

from __future__ import annotations

import copy

import pytest

from attack_path_finder.feed import Feed
from attack_path_finder.findings import resolve_starts, resolve_targets
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.plan import build_plan, remediation_unit


@pytest.fixture
def two_share_feed():
    """One local admin on a host with two sensitive shares: one fix, two paths."""
    return {
        "accounts": [{"id": "a-ops", "name": "ops", "tier": 1, "mfa": False}],
        "groups": [],
        "hosts": [
            {
                "id": "h-file",
                "name": "FILE",
                "tier": 1,
                "exposed_smb": True,
                "local_admin_accounts": ["a-ops"],
                "reachable_accounts": ["a-ops"],
            }
        ],
        "shares": [
            {
                "id": "s-one",
                "path": "\\\\FILE\\one",
                "host": "h-file",
                "allowed_accounts": [],
                "permissions": "read",
                "sensitive": True,
            },
            {
                "id": "s-two",
                "path": "\\\\FILE\\two",
                "host": "h-file",
                "allowed_accounts": [],
                "permissions": "read",
                "sensitive": True,
            },
        ],
    }


def plan_for(feed, **kwargs):
    graph = MobilityGraph(Feed.from_dict(feed))
    starts = resolve_starts(graph, [])
    targets = resolve_targets(graph, [])
    return graph, build_plan(graph, starts, targets, **kwargs)


def test_plan_groups_one_fix_across_several_edges(two_share_feed):
    _graph, plan = plan_for(two_share_feed)
    assert plan.initial_paths == 2
    assert len(plan.steps) == 1
    step = plan.steps[0]
    assert step.unit == "local_admin"
    assert step.source == "a-ops"
    assert step.destination == "h-file"
    # one local admin right plus the two admin_access_share edges it implies
    assert len(step.edges) == 3
    assert plan.complete
    assert plan.remaining_paths == 0


def test_plan_closes_every_path_on_the_example(base_feed):
    _graph, plan = plan_for(base_feed)
    assert plan.initial_paths >= 1
    assert plan.complete
    assert plan.closed_fraction == 1.0
    assert not plan.residual_paths


def test_plan_respects_the_step_budget(base_feed):
    _graph, plan = plan_for(base_feed, max_steps=1)
    if plan.initial_paths > 1:
        assert len(plan.steps) == 1
        assert plan.truncated is True
        assert plan.remaining_paths >= 1
        assert plan.residual_paths


def test_plan_is_deterministic(base_feed):
    first = plan_for(copy.deepcopy(base_feed))[1].to_dict()
    second = plan_for(copy.deepcopy(base_feed))[1].to_dict()
    assert first == second


def test_empty_plan_when_nothing_is_reachable(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    plan = build_plan(graph, ["u-user"], {"s-data"})
    plan_without_paths = build_plan(graph, ["u-user"], set())
    assert plan.steps
    assert plan_without_paths.initial_paths == 0
    assert plan_without_paths.complete
    assert plan_without_paths.to_dict()["steps"] == []


def test_plan_step_shape(two_share_feed):
    _, plan = plan_for(two_share_feed)
    payload = plan.to_dict()
    step = payload["steps"][0]
    assert set(step) >= {
        "step",
        "unit",
        "source",
        "destination",
        "action",
        "edges",
        "paths_closed",
        "paths_remaining",
        "starts_affected",
        "targets_affected",
    }
    assert step["starts_affected"] == ["a-ops"]
    assert set(step["targets_affected"]) == {"s-one", "s-two"}


def test_local_admin_and_admin_share_share_one_unit(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    local_admin = next(e for e in graph.edges if e.type == "local_admin_on")
    admin_share = next(e for e in graph.edges if e.type == "admin_access_share")
    assert remediation_unit(local_admin) == remediation_unit(admin_share)
    assert remediation_unit(local_admin)[0] == "local_admin"


def test_membership_unit_is_per_account_group_pair(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    edge = next(e for e in graph.edges if e.type == "member_of")
    assert remediation_unit(edge) == ("member_of", "u-admin", "g-da")


def test_plan_prefers_the_broadest_fix(rich_feed):
    _graph, plan = plan_for(rich_feed)
    first = plan.steps[0]
    closing = [step.paths_closed for step in plan.steps]
    assert closing == sorted(closing, reverse=True)
    assert first.paths_closed >= 1
