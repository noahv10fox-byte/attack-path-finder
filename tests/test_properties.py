"""Randomised invariants.

The unit tests check the cases someone thought of. These check the ones nobody
did: random but *valid* feeds, analysed end to end, with the two claims the tool
makes about itself verified every single time —

* a path is a real route (cycle-free, contiguous, ending on its target), and
* a plan that says "0 residual paths" really does close them when materialised.

The second invariant is what caught the parallel-relationship bug: without it the
planner and the patcher could disagree and only a human reading two reports would
notice. Randomised input turns that into a failing test instead.
"""

from __future__ import annotations

import copy
import random

import pytest

from attack_path_finder.analysis import analyze
from attack_path_finder.diffing import diff_feeds
from attack_path_finder.explain import explain
from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.plan import build_plan, plan_removals
from attack_path_finder.report import render_analysis, render_diff, render_explain, render_plan
from attack_path_finder.scoring import RISK_LEVELS
from attack_path_finder.simulate import apply_patches

SEEDS = list(range(60))


def random_feed(seed: int) -> dict:
    """A small, *valid* feed: every reference resolves and no group cycles."""
    rng = random.Random(seed)
    account_count = rng.randint(2, 9)
    accounts = [
        {
            "id": "u-{}".format(i),
            "name": "user {}".format(i),
            "tier": rng.choice([0, 0, 1, 1, 2]),
            "mfa": rng.random() < 0.5,
            "is_admin": rng.random() < 0.25,
            "reused_credentials": rng.random() < 0.2,
        }
        for i in range(account_count)
    ]
    account_ids = [a["id"] for a in accounts]

    group_count = rng.randint(1, 5)
    groups = []
    for i in range(group_count):
        members = [a for a in account_ids if rng.random() < 0.35]
        # Only reference earlier groups, so the nesting cannot form a cycle.
        members += ["g-{}".format(j) for j in range(i) if rng.random() < 0.3]
        groups.append(
            {
                "id": "g-{}".format(i),
                "name": "GROUP {}".format(i),
                "is_high_privilege": rng.random() < 0.4,
                "members": members,
            }
        )
    group_ids = [g["id"] for g in groups]

    host_count = rng.randint(1, 6)
    hosts = []
    for i in range(host_count):
        hosts.append(
            {
                "id": "h-{}".format(i),
                "name": "HOST{}".format(i),
                "tier": rng.choice([0, 1, 1, 2]),
                "exposed_smb": rng.random() < 0.6,
                "exposed_rdp": rng.random() < 0.4,
                "stored_creds_files": rng.random() < 0.2,
                "reachable_accounts": [
                    a for a in account_ids if rng.random() < 0.3
                ],
                "local_admin_accounts": [
                    a for a in account_ids if rng.random() < 0.15
                ],
            }
        )
    host_ids = [h["id"] for h in hosts]

    shares = []
    for i in range(rng.randint(1, 6)):
        host = rng.choice(host_ids)
        shares.append(
            {
                "id": "s-{}".format(i),
                "path": "\\\\{}\\share{}".format(host.upper(), i),
                "host": host,
                "sensitive": rng.random() < 0.6,
                "permissions": rng.choice(["read", "read_write"]),
                "allowed_accounts": [a for a in account_ids if rng.random() < 0.2],
                "allowed_groups": [g for g in group_ids if rng.random() < 0.2],
            }
        )

    return {"accounts": accounts, "hosts": hosts, "groups": groups, "shares": shares}


def analyse(seed: int):
    feed = Feed.from_dict(copy.deepcopy(random_feed(seed)))
    return feed, analyze(feed)


@pytest.mark.parametrize("seed", SEEDS)
def test_paths_are_real_routes(seed):
    _, analysis = analyse(seed)
    edges = {(edge.type, edge.src, edge.dst) for edge in analysis.graph.edges}
    for result in analysis.path_results.values():
        for path in result.paths:
            assert len(set(path.nodes)) == len(path.nodes), "path must not repeat a node"
            assert path.nodes[0] == path.start
            assert path.nodes[-1] == path.target
            assert path.target in analysis.targets
            for index, hop in enumerate(path.edges):
                assert (hop.type, hop.src, hop.dst) in edges
                assert hop.src == path.nodes[index]
                assert hop.dst == path.nodes[index + 1]
            assert 0.0 <= path.risk <= 10.0


@pytest.mark.parametrize("seed", SEEDS)
def test_scores_and_findings_are_bounded(seed):
    analysis = analyse(seed)[1]
    for node in analysis.graph.snapshot_scores():
        score = analysis.graph.score(node)
        assert 0.0 <= score.score <= 10.0
        assert analysis.profile.risk_level(score.score) in RISK_LEVELS
    for finding in analysis.findings.flat():
        assert 0.0 <= finding.score <= 10.0
        assert finding.risk_level in RISK_LEVELS
        assert finding.id.startswith("APF-")


@pytest.mark.parametrize("seed", SEEDS)
def test_plan_is_applicable_and_verified(seed):
    """The claim `--apply` makes: removing the steps leaves exactly the residual."""
    feed, analysis = analyse(seed)
    graph = analysis.graph
    targets = set(analysis.targets)
    plan = build_plan(
        graph,
        analysis.starts,
        targets,
        max_steps=50,
        profile=analysis.profile,
        results=analysis.path_results,
    )
    if not plan.steps:
        assert plan.initial_paths == 0
        return

    specs = plan_removals(plan)
    patched, changes = apply_patches(feed, remove_edges=specs)
    rejected = [change for change in changes if not change.applied]
    assert not rejected, [change.detail for change in rejected]

    verify = MobilityGraph(patched, analysis.profile)
    residual = sum(
        len(result.paths) for result in verify.all_paths(analysis.starts, targets).values()
    )
    assert residual == plan.remaining_paths


@pytest.mark.parametrize("seed", SEEDS)
def test_plan_closes_everything_when_budget_is_high(seed):
    """With enough steps the greedy planner always reaches zero residual paths."""
    _, analysis = analyse(seed)
    plan = build_plan(
        analysis.graph,
        analysis.starts,
        set(analysis.targets),
        max_steps=200,
        results=analysis.path_results,
    )
    assert plan.remaining_paths == 0
    assert plan.complete
    assert plan.residual_paths == []
    assert sum(step.paths_closed for step in plan.steps) == plan.initial_paths


@pytest.mark.parametrize("seed", SEEDS)
def test_every_renderer_produces_output(seed):
    _, analysis = analyse(seed)
    for fmt in ("text", "json", "markdown", "sarif", "html"):
        assert render_analysis(analysis, fmt).strip(), fmt
    plan = build_plan(analysis.graph, analysis.starts, set(analysis.targets))
    for fmt in ("text", "json", "markdown"):
        assert render_plan(plan, fmt).strip(), fmt
    node = next(iter(analysis.graph.snapshot_scores()), None)
    if node is not None:
        dossier = explain(analysis.graph, node)
        for fmt in ("text", "json", "markdown"):
            assert render_explain(dossier, fmt).strip(), fmt


@pytest.mark.parametrize("seed", SEEDS)
def test_diff_of_a_feed_against_itself_is_unchanged(seed):
    feed, _ = analyse(seed)
    result = diff_feeds(Feed.from_dict(copy.deepcopy(random_feed(seed))), feed)
    assert result.summary["verdict"] == "unchanged"
    assert result.summary["edges_added"] == 0
    assert result.summary["edges_removed"] == 0
    for fmt in ("text", "json", "markdown", "html"):
        assert render_diff(result, fmt).strip()


@pytest.mark.parametrize("seed", SEEDS)
def test_feed_round_trip_keeps_the_entities(seed):
    payload = random_feed(seed)
    feed = Feed.from_dict(copy.deepcopy(payload))
    again = Feed.from_dict(feed.to_dict())
    assert again.counts() == feed.counts()
    assert again.to_dict() == feed.to_dict()
