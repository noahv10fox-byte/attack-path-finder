"""Finding construction."""

from __future__ import annotations

import pytest

from attack_path_finder.feed import Feed
from attack_path_finder.findings import (
    build_findings,
    resolve_starts,
    resolve_targets,
)
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.models import CATEGORIES, RISK_LEVELS


@pytest.fixture
def findings(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    return graph, build_findings(graph)


def test_all_categories_exist(findings):
    _, result = findings
    assert result.to_dict().keys() == set(CATEGORIES)
    assert len(result) == sum(len(result.get(c)) for c in CATEGORIES)


def test_single_low_risk_reacher_is_not_a_finding(findings):
    """One unprivileged account with an ACL is the intended state, not a risk."""
    _, result = findings
    targets = {f.target for f in result.get("sensitive_resource_reachability")}
    assert "s-data" not in targets


def test_broad_reachability_is_reported(base_feed):
    base_feed["shares"][0]["allowed_accounts"] = ["u-user", "u-admin"]
    base_feed["hosts"][1]["reachable_accounts"].append("u-admin")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    result = build_findings(graph)
    finding = next(
        f for f in result.get("sensitive_resource_reachability") if f.target == "s-data"
    )
    assert set(finding.evidence["reachable_accounts"]) == {"u-admin", "u-user"}
    assert finding.evidence["reachable_count"] == 2


def test_privileged_account_is_reported(findings):
    _, result = findings
    targets = {f.target for f in result.get("excessive_privilege")}
    assert "u-admin" in targets


def test_host_posture_is_reported(findings):
    _, result = findings
    assert {f.target for f in result.get("host_posture")} >= {"h-file"}


def test_tier_violation_is_reported(findings):
    _, result = findings
    assert result.get("tier_violations")


def test_shared_local_admin_is_credential_reuse(base_feed):
    base_feed["hosts"].append(
        {
            "id": "h-other",
            "name": "OTHER",
            "tier": 2,
            "exposed_smb": True,
            "local_admin_accounts": ["u-user"],
        }
    )
    graph = MobilityGraph(Feed.from_dict(base_feed))
    result = build_findings(graph)
    target = {f.target for f in result.get("credential_reuse")}
    assert "u-user" in target
    finding = next(f for f in result.get("credential_reuse") if f.target == "u-user")
    assert finding.evidence["shared_local_admin_hosts"] == ["h-file", "h-other"]


def test_blast_radius_requires_two_targets(rich_feed):
    graph = MobilityGraph(Feed.from_dict(rich_feed))
    result = build_findings(graph)
    # a-ops reaches the payroll share and the tier-0 group: two targets.
    assert "a-ops" in {f.target for f in result.get("blast_radius")}


def test_attack_paths_finding_has_sample_paths(findings):
    _, result = findings
    entries = result.get("attack_paths")
    assert entries
    finding = entries[0]
    assert finding.evidence["paths_count"] >= 1
    assert finding.evidence["sample_paths"]


def test_choke_points_are_prioritised(findings):
    _, result = findings
    chokes = result.get("choke_points")
    assert chokes
    closed = [f.evidence["paths_closed"] for f in chokes]
    assert closed == sorted(closed, reverse=True)


def test_finding_ids_are_stable_and_safe(findings):
    _, result = findings
    ids = [f.id for f in result.flat()]
    assert len(ids) == len(set(ids))
    for identifier in ids:
        assert identifier.startswith("APF-")
        assert " " not in identifier
        assert ">" not in identifier


def test_every_finding_has_controls_and_a_risk_level(findings):
    _, result = findings
    for finding in result.flat():
        assert finding.risk_level in RISK_LEVELS
        assert finding.controls, "{} has no control".format(finding.id)
        assert 0.0 <= finding.score <= 10.0
        assert finding.summary


def test_counts_and_worst(findings):
    _, result = findings
    counts = result.counts()
    assert counts["total"] == len(result)
    assert result.worst() in RISK_LEVELS


def test_sorted_puts_worst_first(findings):
    _, result = findings
    ordered = result.sorted()
    indexes = [RISK_LEVELS.index(f.risk_level) for f in ordered]
    assert indexes == sorted(indexes, reverse=True)


def test_explicit_targets_narrow_the_analysis(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    result = build_findings(graph, targets=["s-data"])
    for finding in result.get("sensitive_resource_reachability"):
        assert finding.target == "s-data"


def test_unknown_targets_are_rejected(base_feed):
    import pytest

    from attack_path_finder.errors import FeedError

    graph = MobilityGraph(Feed.from_dict(base_feed))
    with pytest.raises(FeedError):
        resolve_targets(graph, ["ghost"])


def test_starts_default_excludes_readonly(base_feed):
    base_feed["accounts"][1]["is_readonly"] = True
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert resolve_starts(graph, []) == ["u-admin"]


def test_finding_serialisation(findings):
    _, result = findings
    payload = result.to_dict()
    first = payload["excessive_privilege"][0]
    assert set(first) >= {
        "id",
        "category",
        "target",
        "subject",
        "risk_level",
        "score",
        "summary",
        "reasons",
        "controls",
        "evidence",
    }


def test_empty_feed_yields_no_findings():
    graph = MobilityGraph(Feed.from_dict({}))
    result = build_findings(graph)
    assert len(result) == 0
    assert result.worst() is None
    assert result.counts()["total"] == 0


def test_controls_are_deduplicated(findings):
    _, result = findings
    for finding in result.flat():
        ids = [control.id for control in finding.controls]
        assert len(ids) == len(set(ids))


def test_finding_str_is_readable(findings):
    _, result = findings
    text = str(result.flat()[0])
    assert "APF-" in text
