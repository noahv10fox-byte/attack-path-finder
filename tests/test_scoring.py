"""Scoring: weights, profile validation and the override point."""

from __future__ import annotations

import json

import pytest

from attack_path_finder.errors import ProfileError
from attack_path_finder.feed import Feed
from attack_path_finder.graph import MobilityGraph
from attack_path_finder.scoring import DEFAULT_PROFILE, Score, ScoringProfile


def test_privileged_account_without_mfa_and_in_a_group(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    score = graph.score("u-admin")
    # privileged 3 + no_mfa 2 + high-privilege group 2 + tier0 2
    assert score.score == pytest.approx(9.0)
    assert "no MFA" in " ".join(score.reasons)
    assert score.factors["privileged"] == pytest.approx(3.0)


def test_unknown_mfa_is_scored_as_absent_and_says_so(base_feed):
    base_feed["accounts"][1].pop("mfa")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    score = graph.score("u-user")
    assert score.factors["no_mfa"] == pytest.approx(2.0)
    assert any("not confirmed" in reason for reason in score.reasons)


def test_scores_are_clamped_to_ten(base_feed):
    base_feed["accounts"][1].update(
        {
            "is_admin": True,
            "ticket_granting": True,
            "reused_credentials": True,
            "can_delegate": True,
            "tier": 0,
            "type": "service_account",
            "mfa": False,
        }
    )
    base_feed["groups"][0]["members"].append("u-user")
    graph = MobilityGraph(Feed.from_dict(base_feed))
    assert graph.score("u-user").score == pytest.approx(10.0)


def test_unknown_nodes_score_zero(graph):
    assert graph.score("nobody").score == 0.0
    assert graph.score("g-da").score == 0.0


def test_host_score_breakdown(base_feed):
    graph = MobilityGraph(Feed.from_dict(base_feed))
    score = graph.score("h-file")
    # local_admin 2 + smb 1 + tier 0
    assert score.score == pytest.approx(3.0)
    assert score.factors["local_admin_accounts"] == pytest.approx(2.0)


def test_custom_weights_change_the_score(base_feed):
    profile = ScoringProfile.from_dict(
        {"weights": {"account": {"no_mfa": 9.0}, "host": {}}}
    )
    graph = MobilityGraph(Feed.from_dict(base_feed), profile)
    assert graph.score("u-admin").score == pytest.approx(10.0)


def test_profile_load_roundtrip(tmp_path):
    path = tmp_path / "profile.json"
    data = json.loads(json.dumps(DEFAULT_PROFILE))
    data["name"] = "custom"
    path.write_text(json.dumps(data), encoding="utf-8")
    profile = ScoringProfile.load(path)
    assert profile.name == "custom"
    assert profile.thresholds["account_finding"] == pytest.approx(5.0)


def test_profile_missing_file():
    with pytest.raises(ProfileError, match="not found"):
        ScoringProfile.load("does-not-exist.json")


def test_profile_invalid_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(ProfileError, match="not valid JSON"):
        ScoringProfile.load(path)


@pytest.mark.parametrize(
    "payload, message",
    [
        ({"unknown": 1}, "unknown top-level"),
        ({"version": 99}, "unsupported profile version"),
        ({"weights": {"account": {"no_mfa": -1}}}, "negative"),
        ({"weights": {"nobody": {}}}, "unknown group"),
        ({"weights": "nope"}, "must be an object"),
        ({"limits": {"max_depth": 0}}, "at least 1"),
        ({"limits": {"max_depth": "8"}}, "non-negative integer"),
    ],
)
def test_profile_validation(payload, message):
    with pytest.raises(ProfileError, match=message):
        ScoringProfile.from_dict(payload)


def test_with_limits_overrides_and_validates():
    profile = ScoringProfile.default()
    updated = profile.with_limits(max_depth=12)
    assert updated.limits["max_depth"] == 12
    assert profile.limits["max_depth"] == 8  # original untouched
    with pytest.raises(ProfileError):
        profile.with_limits(max_depth=0)
    with pytest.raises(ProfileError):
        profile.with_limits(unknown=3)


def test_risk_level_thresholds():
    profile = ScoringProfile.default()
    assert profile.risk_level(1.0) == "low"
    assert profile.risk_level(3.9) == "low"
    assert profile.risk_level(4.0) == "medium"
    assert profile.risk_level(7.0) == "high"
    assert profile.risk_level(9.5) == "critical"
    # The band is a property of the score, not of the node kind.
    assert profile.risk_level(3.0, kind="host") == "low"


def test_edge_weight_lookup():
    profile = ScoringProfile.default()
    assert profile.edge_weight("can_reach_host", "smb") == pytest.approx(1.5)
    assert profile.edge_weight("can_reach_host", "novel") == pytest.approx(1.0)
    assert profile.edge_weight("local_admin_on") == pytest.approx(3.0)
    with pytest.raises(ProfileError):
        profile.edge_weight("can_reach_host")


def test_score_serialisation_rounds():
    payload = Score(3.14159, ("a",), {"x": 1.23456}).to_dict()
    assert payload["score"] == pytest.approx(3.14)
    assert payload["factors"]["x"] == pytest.approx(1.23)
    assert payload["reasons"] == ["a"]


def test_subclass_override_is_the_only_extension_needed(base_feed):
    class CustomProfile(ScoringProfile):
        def score_account(self, account_id, account, graph):
            return Score(7.5, ("custom rule",), {"custom": 7.5})

    graph = MobilityGraph(Feed.from_dict(base_feed), CustomProfile.default())
    assert graph.score("u-user").score == pytest.approx(7.5)
    assert graph.score("u-user").reasons == ("custom rule",)
    # The rest of the pipeline keeps working with the custom scorer.
    from attack_path_finder.findings import build_findings

    findings = build_findings(graph)
    assert findings.get("excessive_privilege")
