"""What-if simulation."""

from __future__ import annotations

import copy

from attack_path_finder.feed import Feed
from attack_path_finder.simulate import (
    apply_patches,
    disable_service,
    enforce_mfa,
    remove_edge,
    remove_membership,
    remove_share_access,
    simulate,
)


def feed_dict(data):
    return Feed.from_dict(copy.deepcopy(data))


def test_enforce_mfa_improves_the_score(base_feed):
    result = simulate(feed_dict(base_feed), enforce_mfa_accounts=["u-admin"])
    assert len(result.changes) == 1
    change = result.changes[0]
    assert change.applied
    assert change.before is False and change.after is True
    assert result.diff.summary["verdict"] == "improved"
    moved = next(c for c in result.diff.scores if c["node"] == "u-admin")
    assert moved["delta"] < 0


def test_disable_service_removes_reach_edges(base_feed):
    result = simulate(feed_dict(base_feed), disabled_services=["h-file:smb"])
    removed = {(e["type"], e["src"], e["dst"]) for e in result.diff.edges["removed"]}
    assert ("can_reach_host", "u-user", "h-file") in removed
    assert result.diff.summary["verdict"] in ("improved", "mixed")


def test_disable_service_updates_declared_protocols(base_feed):
    base_feed["hosts"][1]["reachable_via"] = ["rdp", "smb"]
    patched, changes = apply_patches(
        feed_dict(base_feed), disabled_services=["h-file:smb"]
    )
    host = next(h for h in patched.hosts if h["id"] == "h-file")
    assert host["reachable_via"] == ["rdp"]
    assert host["exposed_smb"] is False
    assert changes[0].applied


def test_remove_membership(base_feed):
    result = simulate(feed_dict(base_feed), removed_memberships=["u-admin:g-da"])
    removed = {(e["type"], e["src"], e["dst"]) for e in result.diff.edges["removed"]}
    assert ("member_of", "u-admin", "g-da") in removed


def test_remove_membership_that_does_not_exist_is_rejected(base_feed):
    result = simulate(feed_dict(base_feed), removed_memberships=["u-user:g-da"])
    assert result.rejected
    assert result.rejected[0].applied is False
    assert "not a direct member" in result.rejected[0].detail


def test_remove_share_access(base_feed):
    result = simulate(feed_dict(base_feed), remove_edges=["can_access_share:u-user->s-data"])
    removed = {(e["type"], e["src"], e["dst"]) for e in result.diff.edges["removed"]}
    assert ("can_access_share", "u-user", "s-data") in removed


def test_remove_reachability_edge(base_feed):
    result = simulate(feed_dict(base_feed), remove_edges=["can_reach_host:u-user->h-file"])
    removed = {(e["type"], e["src"], e["dst"]) for e in result.diff.edges["removed"]}
    assert ("can_reach_host", "u-user", "h-file") in removed


def test_remove_local_admin_edge_also_strips_share_access(base_feed):
    result = simulate(feed_dict(base_feed), remove_edges=["local_admin_on:u-user->h-file"])
    removed = {(e["type"], e["src"], e["dst"]) for e in result.diff.edges["removed"]}
    assert ("local_admin_on", "u-user", "h-file") in removed
    assert ("admin_access_share", "u-user", "s-data") in removed


def test_remove_admin_share_edge_edits_the_host(base_feed):
    result = simulate(
        feed_dict(base_feed), remove_edges=["admin_access_share:u-user->s-data"]
    )
    assert result.changes[0].applied
    host = next(h for h in result.patched_feed.hosts if h["id"] == "h-file")
    assert host["local_admin_accounts"] == []


def test_unknown_id_is_rejected_not_raised(base_feed):
    result = simulate(feed_dict(base_feed), enforce_mfa_accounts=["ghost"])
    assert result.rejected
    assert "no account" in result.rejected[0].detail


def test_unknown_service_is_rejected(base_feed):
    result = simulate(feed_dict(base_feed), disabled_services=["h-file:tcp"])
    assert result.rejected
    assert "unknown service" in result.rejected[0].detail


def test_malformed_service_spec_is_rejected(base_feed):
    result = simulate(feed_dict(base_feed), disabled_services=["h-file"])
    assert result.rejected
    assert "expected host:service" in result.rejected[0].detail


def test_malformed_edge_spec_is_rejected(base_feed):
    result = simulate(feed_dict(base_feed), remove_edges=["nonsense"])
    assert result.rejected
    assert "edge spec" in result.rejected[0].detail


def test_unknown_edge_type_is_rejected(base_feed):
    result = simulate(feed_dict(base_feed), remove_edges=["host_exposes_share:u-user->h-file"])
    assert result.rejected
    assert "cannot simulate" in result.rejected[0].detail


def test_original_feed_is_not_mutated(base_feed):
    original = copy.deepcopy(base_feed)
    feed = feed_dict(base_feed)
    simulate(feed, enforce_mfa_accounts=["u-admin"])
    assert base_feed == original
    assert feed.accounts[0]["mfa"] is False


def test_patched_feed_is_labelled(base_feed):
    result = simulate(feed_dict(base_feed), enforce_mfa_accounts=["u-admin"])
    assert result.patched_feed.source.endswith("(simulated)")


def test_simulation_payload_is_serialisable(base_feed):
    payload = simulate(feed_dict(base_feed), enforce_mfa_accounts=["u-admin"]).to_dict()
    assert payload["tool"]["name"] == "attack-path-finder"
    assert payload["changes"]
    assert payload["diff"]["summary"]["verdict"]


def test_patch_primitives_raise_on_missing_objects(base_feed):
    import pytest

    from attack_path_finder.simulate import PatchError

    data = copy.deepcopy(base_feed)
    with pytest.raises(PatchError):
        enforce_mfa(data, "ghost")
    with pytest.raises(PatchError):
        disable_service(data, "h-file", "telnet")
    with pytest.raises(PatchError):
        remove_membership(data, "ghost", "g-da")
    with pytest.raises(PatchError):
        remove_share_access(data, "u-user", "ghost")
    with pytest.raises(PatchError):
        remove_edge(data, "member_of:a->b")
