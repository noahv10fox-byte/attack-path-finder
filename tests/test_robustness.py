"""Hostile and malformed input must fail predictably, never accidentally.

Every case below either raises :class:`FeedError` (a clean, user-facing message)
or analyses successfully. Nothing else is acceptable: a feed comes from a
spreadsheet, and a crash in the middle of a review is worse than a clear refusal.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from attack_path_finder.analysis import analyze
from attack_path_finder.errors import FeedError
from attack_path_finder.feed import Feed, load_feed, validate_feed

HOSTILE: Dict[str, Any] = {
    "empty": {},
    "null_accounts": {"accounts": None},
    "accounts_as_object": {"accounts": {"id": "a"}},
    "entity_is_scalar": {"accounts": ["a", 1, True, None]},
    "id_is_number": {"accounts": [{"id": 7}]},
    "id_is_list": {"accounts": [{"id": ["a"]}]},
    "deeply_nested_groups": {
        "groups": [{"id": "g{}".format(i), "members": ["g{}".format(i + 1)]} for i in range(200)]
        + [{"id": "g200", "members": []}]
    },
    "long_chain_cycle": {
        "groups": [{"id": "g{}".format(i), "members": ["g{}".format(i + 1)]} for i in range(50)]
        + [{"id": "g50", "members": ["g0"]}]
    },
    "unicode_names": {
        "accounts": [{"id": "u-ñ", "name": "Ñandú 🦜", "mfa": False}],
        "hosts": [{"id": "h-ç", "name": "Çerveza", "reachable_accounts": ["u-ñ"]}],
    },
    "hostile_strings": {
        "accounts": [{"id": "a", "name": "<script>alert(1)</script>"}],
        "shares": [
            {
                "id": "s",
                "path": "\\\\host\\share'; DROP TABLE x; --",
                "allowed_accounts": ["a"],
                "permissions": "read",
            }
        ],
    },
    "wrong_types_everywhere": {
        "accounts": [{"id": "a", "mfa": "true", "tier": True, "is_admin": 1}],
        "hosts": [{"id": "h", "reachable_accounts": "a", "exposed_rdp": "yes"}],
        "groups": [{"id": "g", "members": "a", "is_high_privilege": "no"}],
        "shares": [{"id": "s", "allowed_accounts": [1, 2], "permissions": "admin"}],
    },
    "dangling_everything": {
        "accounts": [{"id": "a"}],
        "hosts": [{"id": "h", "reachable_accounts": ["ghost"], "local_admin_accounts": ["ghost"]}],
        "groups": [{"id": "g", "members": ["ghost", "also-ghost"]}],
        "shares": [
            {"id": "s", "host": "ghost-host", "allowed_groups": ["ghost"], "permissions": "read"}
        ],
    },
    "self_reference": {"groups": [{"id": "g", "members": ["g"]}]},
    "extra_sections": {"acounts": [], "accounts": [{"id": "a"}]},
    "protocol_confusion": {"hosts": [{"id": "h", "reachable_via": ["telnet", 3]}]},
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_input_is_handled(name):
    payload = HOSTILE[name]
    feed = Feed.from_dict(payload)
    validation = validate_feed(feed)
    if not validation.ok:
        with pytest.raises(FeedError):
            validation.raise_for_errors()
        return
    analysis = analyze(feed, validation=validation)
    rendered = analysis.to_dict()
    # Whatever it produced, it must be serialisable and self-consistent.
    json.dumps(rendered)
    assert rendered["summary"]["risk_levels"]["total"] == len(analysis.findings)


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_validation_never_raises_unexpectedly(name):
    validation = validate_feed(Feed.from_dict(HOSTILE[name]))
    assert isinstance(validation.ok, bool)
    json.dumps(validation.to_dict())


def test_non_object_root_is_rejected():
    with pytest.raises(FeedError):
        Feed.from_dict([])  # type: ignore[arg-type]


def test_duplicate_json_keys_last_wins(tmp_path):
    path = tmp_path / "dup.json"
    path.write_text('{"accounts": [{"id": "a"}, {"id": "a"}]}', encoding="utf-8")
    feed = load_feed(path)
    assert not validate_feed(feed).ok


def test_analysis_of_totally_empty_feed_is_serialisable():
    analysis = analyze(Feed.from_dict({}), validation=validate_feed(Feed.from_dict({})))
    payload = analysis.to_dict()
    assert payload["summary"]["risk_levels"]["total"] == 0
    assert payload["graph"]["edges"] == 0


def test_report_handles_full_inventory_of_edge_cases():
    """A feed that exercises every branch at once still renders."""
    payload = {
        "accounts": [
            {"id": "a", "tier": 0, "is_admin": True, "mfa": False, "can_delegate": True},
            {"id": "b", "tier": 3, "mfa": True, "is_readonly": True},
        ],
        "groups": [
            {"id": "g1", "members": ["a", "b", "g2"], "is_high_privilege": True},
            {"id": "g2", "members": ["b"]},
        ],
        "hosts": [
            {
                "id": "h1",
                "tier": 0,
                "exposed_rdp": True,
                "exposed_smb": True,
                "exposed_winrm": True,
                "local_admin_accounts": ["a"],
                "reachable_accounts": ["a", "b"],
                "stored_creds_files": True,
                "gpo_weaknesses": True,
                "sensitive": True,
            }
        ],
        "shares": [
            {
                "id": "s1",
                "host": "h1",
                "allowed_groups": ["g1"],
                "permissions": "read_write",
                "sensitive": True,
            },
            {"id": "s2", "host": "h1", "allowed_accounts": ["b"], "permissions": "none"},
        ],
    }
    validation = validate_feed(Feed.from_dict(payload))
    assert validation.ok
    analysis = analyze(Feed.from_dict(payload), validation=validation)
    from attack_path_finder.report import FORMATS, render_analysis

    for fmt in FORMATS:
        assert render_analysis(analysis, fmt)


def test_absurdly_nested_json_is_a_clean_error(tmp_path):
    """A 5 000-deep document must not escape as a RecursionError traceback."""
    path = tmp_path / "deep.json"
    path.write_text(
        '{"metadata": ' + "[" * 5000 + "]" * 5000 + "}",
        encoding="utf-8",
    )
    try:
        feed = load_feed(str(path))
    except FeedError:
        return
    result = validate_feed(feed)
    assert not result.ok
    assert any(issue.code == "E_METADATA_TOO_DEEP" for issue in result.errors)


def test_deep_metadata_is_rejected_by_validation():
    metadata: Dict[str, Any] = {}
    node = metadata
    for _ in range(12):
        node["nested"] = {}
        node = node["nested"]

    result = validate_feed(Feed.from_dict({"metadata": metadata}))
    assert not result.ok
    assert any(issue.code == "E_METADATA_TOO_DEEP" for issue in result.errors)


def test_shallow_metadata_is_accepted():
    metadata = {"exported_by": "script", "scope": {"domain": "corp", "tags": ["a", "b"]}}
    result = validate_feed(Feed.from_dict({"metadata": metadata}))
    assert result.ok
    assert not any(issue.code.startswith("E_METADATA") for issue in result.issues)
