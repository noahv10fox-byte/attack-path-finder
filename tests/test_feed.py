"""Feed loading and validation."""

from __future__ import annotations

import io
import json

import pytest

from attack_path_finder import feed as feed_module
from attack_path_finder.errors import FeedError
from attack_path_finder.feed import Feed, load_feed, validate_feed


def _codes(result):
    return [issue.code for issue in result.errors]


def _warnings(result):
    return [issue.code for issue in result.warnings]


def test_load_feed_roundtrip(write_feed, base_feed):
    path = write_feed(base_feed)
    feed = load_feed(path)
    assert feed.source == str(path)
    assert [a["id"] for a in feed.accounts] == ["u-admin", "u-user"]
    assert feed.counts() == {"accounts": 2, "hosts": 2, "groups": 1, "shares": 1}


def test_load_feed_from_stdin(monkeypatch, base_feed):
    payload = json.dumps(base_feed).encode("utf-8")
    monkeypatch.setattr("sys.stdin", type("S", (), {"buffer": io.BytesIO(payload)})())
    feed = load_feed("-")
    assert feed.source == "<stdin>"
    assert len(feed.accounts) == 2


def test_missing_file_is_a_feed_error(tmp_path):
    with pytest.raises(FeedError, match="not found"):
        load_feed(tmp_path / "nope.json")


def test_directory_is_rejected(tmp_path):
    with pytest.raises(FeedError, match="regular file"):
        load_feed(tmp_path)


def test_invalid_json_reports_position(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"accounts": [}', encoding="utf-8")
    with pytest.raises(FeedError, match="not valid JSON"):
        load_feed(path)


def test_non_utf8_is_rejected(tmp_path):
    path = tmp_path / "latin.json"
    path.write_bytes(b'{"accounts": [], "note": "\xff"}')
    with pytest.raises(FeedError, match="UTF-8"):
        load_feed(path)


def test_size_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(feed_module, "MAX_FEED_BYTES", 32)
    path = tmp_path / "big.json"
    path.write_text(json.dumps({"accounts": [{"id": "a" * 64}]}), encoding="utf-8")
    with pytest.raises(FeedError, match="limit"):
        load_feed(path)


def test_root_must_be_object():
    with pytest.raises(FeedError):
        Feed.from_dict([])  # type: ignore[arg-type]


def test_valid_feed_has_no_issues(base_feed):
    result = validate_feed(Feed.from_dict(base_feed))
    assert result.ok
    assert result.errors == []
    assert result.warnings == []


def test_missing_id_is_an_error():
    result = validate_feed({"accounts": [{"name": "nameless"}]})
    assert "E_ID_MISSING" in _codes(result)
    assert not result.ok


def test_duplicate_ids_differing_only_by_case():
    result = validate_feed({"accounts": [{"id": "JSmith"}, {"id": "jsmith"}]})
    assert "E_ID_DUPLICATE" in _codes(result)


def test_whitespace_in_id_is_an_error():
    result = validate_feed({"accounts": [{"id": " padded "}]})
    assert "E_ID_WHITESPACE" in _codes(result)


def test_unknown_reference_is_a_warning_then_an_error(base_feed):
    base_feed["hosts"][0]["reachable_accounts"] = ["ghost"]
    feed = Feed.from_dict(base_feed)

    lenient = validate_feed(feed)
    assert lenient.ok
    assert "W_UNKNOWN_REF" in _warnings(lenient)

    strict = validate_feed(feed, strict=True)
    assert not strict.ok
    assert "W_UNKNOWN_REF" in _codes(strict)
    assert strict.warnings == []


def test_self_membership_is_an_error():
    result = validate_feed(
        {"groups": [{"id": "g-a", "members": ["g-a"]}]}
    )
    assert "E_SELF_MEMBER" in _codes(result)


def test_group_cycle_is_detected():
    result = validate_feed(
        {
            "groups": [
                {"id": "g-a", "members": ["g-b"]},
                {"id": "g-b", "members": ["g-a"]},
            ]
        }
    )
    assert "E_GROUP_CYCLE" in _codes(result)


def test_deep_acyclic_nesting_is_fine():
    groups = [{"id": "g-{}".format(i), "members": ["g-{}".format(i + 1)]} for i in range(50)]
    groups.append({"id": "g-50", "members": []})
    result = validate_feed({"groups": groups})
    assert result.ok


def test_unknown_top_level_key_is_a_warning(base_feed):
    base_feed["acounts"] = []
    result = validate_feed(Feed.from_dict(base_feed))
    assert "W_UNKNOWN_SECTION" in _warnings(result)


def test_empty_section_is_a_warning():
    result = validate_feed({"accounts": [{"id": "a"}]})
    assert "W_SECTION_EMPTY" in _warnings(result)


def test_invalid_boolean_is_an_error():
    result = validate_feed({"accounts": [{"id": "a", "mfa": "yes"}]})
    assert "E_FIELD_TYPE" in _codes(result)


def test_invalid_tier_is_an_error():
    result = validate_feed({"accounts": [{"id": "a", "tier": 7}]})
    assert "E_FIELD_TYPE" in _codes(result)


def test_invalid_permission_is_an_error():
    result = validate_feed(
        {"shares": [{"id": "s", "allowed_accounts": [], "permissions": "root"}]}
    )
    assert "E_FIELD_TYPE" in _codes(result)


def test_share_without_principals_warns():
    result = validate_feed({"shares": [{"id": "s", "permissions": "read"}]})
    assert "W_SHARE_NO_PRINCIPALS" in _warnings(result)


def test_entity_must_be_object():
    result = validate_feed({"accounts": ["not-an-object"]})
    assert "E_ENTITY_TYPE" in _codes(result)


def test_raise_for_errors_carries_issues():
    result = validate_feed({"accounts": [{"name": "x"}]})
    with pytest.raises(FeedError) as excinfo:
        result.raise_for_errors()
    issues = getattr(excinfo.value, "issues", None)
    assert issues is not None
    assert issues.errors


def test_validation_result_is_serialisable(base_feed):
    payload = validate_feed(Feed.from_dict(base_feed)).to_dict()
    assert payload["ok"] is True
    assert payload["error_count"] == 0
    assert json.dumps(payload)
