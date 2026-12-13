"""Renderers: structure and determinism."""

from __future__ import annotations

import copy
import json

import pytest

from attack_path_finder.analysis import analyze
from attack_path_finder.diffing import diff_feeds
from attack_path_finder.feed import Feed
from attack_path_finder.report import FORMATS, render_analysis, render_diff


@pytest.fixture
def analysis(base_feed):
    return analyze(Feed.from_dict(base_feed))


@pytest.fixture
def diff(base_feed):
    after = copy.deepcopy(base_feed)
    after["accounts"][0]["mfa"] = True
    return diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))


def test_all_formats_render(analysis):
    for fmt in FORMATS:
        assert render_analysis(analysis, fmt).strip()


def test_json_is_machine_readable(analysis):
    payload = json.loads(render_analysis(analysis, "json"))
    assert payload["tool"]["name"] == "attack-path-finder"
    assert payload["summary"]["risk_levels"]["total"] == len(analysis.findings)
    assert payload["graph"]["accounts"] == 2


def test_markdown_has_a_summary_section(analysis):
    text = render_analysis(analysis, "markdown")
    assert text.startswith("# Attack Path Finder report")
    assert "## Summary" in text
    assert "| Risk | Findings |" in text


def test_text_has_a_header(analysis):
    assert "ATTACK PATH FINDER" in render_analysis(analysis, "text")


def test_sarif_structure(analysis):
    document = json.loads(render_analysis(analysis, "sarif"))
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "attack-path-finder"
    assert run["results"]
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    for result in run["results"]:
        assert result["ruleId"] in rules
        assert result["level"] in ("error", "warning", "note")
        assert result["partialFingerprints"]["apfFindingId"] == result["ruleId"]
        assert 0 <= float(rules[result["ruleId"]]["properties"]["security-severity"]) <= 10


def test_output_is_deterministic(analysis):
    assert render_analysis(analysis, "json") == render_analysis(analysis, "json")
    assert render_analysis(analysis, "markdown") == render_analysis(analysis, "markdown")


def test_no_timestamps_in_reports(analysis):
    assert "2026" not in render_analysis(analysis, "markdown")
    assert "T12:" not in render_analysis(analysis, "json")


def test_diff_text_reports_a_verdict(diff):
    text = render_diff(diff, "text")
    assert "posture change report" in text.lower()
    assert diff.summary["verdict"].upper() in text


def test_diff_markdown_reports_a_verdict(diff):
    text = render_diff(diff, "markdown")
    assert text.startswith("# Posture change report")
    assert diff.summary["verdict"].capitalize() in text


def test_diff_json_has_every_layer(diff):
    payload = json.loads(render_diff(diff, "json"))
    assert set(payload) >= {
        "summary",
        "edges",
        "score_changes",
        "findings",
        "paths",
        "before",
        "after",
    }
    assert payload["score_changes"]


def test_diff_sarif_only_reports_new_findings(base_feed):
    after = copy.deepcopy(base_feed)
    after["shares"].append(
        {
            "id": "s-extra",
            "path": "\\\\FILE\\extra",
            "host": "h-file",
            "allowed_accounts": ["u-user", "u-admin"],
            "permissions": "read_write",
            "sensitive": True,
        }
    )
    result = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(after))
    document = json.loads(render_diff(result, "sarif"))
    ids = {
        run["results"][i]["ruleId"] for run in document["runs"] for i in range(len(run["results"]))
    }
    assert any("s-extra" in identifier for identifier in ids)
    assert document["runs"][0]["properties"]["verdict"] == result.summary["verdict"]


def test_text_report_mentions_validation_warnings(base_feed):
    base_feed["hosts"][0]["reachable_accounts"] = ["ghost"]
    analysis = analyze(
        Feed.from_dict(base_feed),
        validation=None,
    )
    assert "feed warnings" in render_analysis(analysis, "text")


def test_unknown_format_falls_back_to_text(analysis):
    assert "ATTACK PATH FINDER" in render_analysis(analysis, "not-a-format")
