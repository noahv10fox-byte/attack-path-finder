"""The self-contained HTML report."""

from __future__ import annotations

import re

import pytest

from attack_path_finder.analysis import analyze
from attack_path_finder.diffing import diff_feeds
from attack_path_finder.feed import Feed
from attack_path_finder.report import render_analysis, render_diff
from attack_path_finder.waivers import Waiver, apply_waivers


@pytest.fixture
def analysis(base_feed):
    return analyze(Feed.from_dict(base_feed))


def test_document_shape(analysis):
    document = render_analysis(analysis, "html")
    assert document.startswith("<!DOCTYPE html>")
    assert document.rstrip().endswith("</html>")
    assert "<title>" in document
    assert re.search(r"<main>.*</main>", document, re.DOTALL)


def test_no_script_or_remote_assets(analysis):
    document = render_analysis(analysis, "html")
    assert "<script" not in document.lower()
    assert "http://" not in document
    assert "https://" not in document
    assert "<link" not in document.lower()


def test_report_content(analysis):
    document = render_analysis(analysis, "html")
    assert "Attack Path Finder" in document
    assert "Excessive privilege" in document
    assert "Fix these first" in document
    assert "critical" in document.lower()


def test_output_is_deterministic(analysis):
    assert render_analysis(analysis, "html") == render_analysis(analysis, "html")


def test_hostile_feed_text_is_escaped():
    feed = Feed.from_dict(
        {
            "accounts": [
                {
                    "id": "u-x",
                    "name": "<script>alert(1)</script>",
                    "mfa": False,
                    "is_admin": True,
                }
            ],
            "hosts": [{"id": "h-x", "name": "H", "reachable_accounts": ["u-x"]}],
        }
    )
    document = render_analysis(analyze(feed), "html")
    assert "<script>alert(1)</script>" not in document
    assert "&lt;script&gt;" in document


def test_attributes_are_quoted_safely():
    feed = Feed.from_dict(
        {
            "accounts": [{"id": "u-x", "name": 'quote" onclick="x', "is_admin": True}],
            "hosts": [{"id": "h-x", "name": "H", "reachable_accounts": ["u-x"]}],
        }
    )
    document = render_analysis(analyze(feed), "html")
    assert 'onclick="x' not in document
    assert "&quot;" in document


def test_waivers_are_rendered_with_dates(analysis):
    outcome = apply_waivers(
        analysis.findings.flat(),
        [Waiver(id="APF-EXCESS-*", reason="rollout", owner="noah", expires="2099-01-01")],
    )
    document = render_analysis(analysis, "html", outcome)
    assert "Risk acceptance" in document
    assert "rollout" in document
    assert "2099-01-01" in document
    assert "accepted until 2099-01-01" in document


def test_diff_document(base_feed):
    import copy

    improved = copy.deepcopy(base_feed)
    improved["hosts"][1]["reachable_accounts"] = []
    diff = diff_feeds(Feed.from_dict(base_feed), Feed.from_dict(improved))
    document = render_diff(diff, "html")
    assert document.startswith("<!DOCTYPE html>")
    assert "Posture change" in document
    assert diff.summary["verdict"].upper() in document


def test_cli_writes_html(example_feed, tmp_path):
    from attack_path_finder.cli import EXIT_OK, main

    target = tmp_path / "report.html"
    assert main(["run", str(example_feed), "-o", str(target)]) == EXIT_OK
    text = target.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert "<table>" in text


@pytest.fixture
def example_feed():
    from pathlib import Path

    return Path(__file__).resolve().parents[1] / "examples" / "posture.json"
