"""Smoke tests that run the README quickstart commands against examples/."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from attack_path_finder.cli import EXIT_OK, main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


@pytest.fixture
def feed():
    return EXAMPLES / "posture.json"


def test_validate_strict(feed, capsys):
    assert main(["validate", str(feed), "--strict"]) == EXIT_OK
    assert "0 error(s)" in capsys.readouterr().out


def test_stats(feed, capsys):
    assert main(["stats", str(feed)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "accounts" in out.lower() or "nodes" in out.lower()


def test_run_text(feed, capsys):
    assert main(["run", str(feed)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "ATTACK PATH FINDER" in out
    assert "Choke points" in out


def test_run_json(feed, capsys):
    assert main(["run", str(feed), "--format", "json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["risk_levels"]["total"] > 0
    assert payload["graph"]["edges"] > 0


def test_run_with_start_target(feed, capsys):
    assert (
        main(["run", str(feed), "--start", "u-maria", "--target", "s-finance", "--target", "s-hr"])
        == EXIT_OK
    )


def test_diff(feed, capsys, tmp_path):
    improved = EXAMPLES / "posture-improved.json"
    assert main(["diff", str(feed), str(improved)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Improved" in out or "improved" in out.lower() or "Verdict" in out


def test_plan(feed, capsys):
    assert main(["plan", str(feed)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "paths" in out.lower()


def test_simulate(feed, capsys):
    assert main(["simulate", str(feed), "--mfa", "u-admin"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "IMPROVED" in out or "improved" in out.lower() or "paths" in out.lower()


def test_explain(feed, capsys):
    assert main(["explain", str(feed), "u-admin"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "u-admin" in out or "risk" in out.lower()


def test_graph_dot(feed, capsys, tmp_path):
    target = tmp_path / "g.dot"
    assert main(["graph", str(feed), "-o", str(target)]) == EXIT_OK
    assert "digraph" in target.read_text(encoding="utf-8")
