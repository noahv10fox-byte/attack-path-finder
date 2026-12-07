"""CLI contract: exit codes, formats and file output."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from attack_path_finder.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.fixture
def example_feed():
    path = EXAMPLES / "posture.json"
    if not path.exists():  # pragma: no cover - repository invariant
        pytest.skip("example feed missing")
    return path


def test_run_example_succeeds(example_feed, capsys):
    code = main(["run", str(example_feed)])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "ATTACK PATH FINDER" in out
    assert "Choke points" in out


def test_run_json_format(example_feed, capsys):
    assert main(["run", str(example_feed), "--format", "json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["risk_levels"]["total"] > 0


def test_fail_on_threshold(example_feed):
    assert main(["run", str(example_feed), "--fail-on", "critical"]) == EXIT_FINDINGS
    assert main(["run", str(example_feed), "--fail-on", "none"]) == EXIT_OK


def test_output_file_infers_markdown(example_feed, tmp_path, capsys):
    target = tmp_path / "report.md"
    assert main(["run", str(example_feed), "-o", str(target)]) == EXIT_OK
    text = target.read_text(encoding="utf-8")
    assert text.startswith("# Attack Path Finder report")
    assert capsys.readouterr().out == ""


def test_sarif_extension_infers_sarif(example_feed, tmp_path):
    target = tmp_path / "report.sarif"
    assert main(["run", str(example_feed), "-o", str(target)]) == EXIT_OK
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"


def test_validate_ok(example_feed, capsys):
    assert main(["validate", str(example_feed)]) == EXIT_OK
    assert "0 error(s)" in capsys.readouterr().out


def test_validate_reports_errors(write_feed, capsys):
    path = write_feed({"accounts": [{"name": "no-id"}]})
    assert main(["validate", str(path)]) == EXIT_USAGE
    assert "E_ID_MISSING" in capsys.readouterr().out


def test_validate_json(write_feed, capsys):
    path = write_feed({"accounts": [{"id": "a"}]})
    assert main(["validate", str(path), "--format", "json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True


def test_strict_turns_warnings_into_failure(write_feed, capsys):
    path = write_feed({"accounts": [{"id": "a"}], "shares": [{"id": "s"}]})
    assert main(["run", str(path)]) == EXIT_OK
    capsys.readouterr()
    assert main(["run", str(path), "--strict"]) == EXIT_USAGE
    assert "feed error" in capsys.readouterr().err


def test_stats(example_feed, capsys):
    assert main(["stats", str(example_feed)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "edges" in out
    assert "member_of" in out


def test_stats_json(example_feed, capsys):
    assert main(["stats", str(example_feed), "--format", "json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["edges"] > 0


def test_profile_print_and_write(tmp_path, capsys):
    assert main(["profile"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert "weights" in payload

    target = tmp_path / "profile.json"
    assert main(["profile", "--write", str(target)]) == EXIT_OK
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["limits"]["max_depth"] >= 1


def test_custom_profile_changes_scores(example_feed, tmp_path, capsys):
    profile = tmp_path / "profile.json"
    payload = json.loads((EXAMPLES / "posture.json").read_text(encoding="utf-8"))
    assert payload  # example readable
    profile.write_text(
        json.dumps({"name": "no-mfa-matters", "weights": {"account": {"no_mfa": 10}}}),
        encoding="utf-8",
    )
    assert main(["run", str(example_feed), "--profile", str(profile), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["scoring_profile"]["name"] == "no-mfa-matters"


def test_limits_are_overridable(example_feed, capsys):
    assert main(["run", str(example_feed), "--max-depth", "2", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["scoring_profile"]["limits"]["max_depth"] == 2


def test_diff_unchanged(example_feed, capsys):
    assert main(["diff", str(example_feed), str(example_feed)]) == EXIT_OK
    assert "UNCHANGED" in capsys.readouterr().out


def test_diff_regression_gate(tmp_path, capsys, write_feed):
    before = json.loads((EXAMPLES / "posture.json").read_text(encoding="utf-8"))
    after = copy.deepcopy(before)
    after["hosts"][0]["reachable_accounts"].append("u-legacy")
    before_path = write_feed(before, "before.json")
    after_path = write_feed(after, "after.json")

    assert main(["diff", str(before_path), str(after_path)]) == EXIT_OK
    capsys.readouterr()
    assert main(
        ["diff", str(before_path), str(after_path), "--fail-on-regression"]
    ) == EXIT_FINDINGS


def test_missing_feed_is_a_usage_error(tmp_path, capsys):
    assert main(["run", str(tmp_path / "nope.json")]) == EXIT_USAGE
    assert "not found" in capsys.readouterr().err


def test_missing_profile_is_a_usage_error(example_feed, tmp_path, capsys):
    assert main(
        ["run", str(example_feed), "--profile", str(tmp_path / "none.json")]
    ) == EXIT_USAGE
    assert "profile error" in capsys.readouterr().err


def test_no_command_prints_help(capsys):
    assert main([]) == EXIT_USAGE
    assert "usage" in capsys.readouterr().out.lower()


def test_stdin_feed(example_feed, capsys, monkeypatch):
    import io

    payload = example_feed.read_bytes()
    monkeypatch.setattr("sys.stdin", type("S", (), {"buffer": io.BytesIO(payload)})())
    assert main(["validate", "-"]) == EXIT_OK
    assert "accounts=" in capsys.readouterr().out


def test_output_directory_is_created(example_feed, tmp_path):
    target = tmp_path / "nested" / "dir" / "report.json"
    assert main(["run", str(example_feed), "-o", str(target)]) == EXIT_OK
    assert target.exists()
    json.loads(target.read_text(encoding="utf-8"))
