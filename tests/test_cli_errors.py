"""CLI error cases: clear messages, documented exit codes, no tracebacks."""

from __future__ import annotations

from attack_path_finder.cli import EXIT_USAGE, main


def test_unknown_command_returns_usage(capsys):
    code = main(["frobnicate"])
    assert code == EXIT_USAGE
    err = capsys.readouterr().err
    assert "invalid choice" in err.lower() or "usage" in err.lower()


def test_unknown_argument_returns_usage(capsys):
    code = main(["run", "examples/posture.json", "--bogus-flag"])
    assert code == EXIT_USAGE
    err = capsys.readouterr().err
    assert "unrecognized" in err.lower() or "usage" in err.lower()


def test_missing_feed_returns_usage(tmp_path, capsys):
    code = main(["run", str(tmp_path / "nope.json")])
    assert code == EXIT_USAGE
    assert "not found" in capsys.readouterr().err


def test_invalid_feed_returns_usage(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    code = main(["run", str(bad)])
    captured = capsys.readouterr()
    assert code == EXIT_USAGE
    assert "error" in (captured.out + captured.err).lower()


def test_no_command_prints_help(capsys):
    assert main([]) == EXIT_USAGE
    out = capsys.readouterr()
    assert "usage" in (out.out + out.err).lower()
