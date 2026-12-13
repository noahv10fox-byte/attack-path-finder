import json
from pathlib import Path

from attack_path_finder.cli import main


def test_init_writes_valid_feed(tmp_path):
    out = tmp_path / "starter.json"
    code = main(["init", "-o", str(out)])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "accounts" in data and "hosts" in data and "groups" in data and "shares" in data
    # the starter must pass validation
    code = main(["validate", str(out), "--strict"])
    assert code == 0


def test_init_refuses_overwrite_without_force(tmp_path):
    out = tmp_path / "starter.json"
    out.write_text("{}", encoding="utf-8")
    code = main(["init", "-o", str(out)])
    assert code == 2


def test_merge_combines_feeds(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(
        json.dumps({"accounts": [{"id": "u1"}], "hosts": [], "groups": [], "shares": []}),
        encoding="utf-8",
    )
    b.write_text(
        json.dumps({"accounts": [{"id": "u2"}], "hosts": [], "groups": [], "shares": []}),
        encoding="utf-8",
    )
    out = tmp_path / "m.json"
    code = main(["merge", str(a), str(b), "-o", str(out)])
    assert code == 0
    merged = json.loads(out.read_text(encoding="utf-8"))
    ids = [a["id"] for a in merged["accounts"]]
    assert ids == ["u1", "u2"]


def test_plan_html_format(tmp_path):
    # use the example feed
    root = Path(__file__).resolve().parents[1]
    feed = root / "examples" / "posture.json"
    out = tmp_path / "plan.html"
    code = main(["plan", str(feed), "--format", "html", "-o", str(out)])
    assert code == 0
    html = out.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert "Remediation plan" in html


def test_explain_html_format(tmp_path):
    root = Path(__file__).resolve().parents[1]
    feed = root / "examples" / "posture.json"
    out = tmp_path / "dossier.html"
    code = main(["explain", str(feed), "u-admin", "--format", "html", "-o", str(out)])
    assert code == 0
    html = out.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert "u-admin" in html


def test_explain_all_json():
    import json
    import os
    import subprocess
    import sys

    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    out = subprocess.check_output(
        [
            sys.executable,
            "-m",
            "attack_path_finder.cli",
            "explain",
            "examples/posture.json",
            "--all",
            "--format",
            "json",
        ],
        cwd=".",
        env=env,
    )
    data = json.loads(out)
    assert isinstance(data, list)
    assert all("node" in d for d in data)


def test_completions_bash():
    import contextlib
    import io

    from attack_path_finder.cli import main

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(["completions", "bash"])
    assert code == 0
    assert "complete -F" in buf.getvalue()
