from __future__ import annotations

import json
from pathlib import Path

from attack_path_finder.cli import main

ROOT = Path(__file__).resolve().parents[1]
FEED = ROOT / "examples" / "posture.json"


def test_run_json_has_schema_version_and_paths(capsys):
    code = main(["run", str(FEED), "--format", "json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "1.0"
    assert "paths" in payload
    assert isinstance(payload["paths"], dict)


def test_diff_json_has_schema_version(capsys, tmp_path):
    improved = ROOT / "examples" / "posture-improved.json"
    code = main(["diff", str(FEED), str(improved), "--format", "json"])
    assert code in (0, 1)
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "1.0"
