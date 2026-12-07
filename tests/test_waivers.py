"""Dated risk acceptance."""

from __future__ import annotations

import json
from datetime import date

import pytest

from attack_path_finder.analysis import analyze
from attack_path_finder.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from attack_path_finder.feed import Feed
from attack_path_finder.waivers import (
    Waiver,
    WaiverError,
    apply_waivers,
    describe,
    load_waivers,
    parse_waivers,
    worst_active,
)

TODAY = date(2026, 12, 7)


def write(tmp_path, payload, name="waivers.json"):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_load_object_form(tmp_path):
    path = write(
        tmp_path,
        {
            "waivers": [
                {
                    "id": "APF-EXCESS-u-admin",
                    "reason": "MFA rollout",
                    "owner": "noah",
                    "expires": "2027-03-31",
                    "ticket": "SEC-12",
                }
            ]
        },
    )
    waivers = load_waivers(path)
    assert len(waivers) == 1
    assert waivers[0].owner == "noah"
    assert waivers[0].expiry_date() == date(2027, 3, 31)


def test_load_list_form(tmp_path):
    path = write(tmp_path, [{"id": "APF-*", "reason": "everything"}])
    assert load_waivers(path)[0].id == "APF-*"


def test_missing_file(tmp_path):
    with pytest.raises(WaiverError):
        load_waivers(tmp_path / "nope.json")


def test_invalid_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(WaiverError):
        load_waivers(path)


def test_reason_is_mandatory():
    with pytest.raises(WaiverError) as info:
        parse_waivers([{"id": "APF-X"}])
    assert "reason" in str(info.value)


def test_empty_reason_is_rejected():
    with pytest.raises(WaiverError):
        parse_waivers([{"id": "APF-X", "reason": "   "}])


def test_unknown_key_is_rejected():
    with pytest.raises(WaiverError) as info:
        parse_waivers([{"id": "APF-X", "reason": "r", "supress": True}])
    assert "unknown key" in str(info.value)


def test_duplicate_pattern_is_rejected():
    with pytest.raises(WaiverError) as info:
        parse_waivers(
            [{"id": "APF-X", "reason": "a"}, {"id": "APF-X", "reason": "b"}]
        )
    assert "duplicate" in str(info.value)


def test_bad_expiry_is_rejected():
    with pytest.raises(WaiverError) as info:
        parse_waivers([{"id": "APF-X", "reason": "r", "expires": "31/03/2027"}])
    assert "YYYY-MM-DD" in str(info.value)


def test_non_object_entry_is_rejected():
    with pytest.raises(WaiverError):
        parse_waivers(["APF-X"])


def test_wrong_root_shape_is_rejected():
    with pytest.raises(WaiverError):
        parse_waivers({"waivers": {"id": "x"}})


def test_entries_are_capped():
    payload = [{"id": "APF-{}".format(i), "reason": "r"} for i in range(1001)]
    with pytest.raises(WaiverError) as info:
        parse_waivers(payload)
    assert "above" in str(info.value)


def test_glob_and_exact_matching(base_feed):
    analysis = analyze(Feed.from_dict(base_feed))
    target_id = analysis.findings.sorted()[0].id
    waivers = [
        Waiver(id=target_id, reason="exact"),
        Waiver(id="APF-*", reason="glob"),
    ]
    outcome = apply_waivers(analysis.findings.flat(), waivers, today=TODAY)
    assert outcome.waived[target_id].reason == "exact"
    assert outcome.suppressed >= 2


def test_expired_waiver_does_not_apply(base_feed):
    from attack_path_finder.feed import Feed

    analysis = analyze(Feed.from_dict(base_feed))
    waivers = [
        Waiver(id="APF-EXCESS-*", reason="old", expires="2026-01-01"),
    ]
    outcome = apply_waivers(analysis.findings.flat(), waivers, today=TODAY)
    assert outcome.suppressed == 0
    assert len(outcome.expired) == 1
    assert worst_active(analysis.findings.flat(), outcome) is not None


def test_waiver_is_valid_through_its_expiry_day(base_feed):
    from attack_path_finder.feed import Feed

    analysis = analyze(Feed.from_dict(base_feed))
    waivers = [Waiver(id="APF-EXCESS-*", reason="today", expires="2026-12-07")]
    outcome = apply_waivers(analysis.findings.flat(), waivers, today=TODAY)
    assert outcome.suppressed >= 1
    assert outcome.expired == []


def test_unused_waiver_is_reported(base_feed):
    from attack_path_finder.feed import Feed

    analysis = analyze(Feed.from_dict(base_feed))
    outcome = apply_waivers(
        analysis.findings.flat(),
        [Waiver(id="APF-NOPE-*", reason="typo")],
        today=TODAY,
    )
    assert [waiver.id for waiver in outcome.unused] == ["APF-NOPE-*"]


def test_worst_active_drops_suppressed_severity(base_feed):
    from attack_path_finder.feed import Feed

    analysis = analyze(Feed.from_dict(base_feed))
    critical = [f for f in analysis.findings.flat() if f.risk_level == "critical"]
    assert critical
    waivers = [Waiver(id=finding.id, reason="accepted") for finding in critical]
    outcome = apply_waivers(analysis.findings.flat(), waivers, today=TODAY)
    assert worst_active(analysis.findings.flat(), outcome) != "critical"
    assert worst_active(analysis.findings.flat(), None) == "critical"


def test_outcome_payload(base_feed):
    from attack_path_finder.feed import Feed

    analysis = analyze(Feed.from_dict(base_feed))
    outcome = apply_waivers(analysis.findings.flat(), [Waiver(id="APF-*", reason="all")], today=TODAY)
    payload = outcome.to_dict()
    assert payload["today"] == "2026-12-07"
    assert payload["suppressed"] >= 1
    assert payload["waived"]


def test_describe_rows():
    rows = describe(
        [
            Waiver(id="APF-A", reason="r", expires="2027-01-01"),
            Waiver(id="APF-B", reason="r", expires="2026-01-01"),
            Waiver(id="APF-C", reason="r"),
        ],
        today=TODAY,
    )
    assert [row["expired"] for row in rows] == [False, True, False]
    assert rows[0]["days_left"] == (date(2027, 1, 1) - TODAY).days
    assert rows[2]["days_left"] is None


# --- CLI ------------------------------------------------------------------


@pytest.fixture
def example_feed():
    from pathlib import Path

    return Path(__file__).resolve().parents[1] / "examples" / "posture.json"


def test_cli_suppress_removes_the_critical_gate(example_feed, tmp_path, capsys):
    waivers = write(
        tmp_path,
        {"waivers": [{"id": "APF-EXCESS-*", "reason": "rollout", "expires": "2099-01-01"}]},
    )
    assert main(["run", str(example_feed), "--fail-on", "critical"]) == EXIT_FINDINGS
    capsys.readouterr()
    assert (
        main(["run", str(example_feed), "--fail-on", "critical", "--suppress", str(waivers)])
        == EXIT_OK
    )
    out = capsys.readouterr().out
    assert "risk acceptance" in out
    assert "accepted until 2099-01-01" in out


def test_cli_expired_waiver_restores_the_gate(example_feed, tmp_path, capsys):
    waivers = write(
        tmp_path,
        {"waivers": [{"id": "APF-EXCESS-*", "reason": "old", "expires": "2000-01-01"}]},
    )
    assert (
        main(["run", str(example_feed), "--fail-on", "critical", "--suppress", str(waivers)])
        == EXIT_FINDINGS
    )
    out = capsys.readouterr().out
    assert "EXPIRED" in out


def test_cli_json_payload_marks_suppressed(example_feed, tmp_path, capsys):
    waivers = write(
        tmp_path, {"waivers": [{"id": "APF-EXCESS-svc-backup", "reason": "legacy"}]}
    )
    assert (
        main(
            [
                "run",
                str(example_feed),
                "--format",
                "json",
                "--suppress",
                str(waivers),
            ]
        )
        == EXIT_OK
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["suppressed"] == 1
    entry = next(
        f for f in payload["findings"]["excessive_privilege"]
        if f["id"] == "APF-EXCESS-svc-backup"
    )
    assert entry["suppressed"]["reason"] == "legacy"
    assert payload["summary"]["risk_levels_active"]["total"] == (
        payload["summary"]["risk_levels"]["total"] - 1
    )


def test_cli_sarif_suppressions(example_feed, tmp_path, capsys):
    waivers = write(
        tmp_path, {"waivers": [{"id": "APF-EXCESS-svc-backup", "reason": "legacy"}]}
    )
    assert (
        main(["run", str(example_feed), "--format", "sarif", "--suppress", str(waivers)])
        == EXIT_OK
    )
    document = json.loads(capsys.readouterr().out)
    results = document["runs"][0]["results"]
    suppressed = [r for r in results if r.get("suppressions")]
    assert len(suppressed) == 1
    assert suppressed[0]["suppressions"][0]["justification"] == "legacy"


def test_cli_waivers_command(example_feed, tmp_path, capsys):
    waivers = write(
        tmp_path,
        {
            "waivers": [
                {"id": "APF-A", "reason": "ok", "expires": "2099-01-01"},
                {"id": "APF-B", "reason": "old", "expires": "2000-01-01"},
            ]
        },
    )
    assert main(["waivers", str(waivers)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "2 waiver(s), 1 expired" in out

    assert main(["waivers", str(waivers), "--fail-on-expired"]) == EXIT_FINDINGS
    capsys.readouterr()

    assert main(["waivers", str(waivers), "--format", "json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["expired"] == 1
    assert len(payload["waivers"]) == 2


def test_cli_bad_waiver_file_is_a_usage_error(example_feed, tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text('{"waivers": [{"id": "x"}]}', encoding="utf-8")
    assert main(["run", str(example_feed), "--suppress", str(path)]) == EXIT_USAGE
    assert "reason" in capsys.readouterr().err
