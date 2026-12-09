"""Renderers.

The same analysis can be consumed four ways, and all of them are deterministic:
aligned text for a terminal, Markdown for a review ticket, JSON for automation,
and SARIF for GitHub code scanning. No timestamps are embedded, so two runs over
the same feed produce byte-identical output — which is what makes a committed
report meaningful in a pull request.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .analysis import Analysis
from .diffing import DiffResult
from .models import Finding
from .scoring import RISK_LEVELS
from .waivers import WaiverOutcome

FORMATS = ("text", "json", "markdown", "sarif", "html")

_RISK_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}

_SEVERITY_TO_SARIF = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def render_analysis(
    analysis: Analysis, fmt: str = "text", waivers: Optional[WaiverOutcome] = None
) -> str:
    if fmt == "json":
        return _as_json(_analysis_payload(analysis, waivers))
    if fmt == "markdown":
        return _analysis_markdown(analysis, waivers)
    if fmt == "sarif":
        return _as_json(_analysis_sarif(analysis, waivers))
    if fmt == "html":
        return _analysis_html(analysis, waivers)
    return _analysis_text(analysis, waivers)


def render_diff(
    diff: DiffResult, fmt: str = "text", waivers: Optional[WaiverOutcome] = None
) -> str:
    if fmt == "json":
        return _as_json(diff.to_dict())
    if fmt == "markdown":
        return _diff_markdown(diff)
    if fmt == "sarif":
        return _as_json(_diff_sarif(diff))
    if fmt == "html":
        return _diff_html(diff)
    return _diff_text(diff)


def _analysis_payload(
    analysis: Analysis, waivers: Optional[WaiverOutcome]
) -> Dict[str, Any]:
    """The JSON document, annotated with what was accepted and by whom."""
    payload = analysis.to_dict()
    if waivers is None:
        return payload

    waived = waivers.waived
    active_counts = {level: 0 for level in RISK_LEVELS}
    for items in payload["findings"].values():
        for entry in items:
            waiver = waived.get(entry["id"])
            if waiver is None:
                active_counts[entry["risk_level"]] += 1
                continue
            entry["suppressed"] = {
                "reason": waiver.reason,
                "owner": waiver.owner,
                "expires": waiver.expires,
                "ticket": waiver.ticket,
            }
    active_counts["total"] = sum(active_counts[level] for level in RISK_LEVELS)

    payload["waivers"] = waivers.to_dict()
    payload["summary"]["suppressed"] = waivers.suppressed
    payload["summary"]["risk_levels_active"] = active_counts
    return payload


def _analysis_html(
    analysis: Analysis, waivers: Optional[WaiverOutcome] = None
) -> str:
    # Imported lazily: the HTML renderer imports analysis/diffing types, and
    # keeping it out of the module import graph makes the text path independent.
    from .html_report import analysis_html

    return analysis_html(analysis, waivers)


def _diff_html(diff: DiffResult) -> str:
    from .html_report import diff_html

    return diff_html(diff)


def _as_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False)


def _html_escape(value: Any) -> str:
    import html

    return html.escape(str(value), quote=True)


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    lines = [
        "  ".join(header.ljust(widths[i]) for i, header in enumerate(headers)),
        "  ".join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------


def _waiver_marker(waivers: Optional[WaiverOutcome], finding: Finding) -> str:
    if waivers is None:
        return ""
    waiver = waivers.waived.get(finding.id)
    if waiver is None:
        return ""
    if waiver.expires:
        return "  [accepted until {}]".format(waiver.expires)
    return "  [accepted, no expiry]"


def _analysis_text(analysis: Analysis, waivers: Optional[WaiverOutcome] = None) -> str:
    lines: List[str] = []
    counts = analysis.findings.counts()
    worst = analysis.findings.worst() or "none"
    scope = analysis.feed.counts()

    lines.append("=" * 78)
    lines.append("ATTACK PATH FINDER — posture reachability report")
    lines.append("=" * 78)
    lines.append("feed            : {}".format(analysis.feed.source or "<memory>"))
    lines.append(
        "inventory       : {accounts} accounts, {hosts} hosts, {groups} groups, "
        "{shares} shares".format(**scope)
    )
    stats = analysis.graph.stats()
    lines.append("graph           : {} edges".format(stats["edges"]))
    lines.append(
        "                  {}".format(
            "  ".join(
                "{}={}".format(name, count)
                for name, count in stats["edges_by_type"].items()
                if count
            )
            or "no relationships"
        )
    )
    lines.append("scoring profile : {}".format(analysis.profile.name))
    lines.append(
        "starts / targets: {} identities -> {} resources".format(
            len(analysis.starts), len(analysis.targets)
        )
    )
    lines.append(
        "risk            : {} (critical {critical}, high {high}, medium {medium}, "
        "low {low})".format(worst.upper(), **counts)
    )
    if waivers is not None and (waivers.suppressed or waivers.expired or waivers.unused):
        lines.append(
            "risk acceptance : {} suppressed, {} expired, {} unused".format(
                waivers.suppressed, len(waivers.expired), len(waivers.unused)
            )
        )
        for waiver in waivers.expired:
            lines.append(
                "                  EXPIRED {} (due {}) is active again".format(
                    waiver.id, waiver.expires
                )
            )
        for waiver in waivers.unused:
            lines.append(
                "                  UNUSED  {} matched no finding".format(waiver.id)
            )
    if analysis.validation.warnings:
        lines.append(
            "feed warnings   : {} (run 'apf validate' for detail)".format(
                len(analysis.validation.warnings)
            )
        )
    if analysis.path_results and any(
        result.truncated for result in analysis.path_results.values()
    ):
        lines.append(
            "NOTE            : path exploration hit a limit; raise --max-paths "
            "or --max-expansions for full coverage"
        )
    lines.append("")

    def section(title: str, findings: Sequence[Finding], limit: int = 12) -> None:
        if not findings:
            return
        lines.append(title)
        lines.append("-" * len(title))
        rows = [
            (
                _RISK_LABEL[f.risk_level],
                str(round(f.score, 1)),
                f.subject,
                f.summary + _waiver_marker(waivers, f),
            )
            for f in findings[:limit]
        ]
        lines.append(_table(("RISK", "SCORE", "SUBJECT", "WHY"), rows))
        if len(findings) > limit:
            lines.append("... {} more".format(len(findings) - limit))
        lines.append("")

    section("Excessive privilege", analysis.findings.get("excessive_privilege"))
    section("Credential reuse", analysis.findings.get("credential_reuse"))
    section("Host posture", analysis.findings.get("host_posture"))
    section("Tier boundary violations", analysis.findings.get("tier_violations"))
    section(
        "Sensitive resource reachability",
        analysis.findings.get("sensitive_resource_reachability"),
    )
    section("Blast radius", analysis.findings.get("blast_radius"))
    section("Attack paths", analysis.findings.get("attack_paths"))
    section("Choke points (fix these first)", analysis.findings.get("choke_points"))

    choke = analysis.findings.get("choke_points")
    if choke:
        actions: List[str] = []
        for finding in choke:
            action = finding.controls[0].action if finding.controls else finding.summary
            if action not in actions:
                actions.append(action)
        lines.append("Recommended order of work")
        lines.append("-" * 24)
        for index, action in enumerate(actions[:5], start=1):
            lines.append("{}. {}".format(index, action))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _analysis_markdown(
    analysis: Analysis, waivers: Optional[WaiverOutcome] = None
) -> str:
    counts = analysis.findings.counts()
    worst = (analysis.findings.worst() or "none").upper()
    stats = analysis.graph.stats()

    out: List[str] = []
    out.append("# Attack Path Finder report")
    out.append("")
    out.append("| | |")
    out.append("| --- | --- |")
    out.append("| Feed | `{}` |".format(analysis.feed.source or "<memory>"))
    out.append("| Scoring profile | `{}` |".format(analysis.profile.name))
    out.append(
        "| Inventory | {accounts} accounts · {hosts} hosts · {groups} groups · "
        "{shares} shares |".format(**analysis.feed.counts())
    )
    out.append(
        "| Graph | {edges} edges |".format(edges=stats["edges"])
    )
    out.append(
        "| Scope | {starts} start identities → {targets} targets |".format(
            starts=len(analysis.starts), targets=len(analysis.targets)
        )
    )
    out.append("| Worst risk | **{}** |".format(worst))
    out.append("")

    out.append("## Summary")
    out.append("")
    out.append("| Risk | Findings |")
    out.append("| --- | ---: |")
    for level in reversed(RISK_LEVELS):
        out.append("| {} | {} |".format(level.capitalize(), counts[level]))
    out.append("| **Total** | **{}** |".format(counts["total"]))
    out.append("")

    if waivers is not None and (waivers.suppressed or waivers.expired or waivers.unused):
        out.append("## Risk acceptance")
        out.append("")
        out.append(
            "{} finding(s) suppressed by a dated waiver. A waiver stops applying "
            "on its expiry date.".format(waivers.suppressed)
        )
        out.append("")
        if waivers.waived:
            out.append("| Finding | Reason | Owner | Expires |")
            out.append("| --- | --- | --- | --- |")
            for finding_id, waiver in sorted(waivers.waived.items()):
                out.append(
                    "| `{}` | {} | {} | {} |".format(
                        finding_id,
                        waiver.reason.replace("|", "\\|"),
                        waiver.owner or "—",
                        waiver.expires or "never",
                    )
                )
            out.append("")
        for waiver in waivers.expired:
            out.append(
                "> **Expired waiver**: `{}` (`{}`) — its findings are active again. "
                "Re-review or renew it.".format(waiver.id, waiver.expires)
            )
            out.append("")
        for waiver in waivers.unused:
            out.append(
                "> **Unused waiver**: `{}` matched no finding; remove it or fix the "
                "pattern.".format(waiver.id)
            )
            out.append("")

    if analysis.validation.warnings:
        out.append(
            "> {} feed warning(s). Dangling ids are listed by `apf validate`.".format(
                len(analysis.validation.warnings)
            )
        )
        out.append("")

    top = [f for f in analysis.findings.sorted() if f.risk_level in ("critical", "high")][:15]
    if top:
        out.append("## Top risks")
        out.append("")
        out.append("| Risk | Score | Subject | Finding |")
        out.append("| --- | ---: | --- | --- |")
        for finding in top:
            out.append(
                "| {} | {:.1f} | `{}` | {}{} |".format(
                    _RISK_LABEL[finding.risk_level],
                    finding.score,
                    finding.subject,
                    finding.summary.replace("|", "\\|"),
                    _waiver_marker(waivers, finding),
                )
            )
        out.append("")

    sections: Sequence[Tuple[str, str]] = (
        ("excessive_privilege", "Excessive privilege"),
        ("credential_reuse", "Credential reuse"),
        ("host_posture", "Host posture"),
        ("tier_violations", "Tier boundary violations"),
        ("sensitive_resource_reachability", "Sensitive resource reachability"),
        ("blast_radius", "Blast radius"),
        ("attack_paths", "Attack paths"),
        ("choke_points", "Choke points"),
    )
    for category, title in sections:
        findings = analysis.findings.get(category)
        if not findings:
            continue
        out.append("## {}".format(title))
        out.append("")
        if category == "attack_paths":
            for finding in findings[:10]:
                out.append("### {}".format(finding.subject))
                out.append("")
                for path in (finding.evidence.get("sample_paths") or [])[:5]:
                    rendered = " → ".join(
                        analysis.graph.label(node) for node in path["path"]
                    )
                    out.append("- `risk {:.1f}` · {} hops · {}".format(
                        path["risk"], path["length"], rendered
                    ))
                out.append("")
            continue
        if category == "choke_points":
            out.append("| Paths closed | Coverage | Edge | Action |")
            out.append("| ---: | ---: | --- | --- |")
            for finding in findings:
                edge = finding.evidence["edge"]
                out.append(
                    "| {} | {:.0%} | `{}` {} → {} | {} |".format(
                        finding.evidence["paths_closed"],
                        finding.evidence["path_coverage"],
                        edge["type"],
                        edge["src"],
                        edge["dst"],
                        finding.controls[0].action if finding.controls else "",
                    )
                )
            out.append("")
            continue
        out.append("| Risk | Score | Subject | Controls | MITRE |")
        out.append("| --- | ---: | --- | --- | --- |")
        for finding in findings[:20]:
            controls = ", ".join(control.id for control in finding.controls) or "—"
            mitre = ", ".join(finding.mitre) or "—"
            out.append(
                "| {} | {:.1f} | `{}` | {} | {} |".format(
                    _RISK_LABEL[finding.risk_level], finding.score, finding.subject, controls, mitre
                )
            )
        out.append("")

    return "\n".join(out).rstrip() + "\n"


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------


def _sarif_rules(findings: Sequence[Finding]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for finding in findings:
        rules.append(
            {
                "id": finding.id,
                "name": finding.id.replace("-", "_"),
                "shortDescription": {"text": finding.summary[:200]},
                "fullDescription": {"text": finding.summary},
                "help": {
                    "text": "; ".join(control.action for control in finding.controls)
                    or "Review the relationship and remove it if it is not required.",
                    "markdown": "\n".join(
                        "- **{}** ({}) {}".format(control.id, control.effort, control.action)
                        for control in finding.controls
                    )
                    or "Review the relationship.",
                },
                "defaultConfiguration": {
                    "level": _SEVERITY_TO_SARIF[finding.risk_level]
                },
                "properties": {
                    "tags": ["security", "attack-path", finding.category],
                    "security-severity": "{:.1f}".format(finding.score),
                    "precision": "medium",
                },
            }
        )
    return rules


def _sarif_results(analysis: Analysis) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for finding in analysis.findings.sorted():
        result: Dict[str, Any] = {
            "ruleId": finding.id,
            "level": _SEVERITY_TO_SARIF[finding.risk_level],
            "message": {"text": finding.summary},
            "partialFingerprints": {"apfFindingId": finding.id},
            "properties": {
                "category": finding.category,
                "target": finding.target,
                "score": round(finding.score, 2),
                "riskLevel": finding.risk_level,
                "controls": [control.id for control in finding.controls],
            },
        }
        locations = _sarif_locations(analysis, finding)
        if locations:
            result["locations"] = locations
        results.append(result)
    return results


def _sarif_locations(analysis: Analysis, finding: Finding) -> List[Dict[str, Any]]:
    payload = (
        analysis.graph.accounts.get(finding.target)
        or analysis.graph.hosts.get(finding.target)
        or analysis.graph.shares.get(finding.target)
        or analysis.graph.groups.get(finding.target)
    )
    if not payload:
        return []
    name = payload.get("name") or payload.get("path") or finding.target
    return [
        {
            "logicalLocations": [
                {"fullyQualifiedName": str(name), "kind": "resource"}
            ]
        }
    ]


def _sarif_document(analysis: Analysis, results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    findings = list(analysis.findings.sorted())
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "attack-path-finder",
                        "informationUri": "https://github.com/noahv10fox-byte/attack-path-finder",
                        "version": analysis.version,
                        "rules": _sarif_rules(findings),
                    }
                },
                "automationDetails": {"id": "attack-path-finder/{}".format(analysis.profile.name)},
                "results": list(results),
                "properties": {
                    "feed": analysis.feed.source,
                    "worstRisk": analysis.findings.worst(),
                },
            }
        ],
    }


def _analysis_sarif(
    analysis: Analysis, waivers: Optional[WaiverOutcome] = None
) -> Dict[str, Any]:
    results = _sarif_results(analysis)
    document = _sarif_document(analysis, results)
    if waivers is None:
        return document
    suppressed = 0
    for result in results:
        waiver = waivers.waived.get(result["ruleId"])
        if waiver is None:
            continue
        suppressed += 1
        # SARIF has first-class suppressions: GitHub code scanning keeps the
        # alert visible but out of the failing set, with the justification shown.
        result["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": waiver.reason,
                "properties": {
                    "owner": waiver.owner,
                    "expires": waiver.expires,
                    "ticket": waiver.ticket,
                    "tool": "attack-path-finder",
                },
            }
        ]
    run_properties = document["runs"][0]["properties"]
    run_properties["suppressedFindings"] = suppressed
    run_properties["expiredWaivers"] = [waiver.id for waiver in waivers.expired]
    run_properties["unusedWaivers"] = [waiver.id for waiver in waivers.unused]
    return document


def _diff_sarif(diff: DiffResult) -> Dict[str, Any]:
    """Only regressions are reported, so a PR annotation means 'this got worse'."""
    after = diff.after
    new_findings = []
    for category in after.findings.categories():
        for entry in diff.findings.get(category, {}).get("added", []):
            finding = next(
                (f for f in after.findings.get(category) if f.id == entry["id"]), None
            )
            if finding is not None:
                new_findings.append(finding)
    findings = list(new_findings)
    document = _sarif_document(after, _sarif_results_for(after, findings))
    document["runs"][0]["properties"]["verdict"] = diff.summary.get("verdict")
    return document


def _sarif_results_for(analysis: Analysis, findings: Sequence[Finding]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for finding in findings:
        result: Dict[str, Any] = {
            "ruleId": finding.id,
            "level": _SEVERITY_TO_SARIF[finding.risk_level],
            "message": {"text": finding.summary},
            "partialFingerprints": {"apfFindingId": finding.id},
            "properties": {
                "category": finding.category,
                "target": finding.target,
                "score": round(finding.score, 2),
                "regression": True,
            },
        }
        locations = _sarif_locations(analysis, finding)
        if locations:
            result["locations"] = locations
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Diff rendering
# ---------------------------------------------------------------------------


def _diff_text(diff: DiffResult) -> str:
    summary = diff.summary
    lines: List[str] = []
    lines.append("=" * 78)
    lines.append("ATTACK PATH FINDER — posture change report")
    lines.append("=" * 78)
    lines.append("before : {}".format(diff.before.feed.source or "<memory>"))
    lines.append("after  : {}".format(diff.after.feed.source or "<memory>"))
    lines.append(
        "verdict: {} (risk index {} -> {}, delta {:+d})".format(
            summary["verdict"].upper(),
            summary["risk_index_before"],
            summary["risk_index_after"],
            summary["risk_index_delta"],
        )
    )
    lines.append(
        "edges  : +{} / -{} / ~{}   findings: +{} / -{}   paths: +{} / -{}".format(
            summary["edges_added"],
            summary["edges_removed"],
            summary["edges_changed"],
            summary["findings_added"],
            summary["findings_removed"],
            summary["paths_opened"],
            summary["paths_closed"],
        )
    )
    lines.append("")

    if diff.scores:
        lines.append("Score changes")
        lines.append("-------------")
        rows = [
            (
                "{:+.1f}".format(change["delta"]) if change["delta"] is not None else "n/a",
                "{} -> {}".format(change["before"], change["after"]),
                change["node"],
                change["reason"],
            )
            for change in diff.scores[:15]
        ]
        lines.append(_table(("DELTA", "SCORE", "NODE", "WHY"), rows))
        if len(diff.scores) > 15:
            lines.append("... {} more".format(len(diff.scores) - 15))
        lines.append("")

    for title, key in (
        ("Edges added", "added"),
        ("Edges removed", "removed"),
    ):
        items = diff.edges.get(key) or []
        if not items:
            continue
        lines.append(title)
        lines.append("-" * len(title))
        for edge in items[:10]:
            lines.append(
                "  {:<22} {} -> {}{}".format(
                    edge["type"],
                    edge["src"],
                    edge["dst"],
                    "  ({})".format(edge["via"]) if edge.get("via") else "",
                )
            )
        if len(items) > 10:
            lines.append("  ... {} more".format(len(items) - 10))
        lines.append("")

    new_findings = [
        finding
        for category in diff.findings
        for finding in diff.findings[category]["added"]
    ]
    if new_findings:
        lines.append("New findings")
        lines.append("------------")
        rows = [
            (
                _RISK_LABEL.get(finding["risk_level"], finding["risk_level"].upper()),
                str(finding["score"]),
                finding["subject"],
                finding["summary"],
            )
            for finding in new_findings[:15]
        ]
        lines.append(_table(("RISK", "SCORE", "SUBJECT", "WHY"), rows))
        if len(new_findings) > 15:
            lines.append("... {} more".format(len(new_findings) - 15))
        lines.append("")

    closed = [
        finding
        for category in diff.findings
        for finding in diff.findings[category]["removed"]
    ]
    if closed:
        lines.append("Resolved findings")
        lines.append("-----------------")
        for finding in closed[:15]:
            lines.append("  {}  {}".format(finding["id"], finding["summary"]))
        if len(closed) > 15:
            lines.append("  ... {} more".format(len(closed) - 15))
        lines.append("")

    if diff.paths["by_start"]:
        lines.append("Path changes")
        lines.append("------------")
        for _start, entry in list(diff.paths["by_start"].items())[:15]:
            lines.append(
                "  {}: {} closed, {} opened, {} still present".format(
                    entry["subject"],
                    entry["closed_count"],
                    entry["opened_count"],
                    entry["persisted_count"],
                )
            )
            for path in entry["closed"][:3]:
                lines.append("    closed: {}".format(" -> ".join(path["path"])))
            for path in entry["opened"][:3]:
                lines.append("    opened: {}".format(" -> ".join(path["path"])))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _diff_markdown(diff: DiffResult) -> str:
    summary = diff.summary
    verdict = summary["verdict"]
    emoji = {"improved": "✅", "regressed": "⚠️", "mixed": "➖", "unchanged": "➖"}.get(
        verdict, "➖"
    )
    out: List[str] = []
    out.append("# Posture change report")
    out.append("")
    out.append("## {} {}".format(emoji, verdict.capitalize()))
    out.append("")
    out.append("| | before | after |")
    out.append("| --- | ---: | ---: |")
    out.append(
        "| Risk index | {} | {} |".format(
            summary["risk_index_before"], summary["risk_index_after"]
        )
    )
    out.append(
        "| Worst risk | {} | {} |".format(
            summary["worst_risk_before"], summary["worst_risk_after"]
        )
    )
    out.append("| Findings added | — | {} |".format(summary["findings_added"]))
    out.append("| Findings resolved | — | {} |".format(summary["findings_removed"]))
    out.append("")
    out.append(
        "Edges: **+{}** / **-{}** / ~{}  ·  Findings: **+{}** / **-{}**  ·  "
        "Paths: **+{}** / **-{}**".format(
            summary["edges_added"],
            summary["edges_removed"],
            summary["edges_changed"],
            summary["findings_added"],
            summary["findings_removed"],
            summary["paths_opened"],
            summary["paths_closed"],
        )
    )
    out.append("")

    if diff.scores:
        out.append("## Score changes")
        out.append("")
        out.append("| Delta | Before → after | Node | Why |")
        out.append("| ---: | --- | --- | --- |")
        for change in diff.scores[:25]:
            out.append(
                "| {:+.1f} | {} → {} | `{}` | {} |".format(
                    float(change["delta"] or 0),
                    change["before"],
                    change["after"],
                    change["node"],
                    change["reason"].replace("|", "\\|"),
                )
            )
        out.append("")

    if diff.edges.get("added"):
        out.append("## Edges added")
        out.append("")
        for edge in diff.edges["added"][:25]:
            out.append(
                "- `{}` {} → {}".format(edge["type"], edge["src"], edge["dst"])
            )
        out.append("")
    if diff.edges.get("removed"):
        out.append("## Edges removed")
        out.append("")
        for edge in diff.edges["removed"][:25]:
            out.append(
                "- `{}` {} → {}".format(edge["type"], edge["src"], edge["dst"])
            )
        out.append("")

    new_findings = [
        finding for category in diff.findings for finding in diff.findings[category]["added"]
    ]
    if new_findings:
        out.append("## New findings")
        out.append("")
        out.append("| Risk | Score | Subject | Finding |")
        out.append("| --- | ---: | --- | --- |")
        for finding in new_findings[:25]:
            out.append(
                "| {} | {} | `{}` | {} |".format(
                    _RISK_LABEL.get(finding["risk_level"], finding["risk_level"]),
                    finding["score"],
                    finding["subject"],
                    finding["summary"].replace("|", "\\|"),
                )
            )
        out.append("")

    resolved = [
        finding
        for category in diff.findings
        for finding in diff.findings[category]["removed"]
    ]
    if resolved:
        out.append("## Resolved findings")
        out.append("")
        for finding in resolved[:25]:
            out.append("- `{}` {}".format(finding["id"], finding["summary"]))
        out.append("")

    return "\n".join(out).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Remediation plan
# ---------------------------------------------------------------------------


def render_plan(plan: Any, fmt: str = "text") -> str:
    if fmt == "json":
        return _as_json(plan.to_dict())
    if fmt == "markdown":
        return _plan_markdown(plan)
    if fmt == "html":
        return _plan_html(plan)
    return _plan_text(plan)


def _plan_text(plan: Any) -> str:
    lines: List[str] = []
    lines.append("=" * 78)
    lines.append("ATTACK PATH FINDER — remediation plan")
    lines.append("=" * 78)
    lines.append("targets  : {}".format(", ".join(plan.targets) or "none"))
    lines.append("starts   : {} identities".format(len(plan.starts)))
    lines.append(
        "paths    : {} initially, {} closed ({:.0%}), {} remaining".format(
            plan.initial_paths,
            plan.initial_paths - plan.remaining_paths,
            plan.closed_fraction,
            plan.remaining_paths,
        )
    )
    lines.append("complete : {}".format("yes" if plan.complete else "no"))
    lines.append("")
    if not plan.steps:
        lines.append("No paths to close: nothing to plan.")
        lines.append("")
        return "\n".join(lines)

    lines.append("Steps")
    lines.append("-----")
    for step in plan.steps:
        lines.append(
            "{}. [{:<18}] {} -> {}   closes {} path(s), {} left".format(
                step.index,
                step.unit,
                step.source,
                step.destination,
                step.paths_closed,
                step.paths_remaining,
            )
        )
        if len(step.edges) > 1:
            lines.append(
                "   affects {} edges on the same object".format(len(step.edges))
            )
        lines.append("   {}".format(step.action))
    lines.append("")
    if plan.residual_paths:
        lines.append("Residual paths after the plan")
        lines.append("-----------------------------")
        for path in plan.residual_paths[:5]:
            lines.append(
                "  risk {:.1f}  {}".format(path["risk"], " -> ".join(path["path"]))
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _plan_markdown(plan: Any) -> str:
    out: List[str] = []
    out.append("# Remediation plan")
    out.append("")
    out.append(
        "**{} paths** initially · **{} closed ({:.0%})** · **{} remaining**".format(
            plan.initial_paths,
            plan.initial_paths - plan.remaining_paths,
            plan.closed_fraction,
            plan.remaining_paths,
        )
    )
    out.append("")
    out.append(
        "Targets: {}  \nStarts: {} identities".format(
            ", ".join("`{}`".format(t) for t in plan.targets) or "—",
            len(plan.starts),
        )
    )
    out.append("")
    if not plan.steps:
        out.append("No paths to close: nothing to plan.")
        return "\n".join(out).rstrip() + "\n"
    out.append("| # | Change | Edges | Paths closed | Remaining | Action |")
    out.append("| ---: | --- | ---: | ---: | ---: | --- |")
    for step in plan.steps:
        out.append(
            "| {} | `{}` {} → {} | {} | {} | {} | {} |".format(
                step.index,
                step.unit,
                step.source,
                step.destination,
                len(step.edges),
                step.paths_closed,
                step.paths_remaining,
                step.action,
            )
        )
    out.append("")
    if plan.residual_paths:
        out.append("## Residual paths")
        out.append("")
        for path in plan.residual_paths[:5]:
            out.append(
                "- `risk {:.1f}` {}".format(
                    path["risk"], " → ".join("`{}`".format(n) for n in path["path"])
                )
            )
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _plan_html(plan: Any) -> str:
    rows = []
    for step in plan.steps:
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{} → {}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                step.index, step.unit, _html_escape(step.source), _html_escape(step.destination),
                len(step.edges), step.paths_closed, step.paths_remaining,
            )
        )
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Plan</title>"
        "<style>body{{font-family:system-ui,sans-serif;margin:2rem}}table{{border-collapse:collapse;width:100%}}"
        "th,td{{border:1px solid #ccc;padding:.4rem;text-align:left}}</style></head><body>"
        "<h1>Remediation plan</h1><p>{} paths initially · {} closed · {} remaining (complete: {})</p>"
        "<table><tr><th>#</th><th>Change</th><th>Target</th><th>Edges</th><th>Closed</th><th>Remaining</th></tr>{}</table></body></html>"
    ).format(plan.initial_paths, plan.initial_paths - plan.remaining_paths, plan.remaining_paths,
             "yes" if plan.complete else "no", "".join(rows))


# ---------------------------------------------------------------------------
# Node dossier
# ---------------------------------------------------------------------------


def render_explain(dossier: Mapping[str, Any], fmt: str = "text") -> str:
    if fmt == "json":
        return _as_json(dossier)
    if fmt == "markdown":
        return _explain_markdown(dossier)
    if fmt == "html":
        return _explain_html(dossier)
    return _explain_text(dossier)


def _explain_lines(dossier: Mapping[str, Any]) -> List[str]:
    lines: List[str] = []
    score = dossier["score"]
    lines.append(
        "{} ({})".format(dossier["label"], dossier["kind"])
    )
    lines.append(
        "id      : {}   tier: {}".format(dossier["node"], dossier["tier"])
    )
    lines.append(
        "score   : {:.1f} / 10   risk: {}".format(score["score"], score["risk_level"])
    )
    if score.get("factors"):
        lines.append(
            "factors : {}".format(
                "  ".join(
                    "{}={}".format(name, value)
                    for name, value in sorted(score["factors"].items())
                    if value
                )
                or "none"
            )
        )
    if score.get("reasons"):
        lines.append("reasons : {}".format("; ".join(score["reasons"])))
    if dossier.get("attributes"):
        lines.append(
            "attrs   : {}".format(
                "  ".join(
                    "{}={}".format(key, value)
                    for key, value in sorted(dossier["attributes"].items())
                )
            )
        )
    if dossier.get("groups"):
        lines.append(
            "groups  : {}".format(", ".join(g["name"] for g in dossier["groups"]))
        )
    lines.append("")

    if dossier["outbound"]:
        lines.append(
            "Can act on ({} edge(s))".format(dossier["stats"]["outbound_edges"])
        )
        lines.append("-------------------------")
        for edge in dossier["outbound"]:
            lines.append(
                "  {:<22} -> {:<28} {}".format(
                    edge["type"], edge["peer_label"], edge.get("via", "")
                )
            )
        lines.append("")
    if dossier["inbound"]:
        lines.append(
            "Acted on by ({} edge(s))".format(dossier["stats"]["inbound_edges"])
        )
        lines.append("--------------------------")
        for edge in dossier["inbound"]:
            lines.append(
                "  {:<22} <- {:<28} {}".format(
                    edge["type"], edge["peer_label"], edge.get("via", "")
                )
            )
        lines.append("")

    if dossier["reach"]:
        header = (
            "Reachable sensitive targets"
            if dossier["kind"] == "account"
            else "Identities that can reach this node"
        )
        lines.append(header)
        lines.append("-" * len(header))
        for entry in dossier["reach"][:15]:
            label = entry.get("label") or entry.get("account")
            lines.append(
                "  {:<32} {} hop(s){}".format(
                    label,
                    entry["hops"],
                    "  score {}".format(entry["score"]) if "score" in entry else "",
                )
            )
        lines.append("")

    if dossier["paths"]:
        lines.append("Top routes")
        lines.append("----------")
        for path in dossier["paths"][:5]:
            lines.append(
                "  risk {:<5} {}".format(
                    path["risk"], " -> ".join(path["path"])
                )
            )
        lines.append("")

    if dossier["choke_points"]:
        lines.append("Cheapest cuts for these routes")
        lines.append("-------------------------------")
        for choke in dossier["choke_points"]:
            edge = choke["edge"]
            lines.append(
                "  {} -> {}  closes {} of {}  ({})".format(
                    edge["src"],
                    edge["dst"],
                    choke["paths_closed"],
                    choke["total_paths"],
                    choke["action"],
                )
            )
        lines.append("")

    if dossier["controls"]:
        lines.append("Controls")
        lines.append("--------")
        for control in dossier["controls"]:
            lines.append(
                "  [{}] {}".format(control["id"], control["action"])
            )
        lines.append("")
    return lines


def _explain_text(dossier: Mapping[str, Any]) -> str:
    header = [
        "=" * 78,
        "ATTACK PATH FINDER — node dossier",
        "=" * 78,
    ]
    return "\n".join(header + _explain_lines(dossier)).rstrip() + "\n"


def _explain_html(dossier: Mapping[str, Any]) -> str:
    score = dossier["score"]
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Dossier</title>"
        "<style>body{{font-family:system-ui,sans-serif;margin:2rem}}table{{border-collapse:collapse}}"
        "th,td{{border:1px solid #ccc;padding:.4rem;text-align:left}}</style></head><body>"
        "<h1>{}</h1><p><code>{}</code> · {} · tier {} · score {:.1f} ({})</p>"
        "<h2>Reasons</h2><p>{}</p>"
        "<h2>Controls</h2><ul>{}</ul></body></html>"
    ).format(
        _html_escape(dossier.get("label")),
        _html_escape(dossier.get("node")),
        _html_escape(dossier.get("kind")),
        _html_escape(dossier.get("tier")),
        float(score.get("score", 0.0)),
        _html_escape(score.get("risk_level")),
        _html_escape("; ".join(score.get("reasons") or [])) or "none",
        "".join(
            "<li><strong>{}</strong> — {}</li>".format(_html_escape(c["id"]), _html_escape(c["action"]))
            for c in dossier.get("controls", [])
        ) or "<li>none</li>",
    )


def _explain_markdown(dossier: Mapping[str, Any]) -> str:
    score = dossier["score"]
    out: List[str] = []
    out.append("# {} (`{}`)".format(dossier["label"], dossier["node"]))
    out.append("")
    out.append("| | |")
    out.append("| --- | --- |")
    out.append("| Kind | `{}` |".format(dossier["kind"]))
    out.append("| Tier | {} |".format(dossier["tier"]))
    out.append(
        "| Score | {:.1f} / 10 · **{}** |".format(score["score"], score["risk_level"])
    )
    if score.get("reasons"):
        out.append("| Reasons | {} |".format("; ".join(score["reasons"])))
    out.append("| Edges | {} in / {} out |".format(
        dossier["stats"]["inbound_edges"], dossier["stats"]["outbound_edges"]
    ))
    out.append("")

    if dossier["outbound"]:
        out.append("## Can act on")
        out.append("")
        out.append("| Edge | Target | Via |")
        out.append("| --- | --- | --- |")
        for edge in dossier["outbound"][:25]:
            out.append(
                "| `{}` | `{}` | {} |".format(
                    edge["type"], edge["peer_label"], edge.get("via", "")
                )
            )
        out.append("")
    if dossier["inbound"]:
        out.append("## Acted on by")
        out.append("")
        out.append("| Edge | Source | Via |")
        out.append("| --- | --- | --- |")
        for edge in dossier["inbound"][:25]:
            out.append(
                "| `{}` | `{}` | {} |".format(
                    edge["type"], edge["peer_label"], edge.get("via", "")
                )
            )
        out.append("")

    if dossier["paths"]:
        out.append("## Top routes")
        out.append("")
        for path in dossier["paths"][:5]:
            out.append(
                "- `risk {:.1f}` {}".format(
                    path["risk"], " → ".join("`{}`".format(n) for n in path["path"])
                )
            )
        out.append("")

    if dossier["choke_points"]:
        out.append("## Cheapest cuts")
        out.append("")
        out.append("| Edge | Closes | Action |")
        out.append("| --- | ---: | --- |")
        for choke in dossier["choke_points"]:
            edge = choke["edge"]
            out.append(
                "| `{}` {} → {} | {} of {} | {} |".format(
                    edge["type"],
                    edge["src"],
                    edge["dst"],
                    choke["paths_closed"],
                    choke["total_paths"],
                    choke["action"],
                )
            )
        out.append("")

    if dossier["controls"]:
        out.append("## Controls")
        out.append("")
        for control in dossier["controls"]:
            out.append("- **{}** — {}".format(control["id"], control["action"]))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


# ---------------------------------------------------------------------------
# What-if simulation
# ---------------------------------------------------------------------------


def render_simulation(simulation: Any, fmt: str = "text") -> str:
    if fmt == "json":
        return _as_json(simulation.to_dict())
    if fmt == "sarif":
        return _as_json(_diff_sarif(simulation.diff))
    changes: List[str] = []
    for change in simulation.changes:
        status = "applied" if change.applied else "REJECTED"
        changes.append(
            "  [{}] {:<20} {} — {}".format(status, change.kind, change.target, change.detail)
        )
    header = [
        "=" * 78,
        "ATTACK PATH FINDER — what-if simulation",
        "=" * 78,
        "changes applied: {}".format(
            sum(1 for c in simulation.changes if c.applied)
        ),
        "changes rejected: {}".format(len(simulation.rejected)),
        "",
    ] + changes + [""]

    if fmt == "markdown":
        out = ["# What-if simulation", "", "| Status | Change | Target | Detail |",
               "| --- | --- | --- | --- |"]
        for change in simulation.changes:
            out.append(
                "| {} | `{}` | `{}` | {} |".format(
                    "applied" if change.applied else "rejected",
                    change.kind,
                    change.target,
                    change.detail,
                )
            )
        out.append("")
        out.append(_diff_markdown(simulation.diff))
        return "\n".join(out)

    return "\n".join(header) + _diff_text(simulation.diff)
