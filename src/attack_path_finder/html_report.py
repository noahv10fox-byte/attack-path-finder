"""Self-contained HTML renderer.

One file, no JavaScript, no external fonts or images, everything escaped. The
point is a report a manager can open from an email attachment, or a pull request
can link to, without a build step or a CDN — and one that is still deterministic,
so a committed HTML report only changes when the posture does.

The renderer lives apart from :mod:`attack_path_finder.report` because it has a
different job (layout rather than text formatting) and because the escaping rules
deserve to be readable in one place.
"""

from __future__ import annotations

import html
from typing import Any, List, Optional, Sequence, Tuple

from .analysis import Analysis
from .diffing import DiffResult
from .models import Finding
from .waivers import WaiverOutcome

_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px; background: #f6f7f9; color: #1c2024;
       font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 1080px; margin: 0 auto; }
h1 { font-size: 26px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 18px; margin: 36px 0 10px; padding-bottom: 6px; border-bottom: 1px solid #dfe3e8; }
p.lede { margin: 0 0 20px; color: #5a636d; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0 8px; }
.card { flex: 1 1 160px; background: #fff; border: 1px solid #e2e6ea; border-radius: 10px; padding: 14px 16px; }
.card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #6b7480; }
.card .value { font-size: 24px; font-weight: 600; margin-top: 4px; }
.meta { background: #fff; border: 1px solid #e2e6ea; border-radius: 10px; padding: 4px 0; margin: 16px 0; }
.meta div { display: flex; justify-content: space-between; gap: 16px; padding: 7px 16px; border-bottom: 1px solid #f0f2f4; font-size: 14px; }
.meta div:last-child { border-bottom: 0; }
.meta span:first-child { color: #5a636d; }
table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e6ea; border-radius: 10px; overflow: hidden; font-size: 14px; }
th { text-align: left; background: #f0f2f5; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: #4b545e; padding: 9px 12px; }
td { padding: 9px 12px; border-top: 1px solid #eef1f3; vertical-align: top; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
code { font: 13px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #f0f2f5; padding: 1px 5px; border-radius: 4px; }
.pill { display: inline-block; min-width: 68px; text-align: center; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; color: #fff; }
.critical { background: #b3261e; } .high { background: #d9480f; }
.medium { background: #b7791f; } .low { background: #5a636d; } .none { background: #6b7480; }
.note { background: #fff8e6; border: 1px solid #f0d78c; border-radius: 8px; padding: 10px 14px; margin: 10px 0; font-size: 14px; }
.accepted { color: #6b7480; font-size: 12px; margin-top: 2px; }
footer { margin-top: 40px; color: #6b7480; font-size: 12px; }
@media print { body { background: #fff; padding: 0; } .card, table, .meta { break-inside: avoid; } }
""".strip()

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{style}</style>
</head>
<body>
<main>
{body}
</main>
</body>
</html>
"""

_RISK_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}


def esc(value: Any) -> str:
    """Escape every value that came from a feed.

    Feed fields are attacker-influenced in the sense that matters here: an export
    can contain a display name like ``<script>alert(1)</script>``, and the report
    must render it as text. ``quote=True`` also protects attribute contexts.
    """
    return html.escape(str(value), quote=True)


def page(title: str, body: Sequence[str]) -> str:
    return _PAGE.format(title=esc(title), style=_STYLE, body="\n".join(body))


def pill(level: str) -> str:
    key = level if level in _RISK_LABEL else "none"
    return '<span class="pill {}">{}</span>'.format(
        key, esc(_RISK_LABEL.get(level, str(level).upper()))
    )


def cards(pairs: Sequence[Tuple[str, Any]]) -> str:
    rendered = [
        '<div class="card"><div class="label">{}</div>'
        '<div class="value">{}</div></div>'.format(esc(label), esc(value))
        for label, value in pairs
    ]
    return '<div class="cards">{}</div>'.format("".join(rendered))


def meta(pairs: Sequence[Tuple[str, Any]]) -> str:
    rows = "".join(
        "<div><span>{}</span><span>{}</span></div>".format(esc(label), esc(value))
        for label, value in pairs
    )
    return '<div class="meta">{}</div>'.format(rows)


def table(
    headers: Sequence[Tuple[str, str]], rows: Sequence[Sequence[str]]
) -> str:
    """``headers`` is (label, css-class) so numeric columns can be right-aligned."""
    head = "".join(
        '<th class="{}">{}</th>'.format(css, esc(label)) if css else "<th>{}</th>".format(esc(label))
        for label, css in headers
    )
    body = "".join(
        "<tr>{}</tr>".format(
            "".join(
                '<td class="{}">{}</td>'.format(css, cell) if css else "<td>{}</td>".format(cell)
                for (_, css), cell in zip(headers, row)
            )
        )
        for row in rows
    )
    return "<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>".format(head, body)


def _accepted(finding: Finding, waivers: Optional[WaiverOutcome]) -> str:
    if waivers is None:
        return ""
    waiver = waivers.waived.get(finding.id)
    if waiver is None:
        return ""
    until = " until {}".format(waiver.expires) if waiver.expires else ""
    return '<div class="accepted">accepted{} — {}</div>'.format(
        esc(until), esc(waiver.reason)
    )


def analysis_html(
    analysis: Analysis, waivers: Optional[WaiverOutcome] = None
) -> str:
    counts = analysis.findings.counts()
    stats = analysis.graph.stats()
    worst = analysis.findings.worst() or "none"
    body: List[str] = []

    body.append("<h1>Attack Path Finder</h1>")
    body.append(
        '<p class="lede">Posture reachability for <code>{}</code>. Every edge is a '
        "relationship the feed asserts; nothing is inferred.</p>".format(
            esc(analysis.feed.source or "<memory>")
        )
    )

    summary_cards: List[Tuple[str, Any]] = [
        ("Worst risk", worst.upper()),
        ("Findings", counts["total"]),
        ("Edges", stats["edges"]),
        ("Paths", sum(len(result.paths) for result in analysis.path_results.values())),
    ]
    if waivers is not None:
        summary_cards.append(("Suppressed", waivers.suppressed))
    body.append(cards(summary_cards))

    body.append(
        meta(
            [
                (
                    "Inventory",
                    "{accounts} accounts · {hosts} hosts · {groups} groups · "
                    "{shares} shares".format(**analysis.feed.counts()),
                ),
                ("Scoring profile", analysis.profile.name),
                (
                    "Scope",
                    "{} identities → {} targets".format(
                        len(analysis.starts), len(analysis.targets)
                    ),
                ),
                (
                    "Risk levels",
                    "critical {critical} · high {high} · medium {medium} · "
                    "low {low}".format(**counts),
                ),
            ]
        )
    )

    if analysis.validation.warnings:
        body.append(
            '<p class="note">{} feed warning(s). Run <code>apf validate</code> for '
            "detail.</p>".format(len(analysis.validation.warnings))
        )

    if waivers is not None and (waivers.suppressed or waivers.expired or waivers.unused):
        body.append("<h2>Risk acceptance</h2>")
        if waivers.waived:
            body.append(
                table(
                    [("Finding", ""), ("Reason", ""), ("Owner", ""), ("Expires", "")],
                    [
                        [
                            "<code>{}</code>".format(esc(finding_id)),
                            esc(waiver.reason),
                            esc(waiver.owner or "—"),
                            esc(waiver.expires or "never"),
                        ]
                        for finding_id, waiver in sorted(waivers.waived.items())
                    ],
                )
            )
        for waiver in waivers.expired:
            body.append(
                '<p class="note">Expired waiver <code>{}</code> (due {}) — its findings '
                "are active again.</p>".format(esc(waiver.id), esc(waiver.expires))
            )
        for waiver in waivers.unused:
            body.append(
                '<p class="note">Unused waiver <code>{}</code> matched no finding.</p>'.format(
                    esc(waiver.id)
                )
            )

    for category in analysis.findings.categories():
        findings = analysis.findings.get(category)
        if not findings:
            continue
        body.append("<h2>{}</h2>".format(esc(category.replace("_", " ").capitalize())))
        body.append(
            table(
                [("Risk", ""), ("Score", "num"), ("Subject", ""), ("Why", "")],
                [
                    [
                        pill(finding.risk_level),
                        "{:.1f}".format(finding.score),
                        "<code>{}</code>{}".format(
                            esc(finding.subject), _accepted(finding, waivers)
                        ),
                        esc(finding.summary),
                    ]
                    for finding in findings[:25]
                ],
            )
        )
        if len(findings) > 25:
            body.append(
                '<p class="lede">… {} more in this category.</p>'.format(len(findings) - 25)
            )

    choke = analysis.findings.get("choke_points")
    if choke:
        body.append("<h2>Fix these first</h2>")
        body.append(
            table(
                [("Edge", ""), ("Relationship", ""), ("Closes", "num"), ("Action", "")],
                [
                    [
                        "<code>{}</code>".format(esc(finding.evidence["edge"]["type"])),
                        "<code>{}</code> → <code>{}</code>".format(
                            esc(finding.evidence["edge"]["src"]),
                            esc(finding.evidence["edge"]["dst"]),
                        ),
                        "{} of {}".format(
                            esc(finding.evidence["paths_closed"]),
                            esc(finding.evidence["total_paths"]),
                        ),
                        esc(finding.controls[0].action if finding.controls else ""),
                    ]
                    for finding in choke
                ],
            )
        )

    body.append(
        "<footer>Generated by attack-path-finder {} · profile <code>{}</code> · "
        "read-only analysis of the exported feed.</footer>".format(
            esc(analysis.version), esc(analysis.profile.name)
        )
    )
    return page(
        "Attack Path Finder — {}".format(analysis.feed.source or "report"), body
    )


def diff_html(diff: DiffResult) -> str:
    summary = diff.summary
    verdict = str(summary.get("verdict", "unchanged"))
    body: List[str] = []

    body.append("<h1>Posture change</h1>")
    body.append(
        '<p class="lede">{} → {}</p>'.format(
            esc(diff.before.feed.source or "<before>"),
            esc(diff.after.feed.source or "<after>"),
        )
    )
    body.append(
        cards(
            [
                ("Verdict", verdict.upper()),
                (
                    "Risk index",
                    "{} → {}".format(
                        summary.get("risk_index_before"),
                        summary.get("risk_index_after"),
                    ),
                ),
                ("Edges removed", summary.get("edges_removed", 0)),
                ("Findings resolved", summary.get("findings_removed", 0)),
                ("Paths closed", summary.get("paths_closed", 0)),
            ]
        )
    )
    body.append(
        meta(
            [
                (
                    "Before worst risk",
                    str(summary.get("worst_risk_before") or "none").upper(),
                ),
                (
                    "After worst risk",
                    str(summary.get("worst_risk_after") or "none").upper(),
                ),
                (
                    "Edge changes",
                    "+{} / -{} / ~{}".format(
                        summary.get("edges_added", 0),
                        summary.get("edges_removed", 0),
                        summary.get("edges_changed", 0),
                    ),
                ),
                (
                    "Findings",
                    "+{} / -{}".format(
                        summary.get("findings_added", 0),
                        summary.get("findings_removed", 0),
                    ),
                ),
            ]
        )
    )

    removed_edges = diff.edges.get("removed", [])
    if removed_edges:
        body.append("<h2>Relationships removed</h2>")
        body.append(
            table(
                [("Edge", ""), ("Relationship", ""), ("Via", "")],
                [
                    [
                        "<code>{}</code>".format(esc(edge.get("type"))),
                        "<code>{}</code> → <code>{}</code>".format(
                            esc(edge.get("src")), esc(edge.get("dst"))
                        ),
                        esc(edge.get("via") or "—"),
                    ]
                    for edge in removed_edges[:50]
                ],
            )
        )

    if diff.scores:
        body.append("<h2>Score movement</h2>")
        body.append(
            table(
                [
                    ("Node", ""),
                    ("Before", "num"),
                    ("After", "num"),
                    ("Delta", "num"),
                ],
                [
                    [
                        "<code>{}</code>".format(esc(change.get("node"))),
                        esc(change.get("before")),
                        esc(change.get("after")),
                        esc(change.get("delta")),
                    ]
                    for change in diff.scores[:50]
                ],
            )
        )

    resolved = [
        entry
        for category in diff.findings
        for entry in diff.findings[category]["removed"]
    ]
    if resolved:
        body.append("<h2>Findings resolved</h2>")
        body.append(
            table(
                [("Risk", ""), ("Finding", ""), ("Summary", "")],
                [
                    [
                        pill(entry.get("risk_level", "")),
                        "<code>{}</code>".format(esc(entry.get("id"))),
                        esc(entry.get("summary")),
                    ]
                    for entry in resolved[:50]
                ],
            )
        )

    body.append(
        "<footer>Generated by attack-path-finder {} · deterministic output, no "
        "timestamps.</footer>".format(esc(diff.after.version))
    )
    return page("Attack Path Finder — posture change", body)


__all__ = ["analysis_html", "diff_html", "esc", "page", "pill", "table"]
