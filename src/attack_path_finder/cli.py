"""Command line interface.

Exit codes are part of the contract, so this can gate a pipeline:

* ``0`` — analysis completed and nothing met the failure threshold
* ``1`` — analysis completed but findings (or a regression) met the threshold
* ``2`` — the feed, the profile, or the arguments were unusable

No command writes outside the path you give it, and nothing reaches the network.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional, Sequence, Set

from ._version import __version__
from .analysis import analyze
from .convert import SUPPORTED_SOURCES, convert
from .diffing import diff_feeds
from .errors import ApfError, FeedError, ProfileError
from .explain import explain
from .feed import Feed, load_feed, validate_feed
from .findings import resolve_starts, resolve_targets
from .graph import MobilityGraph
from .graph_export import DEFAULT_MAX_NODES
from .graph_export import FORMATS as GRAPH_FORMATS
from .graph_export import render as render_graph
from .plan import DEFAULT_MAX_STEPS, build_plan, plan_removals
from .report import (
    FORMATS,
    render_analysis,
    render_diff,
    render_explain,
    render_plan,
    render_simulation,
)
from .scoring import DEFAULT_PROFILE, RISK_LEVELS, ScoringProfile
from .simulate import PatchError, apply_patches, simulate
from .waivers import (
    apply_waivers,
    describe,
    load_waivers,
    worst_active,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

PROG = "apf"

_BANNER = (
    " \u2588\u2588\u2588   \u2588\u2588\u2588  \u2588\u2588\u2588   \u2588\u2588\u2588\u2588  \u2588\u2588\u2588\u2588  \u2588\u2588\u2588\u2588   \u2588\u2588\u2588  \u2588\u2588\u2588\u2588   \u2588\u2588   \u2588\u2588\u2588  \n"
    "\u2588       \u2588   \u2588  \u2588  \u2588     \u2588  \u2588  \u2588     \u2588     \u2588  \u2588  \u2588  \u2588   \u2588   \n"
    "\u2588       \u2588   \u2588\u2588\u2588   \u2588\u2588\u2588   \u2588\u2588\u2588    \u2588\u2588   \u2588\u2588\u2588   \u2588\u2588\u2588\u2588   \u2588   \n"
    "\u2588       \u2588   \u2588  \u2588  \u2588     \u2588 \u2588   \u2588        \u2588  \u2588     \u2588  \u2588   \u2588   \n"
    " \u2588\u2588\u2588   \u2588\u2588\u2588  \u2588\u2588\u2588   \u2588\u2588\u2588\u2588  \u2588  \u2588  \u2588\u2588\u2588\u2588  \u2588\u2588\u2588   \u2588     \u2588  \u2588  \u2588\u2588\u2588  \n"
    "\n"
    "dev by 15yrs old student.\n"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Attack Path Finder — if an attacker has X, what can they reach? "
            "Posture modelling over authorized AD/asset/scan exports."
        ),
        epilog=(
            "Exit codes: 0 clean, 1 threshold met, 2 unusable input. "
            "Examples: 'apf run examples/posture.json', "
            "'apf diff before.json after.json', 'apf validate feed.json --strict'."
        ),
    )
    parser.add_argument("--version", action="version", version=_version_string())
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="analyse one posture feed")
    run.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    _add_analysis_args(run)
    _add_output_args(run)
    run.add_argument(
        "--fail-on",
        choices=("none",) + RISK_LEVELS,
        default="none",
        help="exit 1 when a finding at or above this level exists (default: none)",
    )
    run.add_argument(
        "--suppress",
        metavar="FILE",
        help=(
            "dated risk-acceptance waivers (JSON); live waivers are annotated and "
            "excluded from --fail-on, expired ones are not"
        ),
    )
    run.add_argument(
        "--baseline",
        metavar="FILE",
        help=(
            "previous run output (JSON); exit 1 when new findings appear that "
            "were not in the baseline"
        ),
    )

    diff = sub.add_parser("diff", help="compare two posture feeds")
    diff.add_argument("before", help="earlier posture feed")
    diff.add_argument("after", help="later posture feed")
    _add_analysis_args(diff)
    _add_output_args(diff)
    diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="exit 1 when the comparison verdict is 'regressed'",
    )

    plan = sub.add_parser("plan", help="propose the smallest set of changes that closes the routes")
    plan.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    _add_analysis_args(plan)
    _add_limited_output_args(plan, ("text", "json", "markdown", "html"))
    plan.add_argument(
        "--max-steps",
        type=int,
        default=DEFAULT_MAX_STEPS,
        metavar="N",
        help="maximum number of changes in the plan (default: {})".format(DEFAULT_MAX_STEPS),
    )
    plan.add_argument(
        "--apply",
        metavar="PATH",
        help=(
            "write the feed with every step applied, then verify the result "
            "closes what the plan predicted"
        ),
    )
    plan.add_argument(
        "--fail-if-residual",
        action="store_true",
        help="exit 1 when routes survive the plan",
    )

    sim = sub.add_parser("simulate", help="what-if: apply changes to a copy and diff")
    sim.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    _add_analysis_args(sim)
    _add_output_args(sim)
    sim.add_argument(
        "--remove",
        action="append",
        default=[],
        metavar="TYPE:SRC->DST",
        help="remove one edge, e.g. member_of:u-user->g-finance (repeatable)",
    )
    sim.add_argument(
        "--mfa",
        action="append",
        default=[],
        metavar="ACCOUNT",
        help="treat MFA as enforced for this identity (repeatable)",
    )
    sim.add_argument(
        "--disable-service",
        action="append",
        default=[],
        metavar="HOST:SERVICE",
        help="disable rdp/smb/winrm on a host (repeatable)",
    )
    sim.add_argument(
        "--remove-member",
        action="append",
        default=[],
        metavar="PRINCIPAL:GROUP",
        help="remove a direct group membership (repeatable)",
    )
    sim.add_argument(
        "--save-patched",
        metavar="PATH",
        help="write the simulated posture as a feed you can re-run or commit",
    )
    sim.add_argument(
        "--require-improvement",
        action="store_true",
        help="exit 1 unless the simulation verdict is 'improved'",
    )

    explain_parser = sub.add_parser(
        "explain", help="full dossier for one identity, host, group or share"
    )
    explain_parser.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    explain_parser.add_argument("node", nargs="?", help="id to explain (omit with --all)")
    explain_parser.add_argument(
        "--all",
        action="store_true",
        help="explain every account and host with a high or critical score",
    )
    explain_parser.add_argument(
        "--target",
        "--targets",
        dest="targets",
        action="append",
        default=[],
        metavar="ID",
        help="sensitive resource to trace toward (repeatable)",
    )
    explain_parser.add_argument("--profile", metavar="FILE", help="scoring profile JSON")
    _add_limited_output_args(explain_parser, ("text", "json", "markdown", "html"))

    waiver_parser = sub.add_parser(
        "waivers", help="validate a risk-acceptance file and show what has expired"
    )
    waiver_parser.add_argument("file", help="waiver JSON file")
    waiver_parser.add_argument(
        "--format",
        "-f",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    waiver_parser.add_argument("--output", "-o", metavar="PATH", help="write the report here")
    waiver_parser.add_argument(
        "--quiet", "-q", action="store_true", help="no status line on stderr"
    )
    waiver_parser.add_argument(
        "--fail-on-expired",
        action="store_true",
        help="exit 1 when any waiver has passed its expiry date",
    )

    graph_parser = sub.add_parser("graph", help="export the posture graph as DOT, Mermaid or JSON")
    graph_parser.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    _add_analysis_args(graph_parser)
    graph_parser.add_argument(
        "--format",
        "-f",
        choices=GRAPH_FORMATS,
        default="dot",
        help="diagram format (default: dot)",
    )
    graph_parser.add_argument("--output", "-o", metavar="PATH", help="write the graph here")
    graph_parser.add_argument("--quiet", "-q", action="store_true", help="no status line on stderr")
    graph_parser.add_argument(
        "--focus",
        metavar="ID",
        help="export the neighbourhood of this node instead of the whole graph",
    )
    graph_parser.add_argument(
        "--depth",
        type=int,
        default=2,
        metavar="N",
        help="how many hops around --focus to keep (default: 2)",
    )
    graph_parser.add_argument(
        "--max-nodes",
        type=int,
        default=DEFAULT_MAX_NODES,
        metavar="N",
        help="refuse to draw more than this many nodes (default: {})".format(DEFAULT_MAX_NODES),
    )

    validate = sub.add_parser("validate", help="check a feed without analysing it")
    validate.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    validate.add_argument("--strict", action="store_true", help="treat warnings as errors")
    validate.add_argument("--format", choices=("text", "json"), default="text")

    stats = sub.add_parser("stats", help="print inventory and graph counts")
    stats.add_argument("feed", help="posture feed JSON, or '-' for stdin")
    stats.add_argument("--format", choices=("text", "json"), default="text")
    stats.add_argument("--profile", metavar="FILE", help="scoring profile JSON")

    profile = sub.add_parser("profile", help="print or write a scoring profile")
    profile.add_argument("--write", metavar="PATH", help="write the default profile here")
    profile.add_argument("--format", choices=("json",), default="json")

    merge_parser = sub.add_parser("merge", help="combine two posture feeds into one")
    merge_parser.add_argument("left", help="first posture feed")
    merge_parser.add_argument("right", help="second posture feed")
    merge_parser.add_argument("--output", "-o", metavar="PATH", help="write the merged feed here")
    merge_parser.add_argument("--quiet", "-q", action="store_true", help="no status line on stderr")

    convert_parser = sub.add_parser(
        "convert", help="convert a third-party export into a posture feed"
    )
    convert_parser.add_argument("source", choices=SUPPORTED_SOURCES, help="export format")
    convert_parser.add_argument("input", help="path to the export JSON, or '-' for stdin")
    convert_parser.add_argument("--output", "-o", metavar="PATH", help="write the feed here")
    convert_parser.add_argument("--report", metavar="PATH", help="write the conversion report here")
    convert_parser.add_argument(
        "--quiet", "-q", action="store_true", help="no status line on stderr"
    )

    comp = sub.add_parser("completions", help="print a shell completion script")
    comp.add_argument("shell", choices=("bash", "zsh", "fish"), help="target shell")

    init = sub.add_parser("init", help="write a starter posture feed you can fill in")
    init.add_argument(
        "--output",
        "-o",
        metavar="PATH",
        default="posture.json",
        help="where to write the feed (default: posture.json)",
    )
    init.add_argument(
        "--force",
        action="store_true",
        help="overwrite the output file if it already exists",
    )
    init.add_argument("--quiet", "-q", action="store_true", help="no status line on stderr")

    return parser


def _add_analysis_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--start",
        action="append",
        default=[],
        metavar="ID",
        help="identity to trace paths from (repeatable; default: every non-readonly account)",
    )
    parser.add_argument(
        "--target",
        "--targets",
        dest="targets",
        action="append",
        default=[],
        metavar="ID",
        help="sensitive resource or privileged group (repeatable; default: feed's sensitive set)",
    )
    parser.add_argument("--profile", metavar="FILE", help="scoring profile JSON")
    parser.add_argument("--strict", action="store_true", help="treat feed warnings as errors")
    parser.add_argument("--max-depth", type=int, metavar="N", help="maximum path length")
    parser.add_argument(
        "--max-paths", type=int, metavar="N", help="maximum paths kept per start identity"
    )
    parser.add_argument(
        "--max-expansions",
        type=int,
        metavar="N",
        help="global node-expansion budget for path search",
    )
    parser.add_argument(
        "--crown-jewel",
        "--crown-jewels",
        dest="crown_jewels",
        action="append",
        default=[],
        metavar="ID",
        help="mark a host/share/group/account as a crown jewel (repeatable)",
    )
    parser.add_argument(
        "--assume-breach",
        "--breach",
        dest="assume_breach",
        action="append",
        default=[],
        metavar="ID",
        help="model an assumed-breach scenario starting from this identity or host (repeatable)",
    )


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    _add_limited_output_args(parser, FORMATS)


def _add_limited_output_args(parser: argparse.ArgumentParser, formats: Sequence[str]) -> None:
    parser.add_argument(
        "--format",
        "-f",
        choices=tuple(formats),
        default=None,
        help="output format (default: text, or inferred from --output)",
    )
    parser.add_argument("--output", "-o", metavar="PATH", help="write the report here")
    parser.add_argument("--quiet", "-q", action="store_true", help="no status line on stderr")


def _version_string() -> str:
    return "{} {}".format(PROG, __version__)


def _resolve_format(args: argparse.Namespace) -> str:
    if getattr(args, "format", None):
        return str(args.format)
    output = getattr(args, "output", None)
    if output:
        suffix = Path(output).suffix.lower()
        if suffix == ".json":
            return "json"
        if suffix in (".md", ".markdown"):
            return "markdown"
        if suffix == ".sarif":
            return "sarif"
        if suffix in (".html", ".htm"):
            return "html"
    return "text"


def _load_profile(args: argparse.Namespace) -> ScoringProfile:
    profile = ScoringProfile.load(args.profile) if args.profile else ScoringProfile.default()
    return profile.with_limits(
        max_depth=getattr(args, "max_depth", None),
        max_paths_per_start=getattr(args, "max_paths", None),
        max_expansions=getattr(args, "max_expansions", None),
    )


def _write_output(text: str, path: Optional[str], quiet: bool) -> None:
    if path:
        target = Path(path)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        # newline="" keeps the report byte-identical across platforms.
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        if not quiet:
            print("wrote {}".format(target), file=sys.stderr)
        return
    try:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    except BrokenPipeError:  # pragma: no cover - depends on the consumer
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _fail_threshold(level: str) -> Optional[int]:
    if level == "none":
        return None
    return RISK_LEVELS.index(level)


def _report(analysis: Any, args: argparse.Namespace, waivers: Any = None) -> int:
    text = render_analysis(analysis, _resolve_format(args), waivers)
    _write_output(text, getattr(args, "output", None), bool(getattr(args, "quiet", False)))
    threshold = _fail_threshold(getattr(args, "fail_on", "none"))
    if threshold is None:
        return EXIT_OK
    # A gate fails on what is still *active*: a live waiver is an accepted risk,
    # an expired one is not, which is the whole point of dating an exception.
    worst = worst_active(analysis.findings.flat(), waivers)
    if worst is not None and RISK_LEVELS.index(worst) >= threshold:
        return EXIT_FINDINGS
    return EXIT_OK


def _load_waivers_arg(args: argparse.Namespace) -> Any:
    path = getattr(args, "suppress", None)
    return load_waivers(path) if path else None


def _cmd_run(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    profile = _load_profile(args)
    waivers = _load_waivers_arg(args)
    validation = validate_feed(feed, strict=args.strict)
    analysis = analyze(
        feed,
        profile,
        starts=args.start,
        targets=args.targets,
        crown_jewels=getattr(args, "crown_jewels", None) or [],
        assumed_breach=getattr(args, "assume_breach", None) or [],
        validation=validation,
        strict=args.strict,
    )
    outcome = apply_waivers(analysis.findings.flat(), waivers) if waivers is not None else None
    code = _report(analysis, args, outcome)
    # Baseline comparison: new findings not present in the baseline fail the gate.
    baseline_path = getattr(args, "baseline", None)
    if baseline_path:
        baseline_ids = set()
        try:
            raw_text = Path(baseline_path).read_text(encoding="utf-8-sig")
            baseline = json.loads(raw_text)
        except (OSError, ValueError) as exc:
            print("error: cannot read baseline: {}".format(exc), file=sys.stderr)
            return EXIT_USAGE
        # Saved report: has a "findings" key.
        if isinstance(baseline, dict) and "findings" in baseline:
            bfindings = baseline.get("findings")
            if isinstance(bfindings, dict):
                for category, items in bfindings.items():
                    if not isinstance(items, list):
                        print(
                            "error: invalid baseline: findings category {!r} must be a list".format(
                                category
                            ),
                            file=sys.stderr,
                        )
                        return EXIT_USAGE
                    for item in items:
                        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                            print(
                                "error: invalid baseline: each finding must be an object with a string id",
                                file=sys.stderr,
                            )
                            return EXIT_USAGE
                        baseline_ids.add(item["id"])
            elif isinstance(bfindings, list):
                for item in bfindings:
                    if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                        print(
                            "error: invalid baseline: each finding must be an object with a string id",
                            file=sys.stderr,
                        )
                        return EXIT_USAGE
                    baseline_ids.add(item["id"])
            else:
                print(
                    "error: invalid baseline: 'findings' must be a list or object",
                    file=sys.stderr,
                )
                return EXIT_USAGE
        else:
            # Posture feed: analyze it to derive finding ids.
            try:
                baseline_feed = load_feed(baseline_path)
                baseline_analysis = analyze(
                    baseline_feed,
                    profile,
                    starts=getattr(args, "start", None),
                    targets=getattr(args, "targets", None),
                    crown_jewels=getattr(args, "crown_jewels", None) or [],
                    assumed_breach=getattr(args, "assume_breach", None) or [],
                    strict=args.strict,
                )
            except (ApfError, OSError, ValueError) as exc:
                print("error: cannot analyze baseline feed: {}".format(exc), file=sys.stderr)
                return EXIT_USAGE
            baseline_outcome = (
                apply_waivers(baseline_analysis.findings.flat(), waivers)
                if waivers is not None
                else None
            )
            baseline_ids = {
                f.id
                for f in (
                    baseline_analysis.findings.flat()
                    if baseline_outcome is None
                    else [
                        x
                        for x in baseline_analysis.findings.flat()
                        if not baseline_outcome.is_suppressed(x.id)
                    ]
                )
            }
        from .waivers import active_findings

        current_active = active_findings(analysis.findings.flat(), outcome)
        current_ids = {f.id for f in current_active}
        new_ids = current_ids - baseline_ids
        if new_ids:
            print(
                "baseline: {} new finding(s): {}".format(len(new_ids), ", ".join(sorted(new_ids))),
                file=sys.stderr,
            )
            code = EXIT_FINDINGS
    return code


def _cmd_diff(args: argparse.Namespace) -> int:
    before = load_feed(args.before)
    after = load_feed(args.after)
    profile = _load_profile(args)
    validation = (
        validate_feed(before, strict=args.strict),
        validate_feed(after, strict=args.strict),
    )
    result = diff_feeds(
        before,
        after,
        profile,
        starts=args.start,
        targets=args.targets,
        crown_jewels=getattr(args, "crown_jewels", None) or [],
        assumed_breach=getattr(args, "assume_breach", None) or [],
        strict=args.strict,
        validation=validation,
    )
    text = render_diff(result, _resolve_format(args))
    _write_output(text, getattr(args, "output", None), bool(getattr(args, "quiet", False)))
    if args.fail_on_regression and result.summary["verdict"] == "regressed":
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_plan(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    profile = _load_profile(args)
    validate_feed(feed, strict=args.strict).raise_for_errors()
    graph = MobilityGraph(feed, profile)

    starts = resolve_starts(graph, args.start)
    targets = resolve_targets(graph, args.targets)
    # Assumed-breach entry points override the default start set.
    from .findings import resolve_assumed_breach

    breach = resolve_assumed_breach(graph, getattr(args, "assume_breach", None) or [])
    if breach:
        starts = breach
    results = graph.all_paths(starts, targets)
    plan = build_plan(
        graph,
        starts,
        targets,
        max_steps=max(1, args.max_steps),
        profile=profile,
        results=results,
    )
    _write_output(
        render_plan(plan, _resolve_format(args)),
        getattr(args, "output", None),
        bool(getattr(args, "quiet", False)),
    )

    if args.apply:
        code = _apply_plan(args, feed, profile, plan, starts, targets)
        if code != EXIT_OK:
            return code

    if args.fail_if_residual and plan.remaining_paths:
        return EXIT_FINDINGS
    return EXIT_OK


def _apply_plan(
    args: argparse.Namespace,
    feed: Feed,
    profile: ScoringProfile,
    plan: Any,
    starts: Sequence[str],
    targets: Set[str],
) -> int:
    """Write the patched feed and prove the plan closes what it promised.

    The plan is a prediction over a model; the patched feed is that model run
    again from scratch. Comparing the two catches a planner regression in the
    same command that produces the artifact, which is worth the extra analysis.
    """
    specs = plan_removals(plan)
    patched, changes = apply_patches(feed, remove_edges=specs)
    target = Path(args.apply)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(patched.to_dict(), indent=2, sort_keys=True) + "\n")
    if not args.quiet:
        print("wrote {}".format(target), file=sys.stderr)

    rejected = [change for change in changes if not change.applied]
    for change in rejected:
        print(
            "could not apply {} {}: {}".format(change.kind, change.target, change.detail),
            file=sys.stderr,
        )

    verify_graph = MobilityGraph(patched, profile)
    actual = sum(len(result.paths) for result in verify_graph.all_paths(starts, targets).values())
    if actual != plan.remaining_paths:
        print(
            "plan verification failed: predicted {} residual path(s), the patched "
            "feed yields {}".format(plan.remaining_paths, actual),
            file=sys.stderr,
        )
        return EXIT_FINDINGS
    if not args.quiet:
        print(
            "verified: patched feed has {} residual path(s)".format(actual),
            file=sys.stderr,
        )
    if rejected:
        return EXIT_USAGE
    return EXIT_OK


def _cmd_simulate(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    profile = _load_profile(args)
    try:
        simulation = simulate(
            feed,
            profile,
            remove_edges=args.remove,
            enforce_mfa_accounts=args.mfa,
            disabled_services=args.disable_service,
            removed_memberships=args.remove_member,
            starts=args.start,
            targets=args.targets,
            strict=args.strict,
        )
    except PatchError as exc:
        print("simulation error: {}".format(exc), file=sys.stderr)
        return EXIT_USAGE

    _write_output(
        render_simulation(simulation, _resolve_format(args)),
        getattr(args, "output", None),
        bool(getattr(args, "quiet", False)),
    )
    if args.save_patched:
        target = Path(args.save_patched)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        patched_feed = simulation.patched_feed
        if patched_feed is None:
            print("error: simulation produced no patched feed", file=sys.stderr)
            return EXIT_USAGE
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(patched_feed.to_dict(), indent=2, sort_keys=True) + "\n")
        if not args.quiet:
            print("wrote {}".format(target), file=sys.stderr)
    if simulation.rejected:
        # A change the tool could not apply means the answer describes a
        # different scenario than the one that was asked for: say so loudly.
        return EXIT_USAGE
    if args.require_improvement:
        verdict = simulation.diff.summary["verdict"] if simulation.diff else "unchanged"
        if verdict != "improved":
            return EXIT_FINDINGS
    return EXIT_OK


def _cmd_explain(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    profile = _load_profile(args)
    validate_feed(feed, strict=False).raise_for_errors()
    graph = MobilityGraph(feed, profile)
    fmt = _resolve_format(args)

    if args.all:
        # Explain every account/host that scores high or critical, in one pass.
        nodes = sorted(
            node_id
            for node_id in list(graph.accounts) + list(graph.hosts)
            if graph.score(node_id).score >= 7.0
        )
        if not nodes:
            print("no high or critical nodes to explain", file=sys.stderr)
            return EXIT_OK
        dossiers = []
        for node_id in nodes:
            try:
                dossier = explain(graph, node_id, profile=profile, targets=args.targets)
            except KeyError:
                continue
            dossiers.append(dossier)
        if fmt == "json":
            import json as _json

            text = _json.dumps([d for d in dossiers], indent=2, default=str)
        else:
            text = "\n".join(render_explain(d, fmt) for d in dossiers)
        _write_output(
            text,
            getattr(args, "output", None),
            bool(getattr(args, "quiet", False)),
        )
        return EXIT_OK

    if not args.node:
        print("error: provide a node id or --all", file=sys.stderr)
        return EXIT_USAGE
    try:
        dossier = explain(graph, args.node, profile=profile, targets=args.targets)
    except KeyError:
        print(
            "error: no entity with id {!r} in {}".format(args.node, feed.source or "the feed"),
            file=sys.stderr,
        )
        return EXIT_USAGE
    _write_output(
        render_explain(dossier, fmt),
        getattr(args, "output", None),
        bool(getattr(args, "quiet", False)),
    )
    return EXIT_OK


def _cmd_graph(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    profile = _load_profile(args)
    validate_feed(feed, strict=False).raise_for_errors()
    graph = MobilityGraph(feed, profile)
    try:
        text = render_graph(
            graph,
            args.format,
            focus=args.focus,
            depth=max(0, args.depth),
            max_nodes=max(1, args.max_nodes),
        )
    except KeyError as exc:
        print(
            "error: no entity with id {!r} in this feed".format(exc.args[0]),
            file=sys.stderr,
        )
        return EXIT_USAGE
    except ValueError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return EXIT_USAGE
    _write_output(text, args.output, args.quiet)
    return EXIT_OK


def _cmd_waivers(args: argparse.Namespace) -> int:
    waivers = load_waivers(args.file)
    rows = describe(waivers)
    expired = [row for row in rows if row["expired"]]
    if args.format == "json":
        payload = {
            "file": args.file,
            "total": len(rows),
            "expired": len(expired),
            "waivers": rows,
        }
        _write_output(
            json.dumps(payload, indent=2, ensure_ascii=False),
            args.output,
            args.quiet,
        )
    else:
        lines = ["file    : {}".format(args.file)]
        lines.append("result  : {} waiver(s), {} expired".format(len(rows), len(expired)))
        for row in rows:
            status = "EXPIRED" if row["expired"] else "ok"
            if not row["expired"] and row["days_left"] is not None:
                status = "{}d left".format(row["days_left"])
            lines.append(
                "  {:<10} {:<34} {:<10} {}".format(
                    status,
                    row["id"],
                    row["expires"] or "never",
                    row["reason"],
                )
            )
        _write_output("\n".join(lines) + "\n", args.output, args.quiet)
    if args.fail_on_expired and expired:
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_validate(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    result = validate_feed(feed, strict=args.strict)
    if args.format == "json":
        _write_output(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), None, True)
    else:
        lines = ["feed    : {}".format(feed.source or "<memory>")]
        counts = feed.counts()
        lines.append(
            "sections: accounts={accounts} hosts={hosts} groups={groups} shares={shares}".format(
                **counts
            )
        )
        lines.append(
            "result  : {} error(s), {} warning(s)".format(len(result.errors), len(result.warnings))
        )
        for issue in result.issues:
            lines.append("  [{:<7}] {:<22} {}".format(issue.severity, issue.code, issue.message))
        _write_output("\n".join(lines) + "\n", None, True)
    return EXIT_OK if result.ok else EXIT_USAGE


def _cmd_stats(args: argparse.Namespace) -> int:
    feed = load_feed(args.feed)
    validate_feed(feed).raise_for_errors()
    profile = ScoringProfile.load(args.profile) if args.profile else ScoringProfile.default()
    graph = MobilityGraph(feed, profile)
    stats = graph.stats()
    if args.format == "json":
        payload = dict(stats, feed=feed.counts(), source=feed.source)
        _write_output(json.dumps(payload, indent=2, ensure_ascii=False), None, True)
        return EXIT_OK

    lines = ["feed      : {}".format(feed.source or "<memory>")]
    lines.append(
        "inventory : accounts={accounts} hosts={hosts} groups={groups} shares={shares}".format(
            **feed.counts()
        )
    )
    lines.append("edges     : {}".format(stats["edges"]))
    for name, count in stats["edges_by_type"].items():
        lines.append("  {:<22} {}".format(name, count))
    if stats["isolated_nodes"]:
        lines.append(
            "isolated  : {} node(s) with no relationship".format(len(stats["isolated_nodes"]))
        )
        for node in stats["isolated_nodes"][:10]:
            lines.append("  {}".format(node))
    _write_output("\n".join(lines) + "\n", None, True)
    return EXIT_OK


def _cmd_profile(args: argparse.Namespace) -> int:
    payload = json.dumps(DEFAULT_PROFILE, indent=2, ensure_ascii=False) + "\n"
    if args.write:
        _write_output(payload, args.write, False)
    else:
        _write_output(payload, None, True)
    return EXIT_OK


STARTER_FEED = """{
  "_comment": "Starter posture feed. Replace the fictional objects below with your own export.",
  "metadata": {
    "organization": "Example Corp",
    "collected_at": "2026-01-01",
    "sources": ["AD export", "CMDB export", "share ACL report"],
    "scope": "corp.example.internal"
  },
  "accounts": [
    {"id": "u-example", "name": "example.user", "type": "domain_user", "tier": 2, "mfa": false}
  ],
  "hosts": [
    {"id": "h-example", "name": "FILE01", "os": "Windows Server 2022", "tier": 1,
     "exposed_smb": true, "reachable_accounts": ["u-example"], "reachable_via": ["smb"]}
  ],
  "groups": [
    {"id": "g-example", "name": "EXAMPLE GROUP", "is_high_privilege": false, "members": []}
  ],
  "shares": [
    {"id": "s-example", "path": "\\\\FILE01\\\\example", "host": "h-example",
     "allowed_accounts": ["u-example"], "permissions": "read", "sensitive": true}
  ]
}
"""


def _cmd_convert(args: argparse.Namespace) -> int:
    import json as _json
    import sys as _sys

    if args.input == "-":
        try:
            raw = _sys.stdin.read()
        except (OSError, UnicodeError) as exc:
            print("error: {}".format(exc), file=_sys.stderr)
            return EXIT_USAGE
    else:
        try:
            raw = Path(args.input).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            print("error: {}".format(exc), file=_sys.stderr)
            return EXIT_USAGE
    if args.source == "csv":
        payload = raw
    else:
        try:
            payload = _json.loads(raw)
        except _json.JSONDecodeError as exc:
            print("error: invalid JSON: {}".format(exc), file=_sys.stderr)
            return EXIT_USAGE
        except (RecursionError, ValueError) as exc:
            print("error: invalid JSON: {}".format(exc), file=_sys.stderr)
            return EXIT_USAGE
    try:
        feed, report = convert(args.source, payload)
    except (ValueError, TypeError) as exc:
        print("error: {}".format(exc), file=_sys.stderr)
        return EXIT_USAGE
    text = _json.dumps(feed.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.output:
        target = Path(args.output)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        if not args.quiet:
            print("wrote {}".format(target), file=_sys.stderr)
    else:
        _write_output(text, None, True)
    if args.report:
        rtarget = Path(args.report)
        if rtarget.parent and not rtarget.parent.exists():
            rtarget.parent.mkdir(parents=True, exist_ok=True)
        with rtarget.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(_json.dumps(report.to_dict(), indent=2) + "\n")
    if not args.quiet:
        print(
            "converted: {} accounts, {} hosts, {} groups, {} shares".format(
                report.accounts, report.hosts, report.groups, report.shares
            ),
            file=_sys.stderr,
        )
    return EXIT_OK


def _cmd_completions(args: argparse.Namespace) -> int:
    commands = " ".join(sorted(_COMMANDS))
    if args.shell == "bash":
        script = (
            "_apf() {\n"
            '    local cur="${COMP_WORDS[COMP_CWORD]}"\n'
            '    COMPREPLY=( $(compgen -W "' + commands + '" -- "$cur") )\n'
            "} \n"
            "complete -F _apf apf\n"
        )
    elif args.shell == "zsh":
        zcmds = " ".join("'{}'".format(c) for c in sorted(_COMMANDS))
        script = (
            "#compdef apf\n"
            "_apf() {\n"
            "    local -a cmds\n"
            "    cmds=( " + zcmds + " )\n"
            "    _describe 'command' cmds\n"
            "} \n"
            "compdef _apf apf\n"
        )
    else:
        script = 'complete -c apf -f -a "' + commands + '"\n'
    _write_output(script, None, True)
    return EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print("error: {} already exists (use --force to overwrite)".format(target), file=sys.stderr)
        return EXIT_USAGE
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(STARTER_FEED)
    if not args.quiet:
        print("wrote {}".format(target), file=sys.stderr)
    return EXIT_OK


def _cmd_merge(args: argparse.Namespace) -> int:
    left = load_feed(args.left)
    right = load_feed(args.right)
    merged = Feed(
        accounts=list(left.accounts) + list(right.accounts),
        hosts=list(left.hosts) + list(right.hosts),
        groups=list(left.groups) + list(right.groups),
        shares=list(left.shares) + list(right.shares),
        metadata={**left.metadata, **right.metadata},
        source="{} + {}".format(left.source or "left", right.source or "right"),
    )
    result = validate_feed(merged)
    if not result.ok:
        print("error: merged feed is invalid", file=sys.stderr)
        for issue in result.errors[:20]:
            print(
                "  [{:<7}] {:<22} {}".format(issue.severity, issue.code, issue.message),
                file=sys.stderr,
            )
        return EXIT_USAGE
    text = json.dumps(merged.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.output:
        target = Path(args.output)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        if not args.quiet:
            print("wrote {}".format(target), file=sys.stderr)
    else:
        _write_output(text, None, True)
    return EXIT_OK


_COMMANDS = {
    "run": _cmd_run,
    "diff": _cmd_diff,
    "convert": _cmd_convert,
    "completions": _cmd_completions,
    "graph": _cmd_graph,
    "init": _cmd_init,
    "merge": _cmd_merge,
    "plan": _cmd_plan,
    "simulate": _cmd_simulate,
    "explain": _cmd_explain,
    "waivers": _cmd_waivers,
    "validate": _cmd_validate,
    "stats": _cmd_stats,
    "profile": _cmd_profile,
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8")
    except (ValueError, OSError):  # pragma: no cover
        pass
    if getattr(sys.stderr, "isatty", lambda: False)():
        sys.stderr.write(_BANNER)
    if hasattr(sys.stdout, "reconfigure"):
        # Reports and help text carry non-ASCII labels; keep output decodable.
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (ValueError, OSError):  # pragma: no cover - already-closed stream
            pass

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_USAGE

    if not args.command:
        parser.print_help()
        return EXIT_USAGE

    handler = _COMMANDS[args.command]
    try:
        return handler(args)
    except FeedError as exc:
        print("feed error: {}".format(exc), file=sys.stderr)
        issues = getattr(exc, "issues", None)
        if issues is not None:
            for issue in getattr(issues, "errors", [])[:20]:
                print(
                    "  [{:<7}] {:<22} {}".format(issue.severity, issue.code, issue.message),
                    file=sys.stderr,
                )
        return EXIT_USAGE
    except ProfileError as exc:
        print("profile error: {}".format(exc), file=sys.stderr)
        return EXIT_USAGE
    except ApfError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
