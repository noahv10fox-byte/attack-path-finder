"""Attack Path Finder — posture-based reachability analysis.

Given an authorized posture feed (AD objects, asset inventory, host
configuration findings, share permissions), the package builds a potential
lateral-movement graph and answers one question for every identity:

    If an attacker controls this account (or host), what can they reach?

It models configuration, not exploitation. Every edge corresponds to an access
relationship the feed asserts, so a path is a *possibility the current posture
already allows*, not a claim that it has been exercised.

Public API
----------
``load_feed`` / ``validate_feed``
    Read and validate a posture feed.
``MobilityGraph``
    Build the reachability graph and explore paths.
``ScoringProfile``
    Data-driven weighting and the single override point for scores.
``analyze``
    Produce every finding category for one feed.
``diff_feeds``
    Compare two feeds: edges, scores, findings and paths.

The package has no runtime dependencies and never opens a network connection.
"""

from __future__ import annotations

from ._version import __version__
from .analysis import analyze
from .convert import ConversionReport, convert
from .convert_csv import from_csv
from .diffing import diff_feeds
from .errors import ApfError, FeedError, ProfileError
from .explain import controls_for, explain
from .feed import Feed, ValidationResult, load_feed, validate_feed
from .graph import Edge, MobilityGraph, Path, PathResult
from .models import MITRE_TECHNIQUES, Finding, FindingSet
from .plan import Plan, PlanStep, build_plan, plan_removals, plan_summary
from .scoring import ScoringProfile
from .simulate import Change, PatchError, Simulation, simulate
from .waivers import (
    Waiver,
    WaiverOutcome,
    apply_waivers,
    load_waivers,
    parse_waivers,
)

__all__ = [
    "MITRE_TECHNIQUES",
    "ApfError",
    "Change",
    "ConversionReport",
    "Edge",
    "Feed",
    "FeedError",
    "Finding",
    "FindingSet",
    "MobilityGraph",
    "PatchError",
    "Path",
    "PathResult",
    "Plan",
    "PlanStep",
    "ProfileError",
    "ScoringProfile",
    "Simulation",
    "ValidationResult",
    "Waiver",
    "WaiverOutcome",
    "__version__",
    "analyze",
    "apply_waivers",
    "build_plan",
    "controls_for",
    "convert",
    "diff_feeds",
    "explain",
    "from_csv",
    "load_feed",
    "load_waivers",
    "parse_waivers",
    "plan_removals",
    "plan_summary",
    "simulate",
    "validate_feed",
]
