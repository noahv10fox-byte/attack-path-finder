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

from .analysis import analyze
from .diffing import diff_feeds
from .errors import ApfError, FeedError, ProfileError
from .feed import Feed, load_feed, validate_feed
from .graph import Edge, MobilityGraph, Path, PathResult
from .models import Finding, FindingSet
from .scoring import ScoringProfile

__version__ = "1.0.0"

__all__ = [
    "ApfError",
    "Edge",
    "Feed",
    "FeedError",
    "Finding",
    "FindingSet",
    "MobilityGraph",
    "Path",
    "PathResult",
    "ProfileError",
    "ScoringProfile",
    "__version__",
    "analyze",
    "diff_feeds",
    "load_feed",
    "validate_feed",
]
