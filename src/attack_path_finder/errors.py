"""Exception hierarchy.

Everything the package raises on purpose derives from :class:`ApfError`, so a
caller can wrap a run in one ``except`` and still tell user mistakes apart from
bugs.
"""

from __future__ import annotations


class ApfError(Exception):
    """Base class for every deliberate error."""


class FeedError(ApfError):
    """The feed could not be read, parsed, or failed structural validation."""

    def __init__(self, message: str, *, issues: object = None) -> None:
        super().__init__(message)
        self.issues = issues


class ProfileError(ApfError):
    """A scoring profile file is missing, malformed, or contradictory."""


class LimitExceeded(ApfError):
    """An exploration budget was exhausted and the caller asked for hard limits."""
