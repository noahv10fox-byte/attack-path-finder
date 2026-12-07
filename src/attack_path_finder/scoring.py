"""Weighting, thresholds and the single scoring override point.

Scores are deliberately *explainable*: every point is attributed to a named
factor, and the output carries both the total and the factor breakdown. That
makes the number reviewable by somebody who did not write the tool, and it
makes a score change in the diff traceable to the field that caused it.

Two layers of extensibility:

* **Data** — a JSON profile changes any weight, threshold or limit without
  touching code (``apf profile --write`` produces a starting file).
* **Code** — :meth:`ScoringProfile.score_account` and
  :meth:`ScoringProfile.score_host` are the only two methods to override when a
  field is not expressible as a weight (for example "adminCount set but no
  recent logon"). Everything else calls into them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .errors import ProfileError

RISK_LEVELS: Tuple[str, ...] = ("low", "medium", "high", "critical")
"""Ordered from least to most severe; ``--fail-on`` compares by index."""

DEFAULT_PROFILE: Dict[str, Any] = {
    "version": 1,
    "name": "default",
    "weights": {
        "account": {
            "privileged": 3.0,
            "no_mfa": 2.0,
            "high_privilege_group": 2.0,
            "credential_reuse": 2.0,
            "delegation": 1.0,
            "tier0": 2.0,
            "service_account": 1.0,
            "no_recent_logon": 0.0,
        },
        "host": {
            "local_admin_accounts": 2.0,
            "exposed_rdp": 2.0,
            "exposed_smb": 1.0,
            "exposed_winrm": 1.0,
            "stored_creds_files": 2.0,
            "gpo_weaknesses": 1.0,
            "tier0": 2.0,
            "many_reachable_accounts": 0.0,
        },
    },
    "edge_weights": {
        "member_of": 0.5,
        "member_of_privileged": 2.0,
        "nested_group": 0.5,
        "can_reach_host": {"rdp": 2.0, "smb": 1.5, "winrm": 1.5, "other": 1.0},
        "local_admin_on": 3.0,
        "can_access_share": {"read": 1.0, "none": 0.2},
        "can_access_share_default": 1.5,
        "can_access_share_sensitive_bonus": 0.5,
        "admin_access_share": 2.0,
        "acl_control": 2.5,
    },
    "thresholds": {
        "account_finding": 5.0,
        "host_finding": 3.0,
        "medium": 4.0,
        "high": 7.0,
        "critical": 9.0,
    },
    "limits": {
        "max_depth": 8,
        "max_paths_per_start": 250,
        "max_expansions": 200000,
        "choke_points": 10,
    },
}

PROFILE_KEYS = frozenset(
    ("version", "name", "description", "weights", "edge_weights", "thresholds", "limits")
)


@dataclass(frozen=True)
class Score:
    """A node score with its provenance."""

    score: float
    reasons: Tuple[str, ...] = ()
    factors: Mapping[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": round(self.score, 2),
            "reasons": list(self.reasons),
            "factors": {k: round(v, 2) for k, v in self.factors.items()},
        }


def _merge(base: Dict[str, Any], override: Mapping[str, Any]) -> Dict[str, Any]:
    """Deep-merge a profile over the defaults, validating types on the way."""
    result = json.loads(json.dumps(base))
    for key, value in override.items():
        if key not in result:
            result[key] = value
        elif isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


class ScoringProfile:
    """Weights, thresholds and limits. Immutable by convention."""

    def __init__(self, data: Optional[Mapping[str, Any]] = None) -> None:
        base = json.loads(json.dumps(DEFAULT_PROFILE))
        if data is None:
            merged = base
        else:
            unknown = sorted(set(data) - PROFILE_KEYS)
            if unknown:
                raise ProfileError(
                    "profile has unknown top-level keys: {}".format(", ".join(unknown))
                )
            if data.get("version", 1) != 1:
                raise ProfileError(
                    "unsupported profile version {!r}; this release understands version 1".format(
                        data.get("version")
                    )
                )
            merged = _merge(base, data)
        self._data = merged
        self._validate(merged)

    # -- construction ------------------------------------------------------

    @classmethod
    def default(cls) -> ScoringProfile:
        return cls(None)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScoringProfile:
        return cls(data)

    @classmethod
    def load(cls, path: str | Path) -> ScoringProfile:
        file_path = Path(path)
        if not file_path.is_file():
            raise ProfileError("scoring profile not found: {}".format(file_path))
        try:
            data = json.loads(file_path.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as exc:
            raise ProfileError(
                "scoring profile is not valid JSON (line {}): {}".format(exc.lineno, exc.msg)
            ) from exc
        if not isinstance(data, dict):
            raise ProfileError("scoring profile root must be a JSON object")
        return cls(data)

    def _validate(self, data: Mapping[str, Any]) -> None:
        for section in ("weights", "edge_weights"):
            value = data.get(section)
            if not isinstance(value, dict):
                raise ProfileError("profile.{} must be an object".format(section))
        for group, weights in data["weights"].items():
            if group not in ("account", "host"):
                raise ProfileError(
                    "profile.weights has unknown group {!r}; expected 'account' or 'host'".format(
                        group
                    )
                )
            self._validate_weights(weights, "weights.{}".format(group))
        self._validate_weights(data["edge_weights"], "edge_weights")
        thresholds = data.get("thresholds")
        if not isinstance(thresholds, dict):
            raise ProfileError("profile.thresholds must be an object")
        self._validate_weights(thresholds, "thresholds")
        for name in ("account_finding", "host_finding"):
            if name not in thresholds:
                raise ProfileError("profile.thresholds.{} is required".format(name))
        limits = data.get("limits")
        if not isinstance(limits, dict):
            raise ProfileError("profile.limits must be an object")
        for name in ("max_depth", "max_paths_per_start", "max_expansions", "choke_points"):
            value = limits.get(name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ProfileError(
                    "profile.limits.{} must be a non-negative integer".format(name)
                )
        if limits["max_depth"] < 1:
            raise ProfileError("profile.limits.max_depth must be at least 1")

    @staticmethod
    def _validate_weights(weights: Any, where: str) -> None:
        if not isinstance(weights, dict):
            raise ProfileError("profile.{} must be an object".format(where))
        for name, value in weights.items():
            if isinstance(value, dict):
                ScoringProfile._validate_weights(value, "{}.{}".format(where, name))
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ProfileError(
                    "profile.{}.{} must be a number, got {}".format(
                        where, name, type(value).__name__
                    )
                )
            if value < 0:
                raise ProfileError("profile.{}.{} must not be negative".format(where, name))

    # -- data access -------------------------------------------------------

    @property
    def name(self) -> str:
        return str(self._data.get("name") or "default")

    @property
    def limits(self) -> Mapping[str, int]:
        return self._data["limits"]

    @property
    def thresholds(self) -> Mapping[str, float]:
        return self._data["thresholds"]

    def weight(self, group: str, name: str) -> float:
        """Weight for ``name`` inside ``weights.<group>``; 0 when undefined."""
        return float(self._data["weights"].get(group, {}).get(name, 0.0))

    def weight_names(self, group: str) -> Tuple[str, ...]:
        return tuple(sorted(self._data["weights"].get(group, {})))

    def edge_weight(self, kind: str, key: Optional[str] = None) -> float:
        """Weight for an edge type, optionally refined by a protocol/permission."""
        value = self._data["edge_weights"].get(kind)
        if isinstance(value, dict):
            if key is None:
                raise ProfileError(
                    "edge weight {!r} needs a key; expected one of {}".format(
                        kind, sorted(value)
                    )
                )
            if key in value:
                return float(value[key])
            fallback = self._data["edge_weights"].get("{}_default".format(kind))
            if isinstance(fallback, (int, float)):
                return float(fallback)
            return 1.0
        if value is None:
            return 1.0
        return float(value)

    def risk_level(self, score: float, *, kind: str = "account") -> str:
        """Band a 0-10 score. ``kind`` is accepted for API compatibility.

        The reporting gates (``account_finding``, ``host_finding``) decide
        *whether* something is reported; the bands below decide how loudly.
        """
        thresholds = self._data["thresholds"]
        if score >= thresholds.get("critical", 9.0):
            return "critical"
        if score >= thresholds.get("high", 7.0):
            return "high"
        if score >= thresholds.get("medium", 4.0):
            return "medium"
        return "low"

    def to_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(self._data))

    def with_limits(self, **overrides: Optional[int]) -> ScoringProfile:
        """Return a copy with exploration limits overridden (CLI flags)."""
        data = self.to_dict()
        for key, value in overrides.items():
            if value is None:
                continue
            if key not in data["limits"]:
                raise ProfileError("unknown limit {!r}".format(key))
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ProfileError("limit {!r} must be a positive integer".format(key))
            data["limits"][key] = value
        return ScoringProfile(data)

    # -- the override point ------------------------------------------------

    def score_account(self, account_id: str, account: Mapping[str, Any],
                      graph: Any) -> Score:
        """Score one identity.

        Override this (subclass and pass the instance to the graph) when your AD
        export carries something that is not a simple weighted field. Keep the
        factor names stable so diffs stay readable.
        """
        factors: Dict[str, float] = {}
        reasons: List[str] = []

        if account.get("is_admin") or account.get("ticket_granting"):
            reasons.append("privileged identity")
        if not account.get("mfa"):
            reasons.append(
                "no MFA" if account.get("mfa") is False else "MFA state not confirmed"
            )
        groups = graph.high_privilege_groups_for(account_id)
        if groups:
            reasons.append("member of high-privilege group(s): {}".format(", ".join(groups)))
        if account.get("reused_credentials"):
            reasons.append("credential reuse observed")
        if account.get("can_delegate"):
            reasons.append("can delegate (high-value target)")
        if account.get("tier") == 0 and not account.get("is_readonly"):
            reasons.append("tier-0 identity")
        if account.get("type") == "service_account":
            reasons.append("service account (often non-interactive, shared secret)")
        if account.get("mfa") is None and account.get("type") == "service_account":
            reasons.append("MFA state unknown for a non-interactive identity")

        factors["privileged"] = (
            self.weight("account", "privileged")
            if (account.get("is_admin") or account.get("ticket_granting"))
            else 0.0
        )
        # Missing or unknown MFA is scored as absent on purpose: in a posture
        # review, an unproven control is not a control.
        factors["no_mfa"] = 0.0 if account.get("mfa") else self.weight("account", "no_mfa")
        factors["high_privilege_group"] = (
            self.weight("account", "high_privilege_group") if groups else 0.0
        )
        factors["credential_reuse"] = (
            self.weight("account", "credential_reuse")
            if account.get("reused_credentials")
            else 0.0
        )
        factors["delegation"] = (
            self.weight("account", "delegation") if account.get("can_delegate") else 0.0
        )
        factors["tier0"] = (
            self.weight("account", "tier0")
            if account.get("tier") == 0 and not account.get("is_readonly")
            else 0.0
        )
        factors["service_account"] = (
            self.weight("account", "service_account")
            if account.get("type") == "service_account"
            else 0.0
        )

        return Score(_clamp(sum(factors.values())), tuple(reasons), factors)

    def score_host(self, host_id: str, host: Mapping[str, Any], graph: Any) -> Score:
        """Score one host. Same rules as :meth:`score_account`."""
        factors: Dict[str, float] = {}
        reasons: List[str] = []

        local_admins = host.get("local_admin_accounts") or []
        if local_admins:
            reasons.append("local admin accounts present: {}".format(len(local_admins)))
        if host.get("exposed_rdp"):
            reasons.append("RDP exposed")
        if host.get("exposed_smb"):
            reasons.append("SMB exposed")
        if host.get("exposed_winrm"):
            reasons.append("WinRM exposed")
        if host.get("stored_creds_files"):
            reasons.append("stored credentials/config files found (authorized scan)")
        if host.get("gpo_weaknesses"):
            reasons.append("GPO/policy weaknesses present")
        if host.get("tier") == 0:
            reasons.append("tier-0 host")
        reachable = host.get("reachable_accounts") or []
        if len(reachable) >= 3:
            reasons.append("reachable by {} identities".format(len(reachable)))

        factors["local_admin_accounts"] = (
            self.weight("host", "local_admin_accounts") if local_admins else 0.0
        )
        factors["exposed_rdp"] = (
            self.weight("host", "exposed_rdp") if host.get("exposed_rdp") else 0.0
        )
        factors["exposed_smb"] = (
            self.weight("host", "exposed_smb") if host.get("exposed_smb") else 0.0
        )
        factors["exposed_winrm"] = (
            self.weight("host", "exposed_winrm") if host.get("exposed_winrm") else 0.0
        )
        factors["stored_creds_files"] = (
            self.weight("host", "stored_creds_files") if host.get("stored_creds_files") else 0.0
        )
        factors["gpo_weaknesses"] = (
            self.weight("host", "gpo_weaknesses") if host.get("gpo_weaknesses") else 0.0
        )
        factors["tier0"] = (
            self.weight("host", "tier0") if host.get("tier") == 0 else 0.0
        )
        factors["many_reachable_accounts"] = (
            self.weight("host", "many_reachable_accounts") if len(reachable) >= 3 else 0.0
        )

        return Score(_clamp(sum(factors.values())), tuple(reasons), factors)


def _clamp(value: float) -> float:
    """Scores are a 0-10 risk scale; keep custom weights inside it."""
    return max(0.0, min(10.0, float(value)))
