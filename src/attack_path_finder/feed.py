"""Feed loading and validation.

A posture feed is *untrusted input*: it is produced by AD/LDAP queries, CMDB
exports, scanner reports and hand-maintained spreadsheets. This module treats it
as data with a schema, not as configuration:

* the file is size-capped before parsing and must be a JSON object;
* every section is a list of objects with a non-empty string ``id``;
* ids are unique, including when two ids differ only by letter case (AD is
  case-insensitive, so ``JSmith`` and ``jsmith`` are the same principal);
* every reference resolves to a known id, again case-insensitively;
* group nesting is acyclic, otherwise traversal would not terminate.

Problems are split into *errors* (the feed cannot be analysed safely) and
*warnings* (the analysis can proceed, but something looks stale or out of
scope). ``--strict`` promotes every warning to an error.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Tuple

from .errors import FeedError

MAX_FEED_BYTES = 64 * 1024 * 1024
"""Refuse anything larger; a posture export is never this big."""

MAX_ENTITIES = 250_000
"""Total entities accepted across all sections."""

SECTIONS: Tuple[str, ...] = ("accounts", "hosts", "groups", "shares")

KNOWN_TOP_LEVEL = frozenset(SECTIONS + ("metadata", "_comment", "$schema"))

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"


@dataclass(frozen=True)
class Issue:
    """One validation problem, with a stable machine-readable code."""

    code: str
    message: str
    where: str = "feed"
    severity: str = SEVERITY_ERROR

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "where": self.where,
            "message": self.message,
        }

    def __str__(self) -> str:  # pragma: no cover - formatting only
        return "[{}] {}: {}".format(self.severity, self.code, self.message)


@dataclass
class ValidationResult:
    """Errors and warnings produced by :func:`validate_feed`."""

    errors: List[Issue] = field(default_factory=list)
    warnings: List[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when nothing blocks analysis."""
        return not self.errors

    @property
    def issues(self) -> List[Issue]:
        return list(self.errors) + list(self.warnings)

    def raise_for_errors(self) -> None:
        if self.errors:
            first = self.errors[0]
            raise FeedError(
                "{} problem(s) in feed; first: {} ({})".format(
                    len(self.errors), first.message, first.code
                ),
                issues=self,
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": [i.to_dict() for i in self.errors],
            "warnings": [i.to_dict() for i in self.warnings],
        }


@dataclass
class Feed:
    """A parsed posture feed. Payloads stay plain dicts on purpose.

    Keeping every entity as a dict means real AD attributes that this version
    does not know about still reach a custom :class:`ScoringProfile` instead of
    being silently dropped by a rigid schema.
    """

    accounts: List[Dict[str, Any]] = field(default_factory=list)
    hosts: List[Dict[str, Any]] = field(default_factory=list)
    groups: List[Dict[str, Any]] = field(default_factory=list)
    shares: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    source: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "") -> Feed:
        if not isinstance(data, dict):
            raise FeedError("feed root must be a JSON object, got {}".format(type(data).__name__))
        metadata = data.get("metadata")
        extra = {k: v for k, v in data.items() if k not in KNOWN_TOP_LEVEL}
        if metadata is not None and not isinstance(metadata, dict):
            # Keep the offending value so validation can report it instead of
            # the tool pretending the metadata was simply absent.
            extra["metadata"] = metadata

        # Preserve the original value's type so validation can report a
        # non-list section (E_SECTION_TYPE) instead of silently coercing an
        # empty/malformed container into an empty list.
        def _section(key: str) -> Any:
            value = data.get(key, None)
            if value is None:
                return []
            return value

        return cls(
            accounts=_section("accounts"),
            hosts=_section("hosts"),
            groups=_section("groups"),
            shares=_section("shares"),
            metadata=metadata if isinstance(metadata, dict) else {},
            source=source,
            extra=extra,
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "accounts": list(self.accounts),
            "hosts": list(self.hosts),
            "groups": list(self.groups),
            "shares": list(self.shares),
        }
        if self.metadata:
            out["metadata"] = dict(self.metadata)
        return out

    def counts(self) -> Dict[str, int]:
        return {name: len(getattr(self, name)) for name in SECTIONS}


def load_feed(path: str | Path) -> Feed:
    """Read a feed from a file path, or from stdin when ``path == "-"``."""
    if str(path) == "-":
        raw = sys.stdin.buffer.read(MAX_FEED_BYTES + 1)
        source = "<stdin>"
    else:
        file_path = Path(path)
        if not file_path.exists():
            raise FeedError("feed not found: {}".format(file_path))
        if not file_path.is_file():
            raise FeedError("feed is not a regular file: {}".format(file_path))
        size = file_path.stat().st_size
        if size > MAX_FEED_BYTES:
            raise FeedError(
                "feed is {:.1f} MiB, above the {} MiB limit".format(
                    size / 1048576, MAX_FEED_BYTES // 1048576
                )
            )
        raw = file_path.read_bytes()
        source = str(file_path)

    if len(raw) > MAX_FEED_BYTES:
        raise FeedError("feed exceeds the {} MiB limit".format(MAX_FEED_BYTES // 1048576))

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FeedError("feed is not valid UTF-8: {}".format(exc)) from exc

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FeedError(
            "feed is not valid JSON (line {}, column {}): {}".format(exc.lineno, exc.colno, exc.msg)
        ) from exc
    except RecursionError as exc:
        # Deeply nested arrays are a cheap way to exhaust the stack in a parser.
        raise FeedError(
            "feed JSON is nested too deeply to parse safely; flatten the structure "
            "or split the export"
        ) from exc

    return Feed.from_dict(data, source=source)


def validate_feed(feed: Feed | Dict[str, Any], strict: bool = False) -> ValidationResult:
    """Validate structure and references.

    ``strict`` turns every warning into an error, which is what CI should use:
    a reference to a principal that no longer exists means the export and the
    analysis disagree about the environment.
    """
    if isinstance(feed, dict):
        feed = Feed.from_dict(feed)

    result = ValidationResult()

    def error(code: str, message: str, where: str = "feed") -> None:
        result.errors.append(Issue(code, message, where, SEVERITY_ERROR))

    def warn(code: str, message: str, where: str = "feed") -> None:
        issue = Issue(code, message, where, SEVERITY_WARNING)
        (result.errors if strict else result.warnings).append(issue)

    sections: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    total = 0
    for name in SECTIONS:
        items = getattr(feed, name)
        if not isinstance(items, list):
            error("E_SECTION_TYPE", "section '{}' must be a list".format(name), name)
            items = []
        cleaned: List[Tuple[int, Dict[str, Any]]] = []
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                error(
                    "E_ENTITY_TYPE",
                    "{}[{}] must be an object, got {}".format(name, index, type(item).__name__),
                    "{}[{}]".format(name, index),
                )
                continue
            cleaned.append((index, item))
        total += len(cleaned)
        sections[name] = cleaned

    if total > MAX_ENTITIES:
        error(
            "E_TOO_LARGE",
            "feed has {} entities, above the {} limit".format(total, MAX_ENTITIES),
        )

    known: Dict[str, Dict[str, str]] = {}
    for name in SECTIONS:
        known[name] = _collect_ids(sections[name], name, error)

    _check_metadata(feed, error)
    _check_unknown_top_level(feed, warn)
    _check_accounts(sections["accounts"], known, error, warn)
    _check_hosts(sections["hosts"], known, error, warn)
    _check_shares(sections["shares"], known, error, warn)
    _check_groups(sections["groups"], known, error, warn)
    _check_group_cycles(sections["groups"], known["groups"], error)

    return result


def _collect_ids(
    items: Iterable[Tuple[int, Dict[str, Any]]],
    section: str,
    error: Any,
) -> Dict[str, str]:
    """Map lowercase id -> canonical id, reporting duplicates and misses."""
    seen: Dict[str, str] = {}
    for index, item in items:
        raw = item.get("id")
        where = "{}[{}]".format(section, index)
        if not isinstance(raw, str) or not raw.strip():
            error("E_ID_MISSING", "{} has no non-empty string 'id'".format(where), where)
            continue
        ident = raw.strip()
        if ident != raw:
            error(
                "E_ID_WHITESPACE",
                "{} id {!r} has leading/trailing whitespace".format(where, raw),
                where,
            )
            continue
        key = ident.lower()
        if key in seen:
            error(
                "E_ID_DUPLICATE",
                "{} id {!r} collides with {!r} (ids are case-insensitive)".format(
                    where, ident, seen[key]
                ),
                where,
            )
            continue
        seen[key] = ident
    return seen


def _json_depth(value: Any, limit: int = 8) -> int:
    """Iterative maximum container depth; 0 for scalars.

    Rendering echoes metadata into reports, so an absurdly nested document would
    move the stack problem from parsing to reporting. Rejecting it at validation
    keeps every downstream ``json.dumps`` safe.
    """
    deepest = 0
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            deepest = max(deepest, depth + 1)
            if deepest > limit:
                return deepest
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, (list, tuple)):
            deepest = max(deepest, depth + 1)
            if deepest > limit:
                return deepest
            stack.extend((item, depth + 1) for item in current)
    return deepest


def _check_metadata(feed: Feed, error: Any) -> None:
    raw = feed.extra.get("metadata")
    if raw is not None and not isinstance(raw, dict):
        if _json_depth(raw) > 8:
            error(
                "E_METADATA_TOO_DEEP",
                "metadata is nested far too deeply; flatten it to 8 levels or fewer",
                "metadata",
            )
        else:
            error("E_METADATA_TYPE", "metadata must be an object", "metadata")
        return
    depth = _json_depth(feed.metadata)
    if depth > 8:
        error(
            "E_METADATA_TOO_DEEP",
            "metadata is nested {} levels deep; flatten it to 8 or fewer".format(depth),
            "metadata",
        )


def _check_unknown_top_level(feed: Feed, warn: Any) -> None:
    """Catch a misspelled section, which would otherwise analyse as empty.

    ``metadata`` is deliberately free-form: organizations put whatever
    provenance they like in it.
    """
    for key in sorted(feed.extra):
        if key.startswith(("_", "$")):
            continue
        warn(
            "W_UNKNOWN_SECTION",
            "top-level key {!r} is not a known section and will be ignored".format(key),
            key,
        )
    for name in SECTIONS:
        if not getattr(feed, name):
            warn(
                "W_SECTION_EMPTY",
                "section {!r} is missing or empty; that half of the analysis will be blank".format(
                    name
                ),
                name,
            )


def _ref(
    value: Any,
    known: Dict[str, str],
    where: str,
    field_name: str,
    error: Any,
    warn: Any,
    *,
    required: bool = False,
) -> None:
    if value is None:
        if required:
            error("E_FIELD_MISSING", "{} is missing '{}'".format(where, field_name), where)
        return
    if not isinstance(value, str):
        error(
            "E_FIELD_TYPE",
            "{}.{} must be a string id, got {}".format(where, field_name, type(value).__name__),
            where,
        )
        return
    if value.lower() not in known:
        (error if required else warn)(
            "E_UNKNOWN_REF" if required else "W_UNKNOWN_REF",
            "{}.{} references unknown id {!r}".format(where, field_name, value),
            where,
        )


def _ref_list(
    value: Any,
    known: Dict[str, str],
    where: str,
    field_name: str,
    error: Any,
    warn: Any,
) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        error(
            "E_FIELD_TYPE",
            "{}.{} must be a list of ids, got {}".format(where, field_name, type(value).__name__),
            where,
        )
        return
    for entry in value:
        _ref(entry, known, where, field_name, error, warn)


def _bool_field(item: Dict[str, Any], name: str, where: str, error: Any) -> None:
    if name in item and not isinstance(item[name], bool):
        error(
            "E_FIELD_TYPE",
            "{}.{} must be true/false, got {}".format(where, name, type(item[name]).__name__),
            where,
        )


def _tier(item: Dict[str, Any], where: str, error: Any) -> None:
    if "tier" not in item:
        return
    tier = item["tier"]
    if isinstance(tier, bool) or not isinstance(tier, int) or not 0 <= tier <= 3:
        error("E_FIELD_TYPE", "{}.tier must be an integer 0-3".format(where), where)


def _check_controlled_by(
    item: Dict[str, Any], where: str, known: Dict[str, str], error: Any, warn: Any
) -> None:
    """Validate an asserted ACL/control grant list on an entity."""
    value = item.get("controlled_by")
    if value is None:
        value = item.get("acl")
    if value is None:
        return
    if not isinstance(value, list):
        error("E_FIELD_TYPE", "{}.controlled_by must be a list".format(where), where)
        return
    principals = dict(known.get("accounts", {}))  # type: ignore[var-annotated,arg-type]
    principals.update(known.get("groups", {}))  # type: ignore[arg-type]
    for entry in value:
        if isinstance(entry, str):
            if entry.lower() not in principals:
                warn(
                    "W_UNKNOWN_REF",
                    "{}.controlled_by references unknown id {!r}".format(where, entry),
                    where,
                )
            continue
        if isinstance(entry, dict):
            principal = (
                entry.get("principal")
                or entry.get("src")
                or entry.get("account")
                or entry.get("id")
            )
            if not isinstance(principal, str):
                error(
                    "E_FIELD_TYPE",
                    "{}.controlled_by[].principal must be a string".format(where),
                    where,
                )
                continue
            if principal.lower() not in principals:
                warn(
                    "W_UNKNOWN_REF",
                    "{}.controlled_by references unknown id {!r}".format(where, principal),
                    where,
                )
            permission = entry.get("permission") or entry.get("kind") or entry.get("type")
            if permission is not None and not isinstance(permission, str):
                error(
                    "E_FIELD_TYPE",
                    "{}.controlled_by[].permission must be a string".format(where),
                    where,
                )
            continue
        error(
            "E_FIELD_TYPE",
            "{}.controlled_by entries must be strings or objects".format(where),
            where,
        )


def _check_accounts(
    items: Iterable[Tuple[int, Dict[str, Any]]], known: Any, error: Any, warn: Any
) -> None:
    for index, account in items:
        where = "accounts[{}]".format(index)
        for flag in (
            "is_admin",
            "mfa",
            "is_readonly",
            "reused_credentials",
            "can_delegate",
            "ticket_granting",
        ):
            _bool_field(account, flag, where, error)
        _tier(account, where, error)
        if "name" in account and not isinstance(account["name"], str):
            warn("W_FIELD_TYPE", "{}.name should be a string".format(where), where)
        _check_controlled_by(account, where, known, error, warn)


def _check_hosts(
    items: Iterable[Tuple[int, Dict[str, Any]]], known: Any, error: Any, warn: Any
) -> None:
    accounts = known["accounts"]
    for index, host in items:
        where = "hosts[{}]".format(index)
        for flag in (
            "exposed_rdp",
            "exposed_smb",
            "exposed_winrm",
            "stored_creds_files",
            "gpo_weaknesses",
        ):
            _bool_field(host, flag, where, error)
        _tier(host, where, error)
        _ref_list(
            host.get("reachable_accounts"), accounts, where, "reachable_accounts", error, warn
        )
        _ref_list(
            host.get("local_admin_accounts"), accounts, where, "local_admin_accounts", error, warn
        )
        _check_controlled_by(host, where, known, error, warn)
        if "reachable_via" in host:
            allowed = {"rdp", "smb", "winrm", "other"}
            via = host["reachable_via"]
            if not isinstance(via, list) or any(
                not isinstance(v, str) or v.lower() not in allowed for v in via
            ):
                error(
                    "E_FIELD_TYPE",
                    "{}.reachable_via must be a list drawn from {}".format(where, sorted(allowed)),
                    where,
                )


def _check_shares(
    items: Iterable[Tuple[int, Dict[str, Any]]], known: Any, error: Any, warn: Any
) -> None:
    for index, share in items:
        where = "shares[{}]".format(index)
        _bool_field(share, "sensitive", where, error)
        _ref_list(
            share.get("allowed_accounts"), known["accounts"], where, "allowed_accounts", error, warn
        )
        _ref_list(
            share.get("allowed_groups"), known["groups"], where, "allowed_groups", error, warn
        )
        if share.get("host") is not None:
            _ref(share["host"], known["hosts"], where, "host", error, warn)
        _check_controlled_by(share, where, known, error, warn)
        if "permissions" in share:
            perms = share["permissions"]
            allowed = {"read", "write", "read_write", "change", "full_control", "none"}
            if not isinstance(perms, str) or perms.lower() not in allowed:
                error(
                    "E_FIELD_TYPE",
                    "{}.permissions must be one of {}".format(where, sorted(allowed)),
                    where,
                )
        if not share.get("allowed_accounts") and not share.get("allowed_groups"):
            warn(
                "W_SHARE_NO_PRINCIPALS",
                "{} has neither allowed_accounts nor allowed_groups; "
                "it will not produce access edges".format(where),
                where,
            )


def _check_groups(
    items: Iterable[Tuple[int, Dict[str, Any]]], known: Any, error: Any, warn: Any
) -> None:
    members_known = dict(known["accounts"])
    members_known.update(known["groups"])
    for index, group in items:
        where = "groups[{}]".format(index)
        _bool_field(group, "is_high_privilege", where, error)
        _ref_list(group.get("members"), members_known, where, "members", error, warn)
        _check_controlled_by(group, where, known, error, warn)
        own = group.get("id")
        if isinstance(own, str):
            for member in group.get("members") or []:
                if isinstance(member, str) and member.lower() == own.lower():
                    error(
                        "E_SELF_MEMBER",
                        "{} lists itself as a member".format(where),
                        where,
                    )


def _check_group_cycles(
    items: Iterable[Tuple[int, Dict[str, Any]]],
    group_ids: Dict[str, str],
    error: Any,
) -> None:
    """Reject cyclic nesting with an iterative DFS (no recursion limits)."""
    adjacency: Dict[str, List[str]] = {}
    for _, group in items:
        own = group.get("id")
        if not isinstance(own, str):
            continue
        key = own.lower()
        children = []
        for member in group.get("members") or []:
            if isinstance(member, str) and member.lower() in group_ids:
                children.append(member.lower())
        adjacency[key] = children

    WHITE, GREY, BLACK = 0, 1, 2
    colour: Dict[str, int] = {node: WHITE for node in adjacency}
    for root in sorted(adjacency):
        if colour[root] != WHITE:
            continue
        stack: List[Tuple[str, Iterator[str]]] = [(root, iter(adjacency.get(root, ())))]
        colour[root] = GREY
        while stack:
            node, children = stack[-1]  # type: ignore[assignment]
            advanced = False
            for child in children:
                if child not in adjacency:
                    continue
                if colour[child] == GREY:
                    error(
                        "E_GROUP_CYCLE",
                        "group nesting cycle through {!r}".format(group_ids.get(child, child)),
                        "groups",
                    )
                    return
                if colour[child] == WHITE:
                    colour[child] = GREY
                    stack.append((child, iter(adjacency.get(child, ()))))
                    advanced = True
                    break
            if not advanced:
                colour[node] = BLACK
                stack.pop()


def iter_references(
    hosts: Iterable[Dict[str, Any]], shares: Iterable[Dict[str, Any]]
) -> Iterator[str]:
    """Yield every id that hosts and shares point at."""
    for host in hosts:
        yield from host.get("reachable_accounts") or []
        yield from host.get("local_admin_accounts") or []
    for share in shares:
        yield from share.get("allowed_accounts") or []
        yield from share.get("allowed_groups") or []
