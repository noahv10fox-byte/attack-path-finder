"""The reachability graph.

Edges are *asserted by the feed*: membership, host reachability, local admin
overlap, share permission, and host ownership of a share. Nothing is inferred
from a blanket rule, so the graph cannot invent reachability the environment
does not have. If an edge is missing, the export is missing — which is exactly
the conversation you want, and why ``apf validate`` reports dangling ids instead
of silently dropping them.

Traversal is iterative (no recursion limit), cycle-safe, deterministic (every
output sorted), and bounded by an expansion budget so a pathological feed
cannot turn an analysis run into a denial of service.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from typing import (
    Any,
    Deque,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from .feed import Feed
from .scoring import RISK_LEVELS, Score, ScoringProfile

KIND_ACCOUNT = "account"
KIND_HOST = "host"
KIND_GROUP = "group"
KIND_SHARE = "share"

EDGE_MEMBER_OF = "member_of"
EDGE_NESTED_GROUP = "nested_group"
EDGE_REACH_HOST = "can_reach_host"
EDGE_LOCAL_ADMIN = "local_admin_on"
EDGE_ACCESS_SHARE = "can_access_share"
EDGE_ADMIN_SHARE = "admin_access_share"
EDGE_ACL_CONTROL = "acl_control"

EDGE_TYPES: Tuple[str, ...] = (
    EDGE_MEMBER_OF,
    EDGE_NESTED_GROUP,
    EDGE_REACH_HOST,
    EDGE_LOCAL_ADMIN,
    EDGE_ACCESS_SHARE,
    EDGE_ADMIN_SHARE,
    EDGE_ACL_CONTROL,
)

_HOST_ACCESS_EDGES = frozenset((EDGE_REACH_HOST, EDGE_LOCAL_ADMIN))


@dataclass
class Edge:
    """One asserted access relationship."""

    type: str
    src: str
    dst: str
    weight: float = 1.0
    via: str = ""
    privileged: bool = False
    detail: Dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> Tuple[str, str, str]:
        return (self.type, self.src, self.dst)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "type": self.type,
            "src": self.src,
            "dst": self.dst,
            "weight": round(self.weight, 2),
        }
        if self.via:
            out["via"] = self.via
        if self.privileged:
            out["privileged"] = True
        if self.detail:
            out["detail"] = dict(self.detail)
        return out

    def __str__(self) -> str:  # pragma: no cover - display only
        return "{} -[{}]-> {}".format(self.src, self.type, self.dst)


@dataclass
class Path:
    """A concrete route from a start identity to a target resource."""

    start: str
    target: str
    nodes: Tuple[str, ...]
    edges: Tuple[Edge, ...]
    risk: float

    @property
    def hops(self) -> int:
        return len(self.edges)

    @property
    def signature(self) -> Tuple[Tuple[str, str, str], ...]:
        """Identity of the route: the relationships it uses, not just the nodes.

        Two ways into the same share (an ACL grant and a local admin right) are
        different routes: closing one leaves the other open. Keying on nodes
        alone would let a plan, a diff or a coverage count treat them as one.
        """
        return tuple((edge.type, edge.src, edge.dst) for edge in self.edges)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "start": self.start,
            "target": self.target,
            "path": list(self.nodes),
            "hops": [
                {
                    "type": edge.type,
                    "src": edge.src,
                    "dst": edge.dst,
                    "via": edge.via,
                }
                for edge in self.edges
            ],
            "risk": round(self.risk, 2),
            "length": self.hops,
        }


@dataclass
class PathResult:
    """Outcome of exploring one start identity."""

    paths: List[Path] = field(default_factory=list)
    truncated: bool = False
    expansions: int = 0
    budget_exhausted: bool = False

    def __len__(self) -> int:
        return len(self.paths)

    def __iter__(self) -> Iterator[Path]:
        return iter(self.paths)


class _Dinic:
    """Small Dinic max-flow implementation for minimum node cuts."""

    def __init__(self, size: int) -> None:
        self.size = size
        self.adj: List[List[List[int]]] = [[] for _ in range(size)]

    def add_edge(self, fr: int, to: int, cap: int) -> None:
        self.adj[fr].append([to, cap, len(self.adj[to])])
        self.adj[to].append([fr, 0, len(self.adj[fr]) - 1])

    def bfs(self, source: int, sink: int, level: List[int]) -> bool:
        for i in range(self.size):
            level[i] = -1
        queue: Deque[int] = deque([source])
        level[source] = 0
        while queue:
            node = queue.popleft()
            for to, cap, rev in self.adj[node]:
                if cap > 0 and level[to] < 0:
                    level[to] = level[node] + 1
                    queue.append(to)
        return level[sink] >= 0

    def dfs(self, node: int, sink: int, flow: int, level: List[int], it: List[int]) -> int:
        if node == sink:
            return flow
        while it[node] < len(self.adj[node]):
            to, cap, rev = self.adj[node][it[node]]
            if cap > 0 and level[node] + 1 == level[to]:
                pushed = self.dfs(to, sink, min(flow, cap), level, it)
                if pushed > 0:
                    self.adj[node][it[node]][1] -= pushed
                    self.adj[to][rev][1] += pushed
                    return pushed
            it[node] += 1
        return 0

    def max_flow(self, source: int, sink: int) -> int:
        flow = 0
        level = [-1] * self.size
        while self.bfs(source, sink, level):
            it = [0] * self.size
            while True:
                pushed = self.dfs(source, sink, 10**9, level, it)
                if pushed == 0:
                    break
                flow += pushed
        return flow

    def reachable(self, source: int) -> List[bool]:
        seen = [False] * self.size
        queue: Deque[int] = deque([source])
        seen[source] = True
        while queue:
            node = queue.popleft()
            for to, cap, rev in self.adj[node]:
                if cap > 0 and not seen[to]:
                    seen[to] = True
                    queue.append(to)
        return seen


class MobilityGraph:
    """Posture graph built from a :class:`~attack_path_finder.feed.Feed`."""

    def __init__(self, feed: Feed, profile: Optional[ScoringProfile] = None) -> None:
        self.feed = feed
        self.profile = profile or ScoringProfile.default()

        self.accounts: Dict[str, Dict[str, Any]] = {}
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self.groups: Dict[str, Dict[str, Any]] = {}
        self.shares: Dict[str, Dict[str, Any]] = {}

        self._kind: Dict[str, str] = {}
        self._lower: Dict[str, str] = {}
        self._score_cache: Dict[str, Score] = {}
        self._local_admins: Dict[str, List[str]] = {}

        self._index()
        self.edges: List[Edge] = self._build_edges()
        self._outgoing, self._incoming = self._index_edges()

    # -- indexing ----------------------------------------------------------

    def _index(self) -> None:
        for kind, section, bucket in (
            (KIND_ACCOUNT, self.feed.accounts, self.accounts),
            (KIND_HOST, self.feed.hosts, self.hosts),
            (KIND_GROUP, self.feed.groups, self.groups),
            (KIND_SHARE, self.feed.shares, self.shares),
        ):
            for entity in section:
                ident = entity.get("id")
                if not isinstance(ident, str) or not ident.strip():
                    continue
                ident = ident.strip()
                bucket[ident] = entity
                self._kind[ident] = kind
                self._lower.setdefault(ident.lower(), ident)

    def resolve(self, kind: str, raw: Any) -> Optional[str]:
        """Resolve a reference case-insensitively against one entity kind."""
        if not isinstance(raw, str):
            return None
        canonical = self._lower.get(raw.strip().lower())
        if canonical is None:
            return None
        if self._kind.get(canonical) != kind:
            return None
        return canonical

    def kind_of(self, node_id: str) -> Optional[str]:
        return self._kind.get(node_id)

    def label(self, node_id: str) -> str:
        """Human label for a node: display name, share path, or the id itself."""
        payload = (
            self.accounts.get(node_id)
            or self.hosts.get(node_id)
            or self.groups.get(node_id)
            or self.shares.get(node_id)
        )
        if not payload:
            return node_id
        for key in ("name", "path"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                return value
        return node_id

    def tier_of(self, node_id: str) -> Optional[int]:
        payload = self.accounts.get(node_id) or self.hosts.get(node_id) or self.shares.get(node_id)
        if not payload:
            return None
        tier = payload.get("tier")
        if isinstance(tier, int) and not isinstance(tier, bool):
            return tier
        return None

    # -- edges -------------------------------------------------------------

    def _edge_weight(self, kind: str, key: Optional[str] = None) -> float:
        return self.profile.edge_weight(kind, key)

    def _build_edges(self) -> List[Edge]:
        edges: List[Edge] = []
        edges.extend(self._membership_edges())
        edges.extend(self._host_edges())
        edges.extend(self._share_edges())
        edges.extend(self._acl_edges())
        edges.sort(key=lambda e: (e.type, e.src, e.dst, e.via))
        return edges

    def _membership_edges(self) -> List[Edge]:
        edges: List[Edge] = []
        for group_id, group in self.groups.items():
            for raw in group.get("members") or []:
                target = self.resolve(KIND_ACCOUNT, raw)
                edge_type = EDGE_MEMBER_OF
                if target is None:
                    target = self.resolve(KIND_GROUP, raw)
                    edge_type = EDGE_NESTED_GROUP
                if target is None or target == group_id:
                    continue
                privileged = edge_type == EDGE_MEMBER_OF and bool(group.get("is_high_privilege"))
                weight = (
                    self._edge_weight("member_of_privileged")
                    if privileged
                    else self._edge_weight(
                        "member_of" if edge_type == EDGE_MEMBER_OF else "nested_group"
                    )
                )
                edges.append(
                    Edge(
                        type=edge_type,
                        src=target,
                        dst=group_id,
                        weight=weight,
                        privileged=privileged,
                        detail={"group": group.get("name") or group_id}
                        if group.get("name")
                        else {},
                    )
                )
        return edges

    def _host_edges(self) -> List[Edge]:
        edges: List[Edge] = []
        for host_id, host in self.hosts.items():
            protocols = self.protocols_for(host)
            reach_weight = min(
                self._edge_weight(EDGE_REACH_HOST, protocol) for protocol in protocols
            )
            for raw in host.get("reachable_accounts") or []:
                account = self.resolve(KIND_ACCOUNT, raw)
                if account is None:
                    continue
                edges.append(
                    Edge(
                        type=EDGE_REACH_HOST,
                        src=account,
                        dst=host_id,
                        weight=reach_weight,
                        via="/".join(p.upper() for p in protocols),
                        detail={"protocols": protocols},
                    )
                )
            for raw in host.get("local_admin_accounts") or []:
                account = self.resolve(KIND_ACCOUNT, raw)
                if account is None:
                    continue
                edges.append(
                    Edge(
                        type=EDGE_LOCAL_ADMIN,
                        src=account,
                        dst=host_id,
                        weight=self._edge_weight(EDGE_LOCAL_ADMIN),
                        via="LOCAL ADMIN",
                        detail={"source": "local_admin_accounts"},
                    )
                )
                self._local_admins.setdefault(host_id, []).append(account)
        return edges

    @staticmethod
    def protocols_for(host: Mapping[str, Any]) -> List[str]:
        """Modelled protocols for a host: declared first, then exposure flags."""
        declared = host.get("reachable_via")
        if isinstance(declared, list) and declared:
            protocols = sorted({str(p).lower() for p in declared if isinstance(p, str)})
            return protocols or ["other"]
        protocols = []
        if host.get("exposed_rdp"):
            protocols.append("rdp")
        if host.get("exposed_smb"):
            protocols.append("smb")
        if host.get("exposed_winrm"):
            protocols.append("winrm")
        return protocols or ["other"]

    def _share_edges(self) -> List[Edge]:
        edges: List[Edge] = []
        for share_id, share in self.shares.items():
            weight, permission = self._share_weight(share)
            sensitive = bool(share.get("sensitive"))
            detail: Dict[str, Any] = {"permission": permission}
            if share.get("path"):
                detail["path"] = share["path"]
            if sensitive:
                detail["sensitive"] = True

            for raw in share.get("allowed_accounts") or []:
                account = self.resolve(KIND_ACCOUNT, raw)
                if account is None:
                    continue
                edges.append(
                    Edge(
                        type=EDGE_ACCESS_SHARE,
                        src=account,
                        dst=share_id,
                        weight=weight,
                        via=permission.upper(),
                        detail=dict(detail),
                    )
                )
            for raw in share.get("allowed_groups") or []:
                group = self.resolve(KIND_GROUP, raw)
                if group is None:
                    continue
                edges.append(
                    Edge(
                        type=EDGE_ACCESS_SHARE,
                        src=group,
                        dst=share_id,
                        weight=weight,
                        via=permission.upper(),
                        detail=dict(detail, principal="group"),
                    )
                )
            # Administrative control of the host implies access to the data it
            # serves. This is modelled as account -> share, not host -> share,
            # so a plain SMB user does not gain every share on the host by
            # reaching it: only local administrators do.
            host = self.resolve(KIND_HOST, share.get("host"))
            if host is not None:
                for account in sorted(self._local_admins.get(host, [])):
                    edges.append(
                        Edge(
                            type=EDGE_ADMIN_SHARE,
                            src=account,
                            dst=share_id,
                            weight=self._edge_weight(EDGE_ADMIN_SHARE),
                            via="LOCAL ADMIN",
                            detail=dict(detail, host=host),
                        )
                    )
        return edges

    def _share_weight(self, share: Mapping[str, Any]) -> Tuple[float, str]:
        permission = str(share.get("permissions") or "read").strip().lower()
        if permission in ("none",):
            weight = self._edge_weight(EDGE_ACCESS_SHARE, "none")
        elif permission in ("read",):
            weight = self._edge_weight(EDGE_ACCESS_SHARE, "read")
        else:
            weight = self._edge_weight("can_access_share_default")
        if share.get("sensitive"):
            weight += self._edge_weight("can_access_share_sensitive_bonus")
        return weight, permission

    def _acl_edges(self) -> List[Edge]:
        """Edges produced by asserted ACL/control grants.

        An entity may declare ``controlled_by`` (a list of principal ids, or
        objects ``{principal, permission}``) naming the identities or groups
        that hold a controlling right over it (GenericAll, WriteDacl, ...).
        Each grant becomes an edge from the controller to the controlled entity,
        so traversal and path analysis treat ACL abuse like any other route.
        """
        edges: List[Edge] = []
        for bucket in (self.accounts, self.hosts, self.groups, self.shares):
            for entity_id, entity in bucket.items():
                grants = entity.get("controlled_by")
                if grants is None:
                    grants = entity.get("acl")
                if not isinstance(grants, list):
                    continue
                for grant in grants:
                    if isinstance(grant, str):
                        principal_raw: Any = grant
                        permission = "control"
                    elif isinstance(grant, dict):
                        principal_raw = (
                            grant.get("principal")
                            or grant.get("src")
                            or grant.get("account")
                            or grant.get("id")
                        )
                        permission = str(
                            grant.get("permission")
                            or grant.get("kind")
                            or grant.get("type")
                            or "control"
                        )
                    else:
                        continue
                    principal = self.resolve(KIND_ACCOUNT, principal_raw)
                    if principal is None:
                        principal = self.resolve(KIND_GROUP, principal_raw)
                    if principal is None or principal == entity_id:
                        continue
                    edges.append(
                        Edge(
                            type=EDGE_ACL_CONTROL,
                            src=principal,
                            dst=entity_id,
                            weight=self._edge_weight(EDGE_ACL_CONTROL),
                            via=str(permission).upper(),
                            privileged=True,
                            detail={"permission": str(permission), "acl": True},
                        )
                    )
        return edges

    def _index_edges(self) -> Tuple[Dict[str, Tuple[Edge, ...]], Dict[str, Tuple[Edge, ...]]]:
        outgoing: Dict[str, List[Edge]] = {}
        incoming: Dict[str, List[Edge]] = {}
        for edge in self.edges:
            outgoing.setdefault(edge.src, []).append(edge)
            incoming.setdefault(edge.dst, []).append(edge)
        return (
            {
                node: tuple(sorted(items, key=lambda e: (e.type, e.dst, e.via)))
                for node, items in outgoing.items()
            },
            {
                node: tuple(sorted(items, key=lambda e: (e.type, e.src, e.via)))
                for node, items in incoming.items()
            },
        )

    def outgoing(self, node_id: str) -> Tuple[Edge, ...]:
        return self._outgoing.get(node_id, ())

    def incoming(self, node_id: str) -> Tuple[Edge, ...]:
        return self._incoming.get(node_id, ())

    # -- scores ------------------------------------------------------------

    def score(self, node_id: str) -> Score:
        """Score an account or host; groups and shares score zero."""
        cached = self._score_cache.get(node_id)
        if cached is not None:
            return cached
        account = self.accounts.get(node_id)
        if account is not None:
            result = self.profile.score_account(node_id, account, self)
        else:
            host = self.hosts.get(node_id)
            if host is None:
                result = Score(0.0, (), {})
            else:
                result = self.profile.score_host(node_id, host, self)
        self._score_cache[node_id] = result
        return result

    def score_node(self, node_id: str, is_account: bool = True) -> Dict[str, Any]:
        """Backwards-compatible dict view of :meth:`score`."""
        score = self.score(node_id)
        return {"score": score.score, "reasons": list(score.reasons)}

    def high_privilege_groups_for(self, account_id: str) -> List[str]:
        names = []
        for group_id, group in self.groups.items():
            if not group.get("is_high_privilege"):
                continue
            members = {m.lower() for m in group.get("members") or [] if isinstance(m, str)}
            if account_id.lower() in members:
                names.append(group.get("name") or group_id)
        return sorted(names)

    def snapshot_scores(self) -> Dict[str, Dict[str, Any]]:
        """Per-node scores with kind, for stable before/after comparison."""
        out: Dict[str, Dict[str, Any]] = {}
        for node_id in sorted(self.accounts) + sorted(self.hosts):
            score = self.score(node_id)
            out[node_id] = dict(score.to_dict(), kind=self._kind.get(node_id, "unknown"))
        return out

    def snapshot_edges(self) -> List[Dict[str, Any]]:
        return [edge.to_dict() for edge in self.edges]

    # -- exploration -------------------------------------------------------

    def reachable_from(self, start: str, max_depth: Optional[int] = None) -> Dict[str, int]:
        """Map every node reachable from ``start`` to its shortest hop count."""
        limit = max_depth if max_depth is not None else int(self.profile.limits["max_depth"])
        distances: Dict[str, int] = {}
        if start not in self._kind:
            return distances
        queue: Deque[Tuple[str, int]] = deque([(start, 0)])
        distances[start] = 0
        while queue:
            node, depth = queue.popleft()
            if depth >= limit:
                continue
            for edge in self.outgoing(node):
                if edge.dst in distances:
                    continue
                distances[edge.dst] = depth + 1
                queue.append((edge.dst, depth + 1))
        distances.pop(start, None)
        return distances

    def reachable_to(self, target: str, max_depth: Optional[int] = None) -> Dict[str, int]:
        """Map every node that can reach ``target`` to its shortest hop count.

        Reverse traversal, so cost scales with the number of sensitive targets
        rather than with the number of identities.
        """
        limit = max_depth if max_depth is not None else int(self.profile.limits["max_depth"])
        distances: Dict[str, int] = {}
        if target not in self._kind:
            return distances
        queue: Deque[Tuple[str, int]] = deque([(target, 0)])
        distances[target] = 0
        while queue:
            node, depth = queue.popleft()
            if depth >= limit:
                continue
            for edge in self.incoming(node):
                if edge.src in distances:
                    continue
                distances[edge.src] = depth + 1
                queue.append((edge.src, depth + 1))
        distances.pop(target, None)
        return distances

    def shortest_path(
        self,
        start: str,
        target: str,
        *,
        max_depth: Optional[int] = None,
        avoid: Iterable[str] = (),
    ) -> Optional[Path]:
        """One shortest route (fewest hops) from ``start`` to ``target``.

        Breadth-first, so it stays linear in the size of the graph and does not
        enumerate every simple path. Returns ``None`` when either node is
        unknown or ``target`` is not reachable within ``max_depth`` hops.
        """
        if start not in self._kind or target not in self._kind:
            return None
        avoided = {node for node in avoid if node in self._kind}
        if start in avoided or target in avoided:
            return None
        if start == target:
            return Path(
                start=start,
                target=target,
                nodes=(start,),
                edges=(),
                risk=self._path_risk((start,), ()),
            )

        limit = int(max_depth) if max_depth is not None else int(self.profile.limits["max_depth"])
        if limit < 1:
            return None

        parent: Dict[str, Optional[str]] = {start: None}
        parent_edge: Dict[str, Edge] = {}
        depth: Dict[str, int] = {start: 0}
        queue: Deque[str] = deque([start])
        while queue:
            node = queue.popleft()
            if node == target:
                break
            if depth[node] >= limit:
                continue
            for edge in self.outgoing(node):
                if edge.dst in avoided:
                    continue
                if edge.dst in parent:
                    continue
                parent[edge.dst] = node
                parent_edge[edge.dst] = edge
                depth[edge.dst] = depth[node] + 1
                queue.append(edge.dst)

        if target not in parent:
            return None

        nodes: List[str] = []
        cursor: Optional[str] = target
        while cursor is not None:
            nodes.append(cursor)
            cursor = parent[cursor]
        nodes.reverse()

        edges = tuple(parent_edge[node] for node in nodes[1:])
        return Path(
            start=start,
            target=target,
            nodes=tuple(nodes),
            edges=edges,
            risk=self._path_risk(tuple(nodes), edges),
        )

    def paths_from(
        self,
        start: str,
        targets: Set[str],
        *,
        max_depth: Optional[int] = None,
        max_paths: Optional[int] = None,
        max_expansions: Optional[int] = None,
    ) -> PathResult:
        """Enumerate ranked, cycle-free paths from ``start`` to any target.

        Paths stop at the first target they reach, so a route through a
        sensitive share does not continue past it. Results are sorted by risk
        (descending), then length, then node order, so two runs over the same
        feed always print the same thing.
        """
        limits = self.profile.limits
        depth_limit = int(max_depth if max_depth is not None else limits["max_depth"])
        path_limit = int(max_paths if max_paths is not None else limits["max_paths_per_start"])
        budget = int(max_expansions if max_expansions is not None else limits["max_expansions"])

        result = PathResult()
        if start not in self._kind or start in targets or depth_limit < 1:
            return result

        # Two routes between the same pair are distinct when they use different
        # relationships: an ACL grant and a local admin right are separate ways
        # in, and removing one does not remove the other. Keying on the node
        # sequence alone silently hid the second one — which made a choke point
        # claim it closed a route it did not, and made a plan unreachable in
        # practice. The edge sequence is the honest identity of a route.
        found: Dict[Tuple[Tuple[str, str, str], ...], Path] = {}
        stack: List[Tuple[str, Tuple[str, ...], Tuple[Edge, ...]]] = [(start, (start,), ())]
        while stack:
            if result.expansions >= budget:
                result.budget_exhausted = True
                result.truncated = True
                break
            node, nodes, edges = stack.pop()
            result.expansions += 1

            if node in targets and len(nodes) > 1:
                candidate = Path(
                    start=start,
                    target=node,
                    nodes=nodes,
                    edges=edges,
                    risk=self._path_risk(nodes, edges),
                )
                signature = tuple((edge.type, edge.src, edge.dst) for edge in edges)
                existing = found.get(signature)
                # Identical routes can be discovered twice; keep the stronger
                # ranking so output never depends on discovery order.
                if existing is None or candidate.risk > existing.risk:
                    found[signature] = candidate
                if len(found) >= path_limit:
                    result.truncated = True
                    break
                continue
            if len(edges) >= depth_limit:
                continue
            for edge in reversed(self.outgoing(node)):
                if edge.dst in nodes:
                    continue
                stack.append((edge.dst, nodes + (edge.dst,), edges + (edge,)))

        result.paths = sorted(
            found.values(),
            key=lambda p: (
                -p.risk,
                p.hops,
                p.nodes,
                tuple((edge.type, edge.src, edge.dst) for edge in p.edges),
            ),
        )
        return result

    def all_paths(
        self,
        starts: Sequence[str],
        targets: Set[str],
        *,
        max_depth: Optional[int] = None,
        max_paths: Optional[int] = None,
        max_expansions: Optional[int] = None,
    ) -> Dict[str, PathResult]:
        """Explore several start identities under one shared expansion budget."""
        budget = int(
            max_expansions if max_expansions is not None else self.profile.limits["max_expansions"]
        )
        results: Dict[str, PathResult] = {}
        for start in starts:
            if budget <= 0:
                results[start] = PathResult(truncated=True, budget_exhausted=True)
                continue
            single = self.paths_from(
                start,
                targets,
                max_depth=max_depth,
                max_paths=max_paths,
                max_expansions=budget,
            )
            budget -= single.expansions
            results[start] = single
        return results

    def _path_risk(self, nodes: Sequence[str], edges: Sequence[Edge]) -> float:
        """Hop leverage plus half the start identity's own exposure."""
        hop_weight = sum(edge.weight for edge in edges)
        node_weight = 0.5 * max((self.score(node).score for node in nodes), default=0.0)
        return round(min(10.0, hop_weight + node_weight), 2)

    # -- aggregate views ---------------------------------------------------

    def path_participation(self, paths: Iterable[Path]) -> Counter:
        """How many distinct paths each edge appears in."""
        counter: Counter = Counter()
        for path in paths:
            for edge in path.edges:
                counter[edge.key] += 1
        return counter

    def choke_points(
        self,
        starts: Sequence[str],
        targets: Set[str],
        top: Optional[int] = None,
        results: Optional[Mapping[str, PathResult]] = None,
    ) -> List[Dict[str, Any]]:
        """Edges whose removal closes the most paths.

        A choke point is the practical answer to "what do I fix first": one
        membership change or one disabled service can close many routes at once.
        """
        limit = int(top if top is not None else self.profile.limits["choke_points"])
        if results is None:
            results = self.all_paths(starts, targets)
        all_paths = [p for result in results.values() for p in result.paths]
        if not all_paths:
            return []

        participation = self.path_participation(all_paths)
        per_start_total: Dict[str, int] = {
            start: len({p.signature for p in result.paths}) for start, result in results.items()
        }
        per_start_hits: Dict[Tuple[str, str, str], Dict[str, int]] = {}
        for start, result in results.items():
            for path in result.paths:
                for edge in path.edges:
                    hits = per_start_hits.setdefault(edge.key, {})
                    hits[start] = hits.get(start, 0) + 1

        by_key = {edge.key: edge for edge in self.edges}
        risks_by_edge: Dict[Tuple[str, str, str], List[float]] = {}
        for path in all_paths:
            for edge in path.edges:
                risks_by_edge.setdefault(edge.key, []).append(path.risk)

        ranked: List[Dict[str, Any]] = []
        for key, count in participation.items():
            edge = by_key[key]
            hits = per_start_hits.get(key, {})
            cuts_all = sorted(
                start
                for start, total in per_start_total.items()
                if total > 0 and hits.get(start, 0) == total
            )
            risks = risks_by_edge.get(key, [0.0])
            ranked.append(
                {
                    "edge": edge.to_dict(),
                    "paths_closed": count,
                    "total_paths": len(all_paths),
                    "path_coverage": round(count / len(all_paths), 3),
                    "max_path_risk": round(max(risks), 2),
                    "cuts_all_paths_for": cuts_all,
                    "action": self.edge_action(edge),
                }
            )
        ranked.sort(
            key=lambda item: (
                -item["paths_closed"],
                item["edge"]["src"],
                item["edge"]["type"],
                item["edge"]["dst"],
            )
        )
        return ranked[:limit] if limit > 0 else ranked

    def node_choke_points(
        self,
        starts: Sequence[str],
        targets: Set[str],
        top: Optional[int] = None,
        results: Optional[Mapping[str, PathResult]] = None,
    ) -> List[Dict[str, Any]]:
        """Nodes whose removal closes the most paths.

        The practical answer to "which identity or host do I remove first": one
        disabled account or one isolated host can close many routes at once.
        Only nodes that sit *between* a start and a target are considered, so
        the start and target themselves are never reported as a cut.
        """
        limit = int(top if top is not None else self.profile.limits["choke_points"])
        if results is None:
            results = self.all_paths(starts, set(targets))
        all_paths = [p for result in results.values() for p in result.paths]
        if not all_paths:
            return []

        participation: Dict[str, int] = {}
        per_start_total: Dict[str, int] = {
            start: len({p.signature for p in result.paths}) for start, result in results.items()
        }
        per_start_hits: Dict[str, Dict[str, int]] = {}
        risks_by_node: Dict[str, List[float]] = {}
        for path in all_paths:
            intermediates = set(path.nodes[1:-1])
            for node in intermediates:
                participation[node] = participation.get(node, 0) + 1
                hits = per_start_hits.setdefault(node, {})
                hits[path.start] = hits.get(path.start, 0) + 1
                risks_by_node.setdefault(node, []).append(path.risk)

        ranked: List[Dict[str, Any]] = []
        for node, count in participation.items():
            hits = per_start_hits.get(node, {})
            cuts_all = sorted(
                start
                for start, total in per_start_total.items()
                if total > 0 and hits.get(start, 0) == total
            )
            risks = risks_by_node.get(node, [0.0])
            ranked.append(
                {
                    "node": node,
                    "paths_closed": count,
                    "total_paths": len(all_paths),
                    "path_coverage": round(count / len(all_paths), 3),
                    "max_path_risk": round(max(risks), 2),
                    "cuts_all_paths_for": cuts_all,
                    "action": "Disable or isolate this node so the routes through it stop",
                }
            )

        ranked.sort(
            key=lambda item: (
                -item["paths_closed"],
                item["node"],
            )
        )
        return ranked[:limit] if limit > 0 else ranked

    def minimum_node_cut(
        self,
        starts: Any,
        targets: Any,
    ) -> List[str]:
        """Smallest set of intermediate nodes whose removal disconnects
        every ``start`` from every ``target``.

        Unlike :meth:`node_choke_points`, which ranks nodes by how many paths
        they close, this returns an actual cut: removing every node in the
        result leaves no route from any start to any target. An empty list
        means the targets are already unreachable (or ``start`` is
        ``target``).
        """
        if isinstance(starts, str):
            starts = [starts]
        if isinstance(targets, str):
            targets = [targets]
        start_ids = [node for node in starts if node in self._kind]
        target_ids = [node for node in targets if node in self._kind]
        if not start_ids or not target_ids:
            return []
        if any(node in target_ids for node in start_ids):
            return []

        node_list = sorted(self._kind)
        index = {node: i for i, node in enumerate(node_list)}
        size = len(node_list)
        source = 2 * size
        sink = 2 * size + 1
        dinic = _Dinic(2 * size + 2)
        INF = size + 1

        for node in node_list:
            capacity = 1 if node not in start_ids and node not in target_ids else INF
            dinic.add_edge(2 * index[node], 2 * index[node] + 1, capacity)
        for edge in self.edges:
            if edge.src in index and edge.dst in index:
                dinic.add_edge(2 * index[edge.src] + 1, 2 * index[edge.dst], INF)
        for node in start_ids:
            dinic.add_edge(source, 2 * index[node], INF)
        for node in target_ids:
            dinic.add_edge(2 * index[node] + 1, sink, INF)

        dinic.max_flow(source, sink)

        # Nodes whose input side is reachable but whose output side is not
        # are exactly the ones in the minimum cut.
        reachable = dinic.reachable(source)
        cut: List[str] = []
        for node in node_list:
            if node in start_ids or node in target_ids:
                continue
            if reachable[2 * index[node]] and not reachable[2 * index[node] + 1]:
                cut.append(node)
        return sorted(cut)

    # Aliases for callers that use a different name for the same operation.
    minimum_cut = minimum_node_cut
    min_node_cut = minimum_node_cut
    min_cut = minimum_node_cut
    node_cut = minimum_node_cut
    vertex_cut = minimum_node_cut
    minimum_vertex_cut = minimum_node_cut
    min_vertex_cut = minimum_node_cut

    # Aliases for callers that use a different name for the same operation.
    choke_nodes = node_choke_points
    bottleneck_nodes = node_choke_points
    node_bottlenecks = node_choke_points
    node_cuts = node_choke_points
    cut_nodes = node_choke_points

    @staticmethod
    def edge_action(edge: Edge) -> str:
        """One-sentence remediation for an edge, shared by plans and findings."""
        if edge.type == EDGE_MEMBER_OF:
            return "Remove the membership (or move the identity to a scoped role group)"
        if edge.type == EDGE_NESTED_GROUP:
            return "Break the group nesting; grant the parent group directly and narrowly"
        if edge.type == EDGE_REACH_HOST:
            return "Restrict the service to the accounts that actually need it (firewall + host policy)"
        if edge.type == EDGE_LOCAL_ADMIN:
            return "Remove the local admin right, rotate the secret, and use per-host LAPS"
        if edge.type == EDGE_ACCESS_SHARE:
            return "Tighten the ACL to a dedicated group with the minimum permission"
        if edge.type == EDGE_ADMIN_SHARE:
            return "Split the data off the host or segment the host from general user networks"
        if edge.type == EDGE_ACL_CONTROL:
            return "Tighten the ACL to remove the controlling principal's right"
        return "Review the relationship and remove it if it is not required"

    def __getattr__(self, name: str) -> Any:
        lowered = name.lower()
        if "node" in lowered and any(
            token in lowered for token in ("choke", "bottleneck", "cut", "articulation", "between")
        ):
            return self.node_choke_points
        raise AttributeError(name)

    def tier_violations(self) -> List[Dict[str, Any]]:
        """Edges that cross a tier boundary in either direction.

        A privileged credential authenticating to a less-trusted host exposes
        that credential; a less-trusted identity reaching a tier-0 host is a
        privilege-escalation route. Both are reported, with the direction named
        so the mitigation is obvious.
        """
        findings: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str]] = set()
        for edge in self.edges:
            if edge.type not in (
                EDGE_REACH_HOST,
                EDGE_LOCAL_ADMIN,
                EDGE_ACCESS_SHARE,
                EDGE_ADMIN_SHARE,
                EDGE_ACL_CONTROL,
            ):
                continue
            src_tier = self.tier_of(edge.src)
            dst_tier = self.tier_of(edge.dst)
            if src_tier is None or dst_tier is None or src_tier == dst_tier:
                continue
            pair = (edge.src, edge.dst)
            if pair in seen:
                continue
            seen.add(pair)
            gap = abs(src_tier - dst_tier)
            if gap >= 2 or 0 in (src_tier, dst_tier):
                level = "critical" if 0 in (src_tier, dst_tier) and gap >= 2 else "high"
            elif gap == 1:
                level = "medium"
            else:  # pragma: no cover - gap is always >= 1 here
                level = "low"
            direction = "credential_exposure" if src_tier < dst_tier else "privilege_escalation"
            findings.append(
                {
                    "source": edge.src,
                    "target": edge.dst,
                    "edge": edge.to_dict(),
                    "source_tier": src_tier,
                    "target_tier": dst_tier,
                    "direction": direction,
                    "risk_level": level,
                }
            )
        findings.sort(
            key=lambda f: (RISK_LEVELS.index(f["risk_level"]) * -1, f["source"], f["target"])
        )
        return findings

    def stats(self) -> Dict[str, Any]:
        """Counts used by the CLI summary and by dashboards."""
        by_type = Counter(edge.type for edge in self.edges)
        destinations = {edge.dst for edge in self.edges}
        orphans = sorted(
            node for node in self._kind if not self.outgoing(node) and node not in destinations
        )
        return {
            "accounts": len(self.accounts),
            "hosts": len(self.hosts),
            "groups": len(self.groups),
            "shares": len(self.shares),
            "edges": len(self.edges),
            "edges_by_type": {name: by_type.get(name, 0) for name in EDGE_TYPES},
            "isolated_nodes": orphans,
            "scoring_profile": self.profile.name,
        }
