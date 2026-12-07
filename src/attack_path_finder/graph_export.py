"""Export the posture graph for someone else's tool.

The report answers questions in prose and tables; sometimes you need the graph
itself — in a ticket, in a diagram, in a notebook.

Three targets, chosen because each is dependency-free:

* **DOT** for Graphviz (`dot -Tsvg`), the standard for technical diagrams.
* **Mermaid** for GitHub and GitLab Markdown: a fenced `mermaid` block renders
  inline in a README, an issue or a pull request.
* **JSON** for everything else.

``--focus`` and ``--depth`` keep the output readable: a 250k-entity export is not
a diagram, and a neighbourhood is what a reviewer actually wants. Everything is
deterministic — sorted nodes, sorted edges — so a committed diagram only changes
when the posture does.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .graph import KIND_ACCOUNT, KIND_GROUP, KIND_HOST, KIND_SHARE, MobilityGraph

DEFAULT_MAX_NODES = 400
"""Beyond this a diagram stops being readable, so the export is refused."""

_SHAPES = {
    KIND_ACCOUNT: "shape=box",
    KIND_HOST: "shape=box3d",
    KIND_GROUP: "shape=folder",
    KIND_SHARE: "shape=cylinder",
}


def _label(graph: MobilityGraph, node: str) -> str:
    kind = graph.kind_of(node)
    if kind in (KIND_ACCOUNT, KIND_HOST):
        return "{} ({}) · {:.1f}".format(graph.label(node), kind, graph.score(node).score)
    # Groups and shares are not scored; printing 0.0 for them wastes the label.
    return "{} ({})".format(graph.label(node), kind)


def _dot_escape(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "")
    )


def _mermaid_ids(nodes: Iterable[str]) -> Dict[str, str]:
    """Stable, collision-free mermaid identifiers for a set of node ids."""
    mapping: Dict[str, str] = {}
    used: Set[str] = set()
    for node in sorted(nodes):
        cleaned = "".join(ch if ch.isalnum() else "_" for ch in str(node)) or "node"
        if cleaned[:1].isdigit():
            cleaned = "n_" + cleaned
        candidate = cleaned
        suffix = 2
        while candidate in used:
            candidate = "{}_{}".format(cleaned, suffix)
            suffix += 1
        used.add(candidate)
        mapping[node] = candidate
    return mapping


def _all_nodes(graph: MobilityGraph) -> Set[str]:
    """Every entity in the feed, not just the scored ones.

    ``snapshot_scores`` only contains accounts and hosts; a diagram that dropped
    groups and shares would lose exactly the relationships worth drawing.
    """
    return (
        set(graph.accounts)
        | set(graph.hosts)
        | set(graph.groups)
        | set(graph.shares)
    )


def _selected(
    graph: MobilityGraph, focus: Optional[str], depth: int
) -> Tuple[Set[str], Optional[Set[str]]]:
    """Nodes to export; ``None`` as the edge filter means "no focus"."""
    all_nodes = _all_nodes(graph)
    if focus is None:
        return all_nodes, None
    if focus not in all_nodes:
        raise KeyError(focus)

    keep: Set[str] = {focus}
    frontier = deque([(focus, 0)])
    while frontier:
        node, distance = frontier.popleft()
        if distance >= depth:
            continue
        neighbours: List[str] = [edge.dst for edge in graph.outgoing(node)]
        neighbours += [edge.src for edge in graph.incoming(node)]
        for neighbour in neighbours:
            if neighbour not in keep:
                keep.add(neighbour)
                frontier.append((neighbour, distance + 1))
    return keep, keep


def _risk(graph: MobilityGraph, node: str) -> str:
    score = graph.score(node)
    return graph.profile.risk_level(score.score, kind=graph.kind_of(node) or "account")


def _edges(graph: MobilityGraph, nodes: Set[str]) -> List[Dict[str, Any]]:
    edges = [
        edge.to_dict()
        for edge in graph.edges
        if edge.src in nodes and edge.dst in nodes
    ]
    edges.sort(key=lambda edge: (edge["type"], edge["src"], edge["dst"]))
    return edges


def to_json(
    graph: MobilityGraph,
    *,
    focus: Optional[str] = None,
    depth: int = 2,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> Dict[str, Any]:
    nodes, _ = _selected(graph, focus, depth)
    if len(nodes) > max_nodes:
        raise ValueError(
            "{} nodes selected, above the {} export limit; use --focus/--depth "
            "or raise --max-nodes".format(len(nodes), max_nodes)
        )
    edges = _edges(graph, nodes)
    payload_nodes = [
        {
            "id": node,
            "kind": graph.kind_of(node),
            "label": graph.label(node),
            "tier": graph.tier_of(node),
            "score": round(graph.score(node).score, 2),
            "risk_level": _risk(graph, node),
        }
        for node in sorted(nodes)
    ]
    return {
        "focus": focus,
        "depth": depth if focus else None,
        "counts": {"nodes": len(payload_nodes), "edges": len(edges)},
        "nodes": payload_nodes,
        "edges": edges,
    }


def to_dot(
    graph: MobilityGraph,
    *,
    focus: Optional[str] = None,
    depth: int = 2,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> str:
    nodes, _ = _selected(graph, focus, depth)
    if len(nodes) > max_nodes:
        raise ValueError(
            "{} nodes selected, above the {} export limit; use --focus/--depth".format(
                len(nodes), max_nodes
            )
        )
    lines = [
        "digraph attack_path_finder {",
        '  graph [rankdir="LR", fontname="Helvetica"];',
        '  node [style="rounded,filled", fillcolor="#f6f7f9", fontname="Helvetica"];',
        '  edge [fontname="Helvetica", color="#6b7480"];',
    ]
    for node in sorted(nodes):
        shape = _SHAPES.get(graph.kind_of(node) or "", "shape=box")
        level = _risk(graph, node)
        style = (
            'style="rounded,filled", penwidth=2'
            if level in ("critical", "high")
            else 'style="rounded,filled"'
        )
        fill = {
            "critical": "#f8d7da",
            "high": "#fde2d3",
            "medium": "#fff3cd",
            "low": "#e9ecef",
        }[level]
        lines.append(
            '  "{}" [label="{}", {}, fillcolor="{}", {}];'.format(
                _dot_escape(node),
                _dot_escape(_label(graph, node)),
                shape,
                fill,
                style,
            )
        )
    for edge in _edges(graph, nodes):
        lines.append(
            '  "{}" -> "{}" [label="{}"];'.format(
                _dot_escape(edge["src"]),
                _dot_escape(edge["dst"]),
                _dot_escape(edge["type"]),
            )
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


def to_mermaid(
    graph: MobilityGraph,
    *,
    focus: Optional[str] = None,
    depth: int = 2,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> str:
    nodes, _ = _selected(graph, focus, depth)
    if len(nodes) > max_nodes:
        raise ValueError(
            "{} nodes selected, above the {} export limit; use --focus/--depth".format(
                len(nodes), max_nodes
            )
        )
    ids = _mermaid_ids(nodes)
    lines = ["graph LR"]
    for node in sorted(nodes):
        shape_open, shape_close = {
            KIND_ACCOUNT: ("[", "]"),
            KIND_HOST: ("[[", "]]"),
            KIND_GROUP: ("(", ")"),
            KIND_SHARE: ("[(", ")]"),
        }.get(graph.kind_of(node) or "", ("[", "]"))
        label = _label(graph, node).replace('"', "'")
        lines.append(
            '  {}{}"{}"{}'.format(ids[node], shape_open, label, shape_close)
        )
    for edge in _edges(graph, nodes):
        lines.append(
            "  {} -->|{}| {}".format(ids[edge["src"]], edge["type"], ids[edge["dst"]])
        )
    return "\n".join(lines) + "\n"


FORMATS = ("dot", "mermaid", "json", "html")

_RENDERERS = {"dot": to_dot, "mermaid": to_mermaid}


def render(
    graph: MobilityGraph,
    fmt: str = "dot",
    *,
    focus: Optional[str] = None,
    depth: int = 2,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> str:
    import json

    if fmt == "json":
        return json.dumps(
            to_json(graph, focus=focus, depth=depth, max_nodes=max_nodes),
            indent=2,
            ensure_ascii=False,
        )
    if fmt == "html":
        from .graph_html import render_interactive

        return render_interactive(
            graph, focus=focus, depth=depth, max_nodes=max_nodes
        )
    renderer = _RENDERERS.get(fmt, to_dot)
    return renderer(graph, focus=focus, depth=depth, max_nodes=max_nodes)


__all__: Sequence[str] = ("FORMATS", "render", "to_dot", "to_json", "to_mermaid")
