"""Self-contained interactive graph visualization.

A single HTML file with an embedded SVG and a small vanilla-JavaScript runtime:
pan (drag), zoom (wheel), and click-to-highlight the neighbourhood of a node.
No external fonts, images, scripts or stylesheets, so it works offline and can
be emailed or attached to a ticket like the rest of the reports.

The layout is a simple deterministic force-ish grid (layered by BFS from a
focus node, or a grid otherwise) so output stays stable across runs.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Optional, Set, Tuple

from .graph import MobilityGraph
from .graph_export import _edges, _label, _selected

# Color palette keyed by risk level / kind.
_FILL = {
    "critical": "#f8d7da",
    "high": "#fde2d3",
    "medium": "#fff3cd",
    "low": "#e9ecef",
}
_STROKE = {
    "critical": "#b3261e",
    "high": "#d9480f",
    "medium": "#b7791f",
    "low": "#6b7480",
}
_KIND_SHAPE = {
    "account": "rect",
    "host": "rect",
    "group": "rect",
    "share": "rect",
}


def _risk(graph: MobilityGraph, node: str) -> str:
    score = graph.score(node)
    try:
        return graph.profile.risk_level(score.score, kind=graph.kind_of(node) or "account")
    except (KeyError, TypeError, ValueError):  # pragma: no cover - defensive
        return "low"


def _layout(
    graph: MobilityGraph, nodes: Set[str], focus: Optional[str]
) -> Dict[str, Tuple[float, float]]:
    """Deterministic layered layout.

    If a focus node is given, BFS layers become columns. Otherwise nodes are
    laid out on a square grid sorted by kind then id. Coordinates are in a
    fixed virtual canvas (1200 x 800) and the SVG viewBox handles scaling.
    """
    width, height = 1200.0, 800.0
    if focus and focus in nodes:
        # BFS layers.
        layers: List[List[str]] = []
        seen: Set[str] = {focus}
        frontier = [focus]
        while frontier:
            layers.append(sorted(frontier))
            next_frontier: List[str] = []
            for node in frontier:
                for edge in list(graph.outgoing(node)) + list(graph.incoming(node)):
                    other = edge.dst if edge.src == node else edge.src
                    if other in nodes and other not in seen:
                        seen.add(other)
                        next_frontier.append(other)
            frontier = next_frontier
        # Any node not reached (disconnected) gets its own trailing layer.
        leftover = sorted(n for n in nodes if n not in seen)
        if leftover:
            layers.append(leftover)
        positions: Dict[str, Tuple[float, float]] = {}
        n_layers = max(1, len(layers))
        for li, layer in enumerate(layers):
            x = (li + 0.5) * (width / n_layers)
            n = len(layer)
            for i, node in enumerate(layer):
                y = (i + 0.5) * (height / max(1, n))
                positions[node] = (x, y)
        return positions

    # Grid fallback.
    ordered = sorted(nodes)
    n = len(ordered)
    cols = max(1, int(n**0.5) + 1)
    positions = {}
    for i, node in enumerate(ordered):
        col = i % cols
        row = i // cols
        n_rows = (n + cols - 1) // cols
        x = (col + 0.5) * (width / cols)
        y = (row + 0.5) * (height / max(1, n_rows))
        positions[node] = (x, y)
    return positions


def render_interactive(
    graph: MobilityGraph,
    *,
    focus: Optional[str] = None,
    depth: int = 2,
    max_nodes: int = 400,
    title: str = "Attack Path Finder — interactive graph",
) -> str:
    nodes, _ = _selected(graph, focus, depth)
    if len(nodes) > max_nodes:
        raise ValueError(
            "{} nodes selected, above the {} export limit; use --focus/--depth "
            "or raise --max-nodes".format(len(nodes), max_nodes)
        )
    edges = _edges(graph, nodes)
    positions = _layout(graph, nodes, focus)

    node_list = []
    for node in sorted(nodes):
        x, y = positions[node]
        level = _risk(graph, node)
        node_list.append(
            {
                "id": node,
                "label": _label(graph, node),
                "kind": graph.kind_of(node) or "unknown",
                "tier": graph.tier_of(node),
                "score": round(graph.score(node).score, 2),
                "risk": level,
                "x": round(x, 1),
                "y": round(y, 1),
            }
        )
    edge_list = []
    for edge in edges:
        edge_list.append(
            {
                "src": edge["src"],
                "dst": edge["dst"],
                "type": edge["type"],
                "via": edge.get("via") or "",
            }
        )

    def _safe_json(value: Any) -> str:
        return (
            json.dumps(value, ensure_ascii=False)
            .replace("</", "<" + chr(92) + "/")
            .replace(chr(0x2028), chr(92) + "u2028")
            .replace(chr(0x2029), chr(92) + "u2029")
        )

    nodes_json = _safe_json(node_list)
    edges_json = _safe_json(edge_list)

    body = _PAGE
    body = body.replace("__TITLE__", html.escape(title, quote=True))
    body = body.replace("__NODES_JSON__", nodes_json)
    body = body.replace("__EDGES_JSON__", edges_json)
    body = body.replace("__FILL_JSON__", _safe_json(_FILL))
    body = body.replace("__STROKE_JSON__", _safe_json(_STROKE))
    return body


_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
  html, body { margin: 0; padding: 0; height: 100%; background: #0f1115; color: #e6e8eb; font: 14px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  #toolbar { position: fixed; top: 12px; left: 12px; z-index: 5; display: flex; gap: 8px; align-items: center; background: rgba(20,22,28,0.85); padding: 8px 10px; border-radius: 8px; border: 1px solid #2a2e36; }
  #toolbar button { background: #1f232b; color: #e6e8eb; border: 1px solid #3a3f4a; border-radius: 6px; padding: 4px 8px; cursor: pointer; }
  #toolbar button:hover { background: #2a2f3a; }
  #info { position: fixed; top: 12px; right: 12px; z-index: 5; max-width: 320px; background: rgba(20,22,28,0.9); padding: 10px 12px; border-radius: 8px; border: 1px solid #2a2e36; font-size: 13px; }
  #info h3 { margin: 0 0 6px; font-size: 14px; }
  #info .row { display: flex; justify-content: space-between; gap: 8px; padding: 2px 0; }
  #info .row span:first-child { color: #9aa3ad; }
  #canvas { width: 100vw; height: 100vh; display: block; }
  .node { cursor: pointer; }
  .node rect { stroke-width: 1.5; rx: 6; ry: 6; }
  .node text { font-size: 11px; fill: #1c2024; pointer-events: none; }
  .edge { stroke: #5a636d; stroke-width: 1.2; fill: none; opacity: 0.7; }
  .edge.highlight { stroke: #4cc9f0; stroke-width: 2.4; opacity: 1; }
  .node.dim { opacity: 0.25; }
  .edge.dim { opacity: 0.08; }
  footer { position: fixed; bottom: 8px; left: 12px; color: #6b7480; font-size: 11px; }
</style>
</head>
<body>
<div id="toolbar">
  <button id="reset">Reset view</button>
  <button id="clear">Clear highlight</button>
  <span style="color:#9aa3ad;font-size:12px;">drag to pan · wheel to zoom · click a node</span>
</div>
<div id="info"><h3>Select a node</h3><div>Click any node to see its details and highlight its neighbourhood.</div></div>
<svg id="canvas" xmlns="http://www.w3.org/2000/svg"></svg>
<footer>Generated by attack-path-finder · offline, no external assets.</footer>
<script>
const NODES = __NODES_JSON__;
const EDGES = __EDGES_JSON__;
const FILL = __FILL_JSON__;
const STROKE = __STROKE_JSON__;

const svg = document.getElementById('canvas');
const W = window.innerWidth, H = window.innerHeight;
svg.setAttribute('viewBox', '0 0 1200 800');
svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');

let scale = 1, tx = 0, ty = 0;
const g = document.createElementNS('http://www.w3.org/2000/svg','g');
svg.appendChild(g);

// edges first (below nodes)
const edgeEls = [];
EDGES.forEach(e => {{
  const s = NODES.find(n => n.id === e.src);
  const t = NODES.find(n => n.id === e.dst);
  if (!s || !t) return;
  const line = document.createElementNS('http://www.w3.org/2000/svg','line');
  line.setAttribute('x1', s.x); line.setAttribute('y1', s.y);
  line.setAttribute('x2', t.x); line.setAttribute('y2', t.y);
  line.setAttribute('class', 'edge');
  line.dataset.src = e.src; line.dataset.dst = e.dst;
  g.appendChild(line);
  edgeEls.push(line);
}});

const nodeEls = {{}};
NODES.forEach(n => {{
  const grp = document.createElementNS('http://www.w3.org/2000/svg','g');
  grp.setAttribute('class', 'node');
  grp.dataset.id = n.id;
  const rect = document.createElementNS('http://www.w3.org/2000/svg','rect');
  rect.setAttribute('x', n.x - 46); rect.setAttribute('y', n.y - 16);
  rect.setAttribute('width', 92); rect.setAttribute('height', 32);
  rect.setAttribute('fill', FILL[n.risk] || '#e9ecef');
  rect.setAttribute('stroke', STROKE[n.risk] || '#6b7480');
  grp.appendChild(rect);
  const text = document.createElementNS('http://www.w3.org/2000/svg','text');
  text.setAttribute('x', n.x); text.setAttribute('y', n.y + 4);
  text.setAttribute('text-anchor', 'middle');
  text.textContent = n.label.length > 16 ? n.label.slice(0,15) + '…' : n.label;
  grp.appendChild(text);
  grp.addEventListener('click', () => highlight(n.id));
  g.appendChild(grp);
  nodeEls[n.id] = grp;
}});

function applyTransform() {{
  g.setAttribute('transform', 'translate(' + tx + ',' + ty + ') scale(' + scale + ')');
}}
applyTransform();

// pan
let dragging = false, last = null;
svg.addEventListener('mousedown', e => {{ dragging = true; last = [e.clientX, e.clientY]; }});
window.addEventListener('mousemove', e => {{
  if (!dragging) return;
  tx += e.clientX - last[0]; ty += e.clientY - last[1];
  last = [e.clientX, e.clientY];
  applyTransform();
}});
window.addEventListener('mouseup', () => dragging = false);
svg.addEventListener('wheel', e => {{
  e.preventDefault();
  const factor = e.deltaY < 0 ? 1.1 : 0.9;
  scale = Math.min(6, Math.max(0.2, scale * factor));
  applyTransform();
}}, {{ passive: false }});

document.getElementById('reset').addEventListener('click', () => {{ scale = 1; tx = 0; ty = 0; applyTransform(); }});
document.getElementById('clear').addEventListener('click', () => clearHighlight());

function clearHighlight() {{
  Object.values(nodeEls).forEach(el => el.classList.remove('dim'));
  edgeEls.forEach(el => el.classList.remove('highlight','dim'));
  document.getElementById('info').innerHTML = '<h3>Select a node</h3><div>Click any node to see its details and highlight its neighbourhood.</div>';
}}

function highlight(id) {{
  const n = NODES.find(x => x.id === id);
  const neighbors = new Set([id]);
  EDGES.forEach(e => {{
    if (e.src === id) neighbors.add(e.dst);
    if (e.dst === id) neighbors.add(e.src);
  }});
  Object.values(nodeEls).forEach(el => {{
    if (neighbors.has(el.dataset.id)) el.classList.remove('dim');
    else el.classList.add('dim');
  }});
  edgeEls.forEach(el => {{
    const isIncident = (el.dataset.src === id || el.dataset.dst === id);
    el.classList.toggle('highlight', isIncident);
    el.classList.toggle('dim', !isIncident);
  }});
  const inc = EDGES.filter(e => e.src === id || e.dst === id);
  document.getElementById('info').innerHTML =
    '<h3>' + escapeHtml(n.label) + '</h3>' +
    '<div class="row"><span>id</span><span>' + escapeHtml(n.id) + '</span></div>' +
    '<div class="row"><span>kind</span><span>' + escapeHtml(n.kind) + '</span></div>' +
    '<div class="row"><span>tier</span><span>' + (n.tier == null ? '—' : n.tier) + '</span></div>' +
    '<div class="row"><span>score</span><span>' + n.score + ' / 10</span></div>' +
    '<div class="row"><span>risk</span><span>' + n.risk.toUpperCase() + '</span></div>' +
    '<div class="row"><span>neighbours</span><span>' + (neighbors.size - 1) + '</span></div>' +
    '<div class="row"><span>incident edges</span><span>' + inc.length + '</span></div>';
}}

function escapeHtml(s) {{
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}}
</script>
</body>
</html>
"""


__all__ = ["render_interactive"]
