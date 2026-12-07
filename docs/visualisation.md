# Drawing the graph

`apf graph` exports the posture graph itself, for a ticket, a diagram or a
notebook. Three formats, none of which needs a dependency of ours:

```bash
apf graph posture.json                              # DOT, for Graphviz
apf graph posture.json --format mermaid              # a fenced block for Markdown
apf graph posture.json --format json -o graph.json   # everything, for your own tool
apf graph posture.json --focus u-maria --depth 2     # just a neighbourhood
```

## Formats

| Format | Use it for | Render with |
| --- | --- | --- |
| `dot` (default) | precise diagrams, CI artifacts, `dot -Tsvg` | Graphviz |
| `mermaid` | READMEs, issues and PRs on GitHub/GitLab | built into the platform |
| `json` | your own analysis, notebooks, other tools | anything |

A Mermaid block pasted into a Markdown file renders inline, which makes a PR
description explain itself:

```bash
apf graph posture.json --focus u-admin --depth 1 --format mermaid
```

## What a node says

* Accounts and hosts carry their score: `admin_desa (account) · 9.0`.
* Groups and shares are not scored, so they show only their name and kind: a
  `0.0` in a label would be noise, not information.
* Node shape encodes the kind: account `box`, host `box3d`, group `folder`,
  share `cylinder`. In Mermaid: account `[ ]`, host `[[ ]]`, group `( )`, share
  `[( )]`.
* In DOT, high and critical nodes get a thicker border and a warm fill, so the
  diagram reads at a glance without a legend.

## Focus and size

A real export has tens of thousands of entities; a diagram of that is a hairball.
`--focus ID --depth N` walks outwards both directions (who this identity can act
on, and who can act on it) and keeps the neighbourhood, which is what a reviewer
actually wants. `--max-nodes` (default 400) refuses an export that would be
unreadable rather than producing one; the message says to use `--focus`.

Unknown focus ids and oversized exports are usage errors (exit 2) with the id or
the node count in the message.

## Determinism

Nodes and edges are sorted, labels are derived from the feed, and nothing embeds a
timestamp. Two runs over the same feed produce byte-identical output, so a
committed diagram only changes when the posture does.

## Escaping

Feed values are attacker-influenced in the practical sense: a display name can
contain quotes, a share path contains backslashes, a description can contain a
newline. DOT labels are escaped (`\` and `"` and newlines), Mermaid labels have
quotes neutralised, and node identifiers are sanitised to `[A-Za-z0-9_]` with a
deterministic suffix when two ids would collide.

## Limits

* DOT and Mermaid are diagrams, not databases: use `--format json` for the full
  graph, and the JSON report (`apf run --format json`) for findings.
* The export does not contain scores' factor breakdown; `apf explain` does.
* We do not ship Graphviz. `--format dot` produces valid DOT, but rendering it is
  your tool's job.
