#!/usr/bin/env python3
"""Check the Mermaid diagrams in the documentation and draw them.

Usage: scripts/docs/diagrams.py [--check]

The diagrams live in the Markdown files as ```mermaid blocks, which GitHub
draws. This script is the check that they are well formed, and it draws
each one with Graphviz (dot) into docs/img/, for readers whose viewer does
not draw Mermaid.

Only a strict subset of Mermaid flowcharts is accepted, so that a diagram
that passes here does not depend on a lenient parser:

  flowchart TD|LR
  ID[label]  ID{label}  ID(label)       a label is "double quoted", or
  A --> B                               plain: letters, digits, spaces
  A -- text --> B                       and . - _ only
  A -. text .-> B
  A & B --> C

Every node must be given a label somewhere; Mermaid keywords cannot be
node names. With --check nothing is written: the exit status says whether
the diagrams are well formed and the images in docs/img are up to date.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# file -> names of its diagrams, in order.
SOURCES = {
    "docs/architecture.md": ["lookup", "file-access", "loading", "source-map"],
    "CONTRIBUTING.md": ["reference-workflow"],
}

RESERVED = {"end", "subgraph", "graph", "flowchart", "click", "style",
            "class", "classDef", "linkStyle", "default", "direction"}
PLAIN = r"[A-Za-z0-9 ._\-]+"
QUOTED = r'"[^"`]+"'
TEXT = rf"(?:{QUOTED}|{PLAIN})"
NODE = re.compile(rf"\s*([A-Za-z][A-Za-z0-9_]*)(?:\[({TEXT})\]|\{{({TEXT})\}}|\(({TEXT})\))?")
LINK = re.compile(rf"\s*(?:(-->)|--\s({TEXT})\s-->|-\.\s({TEXT})\s\.->)")


class Bad(Exception):
    pass


def unquote(t):
    t = t.strip()
    return t[1:-1] if t.startswith('"') else t


def parse(block):
    lines = [l for l in block.split("\n") if l.strip()]
    m = re.fullmatch(r"flowchart (TD|TB|LR)", lines[0].strip())
    if not m:
        raise Bad(f"line 1: expected 'flowchart TD' or 'flowchart LR', got {lines[0]!r}")
    nodes, order, edges = {}, [], []

    def node_list(s, pos, n):
        ids = []
        while True:
            m = NODE.match(s, pos)
            if not m:
                raise Bad(f"line {n}: expected a node at column {pos + 1}: {s.strip()!r}")
            name = m.group(1)
            if name in RESERVED:
                raise Bad(f"line {n}: {name!r} is a Mermaid keyword and cannot name a node")
            if name not in order:
                order.append(name)
            for shape, g in (("box", 2), ("diamond", 3), ("rounded", 4)):
                if m.group(g) is not None:
                    if name in nodes:
                        raise Bad(f"line {n}: node {name!r} is given a label twice")
                    nodes[name] = (shape, unquote(m.group(g)))
            ids.append(name)
            pos = m.end()
            amp = re.match(r"\s*&", s[pos:])
            if not amp:
                return ids, pos
            pos += amp.end()

    for n, line in enumerate(lines[1:], 2):
        left, pos = node_list(line, 0, n)
        while line[pos:].strip():
            m = LINK.match(line, pos)
            if not m:
                raise Bad(f"line {n}: expected a link at column {pos + 1}: {line.strip()!r}")
            text = unquote(m.group(2) or m.group(3) or "")
            dotted = m.group(3) is not None
            right, pos = node_list(line, m.end(), n)
            for a in left:
                for b in right:
                    edges.append((a, b, text, dotted))
            left = right
    missing = [x for x in order if x not in nodes]
    if missing:
        raise Bad("nodes used but never given a label: " + ", ".join(missing))
    return m_dir(lines[0]), nodes, order, edges


def m_dir(header):
    return "LR" if header.strip().endswith("LR") else "TB"


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("<br/>", "\\n")


def to_dot(direction, nodes, order, edges):
    shapes = {"box": "box", "diamond": "diamond", "rounded": "box"}
    out = ["digraph G {",
           f"  rankdir={direction};",
           '  graph [fontname="Helvetica", nodesep=0.3, ranksep=0.45];',
           '  node [fontname="Helvetica", fontsize=11, margin="0.12,0.06"];',
           '  edge [fontname="Helvetica", fontsize=10];']
    for name in order:
        shape, label = nodes[name]
        style = ', style="rounded"' if shape == "rounded" else ""
        out.append(f'  {name} [shape={shapes[shape]}{style}, label="{esc(label)}"];')
    for a, b, text, dotted in edges:
        attrs = []
        if text:
            attrs.append(f'label="{esc(text)}"')
        if dotted:
            attrs.append("style=dashed")
        out.append(f"  {a} -> {b}" + (" [" + ", ".join(attrs) + "]" if attrs else "") + ";")
    out.append("}")
    return "\n".join(out) + "\n"


def render(dot, fmt):
    return subprocess.run(["dot", "-T" + fmt], input=dot.encode(), capture_output=True, check=True).stdout


def unlisted():
    """Markdown files with diagrams that SOURCES does not name. The dated
    reports under docs/audits are left alone."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "--cached", "--others",
                          "--exclude-standard", "*.md"],
                         check=True, capture_output=True, text=True).stdout
    found = []
    for path in out.splitlines():
        full = os.path.join(ROOT, path)
        if path in SOURCES or path.startswith("docs/audits/") or not os.path.exists(full):
            continue
        if "```mermaid" in open(full, encoding="utf-8").read():
            found.append(path)
    return found


def main():
    check = "--check" in sys.argv[1:]
    failed = False
    for path in unlisted():
        print(f"{path}: has diagrams but is not listed in {os.path.basename(__file__)}")
        failed = True
    for path, names in SOURCES.items():
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
        blocks = re.findall(r"```mermaid\n(.*?)```", text, re.S)
        if len(blocks) != len(names):
            print(f"{path}: {len(blocks)} diagrams found, {len(names)} names listed in {os.path.basename(__file__)}")
            failed = True
            continue
        for name, block in zip(names, blocks):
            try:
                direction, nodes, order, edges = parse(block)
            except Bad as e:
                print(f"{path}: diagram {name}: {e}")
                failed = True
                continue
            dot = to_dot(direction, nodes, order, edges)
            target = os.path.join(ROOT, "docs", "img", name + ".dot")
            if check:
                old = open(target, encoding="utf-8").read() if os.path.exists(target) else None
                state = "up to date" if old == dot else "STALE: run scripts/docs/diagrams.py"
                failed |= old != dot
                if old == dot and not os.path.exists(target[:-4] + ".svg"):
                    state = "IMAGE MISSING: run scripts/docs/diagrams.py"
                    failed = True
            else:
                open(target, "w", encoding="utf-8").write(dot)
                open(target[:-4] + ".svg", "wb").write(render(dot, "svg"))
                state = "drawn"
            print(f"{path}: diagram {name}: {len(nodes)} nodes, {len(edges)} links, {state}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
