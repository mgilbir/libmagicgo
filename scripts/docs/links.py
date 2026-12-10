#!/usr/bin/env python3
"""Check that the documentation points at things that exist.

Usage: scripts/docs/links.py

For every Markdown file tracked by git:

  - a relative link must lead to a file in the repository, and a
    #fragment to a heading of that file (GitHub's anchor rules);
  - a path written as inline code (`scripts/golden/ref.c`, `open_*.go`,
    `docs/usage.md`) must exist. A path is anything that starts with a
    directory of the repository or ends in a source file extension;
    wildcards are allowed and must match something. A bare file name
    (`magic.go`) may be anywhere in the repository.

Fenced code blocks are not looked at. The reports under docs/audits
describe the tree at the commit they name, so only their links are
checked, not the paths they mention.
"""
import fnmatch
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATED = "docs/audits/"
# Not ".c": the documents name upstream's C sources, which are not here.
EXTENSIONS = (".go", ".md", ".sh", ".py", ".yml", ".tsv", ".svg", ".dot", ".mod")


def tracked(pattern):
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "--cached", "--others",
                          "--exclude-standard", pattern],
                         check=True, capture_output=True, text=True).stdout
    return sorted(p for p in out.splitlines() if os.path.exists(os.path.join(ROOT, p)))


def prose(text):
    """The text with fenced code blocks blanked, line numbers kept."""
    return re.sub(r"^```.*?^```", lambda m: "\n" * m.group(0).count("\n"),
                  text, flags=re.S | re.M)


def anchors(text):
    seen, out = {}, set()
    for title in re.findall(r"^#{1,6} +(.*?) *$", prose(text), re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(slug if n == 0 else f"{slug}-{n}")
    return out


def looks_like_path(code, top):
    if not re.fullmatch(r"[A-Za-z0-9_.*/\-]+", code) or code.startswith(("-", ".", "/")):
        return False
    first = code.split("/", 1)[0]
    return ("/" in code and first in top) or code.endswith(EXTENSIONS)


def main():
    files = tracked("*.md")
    names = [os.path.basename(p) for p in tracked("*")]
    top = {e for e in os.listdir(ROOT) if os.path.isdir(os.path.join(ROOT, e))}
    problems, links, paths = [], 0, 0
    for path in files:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
        body = prose(text)
        here = os.path.dirname(path)
        for m in re.finditer(r"\]\(([^)\s]+)\)", body):
            url = m.group(1)
            if re.match(r"[a-z][a-z0-9+.\-]*:", url):
                continue
            links += 1
            line = body.count("\n", 0, m.start()) + 1
            target, _, fragment = url.partition("#")
            dest = os.path.normpath(os.path.join(here, target)) if target else path
            if dest.startswith("..") or not os.path.exists(os.path.join(ROOT, dest)):
                problems.append(f"{path}:{line}: link to {url}: no such file")
            elif fragment and dest.endswith(".md"):
                if fragment not in anchors(open(os.path.join(ROOT, dest), encoding="utf-8").read()):
                    problems.append(f"{path}:{line}: link to {url}: no such heading")
        if path.startswith(DATED):
            continue
        for m in re.finditer(r"(?<!`)`([^`\n]+)`(?!`)", body):
            code = m.group(1)
            if not looks_like_path(code, top):
                continue
            paths += 1
            line = body.count("\n", 0, m.start()) + 1
            # A path is written from the repository root or, for a file
            # next to the document, from the document's directory.
            if "/" not in code:
                found = bool(fnmatch.filter(names, code))
            else:
                found = any(glob.glob(os.path.join(ROOT, base, code)) for base in ("", here))
            if not found:
                problems.append(f"{path}:{line}: `{code}`: no such file")
    for p in problems:
        print(p)
    print(f"{len(files)} documents, {links} links, {paths} paths, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
