#!/usr/bin/env python3
"""P12 documentation and fixture validation (noncryptographic, stdlib only).

Checks:
  * relative Markdown links and local anchors resolve to existing files
  * code fences are balanced
  * Mermaid blocks are non-empty and start with a supported diagram keyword
  * every *.json file parses
Exit status is nonzero on any finding (fail closed).
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules", "target"}
MERMAID_KEYWORDS = (
    "flowchart", "graph", "sequenceDiagram", "stateDiagram", "classDiagram",
    "erDiagram", "journey", "gantt", "pie", "mindmap", "timeline", "xychart-beta",
)
LINK_RE = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)|!\[[^\]]*\]\(([^)\s]+)\)")


def files(suffix):
    for p in ROOT.rglob(f"*{suffix}"):
        if not SKIP_DIRS.intersection(p.relative_to(ROOT).parts):
            yield p


def slug(heading):
    s = re.sub(r"[`*_]", "", heading.strip().lower())
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def anchors(path):
    out = set()
    in_fence = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
        elif not in_fence and line.startswith("#"):
            out.add(slug(line.lstrip("#")))
    return out


def check_markdown(path, errors):
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT)
    fence_open = None
    body = []
    block = []
    for n, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("```"):
            if fence_open is None:
                fence_open = (n, stripped[3:].strip())
                block = []
            else:
                if fence_open[1] == "mermaid":
                    content = [b for b in block if b.strip() and not b.strip().startswith("%%")]
                    if not content or not content[0].strip().startswith(MERMAID_KEYWORDS):
                        errors.append(f"{rel}:{fence_open[0]}: mermaid block empty or unknown diagram type")
                fence_open = None
            continue
        if fence_open is None:
            body.append((n, line))
        else:
            block.append(line)
    if fence_open is not None:
        errors.append(f"{rel}:{fence_open[0]}: unclosed code fence")
    for n, line in body:
        line = re.sub(r"`[^`]*`", "", line)
        for m in LINK_RE.finditer(line):
            target = m.group(1) or m.group(2)
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                continue  # external or mailto
            file_part, _, frag = target.partition("#")
            dest = path if not file_part else (path.parent / file_part).resolve()
            if file_part and not dest.exists():
                errors.append(f"{rel}:{n}: broken link {target}")
            elif frag and dest.suffix == ".md" and dest.is_file() and frag.lower() not in anchors(dest):
                errors.append(f"{rel}:{n}: missing anchor {target}")


def main():
    errors = []
    md = sorted(files(".md"))
    for p in md:
        check_markdown(p, errors)
    js = sorted(files(".json"))
    for p in js:
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except ValueError as e:
            errors.append(f"{p.relative_to(ROOT)}: invalid JSON: {e}")
    for e in errors:
        print(e)
    print(f"checked {len(md)} markdown and {len(js)} json files; {len(errors)} finding(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
