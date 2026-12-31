#!/usr/bin/env python3
"""Structural Mermaid syntax checker (noncryptographic, stdlib only).

Scans all ```mermaid fenced blocks across Markdown files in the repository
and checks:
  * known diagram type header (flowchart, graph, sequenceDiagram,
    stateDiagram, stateDiagram-v2, classDiagram, erDiagram)
  * balanced double quotes (") on non-comment lines
  * balanced node bracket pairs ([], {}, (), [()], [[]], ([]), (()), {{}})
  * no unquoted parentheses inside square-bracket node labels (e.g. id[foo (bar)])
  * balanced subgraph / end blocks (and sequenceDiagram block keywords / end)
  * non-empty arrow/edge syntax (rejects dangling arrows with missing source/target)
  * closed ``` fences

Exit: 0 clean, 1 findings, 2 usage/setup error.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules", "target"}

HEADER_FLOW_RE = re.compile(r"^(?:flowchart|graph)(?:\s+(?:TD|TB|BT|LR|RL))?\s*;?\s*$")
EXACT_HEADERS = frozenset({
    "sequenceDiagram",
    "stateDiagram",
    "stateDiagram-v2",
    "classDiagram",
    "erDiagram",
})

# Flowchart arrow patterns (ordered longest-first for tokenization)
FLOW_ARROWS = (
    "<-.->", "<-->", "<==>",
    "-.->", "-.-", "-->", "---", "==>", "===",
    "--x", "--o", "x--x", "o--o", "~~~",
    ".->", "-.",
)
FLOW_ARROW_RE = re.compile(
    r"(<-?\.+->|<-{2,}>|<={2,}>|[xo]-{2,}[xo]|-\.+->?|-{2,}[>xo]|-{3,}|={2,}>|={3,}|~{3,}|\.->|-\.)"
)

SEQ_ARROW_RE = re.compile(r"(-->>|->>|--x|-x|--\)|-\)|-->|->)")
SEQ_BLOCK_OPEN = frozenset({"loop", "alt", "opt", "par", "critical", "break", "rect", "box"})

DIRECTIVE_KEYWORDS = (
    "direction ", "classDef ", "class ", "style ", "linkStyle ", "click ",
    "accTitle", "accDescr",
)


def iter_markdown_files(root):
    for p in sorted(root.rglob("*.md")):
        if not SKIP_DIRS.intersection(p.relative_to(root).parts):
            yield p


def extract_mermaid_blocks(text):
    """Yield (start_line_no, block_lines, closed) for each ```mermaid fence."""
    fence_open = None
    block = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("```"):
            if fence_open is None:
                info = stripped[3:].strip()
                if info == "mermaid" or info.startswith("mermaid "):
                    fence_open = lineno
                    block = []
                else:
                    fence_open = -1  # other code fence
            else:
                if fence_open > 0:
                    yield fence_open, block, True
                fence_open = None
                block = []
            continue
        if fence_open is not None and fence_open > 0:
            block.append((lineno, line))
    if fence_open is not None and fence_open > 0:
        yield fence_open, block, False


def _diagram_kind(header_line):
    s = header_line.strip()
    if HEADER_FLOW_RE.match(s):
        return "flowchart"
    if s in EXACT_HEADERS:
        return s
    return None


def _check_balanced_quotes(line):
    """Return True if double quotes are balanced (respecting backslash escapes)."""
    in_quote = False
    escaped = False
    for ch in line:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
    return not in_quote


def _mask_quotes_and_edge_labels(line):
    """Replace quoted strings "..." with "Q" and |...| edge labels with |L|."""
    out = []
    i = 0
    n = len(line)
    in_quote = False
    escaped = False
    while i < n:
        ch = line[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
                out.append('"')
            i += 1
            continue
        if ch == '"':
            in_quote = True
            out.append('"Q')
            i += 1
            continue
        if ch == "|":
            end = line.find("|", i + 1)
            if end != -1 and '"' not in line[i + 1:end]:
                out.append("|L|")
                i = end + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _check_flowchart_brackets(line, rel, lineno, findings):
    """Check balanced brackets ([], {}, (), [()], [[]], ([]), (()), {{}}) and
    reject unquoted parentheses inside square-bracket node labels."""
    stack = []
    in_quote = False
    escaped = False
    in_edge_label = False
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            i += 1
            continue
        if ch == '"':
            in_quote = True
            i += 1
            continue
        if ch == "|" and not stack:
            in_edge_label = not in_edge_label
            i += 1
            continue
        if in_edge_label:
            i += 1
            continue

        if ch in "([{":
            # Check for unquoted '(' inside an existing '[' node label:
            # Allowed ONLY when '(' immediately follows '[' as cylinder '[(' opener.
            if ch == "(" and stack and stack[-1] == "[":
                prev_nonws = line[i - 1] if i > 0 else ""
                if prev_nonws != "[":
                    findings.append(
                        f"{rel}:{lineno}: unquoted parentheses inside square-bracket node label (quote label as id[\"...\"]): {line.strip()}"
                    )
                    return
            elif ch == "(" and len(stack) >= 2 and stack[-2] == "[" and stack[-1] == "(":
                findings.append(
                    f"{rel}:{lineno}: unquoted nested parentheses inside square-bracket node label: {line.strip()}"
                )
                return
            stack.append(ch)
        elif ch in ")]}":
            want = {")": "(", "]": "[", "}": "{"}[ch]
            if not stack:
                findings.append(f"{rel}:{lineno}: unmatched closing {ch!r}: {line.strip()}")
                return
            if stack[-1] != want:
                if ch == ")" and "[" in stack:
                    findings.append(
                        f"{rel}:{lineno}: unquoted parentheses or mismatched {ch!r} inside square-bracket node label: {line.strip()}"
                    )
                else:
                    findings.append(
                        f"{rel}:{lineno}: mismatched bracket {ch!r} (expected closing for {stack[-1]!r}): {line.strip()}"
                    )
                return
            stack.pop()
        i += 1

    if in_edge_label:
        findings.append(f"{rel}:{lineno}: unclosed '|' edge label: {line.strip()}")
    if stack:
        findings.append(f"{rel}:{lineno}: unclosed bracket(s) {''.join(stack)!r}: {line.strip()}")


def _check_flowchart_arrows(line, rel, lineno, findings):
    s = line.strip()
    if not s or s == "end" or s.startswith("subgraph ") or s == "subgraph":
        return
    if any(s.startswith(k) for k in DIRECTIVE_KEYWORDS):
        return
    masked = _mask_quotes_and_edge_labels(s)
    # Remove edge labels |L| adjacent to arrows for adjacency check
    cleaned = re.sub(r"\|L\|", " ", masked).strip()
    matches = list(FLOW_ARROW_RE.finditer(cleaned))
    if not matches:
        return
    # Check start / end dangling arrows
    if matches[0].start() == 0:
        findings.append(f"{rel}:{lineno}: dangling arrow at start of line (missing source node): {s}")
        return
    if matches[-1].end() == len(cleaned):
        findings.append(f"{rel}:{lineno}: dangling arrow at end of line (missing target node): {s}")
        return
    # Check empty gap between consecutive arrows (allow -. label .-> where text is between -. and .->)
    for idx in range(len(matches) - 1):
        a, b = matches[idx], matches[idx + 1]
        between = cleaned[a.end():b.start()].strip()
        if not between:
            findings.append(f"{rel}:{lineno}: consecutive arrows without intermediate node: {s}")
            return


def _check_generic_brackets(text, rel, lineno, findings):
    """Check balanced [], (), {} outside double quotes."""
    stack = []
    in_quote = False
    escaped = False
    for ch in text:
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
            continue
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            want = {")": "(", "]": "[", "}": "{"}[ch]
            if not stack or stack[-1] != want:
                findings.append(f"{rel}:{lineno}: unbalanced/mismatched {ch!r}: {text.strip()}")
                return
            stack.pop()
    if stack:
        findings.append(f"{rel}:{lineno}: unclosed bracket(s) {''.join(stack)!r}: {text.strip()}")


def check_block(rel, start_lineno, block_lines, closed, findings):
    if not closed:
        findings.append(f"{rel}:{start_lineno}: unclosed ```mermaid code fence")
        return

    non_comment = []
    for lineno, raw in block_lines:
        s = raw.strip()
        if not s or s.startswith("%%"):
            continue
        non_comment.append((lineno, raw))

    if not non_comment:
        findings.append(f"{rel}:{start_lineno}: empty mermaid block")
        return

    header_lineno, header_raw = non_comment[0]
    kind = _diagram_kind(header_raw)
    if kind is None:
        findings.append(f"{rel}:{header_lineno}: unknown or invalid mermaid diagram header {header_raw.strip()!r}")
        return

    body = non_comment[1:]
    if kind == "flowchart":
        subgraphs = []
        for lineno, raw in body:
            s = raw.strip()
            if not _check_balanced_quotes(s):
                findings.append(f"{rel}:{lineno}: unbalanced double quotes: {s}")
                continue
            if s == "subgraph":
                findings.append(f"{rel}:{lineno}: broken 'subgraph' missing identifier/title")
                subgraphs.append(lineno)
                continue
            if s.startswith("subgraph "):
                title = s[len("subgraph "):].strip()
                if not title:
                    findings.append(f"{rel}:{lineno}: broken 'subgraph' missing identifier/title")
                _check_flowchart_brackets(s, rel, lineno, findings)
                subgraphs.append(lineno)
                continue
            if s == "end":
                if not subgraphs:
                    findings.append(f"{rel}:{lineno}: unexpected 'end' without open subgraph")
                else:
                    subgraphs.pop()
                continue
            _check_flowchart_brackets(s, rel, lineno, findings)
            _check_flowchart_arrows(s, rel, lineno, findings)
        for open_ln in subgraphs:
            findings.append(f"{rel}:{open_ln}: unclosed 'subgraph' (missing 'end')")

    elif kind == "sequenceDiagram":
        blocks = []
        for lineno, raw in body:
            s = raw.strip()
            if not _check_balanced_quotes(s):
                findings.append(f"{rel}:{lineno}: unbalanced double quotes: {s}")
                continue
            head = s.split(None, 1)[0]
            if head in SEQ_BLOCK_OPEN:
                blocks.append(lineno)
                continue
            if s == "end":
                if not blocks:
                    findings.append(f"{rel}:{lineno}: unexpected 'end' without open sequence block")
                else:
                    blocks.pop()
                continue
            m = SEQ_ARROW_RE.search(s)
            if m:
                sender = s[:m.start()].strip()
                after = s[m.end():].strip()
                receiver = after.split(":", 1)[0].strip()
                if not sender or not receiver:
                    findings.append(f"{rel}:{lineno}: dangling sequence arrow (missing sender or receiver): {s}")
                _check_generic_brackets(sender, rel, lineno, findings)
                _check_generic_brackets(receiver, rel, lineno, findings)
            else:
                _check_generic_brackets(s, rel, lineno, findings)
        for open_ln in blocks:
            findings.append(f"{rel}:{open_ln}: unclosed sequence block (missing 'end')")

    elif kind in ("stateDiagram", "stateDiagram-v2"):
        brace_depth = 0
        for lineno, raw in body:
            s = raw.strip()
            if not _check_balanced_quotes(s):
                findings.append(f"{rel}:{lineno}: unbalanced double quotes: {s}")
                continue
            if s.endswith("{"):
                brace_depth += 1
                _check_generic_brackets(s[:-1], rel, lineno, findings)
                continue
            if s == "}":
                if brace_depth == 0:
                    findings.append(f"{rel}:{lineno}: unexpected '}}' without matching state block")
                else:
                    brace_depth -= 1
                continue
            if "-->" in s:
                left, right = s.split("-->", 1)
                src = left.strip()
                tgt = right.split(":", 1)[0].strip()
                if not src or not tgt:
                    findings.append(f"{rel}:{lineno}: dangling state transition arrow: {s}")
                _check_generic_brackets(src, rel, lineno, findings)
                _check_generic_brackets(tgt, rel, lineno, findings)
            else:
                _check_generic_brackets(s, rel, lineno, findings)
        if brace_depth != 0:
            findings.append(f"{rel}:{start_lineno}: unclosed state block '{{'")

    elif kind == "classDiagram":
        brace_depth = 0
        for lineno, raw in body:
            s = raw.strip()
            if not _check_balanced_quotes(s):
                findings.append(f"{rel}:{lineno}: unbalanced double quotes: {s}")
                continue
            if s.endswith("{") and s.count("{") > s.count("}"):
                brace_depth += s.count("{") - s.count("}")
                continue
            if s == "}" and brace_depth > 0:
                brace_depth -= 1
                continue
            _check_generic_brackets(s, rel, lineno, findings)
        if brace_depth != 0:
            findings.append(f"{rel}:{start_lineno}: unclosed '{{' block in {kind}")

    else:  # erDiagram
        brace_depth = 0
        er_rel_re = re.compile(r"^[A-Za-z0-9_-]+\s+[|o}{]+(?:--|\.\.)[|o}{]+\s+[A-Za-z0-9_-]+\s*:\s*.+$")
        for lineno, raw in body:
            s = raw.strip()
            if not _check_balanced_quotes(s):
                findings.append(f"{rel}:{lineno}: unbalanced double quotes: {s}")
                continue
            if er_rel_re.match(s):
                continue
            if s.endswith("{") and s.count("{") > s.count("}"):
                brace_depth += s.count("{") - s.count("}")
                continue
            if s == "}" and brace_depth > 0:
                brace_depth -= 1
                continue
            _check_generic_brackets(s, rel, lineno, findings)
        if brace_depth != 0:
            findings.append(f"{rel}:{start_lineno}: unclosed '{{' block in {kind}")


def check_markdown_text(rel, text, findings):
    count = 0
    for start_ln, block_lines, closed in extract_mermaid_blocks(text):
        count += 1
        check_block(rel, start_ln, block_lines, closed, findings)
    return count


def check_repo(root):
    findings = []
    files_checked = 0
    blocks_checked = 0
    for p in iter_markdown_files(root):
        files_checked += 1
        rel = str(p.relative_to(root))
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(f"{rel}: unreadable: {exc}")
            continue
        blocks_checked += check_markdown_text(rel, text, findings)
    return findings, files_checked, blocks_checked


def main(argv=None):
    ap = argparse.ArgumentParser(description="Structural Mermaid diagram syntax checker (stdlib only).")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"check_mermaid.py: root not a directory: {root}", file=sys.stderr)
        return 2
    findings, files_checked, blocks_checked = check_repo(root)
    for f in findings:
        print(f"FINDING: {f}")
    print(f"check_mermaid: {files_checked} markdown file(s), {blocks_checked} mermaid block(s); {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
