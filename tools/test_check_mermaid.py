#!/usr/bin/env python3
"""Unit tests for tools/check_mermaid.py (stdlib unittest, noncryptographic).

Run: python3 -I tools/test_check_mermaid.py
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import check_mermaid as cm  # noqa: E402


def _check(md_text):
    findings = []
    cm.check_markdown_text("test.md", md_text, findings)
    return findings


class CheckMermaidTests(unittest.TestCase):
    def test_valid_flowchart_with_shapes_and_subgraph(self):
        md = """# Test
```mermaid
flowchart TD
  subgraph Core
    A["Client (quoted)"] --> B{"Policy check?"}
    B -->|Yes| C[("Snapshot DB")]
    C --> D[[Subroutine]]
  end
  D -. async .-> E([Done])
```
"""
        self.assertEqual(_check(md), [])

    def test_long_flowchart_links(self):
        for edge in ("----", "----->", "=====", "====>", "-..-", "-..->", "-...->"):
            with self.subTest(edge=edge):
                self.assertEqual(_check(f"```mermaid\nflowchart TD\n A {edge} B\n```\n"), [])

    def test_dangling_long_links(self):
        for edge in ("----", "--->", "====", "====>", "-..-", "-..->"):
            with self.subTest(edge=edge):
                self.assertTrue(any("dangling arrow" in f for f in _check(f"```mermaid\nflowchart TD\n A {edge}\n```\n")))
                self.assertTrue(any("dangling arrow" in f for f in _check(f"```mermaid\nflowchart TD\n {edge} B\n```\n")))

    def test_consecutive_edges_still_rejected(self):
        for body in ("A --> --> B", "A ---> -..-> B"):
            with self.subTest(body=body):
                self.assertTrue(any("consecutive arrows" in f for f in _check(f"```mermaid\nflowchart TD\n {body}\n```\n")))

    def test_sequence_box(self):
        body = "sequenceDiagram\n box Team\n participant A\n participant B\n end\n A->>B: hello\n"
        self.assertEqual(_check("```mermaid\n" + body + "```\n"), [])
        self.assertTrue(any("unclosed sequence block" in f for f in _check("```mermaid\n" + body.replace(" end\n", "") + "```\n")))

    def test_valid_sequence_diagram(self):
        md = """```mermaid
sequenceDiagram
  participant H as Holder
  participant V as Verifier
  V->>H: Challenge (nonce)
  alt Fresh
    H-->>V: Presentation
  else Stale
    V-->>H: STALE_SNAPSHOT
  end
```
"""
        self.assertEqual(_check(md), [])

    def test_valid_state_diagram(self):
        md = """```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> Issued: issue
  Issued --> Consumed
  Issued --> Expired
  Issued --> Revoked
```
"""
        self.assertEqual(_check(md), [])

    def test_valid_class_and_er_diagrams(self):
        md = """```mermaid
classDiagram
  class Outcome {
    +String status
  }
```

```mermaid
erDiagram
  ISSUER ||--o{ CREDENTIAL : issues
```
"""
        self.assertEqual(_check(md), [])

    def test_unbalanced_bracket_rejected(self):
        md = """```mermaid
flowchart TD
  A[Unclosed --> B[Valid]
```
"""
        found = _check(md)
        self.assertTrue(found)
        self.assertTrue(any("bracket" in f or "unclosed" in f for f in found), found)

    def test_unclosed_cylinder_bracket_rejected(self):
        md = """```mermaid
flowchart TD
  A[("Database"] --> B[Next]
```
"""
        found = _check(md)
        self.assertTrue(found)
        self.assertTrue(any("mismatched" in f or "bracket" in f for f in found), found)

    def test_unclosed_subgraph_rejected(self):
        md = """```mermaid
flowchart LR
  subgraph Outer
    A --> B
```
"""
        found = _check(md)
        self.assertTrue(any("unclosed 'subgraph'" in f for f in found), found)

    def test_extra_end_without_subgraph_rejected(self):
        md = """```mermaid
flowchart LR
  A --> B
  end
```
"""
        found = _check(md)
        self.assertTrue(any("unexpected 'end'" in f for f in found), found)

    def test_broken_subgraph_missing_title_rejected(self):
        md = """```mermaid
flowchart LR
  subgraph
    A --> B
  end
```
"""
        found = _check(md)
        self.assertTrue(any("broken 'subgraph'" in f for f in found), found)

    def test_dangling_flowchart_arrow_rejected(self):
        for body in ("A -->", "A -->|Yes|", "--> B", "A -.->"):
            md = f"```mermaid\nflowchart TD\n  {body}\n```\n"
            found = _check(md)
            self.assertTrue(any("dangling arrow" in f for f in found), (body, found))

    def test_dangling_sequence_and_state_arrows_rejected(self):
        seq = "```mermaid\nsequenceDiagram\n  A->>\n```\n"
        self.assertTrue(any("dangling sequence arrow" in f for f in _check(seq)))
        st = "```mermaid\nstateDiagram-v2\n  [*] -->\n```\n"
        self.assertTrue(any("dangling state transition arrow" in f for f in _check(st)))

    def test_invalid_header_rejected(self):
        md = """```mermaid
notADiagramType
  A --> B
```
"""
        found = _check(md)
        self.assertTrue(any("unknown or invalid mermaid diagram header" in f for f in found), found)

    def test_unquoted_parentheses_in_square_brackets_rejected(self):
        md = """```mermaid
flowchart TD
  A[foo (bar)] --> B[ok]
```
"""
        found = _check(md)
        self.assertTrue(any("unquoted parentheses" in f for f in found), found)

    def test_unbalanced_quotes_rejected(self):
        md = """```mermaid
flowchart TD
  A["unclosed quote] --> B[ok]
```
"""
        found = _check(md)
        self.assertTrue(any("unbalanced double quotes" in f for f in found), found)

    def test_unclosed_fence_rejected(self):
        md = """```mermaid
flowchart TD
  A --> B
"""
        found = _check(md)
        self.assertTrue(any("unclosed ```mermaid" in f for f in found), found)

    def test_real_repo_and_cli_exit_codes(self):
        findings, files_checked, blocks_checked = cm.check_repo(ROOT)
        self.assertEqual(findings, [])
        self.assertGreater(files_checked, 0)
        self.assertGreater(blocks_checked, 0)

        with tempfile.TemporaryDirectory(prefix="tcm-") as td:
            d = Path(td)
            (d / "good.md").write_text("```mermaid\nflowchart TD\n  A --> B\n```\n", encoding="utf-8")
            ok = subprocess.run(
                [sys.executable, "-I", str(TOOLS / "check_mermaid.py"), "--root", str(d)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            (d / "bad.md").write_text("```mermaid\nflowchart TD\n  A -->\n```\n", encoding="utf-8")
            bad = subprocess.run(
                [sys.executable, "-I", str(TOOLS / "check_mermaid.py"), "--root", str(d)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertIn("FINDING:", bad.stdout)


if __name__ == "__main__":
    unittest.main()
