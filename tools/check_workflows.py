#!/usr/bin/env python3
"""GitHub Actions workflow lint (CI safety rules). Stdlib only. NONCRYPTOGRAPHIC.

Uses a deliberately small YAML subset parser, fail-closed: anything outside the subset is a
finding, never silently accepted. Supported: block mappings, block sequences, plain, 'single'
and "double" scalars, one-line flow sequences [a, b], '|' block scalars, # comments.
Rejected: tabs in indentation, duplicate keys, flow mappings, '>' folding, anchors, tags.

Rules (see .github/workflows/*.yml):
  - top level: on, permissions, concurrency, jobs (no other keys)
  - triggers: push and pull_request only; push.branches == [main, dev/**]; no pull_request_target
  - permissions == {contents: read}; job permissions may only be read/none
  - concurrency.group == ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress true
  - every job: runs-on, timeout-minutes (1..60), steps; needs refer to existing jobs, acyclic
  - every step: exactly one of uses/run; uses in the first-party allowlist; checkout fetch-depth 1
  - no secrets context; no publish/release commands
  - no continue-on-error; no job-level if; a step if may only be
    steps.<id>.outputs.cache-hit != 'true', and only on a step that runs one cargo install
  - actions/cache paths may not contain a 'target' segment or name a whole tree
    ('.', '~', the workspace); upload-artifact may take nothing under target/ except the
    conformance runner binary
  - a wasm-bindgen-cli install or cache key must use BINDGEN_VERSION from tools/build_wasm.py
  - with --root (implied for the default directory): that version equals the wasm-bindgen pin of
    crates/cipherrep-wasm, and every test file matched by TEST_GLOBS is named in a run step
  - path filters: docs-validation.yml always runs; rust-ci.yml filters must cover RUST_PATHS without exclusions

Usage: python3 -I tools/check_workflows.py [--dir DIR] [--root DIR]
Exit: 0 clean, 1 findings, 2 usage error.
"""
import argparse
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DIR = os.path.join(ROOT, ".github", "workflows")

ALLOWED_ACTIONS = frozenset({
    "actions/checkout@v7",
    "actions/cache@v6",
    "actions/upload-artifact@v7",
    "actions/download-artifact@v8",
    "actions/setup-python@v7",
    "actions/setup-node@v7",
})
CACHE_HIT_IF = re.compile(r"steps\.[\w-]+\.outputs\.cache-hit != 'true'")
WHOLE_TREES = frozenset({".", "~", "$HOME", "$GITHUB_WORKSPACE", "${{ github.workspace }}"})
UPLOADABLE_UNDER_TARGET = "target/release/cipherrep-conformance"
# One command only: nothing chained onto the install may be skipped with it.
CACHE_SKIPPABLE_RUN = re.compile(r"cargo install [^\n;&|`()<>]*")
BINDGEN_INSTALL = re.compile(r"cargo\s+install\s+wasm-bindgen-cli\b[^\n]*")
BINDGEN_KEY = "wasm-bindgen-cli-"
# SDK Python tests are found by unittest discovery and are not listed here.
TEST_GLOBS = (
    "tools/test_*.py",
    "tools/test_*.mjs",
    "sdk/evm/test_*.py",
    "sdk/contracts/tests/test_*.py",
    "sdk/wasm-ts/test/*.test.mjs",
    "apps/*/tests/*.test.mjs",
)
REQUIRED_WORKFLOWS = ("docs-validation.yml", "rust-ci.yml")
ALWAYS_RUN_WORKFLOWS = frozenset({"docs-validation.yml"})
RUST_PATHS = frozenset({
    "crates/**", "Cargo.*", "rust-toolchain.toml", ".cargo/**",
    "sdk/**", "apps/**", "branding/**", "CDL-BRANDING.md", "examples/**", "experimental/**", "tests/**", "tools/**",
    "spec/schemas/**", "THIRD-PARTY-NOTICES.md", ".github/workflows/rust-ci.yml",
})
BRANCHES = frozenset({"main", "dev/**"})
CONCURRENCY_GROUP = "${{ github.workflow }}-${{ github.ref }}"
TOP_KEYS = frozenset({"name", "on", "permissions", "concurrency", "jobs"})
TRIGGERS = frozenset({"push", "pull_request"})
SECRET_REF = re.compile(r"secrets\s*[.\[]")
PUBLISH_CMD = re.compile(r"cargo\s+publish|gh\s+release|npm\s+publish|twine\s+upload|cargo\s+login")
KEY_RE = re.compile(r"^(?P<k>[A-Za-z0-9_][A-Za-z0-9_.\-]*|\"[^\"]*\"|'[^']*')\s*:(?:\s+(?P<v>.*))?$")


class SubsetError(ValueError):
    """Input is outside the supported YAML subset, or malformed."""


def strip_comment(line):
    quote = None
    for idx, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'" and (idx == 0 or line[idx - 1] in " \t[,"):
            quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1] in " \t"):
            return line[:idx].rstrip()
    return line.rstrip()


def parse_scalar(s):
    if s == "":
        return None
    if s[0] == '"':
        if len(s) < 2 or s[-1] != '"':
            raise SubsetError("unterminated double-quoted scalar: %s" % s)
        try:
            return json.loads(s)
        except ValueError:
            raise SubsetError("unsupported escape in double-quoted scalar: %s" % s)
    if s[0] == "'":
        if len(s) < 2 or s[-1] != "'":
            raise SubsetError("unterminated single-quoted scalar: %s" % s)
        inner = s[1:-1]
        if "'" in inner.replace("''", ""):
            raise SubsetError("bad single-quoted scalar: %s" % s)
        return inner.replace("''", "'")
    if s[0] in "&*!|>%@`{}#,":
        raise SubsetError("unsupported plain scalar start: %s" % s)
    if s == "true":
        return True
    if s == "false":
        return False
    if s in ("null", "~"):
        return None
    if re.fullmatch(r"-?[0-9]+", s):
        return int(s)
    return s


def _split_top(s):
    items, cur, quote = [], "", None
    for ch in s:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch == ",":
            items.append(cur)
            cur = ""
        else:
            cur += ch
    if quote:
        raise SubsetError("unterminated quote in flow sequence")
    items.append(cur)
    return items


def parse_inline(text):
    t = text.strip()
    if t.startswith("{"):
        raise SubsetError("flow mappings are not supported")
    if t.startswith("["):
        if not t.endswith("]"):
            raise SubsetError("unterminated flow sequence: %s" % t)
        inner = t[1:-1]
        if inner.strip() == "":
            return []
        return [parse_scalar(part.strip()) for part in _split_top(inner)]
    return parse_scalar(t)


def _unquote_key(k):
    return parse_scalar(k) if k[0] in "\"'" else k


def _is_seq(text):
    return text == "-" or text.startswith("- ")


class _Parser:
    def __init__(self, text):
        self.raw = text.replace("\r\n", "\n").split("\n")
        for n, line in enumerate(self.raw, 1):
            lead = line[: len(line) - len(line.lstrip(" \t"))]
            if "\t" in lead:
                raise SubsetError("line %d: tab in indentation" % n)
        self.i = 0

    def _skip(self):
        while self.i < len(self.raw) and strip_comment(self.raw[self.i]).strip() in ("", "---", "..."):
            self.i += 1

    def _ind(self, idx):
        return len(self.raw[idx]) - len(self.raw[idx].lstrip(" "))

    def _content(self, idx):
        return strip_comment(self.raw[idx]).strip()

    def document(self):
        self._skip()
        if self.i >= len(self.raw):
            return None
        if self._ind(self.i) != 0:
            raise SubsetError("line %d: top level must start at column 0" % (self.i + 1))
        value = self._block(0)
        self._skip()
        if self.i < len(self.raw):
            raise SubsetError("line %d: unparsed content" % (self.i + 1))
        return value

    def _block(self, ind):
        text = self._content(self.i)
        if _is_seq(text):
            return self._seq(ind)
        if KEY_RE.match(text):
            return self._map(ind)
        self.i += 1
        return parse_inline(text)

    def _child(self, parent_ind, same_level_seq_ok):
        self._skip()
        if self.i >= len(self.raw):
            return None
        ind = self._ind(self.i)
        text = self._content(self.i)
        if ind > parent_ind:
            return self._block(ind)
        if same_level_seq_ok and ind == parent_ind and _is_seq(text):
            return self._seq(ind)
        return None

    def _map(self, ind):
        out = {}
        while True:
            self._skip()
            if self.i >= len(self.raw):
                break
            cur = self._ind(self.i)
            if cur < ind:
                break
            if cur > ind:
                raise SubsetError("line %d: bad indentation" % (self.i + 1))
            text = self._content(self.i)
            m = KEY_RE.match(text)
            if not m:
                raise SubsetError("line %d: expected 'key: value', got %r" % (self.i + 1, text))
            key = _unquote_key(m.group("k"))
            if key in out:
                raise SubsetError("line %d: duplicate key %r" % (self.i + 1, key))
            rest = (m.group("v") or "").strip()
            self.i += 1
            if rest in ("|", "|-"):
                out[key] = self._block_scalar(ind, rest)
            elif rest == "":
                out[key] = self._child(ind, same_level_seq_ok=True)
            else:
                out[key] = parse_inline(rest)
        return out

    def _block_scalar(self, parent_ind, indicator):
        lines, block_ind = [], None
        while self.i < len(self.raw):
            raw = self.raw[self.i]
            if raw.strip() == "":
                lines.append("")
                self.i += 1
                continue
            cur = self._ind(self.i)
            if cur <= parent_ind:
                break
            if block_ind is None:
                block_ind = cur
            if cur < block_ind:
                raise SubsetError("line %d: bad block scalar indentation" % (self.i + 1))
            lines.append(raw[block_ind:])
            self.i += 1
        while lines and lines[-1] == "":
            lines.pop()
        if not lines:
            raise SubsetError("empty block scalar")
        return "\n".join(lines) + ("" if indicator == "|-" else "\n")

    def _seq(self, ind):
        out = []
        while True:
            self._skip()
            if self.i >= len(self.raw):
                break
            cur = self._ind(self.i)
            if cur < ind:
                break
            if cur > ind:
                raise SubsetError("line %d: bad indentation in sequence" % (self.i + 1))
            text = self._content(self.i)
            if not _is_seq(text):
                break
            rest = text[1:].lstrip()
            if rest == "":
                self.i += 1
                out.append(self._child(ind, same_level_seq_ok=False))
            elif KEY_RE.match(rest):
                col = ind + (len(text) - len(rest))
                self.raw[self.i] = " " * col + rest
                out.append(self._map(col))
            else:
                if rest[0] in "|>":
                    raise SubsetError("line %d: block scalar in sequence item not supported" % (self.i + 1))
                self.i += 1
                out.append(parse_inline(rest))
        return out


def parse_subset(text):
    """Parse the supported YAML subset. Raises SubsetError on anything else."""
    return _Parser(text).document()


def _walk_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _walk_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_strings(v)


def _check_paths(name, label, paths, bad):
    if not isinstance(paths, list) or not paths:
        bad("%s paths must be a non-empty list" % label)
        return set()
    out = set()
    for p in paths:
        if not isinstance(p, str) or not p.strip() or p != p.strip():
            bad("%s has an empty or padded path entry: %r" % (label, p))
            continue
        if p.startswith("/") or ".." in p.split("/"):
            bad("%s has an absolute or parent-relative path: %r" % (label, p))
        out.add(p)
    if ".github/workflows/%s" % name not in out:
        bad("%s paths must include the workflow's own file" % label)
    return out


def bindgen_version(root=ROOT):
    """BINDGEN_VERSION as declared by tools/build_wasm.py, or None."""
    try:
        with open(os.path.join(root, "tools", "build_wasm.py"), encoding="utf-8") as f:
            found = re.search(r'^BINDGEN_VERSION = "([0-9.]+)"$', f.read(), re.M)
    except OSError:
        return None
    return found.group(1) if found else None


def _path_entries(step):
    w = step.get("with")
    value = w.get("path") if isinstance(w, dict) else None
    return [line.strip() for line in str(value or "").split("\n") if line.strip()]


def _normal_path(entry):
    entry = re.sub(r"(/\*{1,2})+$", "", entry).rstrip("/") or "/"
    while entry.startswith("./"):
        entry = entry[2:]
    return entry


def _check_step_safety(step, where, bad, bindgen):
    if "continue-on-error" in step:
        bad("%s: continue-on-error is not allowed" % where)
    if "if" in step:
        if not (isinstance(step["if"], str) and CACHE_HIT_IF.fullmatch(step["if"])):
            bad("%s: the only step condition allowed is a cache-hit check" % where)
        elif not CACHE_SKIPPABLE_RUN.fullmatch(str(step.get("run", "")).strip()):
            bad("%s: a cache-hit check may only skip a single cargo install" % where)
    uses = step.get("uses")
    if isinstance(uses, str) and uses.startswith("actions/cache@"):
        for entry in _path_entries(step):
            if entry.startswith("!"):
                continue
            path = _normal_path(entry)
            if path in WHOLE_TREES or "target" in path.split("/"):
                bad("%s: cache path %r may hold a build tree" % (where, entry))
        w = step.get("with")
        key = str(w.get("key", "")) if isinstance(w, dict) else ""
        if BINDGEN_KEY in key and re.findall(r"[0-9]+\.[0-9]+\.[0-9]+", key) != [bindgen]:
            bad("%s: cache key must carry wasm-bindgen version %s" % (where, bindgen))
    if isinstance(uses, str) and uses.startswith("actions/upload-artifact@"):
        for entry in _path_entries(step):
            path = _normal_path(entry)
            if path != UPLOADABLE_UNDER_TARGET and (path in WHOLE_TREES or "target" in path.split("/")):
                bad("%s: artifact path %r may hold a build tree" % (where, entry))
    run = step.get("run")
    if isinstance(run, str):
        for command in BINDGEN_INSTALL.findall(run):
            if not re.search(r"--version[ =]%s(\s|$)" % re.escape(str(bindgen)), command):
                bad("%s: wasm-bindgen-cli install must use --version %s" % (where, bindgen))


def check_workflow_text(name, text):
    """Return a list of 'name: message' findings for one workflow file. Empty means clean."""
    findings = []
    bindgen = bindgen_version()

    def bad(msg):
        findings.append("%s: %s" % (name, msg))

    try:
        doc = parse_subset(text)
    except SubsetError as e:
        bad("parse error: %s" % e)
        return findings
    if not isinstance(doc, dict):
        bad("top level must be a mapping")
        return findings

    for extra in sorted(set(doc) - TOP_KEYS):
        bad("unknown top-level key %r" % extra)
    for key in ("on", "permissions", "concurrency", "jobs"):
        if key not in doc:
            bad("missing top-level %r" % key)

    # triggers and path filters
    on = doc.get("on")
    if isinstance(on, dict):
        for extra in sorted(set(on) - TRIGGERS):
            bad("trigger(s) not allowed: %s" % extra)
        for need in sorted(TRIGGERS - set(on)):
            bad("missing trigger %r" % need)
        push = on.get("push")
        if push is not None:
            if not isinstance(push, dict) or set(push) - {"branches", "paths"}:
                bad("push may only set branches and paths")
            else:
                br = push.get("branches")
                if not isinstance(br, list) or set(br) != BRANCHES or len(br) != len(BRANCHES):
                    bad("push.branches must be exactly [main, dev/**]")
                if "paths" in push:
                    _paths_rules(name, "push", push["paths"], bad)
        pr = on.get("pull_request")
        if pr is not None:
            if not isinstance(pr, dict) or set(pr) - {"paths"}:
                bad("pull_request may only set paths")
            elif "paths" in pr:
                _paths_rules(name, "pull_request", pr["paths"], bad)
    elif on is not None:
        bad("'on' must be a mapping")

    perms = doc.get("permissions")
    if perms is not None and perms != {"contents": "read"}:
        bad("top-level permissions must be exactly {contents: read}")

    conc = doc.get("concurrency")
    if conc is not None:
        if not isinstance(conc, dict) or conc.get("group") != CONCURRENCY_GROUP:
            bad("concurrency.group must be %r" % CONCURRENCY_GROUP)
        if not isinstance(conc, dict) or conc.get("cancel-in-progress") is not True:
            bad("concurrency.cancel-in-progress must be true")

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        bad("'jobs' must be a non-empty mapping")
        jobs = {}
    needs_map = {}
    for jname, job in jobs.items():
        label = "job %s" % jname
        if not isinstance(job, dict):
            bad("%s must be a mapping" % label)
            continue
        if not isinstance(job.get("runs-on"), str):
            bad("%s: runs-on is required" % label)
        to = job.get("timeout-minutes")
        if not (isinstance(to, int) and not isinstance(to, bool) and 1 <= to <= 60):
            bad("%s: timeout-minutes is required (integer 1..60)" % label)
        for key in ("if", "continue-on-error"):
            if key in job:
                bad("%s: job-level %s is not allowed" % (label, key))
        jperm = job.get("permissions")
        if jperm is not None and (not isinstance(jperm, dict) or any(v not in ("read", "none") for v in jperm.values())):
            bad("%s: job permissions may only be read or none" % label)
        needs = job.get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        if not isinstance(needs, list):
            bad("%s: needs must be a job name or list" % label)
            needs = []
        needs_map[jname] = needs
        for dep in needs:
            if dep not in jobs:
                bad("%s: needs unknown job %r" % (label, dep))
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            bad("%s: steps must be a non-empty list" % label)
            steps = []
        for idx, st in enumerate(steps, 1):
            where = "%s step %d" % (label, idx)
            if not isinstance(st, dict):
                bad("%s must be a mapping" % where)
                continue
            if ("uses" in st) == ("run" in st):
                bad("%s: exactly one of uses or run is required" % where)
            if "uses" in st:
                uses = st["uses"]
                if uses not in ALLOWED_ACTIONS:
                    bad("%s: uses %r is not in the first-party allowlist" % (where, uses))
                if isinstance(uses, str) and uses.startswith("actions/checkout@"):
                    w = st.get("with")
                    if not isinstance(w, dict) or str(w.get("fetch-depth")) != "1":
                        bad("%s: checkout requires with.fetch-depth: 1" % where)
            if "run" in st and isinstance(st["run"], str) and PUBLISH_CMD.search(st["run"]):
                bad("%s: publish or release command is not allowed" % where)
            _check_step_safety(st, where, bad, bindgen)

    # needs graph must be acyclic
    state = {}

    def visit(node):
        if state.get(node) == 2:
            return
        if state.get(node) == 1:
            bad("needs cycle through job %s" % node)
            return
        state[node] = 1
        for dep in needs_map.get(node, []):
            if dep in jobs:
                visit(dep)
        state[node] = 2

    for jname in jobs:
        visit(jname)

    for s in _walk_strings(doc):
        if SECRET_REF.search(s):
            bad("secrets context is not allowed")
            break

    return findings


def _paths_rules(name, label, paths, bad):
    got = _check_paths(name, label, paths, bad)
    if name in ALWAYS_RUN_WORKFLOWS:
        bad("%s must run always: no paths filter allowed" % name)
    if name == "rust-ci.yml":
        for excluded in sorted(p for p in got if p.startswith("!")):
            bad("%s paths must not exclude %r" % (label, excluded))
        for missing in sorted(RUST_PATHS - got):
            bad("%s paths missing required %r" % (label, missing))


def _run_lines(text):
    """Non-comment lines of every run step; empty for text the subset parser rejects."""
    try:
        doc = parse_subset(text)
        steps = [st for job in doc["jobs"].values() for st in job["steps"]]
        runs = [st["run"] for st in steps if isinstance(st.get("run"), str)]
    except (SubsetError, AttributeError, KeyError, TypeError):
        return []
    return [line for run in runs for line in run.split("\n") if not line.lstrip().startswith("#")]


def check_repo(root, workflow_texts):
    """Checks that compare the workflows with the rest of the repository."""
    findings = []
    lines = [line for text in workflow_texts for line in _run_lines(text)]
    for pattern in TEST_GLOBS:
        for path in sorted(glob.glob(os.path.join(glob.escape(root), *pattern.split("/")))):
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if not any(rel in line for line in lines):
                findings.append("%s: test file is not run by any workflow step" % rel)

    version = bindgen_version(root)
    try:
        with open(os.path.join(root, "crates", "cipherrep-wasm", "Cargo.toml"), encoding="utf-8") as f:
            pin = re.search(r'^wasm-bindgen = "=([0-9.]+)"', f.read(), re.M)
    except OSError:
        pin = None
    if any(BINDGEN_KEY[:-1] in line for line in lines):
        if version is None or pin is None or pin.group(1) != version:
            findings.append("wasm-bindgen: BINDGEN_VERSION %s does not match the crates/cipherrep-wasm pin %s"
                            % (version, pin.group(1) if pin else None))
    return findings


def check_dir(directory, root=None):
    if root is None and os.path.abspath(directory) == DEFAULT_DIR:
        root = ROOT
    texts = []
    findings = []
    present = sorted(n for n in os.listdir(directory) if n.endswith((".yml", ".yaml")))
    for req in REQUIRED_WORKFLOWS:
        if req not in present:
            findings.append("%s: missing required workflow" % req)
    for n in present:
        with open(os.path.join(directory, n), encoding="utf-8") as f:
            texts.append(f.read())
        findings.extend(check_workflow_text(n, texts[-1]))
    if root is not None:
        findings.extend(check_repo(root, texts))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="GitHub Actions workflow lint (stdlib, subset YAML parser).")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="workflow directory (default: .github/workflows)")
    ap.add_argument("--root", help="repository root for the cross-file checks (default: implied for the default --dir)")
    args = ap.parse_args(argv)
    findings = check_dir(args.dir, args.root)
    for f in findings:
        print(f)
    if findings:
        print("check_workflows: %d finding(s)" % len(findings))
        return 1
    print("check_workflows: OK (%s)" % args.dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
