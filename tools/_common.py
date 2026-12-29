"""Shared stdlib-only helpers for non-evaluator governance scripts.

NEVER import this module from the independent conformance evaluators
(tools/check_fixtures.py, tools/validate_schemas.py): those remain standalone
to preserve cross-evaluator independence.
"""
import importlib.util
import json
import subprocess
from pathlib import Path


def load_tool_module(path, module_name=None):
    """Load a sibling Python tool by file path without mutating sys.path (python3 -I safe)."""
    target = Path(path)
    name = module_name or target.stem
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {name!r} from {target}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    dups = sorted({k for k in keys if keys.count(k) > 1})
    if dups:
        raise ValueError("duplicate JSON keys: " + ", ".join(dups))
    return dict(pairs)


def load_json_strict(path, rel, findings):
    """Read UTF-8 JSON from `path`, failing closed on unreadable files or duplicate keys."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"{rel}: unreadable: {exc}")
        return None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        findings.append(f"{rel}: invalid JSON: {exc}")
        return None


def load_cargo_metadata(root, extra_args=(), metadata_json=None, error_cls=RuntimeError):
    """Load `cargo metadata --format-version 1 --locked` or read a metadata JSON file."""
    if metadata_json:
        try:
            return json.loads(Path(metadata_json).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise error_cls(f"cannot read metadata {metadata_json}: {exc}") from None
    cmd = ["cargo", "metadata", *extra_args, "--format-version", "1", "--locked"]
    try:
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, check=False)
    except OSError as exc:
        raise error_cls(f"cannot run cargo: {exc}") from None
    if proc.returncode != 0:
        raise error_cls(f"cargo metadata failed: {proc.stderr.strip()[-300:]}")
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise error_cls(f"cargo metadata returned invalid JSON: {exc}") from None
