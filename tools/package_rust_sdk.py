#!/usr/bin/env python3
"""Write a source archive of the Rust SDK for local consumers (stdlib only).

PROVISIONAL / NONCRYPTOGRAPHIC. UNLICENSED: the archive is for local use and is
not for redistribution. Nothing is downloaded or published.

The archive holds `cipherrep-sdk` and the workspace crates it depends on, under
a generated workspace manifest and a sliced Cargo.lock. Third-party crates are
not vendored; the consumer's own cargo resolves them. The same input tree gives
the same bytes (with the same Python and zlib).

Exit codes: 0 pass; 1 closure or path violation; 2 setup/usage error.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

# `python3 -I` does not add the script directory to sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_isolated_modules import (  # noqa: E402
    TARGET_CLOSURES,
    IsolationFailure,
    SetupError,
    _build_isolated_manifest,
    _check_declared_dependencies,
    _slice_cargo_lock,
)

ROOT = Path(__file__).resolve().parent.parent
SDK = "cipherrep-sdk"

LICENSE_STATUS = """UNLICENSED, not for redistribution.
No license has been selected by the owner.
CipherRep is a PROVISIONAL, NONCRYPTOGRAPHIC reference protocol.
"""

README = """# CipherRep Rust SDK source bundle (PROVISIONAL / NONCRYPTOGRAPHIC)

UNLICENSED, not for redistribution. All crates keep `publish = false`.
Verification of presentations and credentials is unavailable.

Extract outside your project and add a path dependency:

```toml
[dependencies]
cipherrep-sdk = { path = "path/to/@NAME@/crates/cipherrep-sdk" }
```

Third-party crates are not included; your cargo resolves them. Check the files
with `sha256sum -c SHA256SUMS` from this directory.
"""


def _regular_file(root: Path, path: Path) -> bytes:
    """Read a bundle input, refusing anything reached through a symlink."""
    for part in (path, *path.parents):
        if part == root:
            break
        if part.is_symlink():
            raise IsolationFailure(f"forbidden symlink in bundle input: {part.relative_to(root)}")
    if not path.is_file():
        raise SetupError(f"missing bundle input: {path}")
    return path.read_bytes()


def _crate_files(root: Path, crate: str) -> dict[str, bytes]:
    crate_dir = root / "crates" / crate
    paths = [crate_dir / "Cargo.toml"]
    module_json = crate_dir / "cipherrep.module.json"
    if module_json.exists():
        paths.append(module_json)
    src = crate_dir / "src"
    if src.is_symlink() or not src.is_dir():
        raise IsolationFailure(f"{crate}: src/ is missing or is a symlink")
    paths += [p for p in src.rglob("*") if p.is_symlink() or not p.is_dir()]
    return {p.relative_to(root).as_posix(): _regular_file(root, p) for p in paths}


def bundle_files(root: Path) -> tuple[str, dict[str, bytes]]:
    """Return the archive directory name and its files."""
    closure = TARGET_CLOSURES[SDK]
    root_toml = _regular_file(root, root / "Cargo.toml").decode("utf-8")
    version = tomllib.loads(root_toml)["workspace"]["package"]["version"]
    name = f"{SDK}-src-{version}"

    _check_declared_dependencies(root, SDK, closure)
    lock = _regular_file(root, root / "Cargo.lock").decode("utf-8")
    files = {
        "Cargo.toml": _build_isolated_manifest(root_toml, closure).encode("utf-8"),
        "Cargo.lock": _slice_cargo_lock(lock, closure).encode("utf-8"),
        "rust-toolchain.toml": _regular_file(root, root / "rust-toolchain.toml"),
        "THIRD-PARTY-NOTICES.md": _regular_file(root, root / "THIRD-PARTY-NOTICES.md"),
        "LICENSE-STATUS": LICENSE_STATUS.encode("utf-8"),
        "README.md": README.replace("@NAME@", name).encode("utf-8"),
    }
    for crate in closure:
        files.update(_crate_files(root, crate))
    sums = "".join(f"{hashlib.sha256(files[rel]).hexdigest()}  {rel}\n" for rel in sorted(files))
    files["SHA256SUMS"] = sums.encode("utf-8")
    return name, files


def write_bundle(root: Path, out_dir: Path) -> Path:
    name, files = bundle_files(root)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{name}.tar.gz"
    # Write a temporary sibling and rename it: an existing symlink at `out` is
    # replaced, not written through, and a failed write leaves `out` as it was.
    fd, tmp_name = tempfile.mkstemp(prefix=f".{name}-", suffix=".tmp", dir=out_dir)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                    for rel in sorted(files):
                        # TarInfo defaults to mtime 0, uid/gid 0 and empty owner names.
                        info = tarfile.TarInfo(f"{name}/{rel}")
                        info.size = len(files[rel])
                        info.mode = 0o644
                        tar.addfile(info, io.BytesIO(files[rel]))
        tmp.chmod(0o644)
        tmp.replace(out)
    finally:
        tmp.unlink(missing_ok=True)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write the Rust SDK source archive for local use.")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    args = ap.parse_args(argv)
    try:
        out = write_bundle(Path(args.root).resolve(), Path(args.out).resolve())
    except (SetupError, OSError) as exc:
        print(f"SETUP ERROR: {exc}", file=sys.stderr)
        return 2
    except IsolationFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {out} (UNLICENSED, PROVISIONAL / NONCRYPTOGRAPHIC)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
