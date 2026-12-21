#!/usr/bin/env python3
"""Build the local noncryptographic Rust/WASM binding; never download at runtime.

Prerequisites: the repository Rust toolchain with wasm32-unknown-unknown and
wasm-bindgen-cli exactly matching the pinned crate. Dependency installation is
explicit and separate. Generated output is intentionally untracked.
"""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
BINDGEN_VERSION = "0.2.130"


def main():
    try:
        version = subprocess.run(["wasm-bindgen", "--version"], check=True,
                                 capture_output=True, text=True).stdout.strip()
        if version != f"wasm-bindgen {BINDGEN_VERSION}":
            print(f"requires wasm-bindgen-cli {BINDGEN_VERSION}; found {version}", file=sys.stderr)
            return 2
        subprocess.run(["cargo", "build", "--release", "--locked", "--target",
                        "wasm32-unknown-unknown", "-p", "cipherrep-wasm"], cwd=ROOT, check=True)
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        if not target.is_absolute():
            target = ROOT / target
        source = target / "wasm32-unknown-unknown/release/cipherrep_wasm.wasm"
        destination = ROOT / "sdk/wasm-ts/pkg"
        destination.mkdir(parents=True, exist_ok=True)
        subprocess.run(["wasm-bindgen", "--target", "web", "--out-name", "cipherrep_wasm",
                        "--out-dir", str(destination), str(source)], cwd=ROOT, check=True)
        print("Built Rust/WASM binding: sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm")
        return 0
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"WASM build unavailable or failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
