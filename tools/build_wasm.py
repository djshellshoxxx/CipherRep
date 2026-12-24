#!/usr/bin/env python3
"""Build the local noncryptographic Rust/WASM binding; never download at runtime.

Prerequisites: the repository Rust toolchain with wasm32-unknown-unknown and
wasm-bindgen-cli exactly matching the pinned crate. Dependency installation is
explicit and separate. Generated output is intentionally untracked.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
BINDGEN_VERSION = "0.2.130"


def built_module(messages):
    """Return the .wasm path from cargo's JSON build messages.

    Settings other than CARGO_TARGET_DIR also move the output, and a guess could
    pick up an older build.
    """
    found = None
    for line in messages.splitlines():
        message = json.loads(line)
        if message.get("reason") == "compiler-artifact" and message["target"]["name"] == "cipherrep_wasm":
            found = next((name for name in message["filenames"] if name.endswith(".wasm")), found)
    if found is None:
        raise OSError("cargo reported no cipherrep_wasm.wasm")
    return Path(found)


def main():
    try:
        version = subprocess.run(["wasm-bindgen", "--version"], check=True,
                                 capture_output=True, text=True).stdout.strip()
        if version != f"wasm-bindgen {BINDGEN_VERSION}":
            print(f"requires wasm-bindgen-cli {BINDGEN_VERSION}; found {version}", file=sys.stderr)
            return 2
        build = subprocess.run(["cargo", "build", "--release", "--locked", "--target",
                                "wasm32-unknown-unknown", "-p", "cipherrep-wasm",
                                "--message-format=json-render-diagnostics"],
                               cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
        source = built_module(build.stdout)
        destination = ROOT / "sdk/wasm-ts/pkg"
        destination.mkdir(parents=True, exist_ok=True)
        subprocess.run(["wasm-bindgen", "--target", "web", "--out-name", "cipherrep_wasm",
                        "--out-dir", str(destination), str(source)], cwd=ROOT, check=True)
        # The npm package carries the notices for the crates compiled into the module.
        shutil.copyfile(ROOT / "THIRD-PARTY-NOTICES.md", destination / "THIRD-PARTY-NOTICES.md")
        print("Built Rust/WASM binding: sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm")
        return 0
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"WASM build unavailable or failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
