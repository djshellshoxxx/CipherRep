#!/usr/bin/env python3
"""Tests for tools/install_native.py: install, move the prefix, consume it.

Run: python3 -I tools/test_install_native.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import install_native  # noqa: E402

CMAKE_PROJECT = """cmake_minimum_required(VERSION 3.16)
project(consumer C)
set(CMAKE_C_STANDARD 11)
find_package(CipherRep 0.1 CONFIG REQUIRED)
add_executable(shared_consumer "@SOURCE@")
target_link_libraries(shared_consumer PRIVATE CipherRep::cipherrep)
add_executable(static_consumer "@SOURCE@")
target_link_libraries(static_consumer PRIVATE CipherRep::cipherrep_static)
"""


def run(cmd: list[str], **kwargs) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, **kwargs)
    if proc.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} failed:\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


@unittest.skipUnless(sys.platform == "linux", "install_native.py handles Linux only")
class InstallNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cipherrep-install-")
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = Path(tmp.name)
        first = cls.tmp / "first"
        run([
            sys.executable, "-I", str(TOOLS / "install_native.py"),
            "--prefix", str(first), "--profile", "debug",
        ])
        cls.prefix = cls.tmp / "moved"
        first.rename(cls.prefix)

    def _needed(self, binary: Path) -> str:
        if not shutil.which("readelf"):
            self.skipTest("readelf not available")
        return "\n".join(l for l in run(["readelf", "-d", str(binary)]).splitlines() if "NEEDED" in l)

    def test_manifest_hashes_and_status(self) -> None:
        manifest = json.loads((self.prefix / "share/cipherrep/manifest.json").read_text())
        self.assertEqual(manifest["license"], "UNLICENSED")
        self.assertIn("PROVISIONAL", manifest["status"])
        installed = {
            p.relative_to(self.prefix).as_posix()
            for p in self.prefix.rglob("*")
            if p.is_file() and p.name != "manifest.json"
        }
        self.assertEqual(installed, set(manifest["sha256"]))
        for rel, digest in manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((self.prefix / rel).read_bytes()).hexdigest(), digest, rel)
        for rel in (
            "share/cipherrep/LICENSE-STATUS",
            "lib/pkgconfig/cipherrep.pc",
            "lib/cmake/CipherRep/CipherRepConfig.cmake",
        ):
            self.assertIn("UNLICENSED", (self.prefix / rel).read_text(), rel)

    def test_pkg_config_shared_and_static(self) -> None:
        if not (shutil.which("pkg-config") and shutil.which("gcc")):
            self.skipTest("pkg-config or gcc not available")
        env = {**os.environ, "PKG_CONFIG_PATH": str(self.prefix / "lib/pkgconfig")}

        def flags(*args: str) -> list[str]:
            return shlex.split(run(["pkg-config", *args, "cipherrep"], env=env))

        source = str(ROOT / "sdk/c/test_c_abi.c")
        cc = ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", source]
        libdir = self.prefix / "lib"

        shared = self.tmp / "pc_shared"
        run([*cc, "-o", str(shared), *flags("--cflags", "--libs"), f"-Wl,-rpath,{libdir}"])
        run([str(shared)])
        self.assertIn("[libcipherrep_ffi.so]", self._needed(shared))

        static = self.tmp / "pc_static"
        extra = [
            f for f in flags("--static", "--libs")
            if not f.startswith("-L") and f != "-lcipherrep_ffi"
        ]
        run([*cc, "-o", str(static), *flags("--cflags"), str(libdir / "libcipherrep_ffi.a"), *extra])
        run([str(static)])
        self.assertNotIn("cipherrep", self._needed(static))

    def test_cmake_find_package(self) -> None:
        if not shutil.which("cmake"):
            self.skipTest("cmake not available")
        project = self.tmp / "cmake-consumer"
        project.mkdir()
        source = (ROOT / "sdk/c/test_c_abi.c").as_posix()
        (project / "CMakeLists.txt").write_text(CMAKE_PROJECT.replace("@SOURCE@", source))
        build = project / "build"
        run(["cmake", "-S", str(project), "-B", str(build), f"-DCMAKE_PREFIX_PATH={self.prefix}"])
        run(["cmake", "--build", str(build)])
        run([str(build / "shared_consumer")])
        run([str(build / "static_consumer")])
        needed = self._needed(build / "shared_consumer")
        self.assertIn("[libcipherrep_ffi.so]", needed)
        self.assertNotIn(str(self.prefix), needed)

        (project / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.16)\nproject(other C)\n"
            "find_package(CipherRep 0.2 CONFIG REQUIRED)\n"
        )
        newer = subprocess.run(
            ["cmake", "-S", str(project), "-B", str(project / "newer"),
             f"-DCMAKE_PREFIX_PATH={self.prefix}"],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(newer.returncode, 0, newer.stdout)

    def test_prebuilt_lib_dir(self) -> None:
        out = self.tmp / "prebuilt"
        args = ["--prefix", str(out), "--native-static-libs=-lm", "--lib-dir"]
        self.assertEqual(install_native.main([*args, str(self.prefix / "lib")]), 0)
        self.assertIn("Libs.private: -lm\n", (out / "lib/pkgconfig/cipherrep.pc").read_text())
        manifest = json.loads((out / "share/cipherrep/manifest.json").read_text())
        self.assertEqual(manifest["profile"], "prebuilt")

        empty = self.tmp / "empty"
        empty.mkdir()
        args[1] = str(self.tmp / "none")
        self.assertEqual(install_native.main([*args, str(empty)]), 2)
        self.assertFalse((self.tmp / "none").exists())


@unittest.skipUnless(sys.platform == "linux", "install_native.py handles Linux only")
class TargetDirTests(unittest.TestCase):
    def test_installs_from_where_cargo_built(self) -> None:
        """Overrides other than CARGO_TARGET_DIR must not fall back to ROOT/target."""
        host = next(
            line.split()[1]
            for line in run(["rustc", "-vV"], cwd=ROOT).splitlines()
            if line.startswith("host:")
        )
        with tempfile.TemporaryDirectory(prefix="cipherrep-target-") as tmp:
            target = Path(tmp).resolve() / "target"
            env = {**os.environ, "CARGO_BUILD_TARGET_DIR": str(target), "CARGO_BUILD_TARGET": host}
            env.pop("CARGO_TARGET_DIR", None)
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(install_native, "install") as install:
                rc = install_native.main(["--prefix", str(Path(tmp) / "p"), "--profile", "debug"])
            self.assertEqual(rc, 0)
            self.assertEqual(install.call_args.args[1], target / host / "debug")

    def test_link_flags_carry_no_colour_codes(self) -> None:
        """The flags go into cipherrep.pc and the CMake config as text."""
        with mock.patch.dict(os.environ, {"CARGO_TERM_COLOR": "always"}):
            native_libs, _ = install_native.build_ffi("debug")
        self.assertNotIn("\x1b", native_libs)
        self.assertTrue(native_libs.startswith("-l"), native_libs)


class PlatformGuardTests(unittest.TestCase):
    def test_other_platforms_are_refused(self) -> None:
        for platform in ("darwin", "win32"):
            with mock.patch.object(install_native.sys, "platform", platform):
                self.assertEqual(install_native.main(["--prefix", "unused"]), 2)


if __name__ == "__main__":
    unittest.main()
