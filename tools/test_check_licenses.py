#!/usr/bin/env python3
"""Tests for tools/check_licenses.py (stdlib unittest).

Synthetic cargo-metadata, Cargo.lock and notices data are NOT real packages.
Run: python3 -I tools/test_check_licenses.py
"""
import contextlib
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_licenses", ROOT / "tools" / "check_licenses.py")
cl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cl)

POLICY = json.loads((ROOT / "tools" / "license-policy.json").read_text(encoding="utf-8"))
REG = "registry+https://github.com/rust-lang/crates.io-index"


def ws_pkg(name, license_value):
    return {"id": f"path+file:///synthetic/ws/crates/{name}#0.1.0", "name": name, "version": "0.1.0",
            "source": None, "license": license_value}


def ext_pkg(name, version, license_value):
    return {"id": f"{REG}#{name}@{version}", "name": name, "version": version, "source": REG,
            "license": license_value}


def synth(ext, ws_license="UNLICENSED"):
    """ext: list of (name, version, license). Returns (metadata, lock, notices_text) for the synthetic set."""
    meta = {"packages": [ws_pkg("cipherrep-synthetic", ws_license)] + [ext_pkg(*e) for e in ext],
            "workspace_members": ["path+file:///synthetic/ws/crates/cipherrep-synthetic#0.1.0"]}
    lock = {"package": [{"name": "cipherrep-synthetic", "version": "0.1.0"}] +
            [{"name": n, "version": v, "source": REG} for n, v, _ in ext]}
    rows = ["| crate | version | class | license |", "|---|---|---|---|"]
    rows += [f"| {n} | {v} | runtime | {l} |" for n, v, l in ext]
    return meta, lock, "\n".join(rows) + "\n"


def verdict(license_value):
    meta, lock, notices = synth([("synth-crate", "1.0.0", license_value)])
    failures, owner, _ = cl.check(meta, lock, cl.parse_notices(notices), POLICY)
    return failures, owner


class ExpressionTests(unittest.TestCase):
    def ok(self, expr):
        return cl.evaluate(expr, POLICY["allowlist"])

    def test_single_allowed(self):
        self.assertTrue(self.ok("MIT")[0])

    def test_or_passes_if_any_branch_allowed(self):
        self.assertTrue(self.ok("MIT OR GPL-3.0-only")[0])
        self.assertTrue(self.ok("(GPL-3.0-only OR Apache-2.0) OR AGPL-3.0-only")[0])

    def test_or_fails_when_no_branch_allowed(self):
        self.assertFalse(self.ok("GPL-3.0-only OR AGPL-3.0-only")[0])

    def test_and_requires_all_allowed(self):
        self.assertFalse(self.ok("MIT AND GPL-3.0-only")[0])
        self.assertTrue(self.ok("MIT AND ISC")[0])

    def test_with_exception_is_not_allowlisted(self):
        self.assertFalse(self.ok("GPL-2.0-only WITH Classpath-exception-2.0")[0])

    def test_unparseable_expression_is_error(self):
        with self.assertRaises(ValueError):
            cl.evaluate("MIT OR (", POLICY["allowlist"])

    def test_clear_variant_not_allowlisted(self):
        self.assertFalse(self.ok("BSD-3-Clause-Clear")[0])


class PackageVerdictTests(unittest.TestCase):
    def test_allowed_license_passes(self):
        failures, owner = verdict("MIT")
        self.assertEqual(failures, [])

    def test_disallowed_gpl_needs_owner_review(self):
        failures, owner = verdict("GPL-3.0-only")
        self.assertTrue(any("NEEDS-OWNER-REVIEW" in f and "GPL-3.0-only" in f for f in failures), failures)

    def test_agpl_lgpl_sspl_busl_flagged(self):
        for lic in ("AGPL-3.0-only", "LGPL-2.1-or-later", "SSPL-1.0", "BUSL-1.1"):
            failures, _ = verdict(lic)
            self.assertTrue(failures, lic)

    def test_missing_license_flagged(self):
        failures, _ = verdict(None)
        self.assertTrue(any("missing license" in f for f in failures), failures)

    def test_or_expression_with_one_allowed_branch_passes(self):
        failures, _ = verdict("MIT OR GPL-3.0-only")
        self.assertEqual(failures, [])

    def test_or_expression_all_disallowed_fails(self):
        failures, _ = verdict("GPL-3.0-only OR AGPL-3.0-only")
        self.assertTrue(failures)

    def test_unparseable_license_flagged(self):
        failures, _ = verdict("MIT OR (")
        self.assertTrue(any("unparseable" in f for f in failures), failures)

    def test_workspace_unlicensed_is_owner_decision_not_failure(self):
        meta, lock, notices = synth([], ws_license="UNLICENSED")
        failures, owner, _ = cl.check(meta, lock, cl.parse_notices(notices), POLICY)
        self.assertEqual(failures, [])
        self.assertTrue(any("cipherrep-synthetic" in o and "owner" in o.lower() for o in owner), owner)


class LegacySlashTests(unittest.TestCase):
    def _check(self, license_value, enabled):
        meta, lock, notices = synth([("synth-crate", "1.0.0", license_value)])
        notes = [] if enabled else None
        failures, _, _ = cl.check(meta, lock, cl.parse_notices(notices), POLICY, notes)
        return failures, notes

    def test_slash_is_unparseable_by_default(self):
        failures, _ = self._check("MIT/Apache-2.0", enabled=False)
        self.assertTrue(any("NEEDS-OWNER-REVIEW" in f for f in failures), failures)

    def test_slash_reads_as_or_with_a_note_when_enabled(self):
        for lic in ("MIT/Apache-2.0", "GPL-3.0/MIT"):
            failures, notes = self._check(lic, enabled=True)
            self.assertEqual(failures, [], lic)
            self.assertEqual(len(notes), 1, notes)
            self.assertIn(lic, notes[0])

    def test_slash_does_not_allow_other_terms_or_malformed_text(self):
        for lic in ("GPL-3.0/LGPL-2.1", "/MIT", "MIT/", "MIT / Apache-2.0"):
            failures, _ = self._check(lic, enabled=True)
            self.assertTrue(failures, lic)


class NoticeTests(unittest.TestCase):
    def test_stale_notice_version_fails(self):
        meta, lock, _ = synth([("synth-crate", "1.0.1", "MIT")])
        notices = "| synth-crate | 1.0.0 | runtime | MIT |\n"
        failures, _, _ = cl.check(meta, lock, cl.parse_notices(notices), POLICY)
        self.assertTrue(any("STALE NOTICE VERSION" in f and "1.0.0" in f and "1.0.1" in f for f in failures), failures)

    def test_unlisted_lock_package_fails(self):
        meta, lock, _ = synth([("synth-crate", "1.0.0", "MIT")])
        failures, _, _ = cl.check(meta, lock, cl.parse_notices("| other | 1.0.0 | runtime | MIT |\n"), POLICY)
        self.assertTrue(any("NOT LISTED" in f and "synth-crate" in f for f in failures), failures)

    def test_notice_row_not_in_lock_fails(self):
        meta, lock, notices = synth([("synth-crate", "1.0.0", "MIT")])
        notices += "| ghost | 9.9.9 | runtime | MIT |\n"
        failures, _, _ = cl.check(meta, lock, cl.parse_notices(notices), POLICY)
        self.assertTrue(any("STALE notice row ghost 9.9.9" in f for f in failures), failures)

    def test_exact_listing_passes(self):
        meta, lock, notices = synth([("synth-crate", "1.0.0", "MIT")])
        failures, _, _ = cl.check(meta, lock, cl.parse_notices(notices), POLICY)
        self.assertEqual(failures, [])


class RealTreeAndMutationTests(unittest.TestCase):
    def _run(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cl.main(args)
        return rc, out.getvalue()

    def test_real_tree_passes_and_reports_workspace_owner_decision(self):
        rc, out = self._run([])
        self.assertEqual(rc, 0, out)
        self.assertIn("OWNER-DECISION", out)
        self.assertIn("UNLICENSED", out)

    def test_stale_notice_in_temp_copy_fails(self):
        td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        text = (ROOT / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
        mutated = text.replace("| serde | 1.0.230 |", "| serde | 1.0.229 |", 1)
        self.assertNotEqual(mutated, text, "mutation anchor not found in THIRD-PARTY-NOTICES.md")
        (td / "notices.md").write_text(mutated, encoding="utf-8")
        rc, out = self._run(["--notices", str(td / "notices.md")])
        self.assertEqual(rc, 1, out)
        self.assertIn("STALE NOTICE VERSION", out)


if __name__ == "__main__":
    unittest.main()
