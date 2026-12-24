#!/usr/bin/env python3
"""Tests for the synthetic records and framings (stdlib unittest).

Experimental and unqualified. It does not decide owner gate D4.
Run: python3 -I synthetic/test_synthetic.py
Agreement between languages is checked by ../harness/compare_dcbor.py.
"""
import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import framing  # noqa: E402
import records  # noqa: E402

CONTRACTS = ROOT.parent.parent / "spec" / "message-contracts.md"


class Records(unittest.TestCase):
    def test_names_and_members_match_the_contract_table(self):
        rows = re.findall(r"^\| (\w+) \| ([a-z_0-9, ]+) \|$", CONTRACTS.read_text(encoding="utf-8"), re.M)
        self.assertEqual({name: tuple(members.split(", ")) for name, members in rows}, records.RECORDS)

    def test_committed_vectors_are_current(self):
        self.assertEqual(records.OUTPUT.read_text(encoding="ascii"), records.text())

    def test_field_maps_are_distinct_numbers_in_range(self):
        for record, members in records.RECORDS.items():
            for seed in records.SEEDS:
                numbers = records.field_map(record, seed)
                self.assertEqual(tuple(numbers), members)
                self.assertEqual(len(set(numbers.values())), len(members))
                self.assertTrue(all(0 <= n < records.FIELD_NUMBERS for n in numbers.values()))

    def test_every_numbering_gives_different_bytes(self):
        cases = json.loads(records.OUTPUT.read_text(encoding="ascii"))["cases"]
        for record in records.RECORDS:
            hexes = [c["hex"] for c in cases if c["op"] == "roundtrip" and c["id"].endswith("/" + record)]
            self.assertEqual(len(hexes), len(records.SEEDS) + 1)
            self.assertEqual(len(set(hexes)), len(hexes), record)

    def test_every_variant_rejects_an_unknown_key(self):
        cases = json.loads(records.OUTPUT.read_text(encoding="ascii"))["cases"]
        limits = records.dcbor.Limits(**records.LIMITS)
        positions = set()
        for case in cases:
            if case["op"] != "closed-map" or "error" not in case:
                continue
            positions.add(case["id"].rsplit("-", 1)[1])
            allowed = records.dcbor.parse_keys(case["allowed"])
            with self.assertRaises(records.dcbor.DecodeError) as raised:
                records.dcbor.decode_closed_map(bytes.fromhex(case["hex"]), limits, allowed)
            self.assertEqual((raised.exception.code, raised.exception.offset),
                             ("UNKNOWN_KEY", case["offset"]), case["id"])
        self.assertEqual(positions, {"before", "between", "after"})


class Framing(unittest.TestCase):
    # Contexts that are prefixes of each other, and payloads that try to absorb the difference.
    CONTEXTS = (b"", b"a", b"ab", b"abc", b"a\x01", records.label("Authorization").encode("ascii"))
    PAYLOADS = (b"", b"\x00", b"b", b"bc", b"c", b"\x00b", b"\x61b", b"\x00\x01a")

    def test_separated_modes_do_not_collide(self):
        for mode in framing.SEPARATED_MODES:
            pairs = [(c, p) for c in self.CONTEXTS for p in self.PAYLOADS]
            frames = {framing.frame(mode, c, p) for c, p in pairs}
            self.assertEqual(len(frames), len(pairs), mode)

    def test_raw_concatenation_collides(self):
        self.assertEqual(framing.frame("exp-raw-concat", b"ab", b"c"),
                         framing.frame("exp-raw-concat", b"a", b"bc"))

    def test_contexts_a_mode_cannot_carry_are_errors(self):
        with self.assertRaises(ValueError):
            framing.frame("exp-nul", b"a\x00b", b"")
        with self.assertRaises(ValueError):
            framing.frame("exp-len-u16be", bytes(65536), b"")
        with self.assertRaises(ValueError):
            framing.frame("exp-cbor-seq", b"\xff", b"")
        with self.assertRaises(ValueError):
            framing.frame("exp-other", b"a", b"")
        self.assertEqual(framing.frame("exp-len-u16be", bytes(65535), b"")[:2], b"\xff\xff")

    def test_no_stable_version_label_in_sources_or_vectors(self):
        forbidden = "cipherrep." + "v1."
        suffixes = {".py", ".rs", ".go", ".js", ".mjs", ".json", ".tsv", ".toml"}
        for path in ROOT.rglob("*"):
            if path.suffix in suffixes and "target" not in path.relative_to(ROOT).parts:
                self.assertNotIn(forbidden, path.read_text(encoding="utf-8", errors="replace"), path.name)


if __name__ == "__main__":
    unittest.main()
