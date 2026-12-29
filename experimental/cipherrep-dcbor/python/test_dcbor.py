#!/usr/bin/env python3
"""Tests for the Python dCBOR prototype and the shared vectors (stdlib unittest).

Experimental and unqualified. It does not decide owner gate D4.
Run: python3 -I python/test_dcbor.py
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import random
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent / "vectors"
TOOL = HERE / "dcbor_tool.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dcbor = load("dcbor", HERE / "dcbor.py")
gen = load("gen_vectors", VECTORS / "gen_vectors.py")

LIMITS = dcbor.Limits(max_input_len=65536, max_depth=32, max_items=1024, max_string_len=65536)
MEMBERS = {  # op: (required members, optional members), besides id, source and op
    "roundtrip": ({"value", "hex", "sha256"}, {"diag"}),
    "encode": ({"value", "hex"}, {"diag"}),
    "decode-error": ({"hex", "error", "offset", "rfc_class"}, {"diag"}),
    "encode-error": ({"value", "error"}, {"diag"}),
    "closed-map": ({"allowed", "hex"}, {"error", "offset", "diag"}),
}


def load_vectors(names=None):
    """Return [(limits, case)] of the named vector files (default: all *.json), after checking shape."""
    if names is None:
        names = sorted(path.name for path in VECTORS.glob("*.json"))
    out, seen = [], set()
    for name in names:
        doc = json.loads((VECTORS / name).read_text(encoding="ascii"))
        if set(doc) != {"format", "status", "limits", "cases"} or doc["format"] != gen.FORMAT:
            raise ValueError(f"{name}: unexpected members or format")
        for case in doc["cases"]:
            required, optional = MEMBERS[case["op"]]
            members = set(case) - {"id", "source", "op"}
            if not required <= members <= required | optional or ("error" in case) != (
                    "offset" in case or case["op"] == "encode-error"):
                raise ValueError(f"{name}: {case['id']}: unexpected members {sorted(members)}")
            if case["id"] in seen:
                raise ValueError(f"{name}: duplicate case id {case['id']}")
            seen.add(case["id"])
            out.append((dcbor.Limits(**doc["limits"]), case))
    return out


def outcome(call):
    """Return the result of call, or (code, offset) of the codec error it raised."""
    try:
        return call()
    except dcbor.CodecError as e:
        return e.code, e.offset


def check_case(limits, case):
    """Return a list of mismatches between the codec and one vector case."""
    op, wrong = case["op"], []

    def expect(what, got, want):
        if got != want:
            wrong.append(f"{case['id']}: {what}: got {got!r}, want {want!r}")

    data = dcbor.parse_hex(case.get("hex", ""))
    if op in ("roundtrip", "encode"):
        expect("encode", outcome(lambda: dcbor.encode(dcbor.parse_value(case["value"]), limits)), data)
    if op == "roundtrip":
        expect("decode", outcome(lambda: dcbor.format_value(dcbor.decode(data, limits))), case["value"])
        expect("sha256", hashlib.sha256(data).hexdigest(), case["sha256"])
    if op == "decode-error":
        expect("decode", outcome(lambda: dcbor.decode(data, limits)), (case["error"], case["offset"]))
    if op == "encode-error":
        expect("encode", outcome(lambda: dcbor.encode(dcbor.parse_value(case["value"]), limits)),
               (case["error"], None))
    if op == "closed-map":
        allowed = dcbor.parse_keys(case["allowed"])
        got = outcome(lambda: type(dcbor.decode_closed_map(data, limits, allowed)))
        expect("closed map", got, (case["error"], case["offset"]) if "error" in case else dcbor.Map)
    return wrong


def well_formed(data):
    """RFC 8949 Appendix C, Figure 1, transcribed. Independent of the codec."""
    pos = 0

    def take(n):
        nonlocal pos
        if n > len(data) - pos:
            raise ValueError("too short")
        pos += n
        return data[pos - n:pos]

    def item(breakable=False):
        initial = take(1)[0]
        major, info = initial >> 5, initial & 31
        value = info
        if 24 <= info <= 27:
            value = int.from_bytes(take(1 << (info - 24)), "big")
        elif 28 <= info <= 30:
            raise ValueError("reserved")
        elif info == 31:
            return indefinite(major, breakable)
        if major in (2, 3):
            take(value)
        elif major in (4, 5):
            for _ in range(value * (major - 3)):
                item()
        elif major == 6:
            item()
        elif major == 7 and info == 24 and value < 32:
            raise ValueError("bad simple")
        return major

    def indefinite(major, breakable):
        if major in (2, 3):
            while (chunk := item(True)) != -1:
                if chunk != major:
                    raise ValueError("bad chunk")
        elif major == 4:
            while item(True) != -1:
                pass
        elif major == 5:
            while item(True) != -1:
                item()
        elif major == 7 and breakable:
            return -1
        else:
            raise ValueError("bad additional information 31")
        return 99

    try:
        item()
    except ValueError:
        return False
    return pos == len(data)


def random_value(rng, depth=0):
    kind = rng.randrange(8 if depth < 4 else 6)
    if kind == 0:
        return random_int(rng)
    if kind == 1:
        return rng.randbytes(rng.choice([0, 1, 23, 24, 32, 64, 255, 256]))
    if kind == 2:
        return "".join(rng.choice("az\0\u00fc\u6c34\ufeff\uffff\U00010000") for _ in range(rng.randrange(12)))
    if kind < 6:
        return rng.choice([True, False, None])
    if kind == 6:
        return tuple(random_value(rng, depth + 1) for _ in range(rng.randrange(5)))
    keys = {dcbor.encode(k, LIMITS): k for k in
            (random_int(rng) if rng.random() < 0.6 else rng.randbytes(rng.randrange(3)).hex()
             for _ in range(rng.randrange(6)))}
    return dcbor.Map(tuple((k, random_value(rng, depth + 1)) for k in keys.values()))


def random_int(rng):
    n = rng.choice([0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**53, 2**64 - 1, rng.getrandbits(64)])
    return n if rng.random() < 0.5 else -1 - n


def shuffled(rng, value):
    if type(value) is tuple:
        return tuple(shuffled(rng, v) for v in value)
    if type(value) is dcbor.Map:
        entries = [(k, shuffled(rng, v)) for k, v in value.entries]
        rng.shuffle(entries)
        return dcbor.Map(tuple(entries))
    return value


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()

    def test_every_case(self):
        wrong = [w for limits, case in self.vectors for w in check_case(limits, case)]
        self.assertEqual(wrong, [])

    def test_table_sizes(self):
        ops = [case["op"] for _, case in self.vectors if case["id"].startswith("rfc8949-a/")]
        self.assertEqual((ops.count("roundtrip"), ops.count("decode-error"), len(ops)), (37, 44, 81))
        self.assertEqual(sum(case["id"].startswith("rfc8949-f1/") for _, case in self.vectors), 94)
        synthetic_doc = json.loads((VECTORS / "synthetic-records.json").read_text(encoding="ascii"))
        synthetic_loaded = sum(
            case["id"].startswith(("exp-seed-", "exp-text/")) for _, case in self.vectors
        )
        self.assertEqual(synthetic_loaded, len(synthetic_doc["cases"]))
        self.assertGreater(synthetic_loaded, 0)

    def test_every_code_has_a_vector(self):
        decode = {case["error"] for _, case in self.vectors if case["op"] == "decode-error"}
        self.assertEqual(decode, set(gen.RFC_CLASS))
        encode = {case["error"] for _, case in self.vectors if case["op"] == "encode-error"}
        # UNSUPPORTED_TYPE has no value notation; see EncodeTests.test_types.
        self.assertEqual(encode, {"INT_OUT_OF_RANGE", "INVALID_UTF8", "KEY_TYPE_FORBIDDEN", "STRING_TOO_LONG",
                                  "CONTAINER_TOO_LONG", "DEPTH_EXCEEDED", "DUPLICATE_KEY", "OUTPUT_TOO_LONG"})

    def test_rfc_class_agrees_with_rfc_pseudocode(self):
        for _, case in self.vectors:
            if case["op"] == "decode-error":
                with self.subTest(case["id"]):
                    self.assertEqual(case["rfc_class"] != "not-well-formed", well_formed(bytes.fromhex(case["hex"])))
            elif case["op"] == "roundtrip":
                self.assertTrue(well_formed(bytes.fromhex(case["hex"])), case["id"])

    def test_strict_prefixes_are_truncated(self):
        for limits, case in self.vectors:
            if case["op"] == "roundtrip":
                data = bytes.fromhex(case["hex"])
                for n in range(len(data)):
                    code, offset = outcome(lambda: dcbor.decode(data[:n], limits))
                    self.assertEqual(code, "TRUNCATED", (case["id"], n))
                    self.assertLessEqual(offset, n)

    def test_a_changed_vector_is_noticed(self):
        limits, case = next(v for v in self.vectors if v[1]["op"] == "roundtrip" and len(v[1]["hex"]) > 8)
        digit = "0" if case["hex"][-1] != "0" else "1"
        self.assertTrue(check_case(limits, {**case, "hex": case["hex"][:-1] + digit}))
        limits, case = next(v for v in self.vectors if v[1]["op"] == "decode-error")
        self.assertTrue(check_case(limits, {**case, "offset": case["offset"] + 1}))
        self.assertTrue(check_case(limits, {**case, "error": "TRAILING_BYTES"}))


class GeneratorTests(unittest.TestCase):
    def run_gen(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return gen.main(list(argv))

    def test_check_detects_drift(self):
        self.assertEqual(self.run_gen("--check"), 0)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_gen("--check", "--dir", tmp), 1)
            self.assertEqual(self.run_gen("--dir", tmp), 0)
            self.assertEqual(self.run_gen("--check", "--dir", tmp), 0)
            for name in (*gen.FILES, "cases.tsv"):
                path = Path(tmp) / name
                good = path.read_bytes()
                path.write_bytes(good.replace(b"f6", b"f7", 1))
                self.assertEqual(self.run_gen("--check", "--dir", tmp), 1, name)
                path.write_bytes(good)

    def test_tsv_matches_json(self):
        lines = (VECTORS / "cases.tsv").read_text(encoding="ascii").splitlines()
        self.assertEqual(lines[0], "# cipherrep.exp.dcbor.cases.v0")
        rows = [dict(zip(gen.CASES_COLUMNS, line.split("\t"), strict=True)) for line in lines[2:]]
        vectors = load_vectors(gen.FILES)
        self.assertEqual(len(rows), len(vectors))
        for row, (limits, case) in zip(rows, vectors):
            self.assertEqual(row["limits"], ",".join(str(getattr(limits, name)) for name in gen.LIMIT_NAMES))
            for column in set(gen.CASES_COLUMNS) - {"limits"}:
                self.assertEqual(row[column], str(case.get(column, "-")), case["id"])


class DecodeTests(unittest.TestCase):
    def test_short_inputs_reencode_or_fail_cleanly(self):
        accepted = 0
        for n in range(256 + 65536):
            data = bytes([n]) if n < 256 else (n - 256).to_bytes(2, "big")
            try:
                value = dcbor.decode(data, LIMITS)
            except dcbor.DecodeError as e:
                self.assertTrue(0 <= e.offset <= len(data), data.hex())
            else:
                accepted += 1
                self.assertEqual(dcbor.encode(value, LIMITS), data)
                self.assertTrue(well_formed(data))
        self.assertGreater(accepted, 0)

    def test_mutated_items_reencode_or_fail_cleanly(self):
        rng = random.Random(8949)
        for _ in range(4000):
            data = bytearray(dcbor.encode(random_value(rng), LIMITS))
            for _ in range(rng.randrange(1, 3)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            data = bytes(data)
            try:
                value = dcbor.decode(data, LIMITS)
            except dcbor.DecodeError as e:
                self.assertTrue(0 <= e.offset <= len(data), data.hex())
            else:
                self.assertEqual(dcbor.encode(value, LIMITS), data)

    def test_deepest_allowed_nesting(self):
        limits = dcbor.Limits(max_input_len=1000, max_depth=128, max_items=1, max_string_len=0)
        for data in (b"\x81" * 128 + b"\x00", b"\xa1\x00" * 128 + b"\x00"):
            self.assertEqual(dcbor.encode(dcbor.decode(data, limits), limits), data)
        self.assertEqual(outcome(lambda: dcbor.decode(b"\x81" * 129 + b"\x00", limits)), ("DEPTH_EXCEEDED", 128))

    def test_zero_limits(self):
        limits = dcbor.Limits(max_input_len=2, max_depth=0, max_items=0, max_string_len=0)
        self.assertEqual(dcbor.decode(b"\x18\x18", limits), 24)
        self.assertEqual(dcbor.decode(b"\x40", limits), b"")
        self.assertEqual(outcome(lambda: dcbor.decode(b"\x80", limits)), ("DEPTH_EXCEEDED", 0))
        self.assertEqual(outcome(lambda: dcbor.decode(b"\x41\x00", limits)), ("STRING_TOO_LONG", 0))

    def test_only_bytes(self):
        for data in ("00", bytearray(b"\x00"), [0]):
            with self.assertRaises(TypeError):
                dcbor.decode(data, LIMITS)

    def test_closed_map_keys(self):
        self.assertEqual(dcbor.decode_closed_map(b"\xa1\x01\x02", LIMITS, [1]), dcbor.Map(((1, 2),)))
        for bad in (True, None, b"", 2**64, "\ud800", 1.0):
            with self.assertRaises(ValueError):
                dcbor.decode_closed_map(b"\xa1\x01\x02", LIMITS, [bad])


class EncodeTests(unittest.TestCase):
    def test_entry_order_does_not_change_the_bytes(self):
        rng = random.Random(42)
        for _ in range(500):
            value = random_value(rng)
            data = dcbor.encode(value, LIMITS)
            self.assertEqual(dcbor.encode(shuffled(rng, value), LIMITS), data)
            self.assertEqual(dcbor.encode(dcbor.decode(data, LIMITS), LIMITS), data)
            self.assertTrue(well_formed(data))

    def test_bool_is_not_int(self):
        self.assertEqual(dcbor.encode((True, 1, False, 0), LIMITS).hex(), "84f501f400")
        self.assertEqual(dcbor.format_value(dcbor.decode(b"\x82\xf5\x01", LIMITS)), "[ T i1 ]")
        self.assertEqual(outcome(lambda: dcbor.encode(dcbor.Map(((True, 0),)), LIMITS)), ("KEY_TYPE_FORBIDDEN", None))

    def test_lone_surrogates(self):
        for value in ("\ud800", "a\udfff", dcbor.Map((("\ud800", 1),))):
            self.assertEqual(outcome(lambda: dcbor.encode(value, LIMITS)), ("INVALID_UTF8", None))

    def test_types(self):
        for value in (
                1.0, {1: 2}, {1}, bytearray(b""), object(), (0, 1.0),
                dcbor.Map(((1.0, 0),)),
                dcbor.Map(((1,),)),
                dcbor.Map(((1, 2, 3),)),
                dcbor.Map((1,)),
                dcbor.Map(("ab",)),
                dcbor.Map((b"ab",)),
                dcbor.Map(None),
                dcbor.Map("not-a-seq"),
                dcbor.Map(((dcbor.Map("not-a-seq"), 0),)),
                dcbor.Map(((dcbor.Map(None), 0),)),
        ):
            self.assertEqual(outcome(lambda: dcbor.encode(value, LIMITS)), ("UNSUPPORTED_TYPE", None), repr(value))
        for forbidden_key in (dcbor.Map(()), dcbor.Map(((1,),))):
            self.assertEqual(
                outcome(lambda: dcbor.encode(dcbor.Map(((forbidden_key, 0),)), LIMITS)),
                ("KEY_TYPE_FORBIDDEN", None),
                repr(forbidden_key),
            )

    def test_limits_are_required_and_bounded(self):
        with self.assertRaises(TypeError):
            dcbor.Limits()
        good = {"max_input_len": 1, "max_depth": 1, "max_items": 1, "max_string_len": 1}
        for name in good:
            top = 128 if name == "max_depth" else 2**31 - 1
            dcbor.Limits(**{**good, name: top})
            for bad in (-1, top + 1, True, 1.0, "1", None):
                with self.assertRaises(ValueError):
                    dcbor.Limits(**{**good, name: bad})


class NotationTests(unittest.TestCase):
    MALFORMED = ("", " ", "i", "i+1", "i01", "i-0", "i-", "i1_0", "i 1", "i1 ", " i1", "i\u0661", "b0", "bAA",
                 "b0 0", "t6", "x", "true", "[", "]", "[ ", "[]", "[  ]", "[ i1", "[ i1 ] ]", "[ i1 }", "{ i1 }",
                 "{ i1 i2 i3 }", "{ ]", "i1 i2", "i1\n", "b00\n",
                 "[ i18446744073709551616 x ]", "{ b00 }", "[ tff b0 ]")

    def test_malformed(self):
        for text in self.MALFORMED:
            with self.subTest(text), self.assertRaises(dcbor.NotationError):
                dcbor.parse_value(text)

    def test_nesting_bound(self):
        dcbor.parse_value("[ " * 256 + "]" + " ]" * 255)
        for text in ("[ " * 257 + "]" + " ]" * 256, "[ " * 100000):
            with self.assertRaises(dcbor.NotationError):
                dcbor.parse_value(text)

    def test_huge_integer(self):
        for text in ("i" + "9" * 10000, "i-" + "9" * 10000):
            self.assertEqual(outcome(lambda: dcbor.parse_value(text)), ("INT_OUT_OF_RANGE", None))

    def test_hex_check_needs_little_memory(self):
        for text in ("0", "0A", "0 0", "zz", "00zz00", "00 0", "\u0660\u0660"):
            self.assertRaises(dcbor.NotationError, dcbor.parse_hex, text)
        text = "ab" * 2**20
        tracemalloc.start()
        try:
            self.assertEqual(len(dcbor.parse_hex(text)), 2**20)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4 * 2**20)

    def test_malformed_keys(self):
        for text in ("i1", "{ i1 i2 }", "[ b00 ]", "[ T ]", "[ [ ] ]", "[ tff ]", "[ i18446744073709551616 ]", "[ i1"):
            with self.subTest(text), self.assertRaises(dcbor.NotationError):
                dcbor.parse_keys(text)


class ToolTests(unittest.TestCase):
    FLAGS = ("--max-input-len", "65536", "--max-depth", "32", "--max-items", "1024", "--max-string-len", "65536")

    def run_tool(self, stdin, flags=FLAGS):
        return subprocess.run([sys.executable, "-I", str(TOOL), *flags], input=stdin, capture_output=True, timeout=60)

    def test_replies(self):
        requests = ("D\ta201020304\nD\t\nD\t1801\nE\t{ i3 i4 i1 i2 }\nE\ti18446744073709551616\n"
                    "K\t[ i1 ]\ta10102\nK\t[ i1 ]\ta10202\nS\t\nV")
        run = self.run_tool(requests.encode())
        self.assertEqual((run.returncode, run.stderr), (0, b""))
        lines = run.stdout.decode().splitlines()
        self.assertEqual(lines[:8], [
            "OK\t{ i1 i2 i3 i4 }\ta201020304", "ERR\tTRUNCATED\t0", "ERR\tNON_SHORTEST\t0", "OK\ta201020304",
            "ERR\tINT_OUT_OF_RANGE\t-", "OK", "ERR\tUNKNOWN_KEY\t1", "OK\t" + hashlib.sha256(b"").hexdigest()])
        self.assertRegex(lines[8], r"\AOK\tpython\t3\.[0-9.]+")
        self.assertEqual(len(lines), 9)

    def test_empty_batch(self):
        run = self.run_tool(b"")
        self.assertEqual((run.returncode, run.stdout, run.stderr), (0, b"", b""))

    def test_malformed_requests(self):
        for request in (b"\n", b"D\n", b"D\t0\n", b"D\tAA\n", b"D\t00\r\n", b"D\t00\t\n", b"d\t00\n", b"E\ti01\n",
                        b"K\t00\n", b"K\ti1\ta0\n", b"V\t\n", b"X\t00\n", b"D\t\xff\n"):
            with self.subTest(request):
                run = self.run_tool(b"V\n" + request)
                self.assertEqual(run.returncode, 2)
                self.assertIn(b"request 2", run.stderr)

    def test_malformed_flags(self):
        f = self.FLAGS
        for flags in ((), f[:-2], f + f[:2], f[:6] + f[:2], f[:3] + ("129",) + f[4:], f[:3] + ("-1",) + f[4:],
                      f[:3] + ("032",) + f[4:], f[:1] + ("2147483648",) + f[2:], f[:1] + ("9" * 5000,) + f[2:],
                      ("--max-input",) + f[1:]):
            with self.subTest(flags):
                self.assertEqual(self.run_tool(b"", flags).returncode, 2)


if __name__ == "__main__":
    unittest.main()
