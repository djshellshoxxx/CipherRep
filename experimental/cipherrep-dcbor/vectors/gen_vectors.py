#!/usr/bin/env python3
"""Write the shared vector files of the CipherRep dCBOR experiment (stdlib only).

Experimental and unqualified. It does not decide owner gate D4. The contract
is ../PROFILE.md.

Every value, encoding, error code and offset below is written out by hand from
RFC 8949 or from PROFILE.md. This script does not import a codec, so a codec
bug cannot leak into the expected results. SHA-256 is a comparison fingerprint.

Usage: gen_vectors.py [--dir DIR]                    write the files
       gen_vectors.py --check [--dir DIR]            compare with the files
       gen_vectors.py --rfc-text FILE                compare the transcribed
           tables with Appendix A and F.1 of a local copy of rfc8949.txt
Exit: 0 written or equal; 1 drift; 2 usage error or unreadable input.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

FORMAT = "cipherrep.exp.dcbor.vectors.v0"
STATUS = "experimental-unqualified; does not decide D4"
CASES_HEADER = "# cipherrep.exp.dcbor.cases.v0"
CASES_COLUMNS = ("op", "id", "limits", "value", "hex", "allowed", "error", "offset", "sha256")
LIMIT_NAMES = ("max_input_len", "max_depth", "max_items", "max_string_len")
LIMITS = dict(zip(LIMIT_NAMES, (65536, 32, 1024, 65536)))
SMALL_LIMITS = dict(zip(LIMIT_NAMES, (16, 2, 3, 4)))

# RFC 8949 class of an input whose first error under PROFILE.md is the key.
# A case overrides it where another class applies to the input as a whole.
RFC_CLASS = {
    "TRUNCATED": "not-well-formed",
    "RESERVED_INFO": "not-well-formed",
    "UNEXPECTED_BREAK": "not-well-formed",
    "TRAILING_BYTES": "not-well-formed",
    "INVALID_UTF8": "invalid",
    "DUPLICATE_KEY": "invalid",
    "NON_SHORTEST": "not-deterministic",
    "INDEFINITE_LENGTH": "not-deterministic",
    "UNSORTED_KEYS": "not-deterministic",
    "TAG_FORBIDDEN": "profile-forbidden",
    "FLOAT_FORBIDDEN": "profile-forbidden",
    "SIMPLE_FORBIDDEN": "profile-forbidden",
    "KEY_TYPE_FORBIDDEN": "profile-forbidden",
    "INPUT_TOO_LONG": "limit",
    "STRING_TOO_LONG": "limit",
    "DEPTH_EXCEEDED": "limit",
    "CONTAINER_TOO_LONG": "limit",
}
NWF = "not-well-formed"
ND = "not-deterministic"

ONE_TO_25 = " ".join(f"i{n}" for n in range(1, 26))

# RFC 8949 Appendix A, Table 6, in table order: (diagnostic notation, hex, expected).
# expected is value notation, or (error, offset), or (error, offset, rfc_class).
APPENDIX_A = [
    ("0", "00", "i0"),
    ("1", "01", "i1"),
    ("10", "0a", "i10"),
    ("23", "17", "i23"),
    ("24", "1818", "i24"),
    ("25", "1819", "i25"),
    ("100", "1864", "i100"),
    ("1000", "1903e8", "i1000"),
    ("1000000", "1a000f4240", "i1000000"),
    ("1000000000000", "1b000000e8d4a51000", "i1000000000000"),
    ("18446744073709551615", "1bffffffffffffffff", "i18446744073709551615"),
    ("18446744073709551616", "c249010000000000000000", ("TAG_FORBIDDEN", 0)),
    ("-18446744073709551616", "3bffffffffffffffff", "i-18446744073709551616"),
    ("-18446744073709551617", "c349010000000000000000", ("TAG_FORBIDDEN", 0)),
    ("-1", "20", "i-1"),
    ("-10", "29", "i-10"),
    ("-100", "3863", "i-100"),
    ("-1000", "3903e7", "i-1000"),
    ("0.0", "f90000", ("FLOAT_FORBIDDEN", 0)),
    ("-0.0", "f98000", ("FLOAT_FORBIDDEN", 0)),
    ("1.0", "f93c00", ("FLOAT_FORBIDDEN", 0)),
    ("1.1", "fb3ff199999999999a", ("FLOAT_FORBIDDEN", 0)),
    ("1.5", "f93e00", ("FLOAT_FORBIDDEN", 0)),
    ("65504.0", "f97bff", ("FLOAT_FORBIDDEN", 0)),
    ("100000.0", "fa47c35000", ("FLOAT_FORBIDDEN", 0)),
    ("3.4028234663852886e+38", "fa7f7fffff", ("FLOAT_FORBIDDEN", 0)),
    ("1.0e+300", "fb7e37e43c8800759c", ("FLOAT_FORBIDDEN", 0)),
    ("5.960464477539063e-8", "f90001", ("FLOAT_FORBIDDEN", 0)),
    ("0.00006103515625", "f90400", ("FLOAT_FORBIDDEN", 0)),
    ("-4.0", "f9c400", ("FLOAT_FORBIDDEN", 0)),
    ("-4.1", "fbc010666666666666", ("FLOAT_FORBIDDEN", 0)),
    ("Infinity", "f97c00", ("FLOAT_FORBIDDEN", 0)),
    ("NaN", "f97e00", ("FLOAT_FORBIDDEN", 0)),
    ("-Infinity", "f9fc00", ("FLOAT_FORBIDDEN", 0)),
    ("Infinity", "fa7f800000", ("FLOAT_FORBIDDEN", 0, ND)),
    ("NaN", "fa7fc00000", ("FLOAT_FORBIDDEN", 0, ND)),
    ("-Infinity", "faff800000", ("FLOAT_FORBIDDEN", 0, ND)),
    ("Infinity", "fb7ff0000000000000", ("FLOAT_FORBIDDEN", 0, ND)),
    ("NaN", "fb7ff8000000000000", ("FLOAT_FORBIDDEN", 0, ND)),
    ("-Infinity", "fbfff0000000000000", ("FLOAT_FORBIDDEN", 0, ND)),
    ("false", "f4", "F"),
    ("true", "f5", "T"),
    ("null", "f6", "N"),
    ("undefined", "f7", ("SIMPLE_FORBIDDEN", 0)),
    ("simple(16)", "f0", ("SIMPLE_FORBIDDEN", 0)),
    ("simple(255)", "f8ff", ("SIMPLE_FORBIDDEN", 0)),
    ('0("2013-03-21T20:04:00Z")', "c074323031332d30332d32315432303a30343a30305a",
     ("TAG_FORBIDDEN", 0)),
    ("1(1363896240)", "c11a514b67b0", ("TAG_FORBIDDEN", 0)),
    ("1(1363896240.5)", "c1fb41d452d9ec200000", ("TAG_FORBIDDEN", 0)),
    ("23(h'01020304')", "d74401020304", ("TAG_FORBIDDEN", 0)),
    ("24(h'6449455446')", "d818456449455446", ("TAG_FORBIDDEN", 0)),
    ('32("http://www.example.com")', "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
     ("TAG_FORBIDDEN", 0)),
    ("h''", "40", "b"),
    ("h'01020304'", "4401020304", "b01020304"),
    ('""', "60", "t"),
    ('"a"', "6161", "t61"),
    ('"IETF"', "6449455446", "t49455446"),
    (r'"\"\\"', "62225c", "t225c"),
    (r'"\u00fc"', "62c3bc", "tc3bc"),
    (r'"\u6c34"', "63e6b0b4", "te6b0b4"),
    (r'"\ud800\udd51"', "64f0908591", "tf0908591"),
    ("[]", "80", "[ ]"),
    ("[1, 2, 3]", "83010203", "[ i1 i2 i3 ]"),
    ("[1, [2, 3], [4, 5]]", "8301820203820405", "[ i1 [ i2 i3 ] [ i4 i5 ] ]"),
    ("[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]",
     "98190102030405060708090a0b0c0d0e0f101112131415161718181819", f"[ {ONE_TO_25} ]"),
    ("{}", "a0", "{ }"),
    ("{1: 2, 3: 4}", "a201020304", "{ i1 i2 i3 i4 }"),
    ('{"a": 1, "b": [2, 3]}', "a26161016162820203", "{ t61 i1 t62 [ i2 i3 ] }"),
    ('["a", {"b": "c"}]', "826161a161626163", "[ t61 { t62 t63 } ]"),
    ('{"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}',
     "a56161614161626142616361436164614461656145",
     "{ t61 t41 t62 t42 t63 t43 t64 t44 t65 t45 }"),
    ("(_ h'0102', h'030405')", "5f42010243030405ff", ("INDEFINITE_LENGTH", 0)),
    ('(_ "strea", "ming")', "7f657374726561646d696e67ff", ("INDEFINITE_LENGTH", 0)),
    ("[_ ]", "9fff", ("INDEFINITE_LENGTH", 0)),
    ("[_ 1, [2, 3], [_ 4, 5]]", "9f018202039f0405ffff", ("INDEFINITE_LENGTH", 0)),
    ("[_ 1, [2, 3], [4, 5]]", "9f01820203820405ff", ("INDEFINITE_LENGTH", 0)),
    ("[1, [2, 3], [_ 4, 5]]", "83018202039f0405ff", ("INDEFINITE_LENGTH", 5)),
    ("[1, [_ 2, 3], [4, 5]]", "83019f0203ff820405", ("INDEFINITE_LENGTH", 2)),
    ("[_ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]",
     "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff", ("INDEFINITE_LENGTH", 0)),
    ('{_ "a": 1, "b": [_ 2, 3]}', "bf61610161629f0203ffff", ("INDEFINITE_LENGTH", 0)),
    ('["a", {_ "b": "c"}]', "826161bf61626163ff", ("INDEFINITE_LENGTH", 3)),
    ('{_ "Fun": true, "Amt": -2}', "bf6346756ef563416d7421ff", ("INDEFINITE_LENGTH", 0)),
]

# RFC 8949 Appendix F.1 in text order: (group, [(hex, error, offset)]).
APPENDIX_F1 = [
    ("end of input in a head", [
        ("18", "TRUNCATED", 0), ("19", "TRUNCATED", 0), ("1a", "TRUNCATED", 0),
        ("1b", "TRUNCATED", 0), ("1901", "TRUNCATED", 0), ("1a0102", "TRUNCATED", 0),
        ("1b01020304050607", "TRUNCATED", 0), ("38", "TRUNCATED", 0), ("58", "TRUNCATED", 0),
        ("78", "TRUNCATED", 0), ("98", "TRUNCATED", 0), ("9a01ff00", "TRUNCATED", 0),
        ("b8", "TRUNCATED", 0), ("d8", "TAG_FORBIDDEN", 0), ("f8", "SIMPLE_FORBIDDEN", 0),
        ("f900", "FLOAT_FORBIDDEN", 0), ("fa0000", "FLOAT_FORBIDDEN", 0),
        ("fb000000", "FLOAT_FORBIDDEN", 0)]),
    ("definite-length strings with short data", [
        ("41", "TRUNCATED", 0), ("61", "TRUNCATED", 0), ("5affffffff00", "STRING_TOO_LONG", 0),
        ("5bffffffffffffffff010203", "STRING_TOO_LONG", 0),
        ("7affffffff00", "STRING_TOO_LONG", 0),
        ("7b7fffffffffffffff010203", "STRING_TOO_LONG", 0)]),
    ("definite-length maps and arrays not closed with enough items", [
        ("81", "TRUNCATED", 0), ("818181818181818181", "TRUNCATED", 8), ("8200", "TRUNCATED", 0),
        ("a1", "TRUNCATED", 0), ("a20102", "TRUNCATED", 0), ("a100", "TRUNCATED", 0),
        ("a2000000", "TRUNCATED", 0)]),
    ("tag number not followed by tag content", [("c0", "TAG_FORBIDDEN", 0)]),
    ("indefinite-length strings not closed by a break", [
        ("5f4100", "INDEFINITE_LENGTH", 0), ("7f6100", "INDEFINITE_LENGTH", 0)]),
    ("indefinite-length maps and arrays not closed by a break", [
        ("9f", "INDEFINITE_LENGTH", 0), ("9f0102", "INDEFINITE_LENGTH", 0),
        ("bf", "INDEFINITE_LENGTH", 0), ("bf01020102", "INDEFINITE_LENGTH", 0),
        ("819f", "INDEFINITE_LENGTH", 1), ("9f8000", "INDEFINITE_LENGTH", 0),
        ("9f9f9f9f9fffffffff", "INDEFINITE_LENGTH", 0),
        ("9f819f819f9fffffff", "INDEFINITE_LENGTH", 0)]),
    ("subkind 1, reserved additional information values", [
        (h, "RESERVED_INFO", 0) for h in
        "1c 1d 1e 3c 3d 3e 5c 5d 5e 7c 7d 7e 9c 9d 9e bc bd be dc dd de fc fd fe".split()]),
    ("subkind 2, reserved two-byte encodings of simple values", [
        (h, "SIMPLE_FORBIDDEN", 0) for h in "f800 f801 f818 f81f".split()]),
    ("subkind 3, chunks not of the correct type", [
        (h, "INDEFINITE_LENGTH", 0) for h in
        "5f00ff 5f21ff 5f6100ff 5f80ff 5fa0ff 5fc000ff 5fe0ff 7f4100ff".split()]),
    ("subkind 3, chunks not definite length", [
        ("5f5f4100ffff", "INDEFINITE_LENGTH", 0), ("7f7f6100ffff", "INDEFINITE_LENGTH", 0)]),
    ("subkind 4, break outside of an indefinite-length item", [("ff", "UNEXPECTED_BREAK", 0)]),
    ("subkind 4, break in a definite-length array or map or a tag", [
        ("81ff", "UNEXPECTED_BREAK", 1), ("8200ff", "UNEXPECTED_BREAK", 2),
        ("a1ff", "TRUNCATED", 0), ("a1ff00", "UNEXPECTED_BREAK", 1),
        ("a100ff", "UNEXPECTED_BREAK", 2), ("a20000ff", "TRUNCATED", 0),
        ("9f81ff", "INDEFINITE_LENGTH", 0), ("9f829f819f9fffffffff", "INDEFINITE_LENGTH", 0)]),
    ("subkind 4, break in a value position", [
        ("bf00ff", "INDEFINITE_LENGTH", 0), ("bf000000ff", "INDEFINITE_LENGTH", 0)]),
    ("subkind 5, major type 0, 1, 6 with additional information 31", [
        ("1f", "RESERVED_INFO", 0), ("3f", "RESERVED_INFO", 0), ("df", "RESERVED_INFO", 0)]),
]


class Cases:
    """Collects the cases of one vector file and numbers their ids per group."""

    def __init__(self, prefix):
        self.prefix = prefix
        self.items = []
        self.counts = {}

    def _add(self, group, source, op, **members):
        n = self.counts[group] = self.counts.get(group, 0) + 1
        self.items.append({"id": f"{self.prefix}/{group}/{n:02d}", "source": source, "op": op, **members})

    def roundtrip(self, group, source, value, hexed, diag=None):
        digest = hashlib.sha256(bytes.fromhex(hexed)).hexdigest()
        extra = {} if diag is None else {"diag": diag}
        self._add(group, source, "roundtrip", value=value, hex=hexed, sha256=digest, **extra)

    def encode(self, group, source, value, hexed):
        self._add(group, source, "encode", value=value, hex=hexed)

    def reject(self, group, source, hexed, error, offset, rfc_class=None, diag=None):
        extra = {} if diag is None else {"diag": diag}
        self._add(group, source, "decode-error", hex=hexed, error=error, offset=offset,
                  rfc_class=rfc_class or RFC_CLASS[error], **extra)

    def encode_error(self, group, source, value, error):
        self._add(group, source, "encode-error", value=value, error=error)

    def closed(self, group, source, allowed, hexed, error=None, offset=None):
        extra = {} if error is None else {"error": error, "offset": offset}
        self._add(group, source, "closed-map", allowed=allowed, hex=hexed, **extra)


def appendix_a():
    c = Cases("rfc8949-a")
    for row, (diag, hexed, expected) in enumerate(APPENDIX_A, 1):
        source = f"RFC 8949 Appendix A, Table 6, row {row}"
        if isinstance(expected, str):
            c.roundtrip("row", source, expected, hexed, diag)
        else:
            c.reject("row", source, hexed, *expected, diag=diag)
    return c.items


def appendix_f1():
    c = Cases("rfc8949-f1")
    for group, rows in APPENDIX_F1:
        for hexed, error, offset in rows:
            c.reject("example", f"RFC 8949 Appendix F.1, {group}", hexed, error, offset, NWF)
    return c.items


def section_4_2():
    c = Cases("rfc8949-4.2")
    s = "RFC 8949 section 4.2.1, key order example"
    in_order = "a50a001864002000617a0062616100"
    c.roundtrip("key-order", s + ", the five keys in this profile",
                "{ i10 i0 i100 i0 i-1 i0 t7a i0 t6161 i0 }", in_order,
                '{10: 0, 100: 0, -1: 0, "z": 0, "aa": 0}')
    for value in ("{ t6161 i0 t7a i0 i-1 i0 i100 i0 i10 i0 }",
                  "{ i-1 i0 i10 i0 t6161 i0 i100 i0 t7a i0 }"):
        c.encode("key-order", s + ", shuffled entries", value, in_order)
    c.reject("key-order", s + ", all eight keys",
             "a80a001864002000617a006261610081186400812000f400", "KEY_TYPE_FORBIDDEN", 15)
    s = "RFC 8949 section 4.2.3, length-first order"
    c.reject("length-first", s, "a30a002000186400", "UNSORTED_KEYS", 5)
    c.reject("length-first", s + ", the five keys in this profile",
             "a50a002000186400617a0062616100", "UNSORTED_KEYS", 5)
    s = "RFC 8949 section 4.2.1, floating-point examples"
    c.reject("float", s, "f93e00", "FLOAT_FORBIDDEN", 0, diag="1.5")
    c.reject("float", s, "fa49742408", "FLOAT_FORBIDDEN", 0, diag="1000000.5")
    s = "RFC 8949 section 4.2.1, shortest argument ranges"
    for value, hexed in (
            ("i23", "17"), ("i-24", "37"), ("i24", "1818"), ("i-25", "3818"),
            ("i255", "18ff"), ("i-256", "38ff"), ("i256", "190100"), ("i-257", "390100"),
            ("i65535", "19ffff"), ("i-65536", "39ffff"), ("i65536", "1a00010000"),
            ("i-65537", "3a00010000"), ("i4294967295", "1affffffff"),
            ("i-4294967296", "3affffffff")):
        c.roundtrip("shortest", s, value, hexed)
    return c.items


def boundaries():
    c = Cases("boundary")
    s = "PROFILE.md, integer range"
    for value, hexed in (
            ("i0", "00"), ("i-1", "20"),
            ("i4294967296", "1b0000000100000000"), ("i-4294967297", "3b0000000100000000"),
            ("i9007199254740991", "1b001fffffffffffff"), ("i9007199254740992", "1b0020000000000000"),
            ("i9007199254740993", "1b0020000000000001"), ("i-9007199254740991", "3b001ffffffffffffe"),
            ("i-9007199254740992", "3b001fffffffffffff"), ("i-9007199254740993", "3b0020000000000000"),
            ("i9223372036854775807", "1b7fffffffffffffff"), ("i9223372036854775808", "1b8000000000000000"),
            ("i-9223372036854775808", "3b7fffffffffffffff"), ("i-9223372036854775809", "3b8000000000000000"),
            ("i18446744073709551615", "1bffffffffffffffff"), ("i-18446744073709551616", "3bffffffffffffffff")):
        c.roundtrip("integer", s, value, hexed)
    for value in ("i18446744073709551616", "i-18446744073709551617", "i1" + "0" * 40,
                  "[ i0 i18446744073709551616 ]", "{ i-18446744073709551617 N }"):
        c.encode_error("integer-range", s, value, "INT_OUT_OF_RANGE")

    s = "PROFILE.md, string lengths"
    for length, bhead, thead in ((0, "40", "60"), (1, "41", "61"), (23, "57", "77"), (24, "5818", "7818"),
                                 (255, "58ff", "78ff"), (256, "590100", "790100")):
        c.roundtrip("string", s, "b" + "a5" * length, bhead + "a5" * length)
        c.roundtrip("string", s, "t" + "61" * length, thead + "61" * length)
    s = "DR-0006 section 8, raw 32 and 64 byte blobs"
    blob = "".join(f"{n:02x}" for n in range(64))
    c.roundtrip("blob", s, "b" + blob[:64], "5820" + blob[:64])
    c.roundtrip("blob", s, "b" + blob, "5840" + blob)

    s = "PROFILE.md, text"
    for text, what in (("efbbbf", "byte order mark alone"), ("efbbbf61", "leading byte order mark"),
                       ("00", "U+0000"), ("7f", "U+007F"), ("c280", "U+0080"), ("dfbf", "U+07FF"),
                       ("e0a080", "U+0800"), ("ed9fbf", "U+D7FF"), ("ee8080", "U+E000"),
                       ("efbfbe", "U+FFFE noncharacter"), ("efbfbf", "U+FFFF noncharacter"),
                       ("efbfbd", "U+FFFD replacement character"), ("f0908080", "U+10000"),
                       ("f48fbfbf", "U+10FFFF"), ("61cc88", "decomposed, not normalized"),
                       ("c3a4", "composed, not normalized")):
        c.roundtrip("text", f"{s}, {what}", "t" + text, f"{0x60 + len(text) // 2:02x}{text}")
    bad_text = (("80", "lone continuation byte"), ("ff", "byte never used"), ("c3", "short sequence"),
                ("c080", "overlong U+0000"), ("c1bf", "overlong U+007F"), ("e09fbf", "overlong U+07FF"),
                ("eda080", "surrogate U+D800"), ("edbfbf", "surrogate U+DFFF"),
                ("eda080edb080", "surrogate pair"), ("f08fbfbf", "overlong U+FFFF"),
                ("f4908080", "above U+10FFFF"), ("f8888080", "five-byte lead"),
                ("61c3", "short sequence at the end"))
    for text, what in bad_text:
        c.reject("text-invalid", f"{s}, {what}", f"{0x60 + len(text) // 2:02x}{text}", "INVALID_UTF8", 0)
    for text, what in bad_text:
        c.encode_error("text-invalid-encode", f"{s}, {what}", "t" + text, "INVALID_UTF8")

    s = "PROFILE.md, map key order"
    ladder = ("{ i0 N i23 N i24 N i255 N i256 N i65536 N i4294967296 N i18446744073709551615 N "
              "i-1 N i-24 N i-25 N i-18446744073709551616 N t N t62 N t6161 N }")
    ladder_hex = ("af00f617f61818f618fff6190100f61a00010000f61b0000000100000000f61bfffffffffffffffff6"
                  "20f637f63818f63bfffffffffffffffff660f66162f6626161f6")
    c.roundtrip("key-order", s + ", every head width and key type", ladder, ladder_hex)
    keys = ladder.split()[1:-1:2]
    c.encode("key-order", s + ", reversed entries", "{ " + " N ".join(reversed(keys)) + " N }", ladder_hex)
    c.roundtrip("key-order", s + ", U+FFFF before U+10000, unlike UTF-16 order",
                "{ tefbfbf61 i0 tf0908080 i1 }", "a264efbfbf610064f090808001")
    c.encode("key-order", s + ", U+FFFF before U+10000, unlike UTF-16 order",
             "{ tf0908080 i1 tefbfbf61 i0 }", "a264efbfbf610064f090808001")
    c.roundtrip("key-order", s + ", text key __proto__", "{ t5f5f70726f746f5f5f T }",
                "a1695f5f70726f746f5f5ff5")
    c.encode("key-order", s + ", nested maps",
             "{ i2 { t62 T t61 F } i1 [ { i-1 b i0 t } ] }", "a20181a20060204002a26161f46162f5")
    # Map head a2, a nine-byte integer key (1b + eight argument bytes), then false (f4).
    # The second key starts at 1 + 9 + 1 = 11. Its low bit distinguishes 2^53 + 1 from 2^53.
    s = "PROFILE.md, distinct map keys at 2^53 and 2^53 + 1"
    adjacent = "a21b0020000000000000f41b0020000000000001f5"
    c.roundtrip("key-identity", s, "{ i9007199254740992 F i9007199254740993 T }", adjacent)
    c.closed("key-identity", s, "[ i9007199254740992 ]", adjacent, "UNKNOWN_KEY", 11)

    # U+00E4 and U+0061 U+0308 stay distinct. Head 62 sorts before 63 regardless of the
    # text bytes. After a2, 62 c3 a4 and false, the decomposed key starts at byte 5.
    s = "PROFILE.md, no normalization of composed and decomposed text keys"
    distinct = "a262c3a4f46361cc88f5"
    c.roundtrip("key-identity", s, "{ tc3a4 F t61cc88 T }", distinct)
    c.closed("key-identity", s, "[ tc3a4 ]", distinct, "UNKNOWN_KEY", 5)

    # Each second key sorts below the first. Steps 7 and 8 precede the order check in step 10.
    s = "PROFILE.md, key decoding before key order"
    c.reject("key-precedence", s + ", 18 00 below 20", "a220f61800f6", "NON_SHORTEST", 3)
    c.reject("key-precedence", s + ", 61 ff below 62 61 61", "a2626161f661fff6", "INVALID_UTF8", 5)

    s = "PROFILE.md, map keys"
    c.encode_error("key-duplicate", s, "{ i1 T i1 F }", "DUPLICATE_KEY")
    c.encode_error("key-duplicate", s, "{ i1 T i2 T i1 T }", "DUPLICATE_KEY")
    c.encode_error("key-duplicate", s, "[ { t61 T t61 T } ]", "DUPLICATE_KEY")
    for value in ("{ b00 T }", "{ T T }", "{ N T }", "{ [ ] T }", "{ { } T }", "{ i1 { F i1 } }"):
        c.encode_error("key-type", s, value, "KEY_TYPE_FORBIDDEN")

    s = "PROFILE.md, order of value conversion"
    c.encode_error("convert-order", s, "{ b00 i18446744073709551616 }", "KEY_TYPE_FORBIDDEN")
    c.encode_error("convert-order", s, "[ i18446744073709551616 tff ]", "INT_OUT_OF_RANGE")
    c.encode_error("convert-order", s, "[ tff i18446744073709551616 ]", "INVALID_UTF8")
    c.encode_error("convert-order", s + ", before duplicate keys", "[ { i1 T i1 T } tff ]", "INVALID_UTF8")

    s = "PROFILE.md, nesting limit"
    c.roundtrip("depth", s, "[ " * 32 + "i0" + " ]" * 32, "81" * 32 + "00")
    c.roundtrip("depth", s, "[ " * 32 + "]" + " ]" * 31, "81" * 31 + "80")
    c.roundtrip("depth", s, "{ i0 " * 32 + "i0" + " }" * 32, "a100" * 32 + "00")
    c.reject("depth", s, "81" * 33 + "00", "DEPTH_EXCEEDED", 32)
    c.reject("depth", s, "81" * 32 + "80", "DEPTH_EXCEEDED", 32)
    c.reject("depth", s, "a100" * 33 + "00", "DEPTH_EXCEEDED", 64)
    c.reject("depth", s + ", before the item limit", "81" * 32 + "9bffffffffffffffff", "DEPTH_EXCEEDED", 32, NWF)
    c.encode_error("depth-encode", s, "[ " * 33 + "i0" + " ]" * 33, "DEPTH_EXCEEDED")
    c.encode_error("depth-encode", s, "{ i0 " * 33 + "i0" + " }" * 33, "DEPTH_EXCEEDED")

    s = "PROFILE.md, item limit"
    c.roundtrip("items", s, "[ " + "N " * 1024 + "]", "990400" + "f6" * 1024)
    c.reject("items", s, "990401" + "f6" * 1025, "CONTAINER_TOO_LONG", 0)
    c.reject("items", s + ", before missing items", "990401", "CONTAINER_TOO_LONG", 0, NWF)
    c.reject("items", s + ", at the limit", "990400", "TRUNCATED", 0)
    c.reject("items", s + ", 2n is 2^64", "bb8000000000000000", "CONTAINER_TOO_LONG", 0, NWF)
    c.encode_error("items-encode", s, "[ " + "N " * 1025 + "]", "CONTAINER_TOO_LONG")

    s = "PROFILE.md, string limit"
    c.reject("string-limit", s + ", at the limit", "5a00010000", "TRUNCATED", 0)
    c.reject("string-limit", s + ", above the limit", "5a00010001", "STRING_TOO_LONG", 0, NWF)
    c.reject("string-limit", s + ", above the limit", "7a00010001", "STRING_TOO_LONG", 0, NWF)
    return c.items


def negative_dr0006():
    c = Cases("dr0006")
    s = "DR-0006 section 8, non-shortest heads"
    for hexed in ("1800 1801 1817 190018 1900ff 1a0000ffff 1b00000000ffffffff 1b0000000000000000 "
                  "3800 3801 3817 390018 3a0000ffff 3b00000000ffffffff "
                  "5800 5801aa 590001aa 5a00000001aa 5b0000000000000001aa "
                  "7800 780161 79000161 7a0000000161 7b000000000000000161 "
                  "9800 9801f6 990001f6 9a00000001f6 9b0000000000000001f6 "
                  "b800 b8010000 b900010000 ba000000010000 bb00000000000000010000").split():
        c.reject("non-shortest", s, hexed, "NON_SHORTEST", 0)
    c.reject("non-shortest", s + ", map key", "a11801f6", "NON_SHORTEST", 1)
    c.reject("non-shortest", s + ", map value", "a1011801", "NON_SHORTEST", 2)
    c.reject("non-shortest", s + ", array element", "8200190001", "NON_SHORTEST", 2)
    c.reject("non-shortest", s + ", text map key", "a1780161f6", "NON_SHORTEST", 1)

    s = "DR-0006 section 8, indefinite lengths"
    for hexed in "9f0102ff bf0100ff 9fff bfff 5fff 7fff".split():
        c.reject("indefinite", s, hexed, "INDEFINITE_LENGTH", 0)
    c.reject("indefinite", s + ", map key", "a17f6161ff00", "INDEFINITE_LENGTH", 1)

    s = "DR-0006 section 8, duplicate keys"
    c.reject("duplicate-key", s, "a201020103", "DUPLICATE_KEY", 3)
    c.reject("duplicate-key", s, "a2200020f6", "DUPLICATE_KEY", 3)
    c.reject("duplicate-key", s, "a2616101616102", "DUPLICATE_KEY", 4)
    c.reject("duplicate-key", s + ", nested map", "81a201020103", "DUPLICATE_KEY", 4)
    c.reject("duplicate-key", s + ", before a bad value", "a2010201ff", "DUPLICATE_KEY", 3, NWF)
    c.reject("duplicate-key", s + ", not adjacent", "a3010002000100", "UNSORTED_KEYS", 5, "invalid")

    s = "DR-0006 section 8, unsorted keys"
    c.reject("unsorted-keys", s, "a202000100", "UNSORTED_KEYS", 3)
    c.reject("unsorted-keys", s, "a2616101610000", "UNSORTED_KEYS", 4)
    c.reject("unsorted-keys", s + ", value missing", "a26161016100", "UNSORTED_KEYS", 4, NWF)
    c.reject("unsorted-keys", s + ", -1 before 0", "a220000000", "UNSORTED_KEYS", 3)
    c.reject("unsorted-keys", s + ", text before integer", "a261610000f6", "UNSORTED_KEYS", 4)
    c.reject("unsorted-keys", s + ", UTF-16 order", "a264f09080800164efbfbf6100", "UNSORTED_KEYS", 7)
    c.reject("unsorted-keys", s + ", third key", "a3010003000200", "UNSORTED_KEYS", 5)

    s = "DR-0006 section 8, trailing bytes"
    for hexed, offset in (("0000", 1), ("01ff", 1), ("f6f6", 1), ("8000", 1), ("a000", 1), ("4000", 1),
                          ("820102f6", 3), ("1818ff", 2)):
        c.reject("trailing", s, hexed, "TRAILING_BYTES", offset)

    s = "PROFILE.md, empty input"
    c.reject("empty", s, "", "TRUNCATED", 0)

    s = "DR-0006 section 8, oversized counts"
    for hexed in "9bffffffffffffffff bbffffffffffffffff 9affffffff baffffffff".split():
        c.reject("oversized", s, hexed, "CONTAINER_TOO_LONG", 0, NWF)
    c.reject("oversized", s, "7bffffffffffffffff", "STRING_TOO_LONG", 0, NWF)

    s = "PROFILE.md, map key types"
    c.reject("key-type", s + ", byte string", "a1410000", "KEY_TYPE_FORBIDDEN", 1)
    c.reject("key-type", s + ", byte string, later value missing", "a241000001", "KEY_TYPE_FORBIDDEN", 1, NWF)
    c.reject("key-type", s + ", false", "a1f400", "KEY_TYPE_FORBIDDEN", 1)
    c.reject("key-type", s + ", null", "a1f600", "KEY_TYPE_FORBIDDEN", 1)
    c.reject("key-type", s + ", array", "a1810000", "KEY_TYPE_FORBIDDEN", 1)
    c.reject("key-type", s + ", map", "a1a000", "KEY_TYPE_FORBIDDEN", 1)
    c.reject("key-type", s + ", before a missing argument", "a15800", "KEY_TYPE_FORBIDDEN", 1, NWF)
    c.reject("key-type", s + ", second key", "a201004000", "KEY_TYPE_FORBIDDEN", 3)
    c.reject("key-type", s + ", after tags", "a1c10000", "TAG_FORBIDDEN", 1)
    c.reject("key-type", s + ", after floats", "a1f9000000", "FLOAT_FORBIDDEN", 1)
    c.reject("key-type", s + ", after simple values", "a1f700", "SIMPLE_FORBIDDEN", 1)
    c.reject("key-type", s + ", after a break", "a1ff00", "UNEXPECTED_BREAK", 1)

    s = "PROFILE.md, errors inside containers"
    c.reject("nested", s, "8261ff00", "INVALID_UTF8", 1)
    c.reject("nested", s + ", text key", "a161ff00", "INVALID_UTF8", 1)
    c.reject("nested", s, "82004201", "TRUNCATED", 2)
    c.reject("nested", s + ", item missing at the end", "828100", "TRUNCATED", 3)
    c.reject("nested", s + ", first error wins", "82f7c000", "SIMPLE_FORBIDDEN", 1)

    s = "DR-0006 section 8, unknown keys"
    c.closed("closed-map", s + ", all allowed", "[ i1 i2 ]", "a201000200")
    c.closed("closed-map", s + ", subset", "[ i1 i2 t61 ]", "a10200")
    c.closed("closed-map", s + ", empty map", "[ ]", "a0")
    c.closed("closed-map", s + ", empty set", "[ ]", "a10100", "UNKNOWN_KEY", 1)
    c.closed("closed-map", s + ", before", "[ i1 i2 ]", "a3000001000200", "UNKNOWN_KEY", 1)
    c.closed("closed-map", s + ", between", "[ i1 i3 ]", "a3010002000300", "UNKNOWN_KEY", 3)
    c.closed("closed-map", s + ", after", "[ i1 i2 ]", "a301000200181800", "UNKNOWN_KEY", 5)
    c.closed("closed-map", s + ", after a nested value", "[ i1 ]", "a2018201020200", "UNKNOWN_KEY", 5)
    c.closed("closed-map", s + ", first of two", "[ i2 ]", "a3010002000300", "UNKNOWN_KEY", 1)
    c.closed("closed-map", s + ", text key", "[ i1 t62 ]", "a20100616100", "UNKNOWN_KEY", 3)
    c.closed("closed-map", s + ", -1 is not 0", "[ i0 ]", "a12000", "UNKNOWN_KEY", 1)
    c.closed("closed-map", s + ", nested maps are not checked", "[ i1 ]", "a101a10900")
    c.closed("closed-map", s + ", large key", "[ i18446744073709551615 ]", "a11bffffffffffffffff00")
    c.closed("closed-map", s + ", unordered set with a repeat", "[ t61 i1 t61 ]", "a20100616100")
    c.closed("closed-map", s + ", codec error first", "[ i1 ]", "a2000001f93c00", "FLOAT_FORBIDDEN", 4)
    c.closed("closed-map", s + ", trailing bytes first", "[ i1 ]", "a1000000", "TRAILING_BYTES", 3)
    c.closed("closed-map", s + ", array", "[ i1 ]", "80", "NOT_A_MAP", 0)
    c.closed("closed-map", s + ", integer", "[ i1 ]", "01", "NOT_A_MAP", 0)
    c.closed("closed-map", s + ", empty input", "[ i1 ]", "", "TRUNCATED", 0)
    return c.items


def small_limits():
    c = Cases("small-limits")
    s = "PROFILE.md, input limit"
    c.roundtrip("input", s + ", 16 bytes", "[ b00000000 b00000000 b00000000 ]", "83" + "4400000000" * 3)
    c.reject("input", s + ", 16 bytes", "00" * 16, "TRAILING_BYTES", 1)
    c.reject("input", s + ", 17 bytes", "00" * 17, "INPUT_TOO_LONG", 0, NWF)
    c.reject("input", s + ", 17 bytes in profile", "83" + "4400000000" * 2 + "81" + "4400000000",
             "INPUT_TOO_LONG", 0)
    c.closed("input", s + ", closed map", "[ ]", "00" * 17, "INPUT_TOO_LONG", 0)
    # Only the one-pair map is limited, not its four allowed keys or their five-byte text.
    c.closed("allowed-keys", "PROFILE.md, caller key set exempt from item and string limits",
             "[ t6162636465 i0 i1 i2 ]", "a102f6")
    c.encode_error("output", s + ", 17 bytes", "[ b00000000 b00000000 [ b00000000 ] ]", "OUTPUT_TOO_LONG")
    c.encode_error("output", s + ", nesting first", "[ b00000000 b00000000 [ b00000000 [ ] ] ]",
                   "DEPTH_EXCEEDED")
    s = "PROFILE.md, string limit"
    c.roundtrip("string", s, "b00000000", "4400000000")
    c.roundtrip("string", s, "t61616161", "6461616161")
    c.reject("string", s, "450000000000", "STRING_TOO_LONG", 0)
    c.reject("string", s, "656161616161", "STRING_TOO_LONG", 0)
    c.reject("string", s + ", before missing bytes", "45", "STRING_TOO_LONG", 0, NWF)
    c.reject("string", s + ", before invalid UTF-8", "65ffffffffff", "STRING_TOO_LONG", 0, "invalid")
    c.reject("string", s + ", after a non-shortest length", "5805", "NON_SHORTEST", 0, NWF)
    c.reject("string", s + ", text key", "a165616161616100", "STRING_TOO_LONG", 1)
    c.encode_error("string-encode", s, "b0000000000", "STRING_TOO_LONG")
    c.encode_error("string-encode", s + ", bytes, not characters", "tc3a4c3a4c3a4", "STRING_TOO_LONG")
    c.encode_error("string-encode", s + ", text key", "{ t6161616161 N }", "STRING_TOO_LONG")
    s = "PROFILE.md, item limit"
    c.roundtrip("items", s, "[ N N N ]", "83f6f6f6")
    c.roundtrip("items", s, "{ i0 N i1 N i2 N }", "a300f601f602f6")
    c.reject("items", s, "84f6f6f6f6", "CONTAINER_TOO_LONG", 0)
    c.reject("items", s + ", counts pairs", "a400f601f602f603f6", "CONTAINER_TOO_LONG", 0)
    c.reject("items", s + ", before missing items", "a4", "CONTAINER_TOO_LONG", 0, NWF)
    c.encode_error("items-encode", s, "[ N N N N ]", "CONTAINER_TOO_LONG")
    c.encode_error("items-encode", s + ", before duplicate keys", "{ i0 N i0 N i0 N i0 N }",
                   "CONTAINER_TOO_LONG")
    c.encode_error("items-encode", s + ", before its elements", "[ [ [ ] ] N N N ]", "CONTAINER_TOO_LONG")
    s = "PROFILE.md, nesting limit"
    c.roundtrip("depth", s, "[ [ i0 ] ]", "818100")
    c.roundtrip("depth", s, "[ [ ] ]", "8180")
    c.reject("depth", s, "818180", "DEPTH_EXCEEDED", 2)
    c.reject("depth", s + ", before the item limit", "818184", "DEPTH_EXCEEDED", 2, NWF)
    c.encode_error("depth-encode", s, "[ [ [ ] ] ]", "DEPTH_EXCEEDED")
    c.encode_error("depth-encode", s + ", before the item limit", "[ [ [ N N N N ] ] ]", "DEPTH_EXCEEDED")
    c.encode_error("depth-encode", s + ", before duplicate keys", "{ i1 [ [ ] ] i1 N }", "DEPTH_EXCEEDED")
    c.encode_error("depth-encode", s + ", given order, not sorted order",
                   "{ i2 [ [ ] ] i1 b0000000000 }", "DEPTH_EXCEEDED")
    c.encode_error("depth-encode", s + ", after value conversion", "[ [ [ i18446744073709551616 ] ] ]",
                   "INT_OUT_OF_RANGE")
    return c.items


FILES = {
    "rfc8949-appendix-a.json": (LIMITS, appendix_a),
    "rfc8949-appendix-f1.json": (LIMITS, appendix_f1),
    "rfc8949-section-4.2.json": (LIMITS, section_4_2),
    "synthetic-boundaries.json": (LIMITS, boundaries),
    "negative-dr0006.json": (LIMITS, negative_dr0006),
    "synthetic-small-limits.json": (SMALL_LIMITS, small_limits),
}


def vector_json(limits, cases):
    head = json.dumps({"format": FORMAT, "status": STATUS, "limits": limits}, indent=1)
    body = ",\n".join("  " + json.dumps(case) for case in cases)
    return head[:-2] + ',\n "cases": [\n' + body + "\n ]\n}\n"


def tsv_row(limits, case):
    cells = {"limits": ",".join(str(limits[name]) for name in LIMIT_NAMES)}
    return "\t".join(str({**cells, **case}.get(column, "-")) for column in CASES_COLUMNS)


def outputs():
    """Return {file name: text} for every generated file."""
    out, rows, seen = {}, [CASES_HEADER, "# " + "\t".join(CASES_COLUMNS)], set()
    for name, (limits, build) in FILES.items():
        cases = build()
        for case in cases:
            if case["id"] in seen:
                raise ValueError(f"duplicate case id {case['id']}")
            seen.add(case["id"])
            rows.append(tsv_row(limits, case))
        out[name] = vector_json(limits, cases)
    out["cases.tsv"] = "\n".join(rows) + "\n"
    return out


def rfc_tables(text):
    """Extract [(diag, hex)] of Appendix A and [hex] of Appendix F.1 from rfc8949.txt."""
    part = text[text.rindex("Appendix A.  Examples of Encoded CBOR Data Items"):text.index("Table 6: Examples")]
    rows, current = [], None
    for line in part.splitlines():
        line = line.strip()
        if line.startswith("+"):
            if current:
                rows.append(current)
            current = None
        elif line.startswith("|"):
            left, right = line[1:31].strip(), line[32:-1].strip()
            current = (left, right) if current is None else ((current[0] + " " + left).strip(), current[1] + right)
    table = [(diag, hexed[2:]) for diag, hexed in rows if hexed.startswith("0x")]

    part = text[text.rindex("F.1.  Examples of CBOR Data Items That Are Not Well-Formed"):]
    part = part[part.index("End of input in a head:"):part.index("Appendix G.")]
    listed = []
    for paragraph in re.split(r":\s|\n\n", part):
        flat = " ".join(paragraph.split())
        if re.fullmatch(r"[0-9a-f]{2}(?:[ ,]+[0-9a-f]{2})*,?", flat):
            listed += [item.replace(" ", "") for item in flat.split(",") if item]
    return table, listed


def check_rfc(path):
    table, listed = rfc_tables(path.read_text(encoding="utf-8-sig"))
    errors = []
    for name, ours, theirs in (
            ("Appendix A", [(diag, hexed) for diag, hexed, _ in APPENDIX_A], table),
            ("Appendix F.1", [row[0] for _, rows in APPENDIX_F1 for row in rows], listed)):
        if len(ours) != len(theirs):
            errors.append(f"{name}: {len(ours)} transcribed, {len(theirs)} in the RFC text")
        errors += [f"{name}: entry {n}: transcribed {a!r}, RFC text {b!r}"
                   for n, (a, b) in enumerate(zip(ours, theirs), 1) if a != b]
    print(f"RFC text: {len(table)} Appendix A rows, {len(listed)} Appendix F.1 examples")
    return errors


def check_files(directory):
    errors = []
    for name, text in outputs().items():
        path = directory / name
        if not path.is_file():
            errors.append(f"{name}: missing")
        elif path.read_bytes() != text.encode("ascii"):
            errors.append(f"{name}: differs from the generated content")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, default=Path(__file__).resolve().parent)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--rfc-text", type=Path, metavar="FILE")
    args = parser.parse_args(argv)
    try:
        if args.rfc_text:
            errors = check_rfc(args.rfc_text)
        elif args.check:
            errors = check_files(args.dir)
        else:
            errors = []
            for name, text in outputs().items():
                (args.dir / name).write_bytes(text.encode("ascii"))
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for error in errors:
        print(error, file=sys.stderr)
    print("FAIL" if errors else "ok")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
