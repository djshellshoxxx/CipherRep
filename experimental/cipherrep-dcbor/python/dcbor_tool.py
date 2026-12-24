#!/usr/bin/env python3
"""Line tool of the CipherRep dCBOR experiment, Python implementation (stdlib only).

Experimental and unqualified. It does not decide owner gate D4. Requests and
replies are defined in ../PROFILE.md, section "Line tool".

Usage: dcbor_tool.py --max-input-len N --max-depth N --max-items N --max-string-len N
Reads requests from stdin and writes one reply per line to stdout.
Exit: 0 every request answered; 2 malformed flag or request.
"""
import hashlib
import platform
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dcbor  # noqa: E402

FLAGS = {"--max-input-len": "max_input_len", "--max-depth": "max_depth",
         "--max-items": "max_items", "--max-string-len": "max_string_len"}


class RequestError(ValueError):
    """Malformed flag or request (exit 2)."""


def parse_flags(argv):
    values = {}
    if len(argv) != 2 * len(FLAGS):
        raise RequestError("the four limit flags are required, each with a value")
    for flag, text in zip(argv[::2], argv[1::2]):
        if flag not in FLAGS or FLAGS[flag] in values:
            raise RequestError(f"unknown or repeated flag {flag!r}")
        # Ten digits hold every legal limit; int() refuses very long digit strings.
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", text):
            raise RequestError(f"{flag}: malformed number")
        values[FLAGS[flag]] = int(text)
    try:
        return dcbor.Limits(**values)
    except ValueError as e:
        raise RequestError(str(e)) from None


def reply(line, limits):
    op, *args = line.split("\t")
    if len(args) != {"D": 1, "E": 1, "K": 2, "S": 1, "V": 0}.get(op):
        raise RequestError("unknown request or wrong number of fields")
    try:
        if op == "D":
            value = dcbor.decode(dcbor.parse_hex(args[0]), limits)
            return f"OK\t{dcbor.format_value(value)}\t{dcbor.encode(value, limits).hex()}"
        if op == "E":
            return f"OK\t{dcbor.encode(dcbor.parse_value(args[0]), limits).hex()}"
        if op == "K":
            allowed = dcbor.parse_keys(args[0])
            dcbor.decode_closed_map(dcbor.parse_hex(args[1]), limits, allowed)
            return "OK"
    except dcbor.CodecError as e:
        return f"ERR\t{e.code}\t{'-' if e.offset is None else e.offset}"
    if op == "S":
        return f"OK\t{hashlib.sha256(dcbor.parse_hex(args[0])).hexdigest()}"
    return f"OK\tpython\t{platform.python_version()}"


def main(argv=None):
    number = 0
    try:
        limits = parse_flags(sys.argv[1:] if argv is None else argv)
        for number, raw in enumerate(sys.stdin.buffer, 1):
            line = raw.removesuffix(b"\n").decode("ascii")
            sys.stdout.write(reply(line, limits) + "\n")
    except ValueError as e:
        where = f"request {number}: " if number else ""
        print(f"error: {where}{e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
