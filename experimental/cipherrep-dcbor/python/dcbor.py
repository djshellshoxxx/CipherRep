"""Strict deterministic CBOR subset for the CipherRep dCBOR experiment (stdlib only).

Experimental and unqualified. It does not decide owner gate D4 and is not a
wire format. The contract is ../PROFILE.md; limits, error codes and value
notation are local to this directory.

Python values: int, bytes, str, bool, None, tuple or list for arrays (decode
returns tuples) and Map for maps. A dict is not accepted: True == 1 in Python,
so dict keys can collapse. For the same reason compare decoded values through
format_value, not with ==.
"""
import re
from dataclasses import dataclass

MAX_DEPTH_CEILING = 128
LIMIT_CEILING = 2**31 - 1
MAX_NOTATION_NESTING = 256

_INT = re.compile(r"0|-?[1-9][0-9]*")


class CodecError(Exception):
    """An input or value that PROFILE.md rejects. offset is None for encode errors."""

    def __init__(self, code, offset=None):
        super().__init__(code if offset is None else f"{code} at byte {offset}")
        self.code = code
        self.offset = offset


class DecodeError(CodecError):
    """Rejected input bytes, with the byte offset of the first error."""


class EncodeError(CodecError):
    """A value that has no encoding under the profile and limits."""

    def __init__(self, code):
        super().__init__(code)


class NotationError(ValueError):
    """Malformed value notation or hex: a setup error, not a codec error."""


@dataclass(frozen=True, kw_only=True)
class Limits:
    """Caller-chosen limits. There are no defaults."""

    max_input_len: int
    max_depth: int
    max_items: int
    max_string_len: int

    def __post_init__(self):
        for name, ceiling in (("max_input_len", LIMIT_CEILING), ("max_depth", MAX_DEPTH_CEILING),
                              ("max_items", LIMIT_CEILING), ("max_string_len", LIMIT_CEILING)):
            value = getattr(self, name)
            if type(value) is not int or not 0 <= value <= ceiling:
                raise ValueError(f"{name} must be an integer from 0 to {ceiling}")


@dataclass(frozen=True)
class Map:
    """Map entries as (key, value) pairs. decode returns them in encoded key order."""

    entries: tuple


def _head(major, argument):
    if argument < 24:
        return bytes([major << 5 | argument])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if argument < 1 << 8 * width:
            return bytes([major << 5 | info]) + argument.to_bytes(width, "big")
    raise EncodeError("INT_OUT_OF_RANGE")


def _encode_int(value):
    return _head(0, value) if value >= 0 else _head(1, -1 - value)


def _encode_string(value, limits):
    if type(value) is str:
        try:
            data, major = value.encode("utf-8"), 3
        except UnicodeEncodeError:  # lone surrogate
            raise EncodeError("INVALID_UTF8") from None
    else:
        data, major = value, 2
    if len(data) > limits.max_string_len:
        raise EncodeError("STRING_TOO_LONG")
    return _head(major, len(data)) + data


def _is_map(value):
    return type(value) is Map and type(value.entries) in (tuple, list)


def _encode_key(key, limits):
    if type(key) is int:
        return _encode_int(key)
    if type(key) is str:
        return _encode_string(key, limits)
    if key is None or type(key) in (bool, bytes, tuple, list) or _is_map(key):
        raise EncodeError("KEY_TYPE_FORBIDDEN")
    raise EncodeError("UNSUPPORTED_TYPE")


def _encode_item(value, limits, depth):
    # Exact type checks: bool is a subclass of int and must not encode as 0 or 1.
    kind = type(value)
    if value is None:
        return b"\xf6"
    if kind is bool:
        return b"\xf5" if value else b"\xf4"
    if kind is int:
        return _encode_int(value)
    if kind in (bytes, str):
        return _encode_string(value, limits)
    if kind in (tuple, list):
        items = value
    elif _is_map(value):
        items = value.entries
    else:
        raise EncodeError("UNSUPPORTED_TYPE")
    if depth + 1 > limits.max_depth:
        raise EncodeError("DEPTH_EXCEEDED")
    if len(items) > limits.max_items:
        raise EncodeError("CONTAINER_TOO_LONG")
    if kind is not Map:
        return _head(4, len(items)) + b"".join([_encode_item(v, limits, depth + 1) for v in items])
    entries = []
    for entry in items:
        if type(entry) not in (tuple, list) or len(entry) != 2:
            raise EncodeError("UNSUPPORTED_TYPE")
        k, v = entry
        entries.append((_encode_key(k, limits), _encode_item(v, limits, depth + 1)))
    entries.sort(key=lambda entry: entry[0])
    if any(a[0] == b[0] for a, b in zip(entries, entries[1:])):
        raise EncodeError("DUPLICATE_KEY")
    return _head(5, len(entries)) + b"".join([k + v for k, v in entries])


def encode(value, limits):
    """Return the one encoding of value, or raise EncodeError. Map entries may be in any order."""
    out = _encode_item(value, limits, 0)
    if len(out) > limits.max_input_len:
        raise EncodeError("OUTPUT_TOO_LONG")
    return out


class _Decoder:
    def __init__(self, data, limits):
        self.data = data
        self.limits = limits
        self.pos = 0
        self.top_key_offsets = []

    def _argument(self, at, info):
        if info < 24:
            return info
        width = 1 << (info - 24)
        raw = self.data[self.pos:self.pos + width]
        if len(raw) < width:
            raise DecodeError("TRUNCATED", at)
        self.pos += width
        argument = int.from_bytes(raw, "big")
        if argument < (24 if width == 1 else 1 << 4 * width):
            raise DecodeError("NON_SHORTEST", at)
        return argument

    def _string(self, at, major, length):
        if length > self.limits.max_string_len:
            raise DecodeError("STRING_TOO_LONG", at)
        if length > len(self.data) - self.pos:
            raise DecodeError("TRUNCATED", at)
        raw = self.data[self.pos:self.pos + length]
        self.pos += length
        if major == 2:
            return raw
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise DecodeError("INVALID_UTF8", at) from None

    def _container(self, at, major, count, depth):
        if depth + 1 > self.limits.max_depth:
            raise DecodeError("DEPTH_EXCEEDED", at)
        if count > self.limits.max_items:
            raise DecodeError("CONTAINER_TOO_LONG", at)
        if count * (2 if major == 5 else 1) > len(self.data) - self.pos:
            raise DecodeError("TRUNCATED", at)
        if major == 4:
            return tuple([self.item(depth + 1) for _ in range(count)])
        entries, previous = [], None
        for _ in range(count):
            key_at = self.pos
            key = self.item(depth + 1, is_key=True)
            encoded = self.data[key_at:self.pos]
            # The previous key is enough: a repeat further back also breaks the order.
            if previous is not None and encoded <= previous:
                raise DecodeError("DUPLICATE_KEY" if encoded == previous else "UNSORTED_KEYS", key_at)
            previous = encoded
            if depth == 0:
                self.top_key_offsets.append(key_at)
            entries.append((key, self.item(depth + 1)))
        return Map(tuple(entries))

    def item(self, depth, is_key=False):
        at = self.pos
        if at >= len(self.data):
            raise DecodeError("TRUNCATED", at)
        major, info = self.data[at] >> 5, self.data[at] & 31
        if 28 <= info <= 30 or (info == 31 and major in (0, 1, 6)):
            raise DecodeError("RESERVED_INFO", at)
        if info == 31:
            raise DecodeError("UNEXPECTED_BREAK" if major == 7 else "INDEFINITE_LENGTH", at)
        if major == 6:
            raise DecodeError("TAG_FORBIDDEN", at)
        if major == 7 and info not in (20, 21, 22):
            raise DecodeError("FLOAT_FORBIDDEN" if info in (25, 26, 27) else "SIMPLE_FORBIDDEN", at)
        if is_key and major not in (0, 1, 3):
            raise DecodeError("KEY_TYPE_FORBIDDEN", at)
        self.pos = at + 1
        if major == 7:
            return {20: False, 21: True, 22: None}[info]
        argument = self._argument(at, info)
        if major == 0:
            return argument
        if major == 1:
            return -1 - argument
        if major in (2, 3):
            return self._string(at, major, argument)
        return self._container(at, major, argument, depth)


def _decode(data, limits):
    if type(data) is not bytes:
        raise TypeError("data must be bytes")
    if len(data) > limits.max_input_len:
        raise DecodeError("INPUT_TOO_LONG", 0)
    decoder = _Decoder(data, limits)
    value = decoder.item(0)
    if decoder.pos != len(data):
        raise DecodeError("TRAILING_BYTES", decoder.pos)
    return value, decoder.top_key_offsets


def decode(data, limits):
    """Decode exactly one item, or raise DecodeError. An accepted input is the encoding of its value."""
    return _decode(data, limits)[0]


def decode_closed_map(data, limits, allowed_keys):
    """Decode a top-level map whose keys must all be in allowed_keys. Nested maps are not checked."""
    unlimited = Limits(max_input_len=0, max_depth=0, max_items=0, max_string_len=LIMIT_CEILING)
    try:
        allowed = {_encode_key(key, unlimited) for key in allowed_keys}
    except EncodeError as e:
        raise ValueError(f"allowed key: {e.code}") from None
    value, offsets = _decode(data, limits)
    if type(value) is not Map:
        raise DecodeError("NOT_A_MAP", 0)
    for (key, _), offset in zip(value.entries, offsets):
        if _encode_key(key, unlimited) not in allowed:
            raise DecodeError("UNKNOWN_KEY", offset)
    return value


def parse_hex(text):
    """Strict lowercase hex. bytes.fromhex alone also accepts spaces and uppercase."""
    # A repeated group in a regex would keep about 120 bytes of state per input byte.
    if len(text) % 2 or text.strip("0123456789abcdef"):
        raise NotationError("malformed hex")
    return bytes.fromhex(text)


class _Parser:
    """Parses value notation. Keeps the first conversion error until the whole text is checked."""

    def __init__(self, text):
        self.tokens = text.split(" ")
        self.pos = 0
        self.error = None

    def _fail(self, code):
        self.error = self.error or EncodeError(code)

    def _next(self):
        if self.pos >= len(self.tokens):
            raise NotationError("value ends early")
        self.pos += 1
        return self.tokens[self.pos - 1]

    def _scalar(self, token):
        if token in ("T", "F", "N"):
            return {"T": True, "F": False, "N": None}[token]
        kind, body = token[:1], token[1:]
        if kind == "i" and _INT.fullmatch(body):
            # 20 digits hold 2^64; int() refuses very long digit strings.
            value = int(body) if len(body) <= 21 else 2**64
            if not -(2**64) <= value < 2**64:
                self._fail("INT_OUT_OF_RANGE")
            return value
        if kind == "b":
            return parse_hex(body)
        if kind == "t":
            try:
                return parse_hex(body).decode("utf-8")
            except UnicodeDecodeError:
                self._fail("INVALID_UTF8")
                return ""
        raise NotationError(f"malformed token {token[:40]!r}")

    def _items(self, end, nesting):
        items = []
        while self.pos < len(self.tokens) and self.tokens[self.pos] != end:
            is_key = end == "}" and len(items) % 2 == 0
            if is_key and self.tokens[self.pos][:1] not in ("i", "t"):
                self._fail("KEY_TYPE_FORBIDDEN")
            items.append(self.value(nesting))
        self._next()
        return items

    def value(self, nesting=0):
        token = self._next()
        if token not in ("[", "{"):
            return self._scalar(token)
        if nesting == MAX_NOTATION_NESTING:
            raise NotationError("value nested too deeply")
        if token == "[":
            return tuple(self._items("]", nesting + 1))
        items = self._items("}", nesting + 1)
        if len(items) % 2:
            raise NotationError("map key without a value")
        return Map(tuple(zip(items[::2], items[1::2])))


def parse_value(text):
    """Parse value notation. Raises NotationError, else EncodeError for the first token out of the data model."""
    parser = _Parser(text)
    value = parser.value()
    if parser.pos != len(parser.tokens):
        raise NotationError("text after the value")
    if parser.error:
        raise parser.error
    return value


def parse_keys(text):
    """Parse an allowed-key list such as '[ i1 t61 ]'. Any defect is a NotationError."""
    try:
        keys = parse_value(text)
    except EncodeError as e:
        raise NotationError(f"allowed key: {e.code}") from None
    if type(keys) is not tuple or any(type(key) not in (int, str) for key in keys):
        raise NotationError("allowed keys must be an array of integers and texts")
    return keys


def format_value(value):
    """Return the value notation of a value, with map entries in the order given."""
    kind = type(value)
    if value is None:
        return "N"
    if kind is bool:
        return "T" if value else "F"
    if kind is int:
        return f"i{value}"
    if kind is bytes:
        return "b" + value.hex()
    if kind is str:
        return "t" + value.encode("utf-8").hex()
    if kind in (tuple, list):
        return " ".join(["[", *map(format_value, value), "]"])
    if kind is Map:
        return " ".join(["{", *(format_value(part) for entry in value.entries for part in entry), "}"])
    raise TypeError(f"no value notation for {kind.__name__}")
