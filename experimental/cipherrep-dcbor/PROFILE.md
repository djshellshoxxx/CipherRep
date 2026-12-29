# dCBOR experiment: prototype profile

> **Status:** `experimental-unqualified`. Owner gate D4 is OPEN and this document does not decide it.
> This is not a wire format. Bytes, limits, error codes, notation and tool are local to this
> directory and carry no compatibility promise.

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep
portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

## Purpose

[DR-0006](../../docs/research/crypto/DR-0006.md) section 8 describes an experiment: encode synthetic
objects in several languages, compare the bytes, and run a negative corpus against a strict decoder.
This file is the contract for the implementations in this directory. It is written so that a codec can
be built from it without reading another implementation.

The base is [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.txt) section 4.2.1, narrowed to the data
model below. "Item", "head", "argument", "major type" (MT) and "additional information" (AI) have the
RFC meaning. The words MUST and MUST NOT bind the implementations in this directory only.

Nothing outside `experimental/cipherrep-dcbor` may import or depend on this directory.

## Data model

| Kind | Range | Encoding |
|---|---|---|
| unsigned integer | 0 to 2^64-1 | MT 0 |
| negative integer | -2^64 to -1 | MT 1, argument `n` for the value `-1-n` |
| byte string | any bytes | MT 2 |
| text string | valid UTF-8 | MT 3 |
| array | ordered items | MT 4 |
| map | pairs with unique keys; a key is an integer or a text string | MT 5 |
| false, true, null | | `f4`, `f5`, `f6` |

Not in the profile: floating-point values, tags, undefined, all other simple values, indefinite lengths.

- UTF-8 validity follows RFC 3629: no overlong forms, no surrogates (U+D800 to U+DFFF), nothing above
  U+10FFFF. U+0000, noncharacters and a leading byte order mark are valid and MUST survive unchanged.
  There is no Unicode normalization.
- Integers never pass through a floating-point type.
- `true` and `1`, `0` and `-1`, and a byte string and a text string with equal bytes are all different values.

## Limits

All four limits are chosen by the caller. An implementation MUST NOT supply defaults.

| Limit | Meaning | Legal values |
|---|---|---|
| `max_input_len` | bytes of input to decode, or of output from encode | 0 to 2147483647 |
| `max_depth` | nested containers | 0 to 128 |
| `max_items` | elements of one array, or pairs of one map | 0 to 2147483647 |
| `max_string_len` | bytes (not characters) of one byte or text string | 0 to 2147483647 |

A value equal to the limit is accepted. A limit outside its legal values is a setup error, reported
before any input is read. The ceiling on `max_depth` bounds recursion.

Depth: a scalar at the top has depth 0 and a container at the top has depth 1. A container inside a
container at depth `d` has depth `d+1`. An empty container counts like any other. A scalar adds nothing.

## Decoding

`decode(bytes, limits)` returns one value or one error. An error is a code and an offset. The offset
counts bytes from the start of the whole input. Checks run in this order and the first failure wins.

Before the first item:

- **0.** The input is longer than `max_input_len`: `INPUT_TOO_LONG` at offset 0.

For each item, where `at` is the index of its initial byte:

- **1.** No byte is left: `TRUNCATED` at `at`, which here is the input length.
- **2.** AI is 28, 29 or 30, or AI is 31 with MT 0, 1 or 6: `RESERVED_INFO` at `at`.
- **3.** AI is 31 with MT 2 to 5: `INDEFINITE_LENGTH` at `at`. AI is 31 with MT 7: `UNEXPECTED_BREAK` at `at`.
- **4.** MT is 6: `TAG_FORBIDDEN` at `at`. MT is 7 with AI 25, 26 or 27: `FLOAT_FORBIDDEN` at `at`. MT is 7
  with any other AI except 20, 21 and 22: `SIMPLE_FORBIDDEN` at `at`. These depend on the initial byte
  alone, so `f8` without a second byte is `SIMPLE_FORBIDDEN`, not `TRUNCATED`.
- **5.** The item is a map key and MT is not 0, 1 or 3: `KEY_TYPE_FORBIDDEN` at `at`.
- **6.** Fewer argument bytes are left than AI 24 to 27 calls for (1, 2, 4, 8): `TRUNCATED` at `at`.
- **7.** The argument would fit a shorter head: `NON_SHORTEST` at `at`. That is: below 24 for AI 24, below
  2^8 for AI 25, below 2^16 for AI 26, below 2^32 for AI 27.
- **8.** MT 2 or 3 with argument `n`: `n` above `max_string_len` is `STRING_TOO_LONG` at `at`; then `n`
  above the number of bytes left after the head is `TRUNCATED` at `at`; then, for MT 3, content that is
  not valid UTF-8 is `INVALID_UTF8` at `at`, the head, not the bad byte.
- **9.** MT 4 or 5 with argument `n`: depth above `max_depth` is `DEPTH_EXCEEDED` at `at`; then `n` above
  `max_items` is `CONTAINER_TOO_LONG` at `at`; then `n` (array) or `2n` (map) above the number of bytes
  left after the head is `TRUNCATED` at `at`. Compare `n` with `max_items` as an unsigned 64-bit number
  before narrowing, doubling or allocating.
- **10.** Children are read in input order. In a map, after each key is read and before its value is
  read, the encoded bytes of the key are compared with those of the previous key of the same map:
  equal is `DUPLICATE_KEY`, lower is `UNSORTED_KEYS`, both at the initial byte of the later key.

After the top item:

- **11.** Bytes are left: `TRAILING_BYTES` at the first unread byte.

Notes:

- Key comparison is bytewise and unsigned, over the whole encoded key including its head. Comparing
  with the previous key only is enough, because the accepted keys are strictly ascending. A repeated
  key that is not adjacent to its first use therefore reports `UNSORTED_KEYS`.
- An error inside a key (steps 1 to 8) is reported before the order check of that key.
- Decoding returns map entries in encoded order.

The 17 decode codes: `INPUT_TOO_LONG`, `TRUNCATED`, `RESERVED_INFO`, `INDEFINITE_LENGTH`,
`UNEXPECTED_BREAK`, `TAG_FORBIDDEN`, `FLOAT_FORBIDDEN`, `SIMPLE_FORBIDDEN`, `KEY_TYPE_FORBIDDEN`,
`NON_SHORTEST`, `STRING_TOO_LONG`, `INVALID_UTF8`, `DEPTH_EXCEEDED`, `CONTAINER_TOO_LONG`,
`DUPLICATE_KEY`, `UNSORTED_KEYS`, `TRAILING_BYTES`.

## Closed maps

`decode_closed_map(bytes, limits, allowed_keys)` adds a key check for the top-level map:

1. Every decoding error above, for the whole input, comes first.
2. The top item is not a map: `NOT_A_MAP` at offset 0.
3. The first key, in input order, that is not in `allowed_keys`: `UNKNOWN_KEY` at the initial byte of that key.

`allowed_keys` is a set of integers and texts. Its order and repeats do not matter and the limits do not
apply to it. A key that is allowed but absent is not an error. Maps nested in values are not checked.
The set is a caller parameter: this profile has no rule for critical or non-critical extensions.

## Encoding

`encode(value, limits)` returns the bytes or an error code. Encode errors have no offset.

- Every head is the shortest one for its argument. All lengths are definite.
- Map entries are accepted in any order and written in ascending order of their encoded key bytes.

The value is visited in pre-order, map entries in the order given and each key before its value. The
first failure wins:

1. A key that is in the data model but is not an integer or a text: `KEY_TYPE_FORBIDDEN`, before
   anything inside the key is looked at.
2. A value of a type outside the data model, key or not: `UNSUPPORTED_TYPE`.
3. An integer below -2^64 or above 2^64-1: `INT_OUT_OF_RANGE`.
4. A text that has no valid UTF-8 form: `INVALID_UTF8`. Then a string longer than `max_string_len`:
   `STRING_TOO_LONG`.
5. A container: `DEPTH_EXCEEDED`, then `CONTAINER_TOO_LONG`, then the children, then, for a map with two
   equal encoded keys, `DUPLICATE_KEY`.
6. After the whole value: output longer than `max_input_len` is `OUTPUT_TOO_LONG`.

The 9 encode codes: `KEY_TYPE_FORBIDDEN`, `UNSUPPORTED_TYPE`, `INT_OUT_OF_RANGE`, `INVALID_UTF8`,
`STRING_TOO_LONG`, `DEPTH_EXCEEDED`, `CONTAINER_TOO_LONG`, `DUPLICATE_KEY`, `OUTPUT_TOO_LONG`.

A language whose types rule out some of `KEY_TYPE_FORBIDDEN`, `UNSUPPORTED_TYPE`, `INT_OUT_OF_RANGE` and
`INVALID_UTF8` does not need them in its `encode`. The line tool still has to report them, except
`UNSUPPORTED_TYPE`, which has no notation. The conversion step below fixes their order there.

The size of the output is known only at the end, so `encode` does not bound the work for a very large value.

## Properties

With the same limits:

- `decode(b)` succeeds with `v` only if `encode(v)` equals `b`.
- `encode(v)` succeeds with `b` only if `decode(b)` succeeds with `v`, map entries sorted.
- Reordering the entries of any map in `v` does not change `encode(v)`.
- Every strict prefix of an accepted input is rejected with `TRUNCATED` (RFC 8949 section 4.2.1,
  implementation note: no encoded item is a prefix of another).
- An accepted input of length `n` with bytes appended is rejected with `TRAILING_BYTES` at `n`, unless it
  is now `INPUT_TOO_LONG`.
- Decoding work is linear in the input length. A count in a head never causes an allocation before it has
  passed step 8 or 9.

## Value notation

A text form for vectors and the line tool. It has no JSON numbers and no string escapes, so a parser
cannot round or rewrite a value. A value is a list of tokens separated by one space, with no space at
the start or end.

| Value | Tokens |
|---|---|
| integer | `i` then the decimal number, for example `i0`, `i-1` |
| byte string | `b` then lowercase hex; empty is `b` |
| text string | `t` then the lowercase hex of its UTF-8 bytes; empty is `t` |
| true, false, null | `T`, `F`, `N` |
| array | `[` then the elements then `]`; empty is `[ ]` |
| map | `{` then key, value, key, value then `}`; empty is `{ }` |

Example: `{ i1 [ T N ] t6b b00ff }` is `{1: [true, null], "k": h'00ff'}`.

Reading a value has two steps, and each covers the whole text before the next starts:

1. **Syntax.** The number after `i` matches `0|-?[1-9][0-9]*` in ASCII digits. Any other text is
   malformed: an unknown token, odd or uppercase hex, a plus sign, a leading zero, `i-0`, a double space, a missing or extra bracket, a map key without a value. More than
   256 nested brackets is also malformed. A malformed value is a setup error and has no error code.
2. **Conversion.** Tokens are checked from left to right and the first failure wins: an integer outside
   -2^64 to 2^64-1 is `INT_OUT_OF_RANGE`; text hex that is not valid UTF-8 is `INVALID_UTF8`; a key that
   does not start with `i` or `t` is `KEY_TYPE_FORBIDDEN`, reported at the first token of the key.

Then `encode` runs. So a conversion error wins over every limit error and over `DUPLICATE_KEY`, wherever
it stands in the text. The number of digits is not bounded, and any integer with more than 20 digits is
out of range. When a value is written, map entries appear in the order in which decoding returned them.

## Line tool

Each language has a tool that reads requests from standard input and writes one reply per request to
standard output, in request order.

- Four flags are required, each once, in any order, as separate arguments: `--max-input-len N`,
  `--max-depth N`, `--max-items N`, `--max-string-len N`. `N` matches `0|[1-9][0-9]*` and is a legal limit.
- A line is ASCII and ends with LF. The LF of the last line may be missing. A CR is not removed and makes
  the request malformed. Fields are separated by one TAB. Hex is lowercase and may be empty.
- Empty input gives empty output and exit code 0.

| Request | Reply on success |
|---|---|
| `D<TAB>hex` | `OK<TAB>value<TAB>hex`: decode, then the value and its new encoding |
| `E<TAB>value` | `OK<TAB>hex`: read the notation, then encode |
| `K<TAB>keys<TAB>hex` | `OK`: `decode_closed_map`, with the keys as an array such as `[ i1 t61 ]` |
| `S<TAB>hex` | `OK<TAB>digest`: SHA-256 in lowercase hex, or `-` if the standard library has none |
| `V` | `OK<TAB>name<TAB>version` |

- A codec error is a reply, not a failure: `ERR<TAB>CODE<TAB>offset`, with `-` for encode errors.
- The limits do not apply to the hex of `S` or the keys of `K`. A key array that is malformed or holds
  anything except valid integers and texts is a malformed request.
- `name` is `python`, `node`, `go` or `rust`. `version` is the language version in printable ASCII, or
  `-` if the tool cannot tell.
- Exit code 0: every request was answered. Exit code 2: a flag or request was malformed, with a message on
  standard error; replies already written are then meaningless. Any other end is a crash.
- A caller should write and read at the same time, since a tool may reply before it has read everything.

The digest is a fingerprint for comparing bytes. It is not a choice of hash or transcript (gates D3, D4).

## Vector files

[`vectors/gen_vectors.py`](vectors/gen_vectors.py) writes the six hand-written vector files and
`cases.tsv`; its expected values do not come from a codec. [`synthetic/records.py`](synthetic/records.py)
writes `synthetic-records.json` from the placeholder record shapes using the Python codec.

| File | Content |
|---|---|
| `rfc8949-appendix-a.json` | the 81 rows of RFC 8949 Table 6: 37 in the profile, 44 rejected |
| `rfc8949-appendix-f1.json` | the 94 examples of RFC 8949 Appendix F.1, all rejected |
| `rfc8949-section-4.2.json` | key order, length-first order and shortest heads from section 4.2 |
| `synthetic-boundaries.json` | integer, string, text, key order and limit boundaries |
| `negative-dr0006.json` | the negative inputs named in DR-0006 section 8, and closed maps |
| `synthetic-small-limits.json` | limits 16, 2, 3, 4, to reach every limit error with short inputs |
| `synthetic-records.json` | placeholder record shapes (`spec/message-contracts.md`), seeded field numberings, text-keyed forms, and closed-map checks |
| `cases.tsv` | all cases of the six `gen_vectors.py` files, for languages without a JSON parser |

A JSON file is one object with exactly these members:

- `format`: `cipherrep.exp.dcbor.vectors.v0`
- `status`: `experimental-unqualified; does not decide D4`
- `limits`: an object with the four limits by name. They differ between files.
- `cases`: an array of cases. Each has `id` (unique across all files, characters `A-Z a-z 0-9 . _ / -`),
  `source` (where the case comes from) and `op`, plus the members of its `op`:

| `op` | Members | Meaning |
|---|---|---|
| `roundtrip` | `value`, `hex`, `sha256` | `hex` decodes to `value`; `value` encodes to `hex`; digest of the bytes |
| `encode` | `value`, `hex` | `value`, with entries out of order, encodes to `hex` |
| `decode-error` | `hex`, `error`, `offset`, `rfc_class` | `hex` is rejected with this code and offset |
| `encode-error` | `value`, `error` | `value` is rejected with this code |
| `closed-map` | `allowed`, `hex`, and `error` with `offset` or neither | result of `decode_closed_map` |

Any case may also have `diag`, RFC 8949 section 8 diagnostic notation for a reader. It is not checked.
A reader MUST fail on any other member, a missing member or an unknown `op`. A file that needs other
members has to use another `format` string.

`rfc_class` describes the input as a whole in RFC 8949 terms. It is the first of these that applies, and
is used for reporting only:

1. `not-well-formed`: not one well-formed item (section 3 and Appendix C), trailing bytes included.
2. `invalid`: well-formed with bad UTF-8 or a duplicate key (sections 3.1 and 5.6).
3. `not-deterministic`: valid, but not in the section 4.2.1 form.
4. `profile-forbidden`: in the section 4.2.1 form, but outside the data model above.
5. `limit`: in the profile, but above a limit of the file.

It can differ from what the code suggests. `a3010002000100` reports `UNSORTED_KEYS`, while its class is
`invalid` because the key 1 occurs twice.

`cases.tsv` is ASCII with LF line ends. The first line is `# cipherrep.exp.dcbor.cases.v0` and the second
names the columns. Every other line has nine fields separated by TAB: `op`, `id`, `limits`, `value`, `hex`,
`allowed`, `error`, `offset`, `sha256`. `limits` holds the four numbers in the order of the table under
Limits, separated by commas. `-` marks a member that the case does not have. An empty `hex` field is the
empty input.

## RFC facts used

Read from the RFC 8949 text at rfc-editor.org:

| Section | Fact |
|---|---|
| 3 | AI 28 to 30, and AI 31 with MT 0, 1 or 6, are not well-formed; bytes after the item mean the input is not a single well-formed item |
| 3.1 | integer ranges; text with invalid UTF-8 is well-formed but invalid |
| 3.2.1 | a break outside an indefinite-length item is not well-formed |
| 4.2.1 | shortest arguments, no indefinite lengths, keys in bytewise order of their encodings |
| 4.2.3 | the length-first order is a different rule, used here only as a negative vector |
| 5.6 | a protocol must define what a receiver does with duplicate keys |
| 10 | hostile lengths, integer overflow, nesting depth and superlinear work |

## Commands

Run in this directory. None of them uses the network.

```bash
python3 -I vectors/gen_vectors.py --check
python3 -I python/test_dcbor.py
python3 -I vectors/gen_vectors.py --rfc-text rfc8949.txt  # optional, with a local copy of the RFC
```
