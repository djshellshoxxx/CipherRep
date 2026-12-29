# Security status: `cipherrep-dcbor`

> **Qualification status:** `experimental-unqualified`. **Not for production use.** Owner gate D4 is
> OPEN.

## Review status

No independent audit, external parser review or formal verification has been done.

## What this is not

This is not cryptography. It holds no keys or secrets and makes no constant-time claim. SHA-256 is used
only by the test tooling, as a fingerprint for comparing bytes. It is not a choice of hash or
transcript (gates D3, D4).

## What strict decoding shows

For the data model and limits in [PROFILE.md](PROFILE.md), the decoders are written to accept one
encoding of each value and to report the first failure with a code and offset. The vectors and the
differential runs check that on the inputs they contain. They do not show that it holds for every
input. Strict decoding says nothing about whether the content is authentic, fresh, complete or
meaningful, and it gives no privacy property.

The limits, record shapes, field numbers, labels and framing modes are synthetic placeholders.

## How independent the implementations are

The four codecs were written from the same rule list in one coordinated effort with automated
assistance, not by independent teams. Their agreement shows that they read the rules the same way, not
that the rules or the reading are right. The expected values of the hand-written vectors do not come
from a codec. `synthetic-records.json` comes from the Python codec. The `ciborium` oracle is code by a
different author, but the rules added in its `strict` mode were written here.

## Testing limits

The harness fuzzing is seeded black-box input generation. The Go fuzz targets (`FuzzDecode` and
`FuzzNotation`) are coverage-guided and run for a 3-second budget each in `experimental-ci`, which is a
short smoke check rather than long-running fuzzing. There is no coverage-guided fuzzing of the other
three.

## Before any promotion

- Gate D4 closed by an accepted ADR with a new number.
- A field registry (OD-C1) and a time rule (OD-T1, OD-C5).
- An external review of the parsers.
- Longer fuzzing, including coverage-guided fuzzing.
