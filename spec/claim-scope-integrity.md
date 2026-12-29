# Claim-scope integrity profile P13 (noncryptographic mock)

**Status:** Provisional draft; complete-set cryptographic proof blocked on `D1` / `OD-C9`.

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

## 1. Purpose and non-overclaim boundary

[ADR-0008](../docs/adr/0008-product-policy-defaults.md) item 3 and [protocol section 4](protocol.md) require that every contribution included in an evaluated claim set belong to the declared `(domain_id, policy_id, epoch_id)` and trusted issuer policy, carry a unique one-use authorization reference/nullifier, originate from native CipherRep issuance ([ADR-0007](../docs/adr/0007-native-ratings-only.md), [native issuance policy](native-issuance-policy.md)), and match the declared set count and digest metadata.

**Non-overclaim rule:** Profile `P13-claim-scope` is strictly **noncryptographic** (`mode: "MOCK"`, `crypto: "none"`, `suite_id: null`). Passing every check emits fixture-only status `CONTINUE` (`reason: null`, `authorizes_claim: false`) and **MUST NEVER** emit `VALID`. Passing `P13-claim-scope` verifies only local consistency of a caller-supplied contribution list against its declared scope header; it **does not** prove cryptographic authenticity or complete-set inclusion (no selective omission of omitted ratings), which remain open under owner gates `D1`, `D3`, `D4`, and `OD-C9`.

## 2. Input contract (`P13-claim-scope`)

Inputs are strict I-JSON objects with exactly two members: `declared` and `contributions`. Unknown or missing members at any object level fail closed with `INVALID / INVALID_ENCODING`.

- `declared` (object, closed):
  - `domain_id`: non-empty opaque UTF-8 string.
  - `policy_id`: non-empty opaque UTF-8 string.
  - `epoch_id`: non-empty opaque UTF-8 string.
  - `accepted_issuers`: list of non-empty opaque UTF-8 strings (may be empty; an empty allow-list fails closed with `INVALID / POLICY_MISMATCH`).
  - `expected_count`: exact integer in `[0, MOCK_MAX_N]`.
  - `expected_digest`: 16-character lowercase hexadecimal string (`^[0-9a-f]{16}$`).
- `contributions` (list of length `<= MOCK_MAX_N`, each item a closed object):
  - `domain_id`: non-empty opaque UTF-8 string.
  - `policy_id`: non-empty opaque UTF-8 string.
  - `epoch_id`: non-empty opaque UTF-8 string.
  - `issuer_id`: non-empty opaque UTF-8 string.
  - `auth_ref`: non-empty opaque UTF-8 string (one-use authorization reference or nullifier stand-in).
  - `provenance`: one of `"native"`, `"imported"`, `"legacy"`, `"external"`, `"wrapped"`. Any other value is `INVALID / INVALID_ENCODING`.
  - `contribution_digest`: lowercase hexadecimal string of length 16..=64 (`^[0-9a-f]{16,64}$`).

All string identifiers (`domain_id`, `policy_id`, `epoch_id`, `issuer_id`, `auth_ref`) are compared as exact verbatim UTF-8 byte sequences with **no** case folding, whitespace trimming, or Unicode normalization ([identifiers and policy](identifiers-and-policy.md)).

## 3. Deterministic noncryptographic metadata checksum

To verify deterministic metadata integrity across independent evaluators without importing cryptography into the noncryptographic core (`crates/cipherrep-reputation`), `P13-claim-scope` defines a **noncryptographic** 64-bit FNV-1a checksum (`mock_set_digest`):

1. Initialize unsigned 64-bit `h = 0xcbf29ce484222325`.
2. For each byte `b` fed into `h`: `h = ((h ^ b) * 0x100000001b3) mod 2^64`.
3. Feed ASCII prefix `cipherrep.mock.p13.v0` followed by a single `0x00` byte.
4. Feed `contributions.len()` as an 8-byte unsigned big-endian integer (`u64`).
5. For each contribution in input list order, feed six length-prefixed UTF-8 byte strings (`u32` big-endian byte length followed by UTF-8 bytes) in order: `domain_id`, `policy_id`, `epoch_id`, `issuer_id`, `auth_ref`, `contribution_digest`.
6. Render `h` as 16 lowercase hexadecimal ASCII digits (`0-9a-f`).

This checksum is **not collision-resistant** and is strictly a mock integrity stand-in until gates `D1`, `D3`, and `D4` standardize cryptographic commitments and canonical ordering (`OD-M6`).

## 4. Fail-closed evaluation precedence

Checks run in the following strict order; the first failing check decides the outcome:

1. **Encoding (`INVALID / INVALID_ENCODING`):** Validate closed object schemas, types, non-empty strings, hex digest syntax, `provenance` vocabulary, `expected_count` bounds (`0..=MOCK_MAX_N`), and `contributions.len() <= MOCK_MAX_N` across `declared` and **all** contributions before any semantic check.
2. **Native provenance (`INVALID / INVALID_ELIGIBILITY`):** Every contribution MUST have `provenance == "native"`. Any `"imported"`, `"legacy"`, `"external"`, or `"wrapped"` entry fails closed with `INVALID / INVALID_ELIGIBILITY`.
3. **Scope and trusted issuer allow-list (`INVALID / POLICY_MISMATCH`):**
   - `declared.accepted_issuers` MUST be non-empty; an empty allow-list fails closed with `INVALID / POLICY_MISMATCH`.
   - Every contribution MUST match `declared.domain_id`, `declared.policy_id`, and `declared.epoch_id` verbatim and carry an `issuer_id` present verbatim in `declared.accepted_issuers`.
4. **One-use authorization uniqueness (`INVALID / DUPLICATE_AUTHORIZATION`):** Every contribution's `auth_ref` MUST be unique verbatim across the evaluated set. Any duplicate `auth_ref` fails closed with `INVALID / DUPLICATE_AUTHORIZATION`.
5. **Declared count and metadata digest (`INVALID / AGGREGATE_MISMATCH`):** `contributions.len()` MUST equal `declared.expected_count`, and `mock_set_digest(contributions)` MUST equal `declared.expected_digest` verbatim.
6. **Noncryptographic gate pass (`CONTINUE`, `reason: null`):** All checks above succeeded; cryptographic authenticity and set completeness remain pending (`D1`/`D3`/`D4`).
