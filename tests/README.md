# Interoperability test suite (planned)

Golden canonical-byte vectors, positive and negative verification fixtures, malformed input cases, cross-language consistency tests, and attack regression cases. See [conformance plan](../spec/conformance.md).

## Current contents (P08)

- `fixtures/schema/fixture-v0.1.schema.json` — draft fixture schema; `kind` marks arithmetic/mock fixtures, which are never cryptographic conformance.
- `fixtures/arithmetic/*.json` — R0 arithmetic boundary and malformed-input fixtures, derived from [R0 arithmetic](../spec/reputation-arithmetic-v0.md).
- Run `python3 tools/check_fixtures.py` (schema check + noncryptographic mock evaluator). Out-of-domain input uses `INVALID`/`INVALID_ENCODING` and failed thresholds use `INVALID`/`POLICY_MISMATCH`; these reason mappings are provisional until the error taxonomy is finalized.

- `sdk-parity/vectors.json` holds typed-call cases that the Rust, Python, Go and TypeScript SDKs must answer the same way. See [its README](sdk-parity/README.md).

### P06 version gate and second evaluator

- `fixtures/version-gate/*.json` — version/critical-field gate fixtures (profile `P06-version-gate`). `CONTINUE` means the gate did not reject and later checks are pending; it is **not** a verifier outcome and never authorizes a claim. The reason code `UNSUPPORTED_CRITICAL_FIELD` is provisional (not yet in `spec/verifier-outcomes.md`). The gate currently pins exact-major matching and checks version before critical fields; these are provisional readings of `spec/versioning-and-compatibility.md`, which is still a thin draft.
- `node tools/check_fixtures.mjs` is an independent second implementation. Agreement of the Python and Node evaluators on all fixtures is the first cross-language check (M3 requires real verifier adapters, not mocks).
- Fixture format rule: integers MUST NOT be written with fraction or exponent notation (`90.0`), because JSON parsers disagree on whether that is an integer; `tools/check_fixtures.py` rejects it.

### P05 lifecycle fixtures

- `fixtures/lifecycle/*.json` (profile `P05-lifecycle`, kind `lifecycle-mock`) replay a list of states through the `authorization` or `contribution` machine from [lifecycle contracts](../spec/lifecycle-contracts.md). `expected.final_state` is asserted on accepted sequences. `CONTINUE` is not a verifier outcome.
- Provisional readings: terminal states are `consumed`, `expired`, `revoked` (authorization) and `rejected`, `superseded`, `revoked` (contribution); `submitted` may not go directly to `rejected` and a repeated state is not an edge (idempotency policy undecided). Reason codes `INVALID_TRANSITION` (new) and `DUPLICATE_AUTHORIZATION` (existing). The snapshot and presentation machines are not yet covered. `spec/protocol-state-machines.md` (diagram) and `spec/lifecycle-contracts.md` differ on edges such as `Issued -> Rejected`; this must be reconciled in the spec.

### P02 policy-binding fixtures

- `fixtures/policy/*.json` (profile `P02-policy-binding`, kind `policy-binding-mock`) check that a presentation's `policy_id`, `domain_id`, `suite_id` and `audience_id` match the **verifier-selected** values from [identifiers and policy](../spec/identifiers-and-policy.md). Identifiers are opaque: compared exactly, with no case, whitespace or Unicode normalization. A user-supplied policy id is never trusted by itself.
- Provisional check order: encoding, suite allow-list, domain, policy, audience. New reason codes `UNSUPPORTED_SUITE` and `AUDIENCE_MISMATCH` already exist in `spec/verifier-outcomes.md`. Identifier byte lengths and wire form remain undecided (D4); fixtures use ASCII/Unicode strings only as stand-ins.
- The integer-notation lint now inspects parsed values (flags `90.0`, `9e1`), replacing an earlier regex that falsely matched `\u00e9`.

### P02 freshness and replay fixtures

- `fixtures/freshness/*.json` (profile `P02-freshness`, kind `freshness-mock`) cover presentation validity `[issued_at, expires_at)`, snapshot age (`now - snapshot_time <= max_snapshot_age` is accepted), future-dated material, and replayed challenges. Times are integer seconds as a stand-in; the real time encoding is undecided (D4).
- Provisional check order: encoding, not-yet-valid, presentation expiry, snapshot staleness, replay. Expired presentation and stale snapshot map to the `STALE` outcome (`EXPIRED_PRESENTATION`, `STALE_SNAPSHOT`); future-dated material and replay map to `INVALID` with new provisional reason codes `NOT_YET_VALID` and `REPLAYED_CHALLENGE`. Clock-skew tolerance is not modelled and must be decided.
- Caveat: both evaluators were written by the same author from the same reading of the spec, so agreement shows consistency, not correctness. Independent review of the provisional semantics is still needed.

### Parser strictness and evaluator hardening (PROVISIONAL)

Recon R4 found divergences between the Python and Node evaluators. The fixes below are implemented independently in each tool (no shared code). All of them are **PROVISIONAL** and are not yet normative in `spec/`.

- **Strict parsing, whole file (PROVISIONAL).** Both tools reject as `invalid JSON` (exit 1, finding line): duplicate object keys (`conformance.md` requires duplicate-key rejection); integers outside `[-(2^53-1), 2^53-1]` (I-JSON / RFC 7493 range; the Node parser checks the raw token, so precision is never lost); integral values written with fraction or exponent notation (`1.0`, `9e1`); and `NaN`/`Infinity`. Invalid UTF-8 bytes are also `invalid JSON` (PROVISIONAL; Node decodes with `TextDecoder` `fatal`, Python with strict `utf-8` bytes decoding; a BOM is kept as a character and rejected). Python uses `json.loads` hooks; Node uses a hand-written parser (`tools/check_fixtures.mjs`, no dependencies).
- **Nesting and discovery (PROVISIONAL).** The fixture evaluators and SDK transport allow up to 127 nested JSON containers, counting each array and object including the root. A scalar inside the last container is allowed. Invalid UTF-8 is a finding for that file and evaluation continues. Under any fixture root only the exact path `schema/fixture-v0.1.schema.json` is excluded. Other JSON files in folders named `schema` are evaluated.
- **Negative parser cases.** `tests/negative-parser/*.json` are deliberately malformed files. `python3 -I tools/check_fixtures.py --parse-only FILE...` and `node tools/check_fixtures.mjs --parse-only FILE...` apply only the parse gate. `python3 -I tools/selftest_evaluators.py` requires both tools to reject every negative file, accepts a boundary control at ±(2^53-1), and checks that both full runs report the same on-disk fixture count. These files are not fixtures and are not run by the main checkers. The invalid-UTF-8 case is generated at runtime by the selftest, not committed, because `tools/validate_docs.py` requires every `*.json` to be valid UTF-8 (PROVISIONAL).
- **Integer-notation fixtures.** P-E (`minimum_count: 1.0`) cannot be a fixture, because the file itself is rejected by the parse gate. It is covered by `tests/negative-parser/float-integer-notation.json`.
- **Version gate `known_critical` (PROVISIONAL).** When present in the local policy it MUST be a list of strings; `null`, a string, or non-string entries give `INVALID`/`INVALID_ENCODING` before the critical-field check. Absent is read as an empty list (existing behaviour, kept so no existing fixture changes). New fixtures `gate-known-critical-null`, `gate-known-critical-string` and `gate-known-critical-non-string-entry` (`[1]`).
- **Lifecycle `machine` (PROVISIONAL).** A non-string `machine` (for example an array) is `INVALID`/`INVALID_ENCODING`, not a crash. New fixture `life-machine-not-string`.
- **Not decided:** whether a zero-length freshness window (`issued_at == expires_at`) is malformed (probe P-F); the spec is silent. Not changed here.

### R4 lane C2 additions (fixture_version 0.2, noncryptographic mocks)

- 29 new fixtures, all `fixture_version` 0.2 with a required `spec_ref` (`spec/<file>.md:<lines>`). `tools/check_fixtures.py` checks that the file exists, that the line range is in bounds, and that each reason agrees with the status the spec gives it (`REASON_STATUS`: `UNSUPPORTED_*` to UNSUPPORTED, `EXPIRED_PRESENTATION`/`STALE_SNAPSHOT` to STALE, `POLICY_MISMATCH`/`AUDIENCE_MISMATCH`/`INVALID_ENCODING`/`INVALID_TRANSITION`/`NOT_YET_VALID`/`REPLAYED_CHALLENGE` to INVALID; VALID and CONTINUE carry no reason). It does **not** check that the cited lines support the expected value; `spec_ref` content is reviewed by hand only. Expected values were derived by hand from spec text before the evaluator was run.
- Duplicate guard (review F2): `check_fixtures.py` fails when two fixtures share profile, input and expected. Observed RED before the fix: `life-contrib-revive-rejected` duplicated `life-contrib-rejected-then-included` and `life-contrib-submitted-to-included` duplicated `life-contrib-skip-validation`. The two C2 duplicates were deleted. `policy-nfc-equal-both` was renamed `policy-nfc-equal`: both sides carry the same NFC bytes, so it tests equal bytes only; the NFD-vs-NFC mismatch is `policy-id-unicode-nfd-vs-nfc`.
- PROVISIONAL mappings (review F3): `policy-suite-missing` cites `spec/verifier-outcomes.md:24` (encoding is the first check in the provisional precedence) for a missing `suite_id` giving INVALID_ENCODING. `identifiers-and-policy.md:3` only lists `suite_id` as a typed identifier and states no missing-field rule. `policy-domain-case-differs` and `policy-domain-leading-space` use POLICY_MISMATCH: `verifier-outcomes.md:11` suggests the code and `:23` maps it to INVALID, but no line says a case or whitespace difference yields that code.
- Suites added: `arithmetic-*` (7: VALID boundaries N==M, zero rating, threshold 100, N=1000; malformed non-list, string and null ratings), `gate-*` (6: major 0, empty known list, null/array/non-integer version fields, higher minor with no critical fields), `life-*` (4: no edge out of revoked, expired or consumed; submitted must pass validated), `policy-*` (7: exact case-sensitive audience, domain and suite; allow-list second entry; NFC equal on both sides; missing suite_id; leading-space domain), `fresh-*` (5: snapshot age 0, max_snapshot_age 0 equal and one-over, future snapshot before expiry, replay of a second list entry).
- Node evaluator (`tools/check_fixtures.mjs`) was not changed in this lane (separate mission). Its output on this tree: `node: checked 107 fixture(s); 0 finding(s)`, exit 0. Node runs no `fixture_version` 0.2 or `spec_ref` check and no reason/status coupling check, and no new profile was added, so it does not fail. Those checks are Python-only until Node is ported. Its duplicate guard is also absent.
- Spec-ready recon R4 section 4 items not added in this round (follow-up, not owner-blocked; no fixture yet): priority-1 items 11 (`gate-critical-unknown-first-then-known`), 14 (`gate-unknown-major-known-critical`), 15 (`gate-message-not-object`), 19 (`life-contrib-rejected-then-revoke`), 20 (`life-contrib-validated-to-superseded`), 36 (`fresh-replay-case-differs`), 38 (`fresh-seen-not-list`); priority-2 encoding rows (`arith-threshold-not-integer`, `arith-threshold-negative`, `arith-minimum-count-missing`, `life-events-contains-number`, `policy-verifier-allow-not-list`, `fresh-now-missing`, `fresh-challenge-missing`, `fresh-verifier-max-age-missing`). Item 21 (`life-machine-name-case`) is flagged in the recon as an extension and is not added. Item 26 was added as `policy-domain-leading-space`. Budget (max 40) allows these; they need hand derivation first.
- **Not decided:** whether a zero-length freshness window (`issued_at == expires_at`) is malformed (probe P-F); the spec is silent. Not changed here.

### C3 Node evaluator: independent derivation check (NONCRYPTOGRAPHIC)

- `tools/check_fixtures.mjs` covers all five profiles on the tree (`R0-arithmetic`, `P06-version-gate`, `P05-lifecycle`, `P02-policy-binding`, `P02-freshness`). No C2 fixture added a new profile, so no evaluator code was added in C3.
- Derivation check (lane C3): the 30 C2-added fixtures were re-derived by hand from the cited spec text (`spec/reputation-arithmetic-v0.md`, `spec/identifiers-and-policy.md`, `spec/verifier-outcomes.md`, `spec/lifecycle-contracts.md`, `spec/versioning-and-compatibility.md`) before running the Node checker. Node's initial result matched every expected value (0 disagreements), and the hand derivation agreed with every fixture. No fixture or expectation was changed.
- Gaps: the Node checker does not check `fixture_version` 0.2, `spec_ref` existence or range, reason-to-status coupling, or duplicate fixtures. Those remain Python-only until the Node checker is ported.
- Mappings that rest on provisional reading: `policy-domain-case-differs` and `policy-domain-leading-space` use `POLICY_MISMATCH` for a domain mismatch (no domain-specific reason code exists in `spec/verifier-outcomes.md`); `policy-suite-missing` treats a missing `suite_id` as `INVALID_ENCODING` (encoding is first in the provisional precedence).

### Deferred (needs owner decision)

Each item below is either undefined in `spec/` or needs a value only the owner can choose. No fixture was written for them.

- Credential eligibility: inputs and reason for `INVALID_ELIGIBILITY` (verifier-outcomes.md:11 name only).
- Duplicate contributions: the dedupe key. R0 says "each included at most once" (reputation-arithmetic-v0.md:5) but defines no key.
- Revocation: trust source for a revocation list, `REVOKED_CREDENTIAL` status, and whether `included -> revoked` is an explicit edge (lifecycle-contracts.md:7 says "auditable replacement or revocation event").
- Snapshot consistency: `epoch_id` and policy-version wire form, `INCOMPLETE_SNAPSHOT`, and `TRUST_DATA_UNAVAILABLE` (status INDETERMINATE, which no mock profile reaches).
- Arithmetic: reason for a failed threshold (`POLICY_MISMATCH` is provisional, `AGGREGATE_MISMATCH` is suggested), reason for N=0, category for M=0, whether a non-integer threshold T is allowed (spec silent), maximum N and bit width (reputation-arithmetic-v0.md:13 defers to a later suite).
- Lifecycle: idempotency of repeated states (lifecycle-contracts.md:15), snapshot and presentation machine edges and dispute/correction states (lifecycle-contracts.md:9-13), `DUPLICATE_AUTHORIZATION` status (verifier-outcomes.md silent), and whether an unknown event such as `created` is INVALID_ENCODING or INVALID_TRANSITION.
- Freshness: zero-length window `issued_at == expires_at` (identifiers-and-policy.md:13 implies empty, does not say malformed), negative time and negative max age, clock-skew tolerance, challenge-store lifetime, time wire encoding (D4/D5).
- Version gate: missing `critical` member, duplicate entries in `critical` or `known_critical`, `known_critical` absent versus empty (versioning-and-compatibility.md:41 is silent on defaults).
- Identifiers: minimum identifier length (empty identifier) and byte representation (D4).
- Out of mock scope (cryptographic, must stay pending suites, never mock): altered ciphertexts, proof binding, signature and proof validity (`INVALID_SIGNATURE`, `INVALID_PROOF`), canonical bytes (D4).
- Tooling not done here: per-profile input shape (recon section 5.1), a JSON Schema validator with if/then support in place of the mini validator, and an explicit provenance field. These are tooling choices, not owner decisions, and were out of this lane's scope.
