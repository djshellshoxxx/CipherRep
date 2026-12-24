# Shared typed-operation vectors

Provisional and noncryptographic. `vectors.json` holds one typed call per case and the answer every target must give. It covers the typed operations; `conformance_run` is covered by `tests/fixtures`. Expected values are written by hand from the specs, the contract and the Rust facade.

| Target | Runner |
|---|---|
| Rust facade | `crates/cipherrep-sdk/tests/shared_parity.rs` |
| C ABI through Python | `sdk/python/cipherrep/test_parity.py` |
| C ABI through Go | `sdk/go/cipherrep/shared_parity_test.go` |
| WASM/TypeScript | `sdk/wasm-ts/test/parity.test.mjs` |

## Format

`{format, status, caseCount, cases}`. Each case has `id`, `op`, `client`, `input`, `expect`, and `policy` for operations that take a loaded policy.

- `client` builds the client for the operation: `supportedMajor`, `knownCriticalFields`, `capabilities`, `maxInputBytes`, `maxListLength`.
- `policy` is loaded by a separate client with generous limits, so the case limits apply only to the operation.
- `input` uses the WASM/TypeScript member names. `load_policy` takes `{document}`, the raw text.
- `expect` is the whole result without `mock` (the runners check that it is set), or `{error, blockedBy?}`.
- `notExpressible` maps a target (`rust`, `python`, `go`, `wasm`) to the reason it cannot express the case. No case needs it now.

A runner fails on an unknown op or member, and unless the cases it ran plus those it skipped equal `caseCount`.

## Derivations for the discriminating cases

These values follow from the documented rules, not from running a binding.

- `diversity-distinct-thresholds`: the per-counterparty counts are 5, 4, 2, 1 and 1, so U = 5 and T = 13. With `repeatK` 4, two counterparties repeat (R = 2). With `perCounterpartyCap` 3, D = 3+3+2+1+1 = 10. The minima 5, 2, 10 and 13 equal U, R, D and T, so the case passes exactly at every bound (`spec/relationship-diversity-confidence.md`). All six policy values differ, and swapping any two changes the verdict or a metric.
- `retention-after-read-before-deadline`: `after_read` expires at `now >= readAt + ttl` = 1101, so at 1100 the message is retained. Under `after_send` the deadline would be `sentAt + ttl` = 1100 and it would be expired.
- `diversity-legacy`, `diversity-external`, `diversity-wrapped`: only `native` ratings are eligible (`spec/native-issuance-policy.md`), so one other label gives `INVALID / INVALID_ELIGIBILITY` with zeroed metrics. Read as `native`, the same rows would pass.

## Known differences not covered

No case exercises these.

- Embedded NUL: the Rust facade and WASM accept it inside strings. Python and Go refuse it with `INVALID_ENCODING`, and the C ABI refuses a policy whose identifiers or suites contain it. This change does not decide whether identifiers may contain NUL.
- `no_expiry` with an explicit `ttl` of 0: Python refuses it with `INVALID_ENCODING`, because it can tell 0 from an absent value. C, Go and WASM treat 0 as absent. The Rust facade cannot express a `ttl` here. All targets that can express another value refuse it.
- Input that a Rust caller cannot construct (an unknown machine, label or record class, or a wrong type) and that is also over the byte limit: WASM can report it as malformed where the C ABI reports the limit.
