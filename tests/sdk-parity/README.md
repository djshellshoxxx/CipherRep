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

## Known differences not covered

No case exercises these.

- Embedded NUL: the Rust facade and WASM accept it inside strings. Python and Go refuse it with `INVALID_ENCODING`, and the C ABI refuses a policy whose identifiers or suites contain it. This change does not decide whether identifiers may contain NUL.
- Python and Go check that the `negotiate_version` major and minor are in the I-JSON safe range before the native limits run. A call that breaks both gets `INVALID_ENCODING` there and `INVALID_INPUT` from Rust and WASM.
- Input that a Rust caller cannot construct (an unknown machine, label or record class, or a wrong type) and that is also over the byte limit: WASM can report it as malformed where the C ABI reports the limit.
