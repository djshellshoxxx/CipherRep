# Third-party notices

## Rust workspace (`crates/`)

Scope: Rust workspace under `crates/` (root `Cargo.toml`, `Cargo.lock` committed).

Method: versions are the exact resolved versions in `Cargo.lock`. Licenses are copied from the
`license` field of each crate's manifest as reported by `cargo metadata --locked` (not from license
files). Source URLs are the `repository` field from the same metadata. Audit status is UNKNOWN for
every dependency; nothing has been independently audited.

Classes:
- `runtime`: in the normal/build dependency graph of `cipherrep-conformance`
  (checked with `cargo tree -p cipherrep-conformance -e normal,build`).
- `dev-only`: appears only through dev-dependencies of `cipherrep-reputation` (`num-bigint`).
  Not in any shipped build.

`cipherrep-lifecycle` adds no external dependency (only the workspace path dependency `cipherrep-types`), so this table is unchanged by it.

No cryptographic library is a dependency of any crate, runtime or dev. The earlier dev-only
`proptest` dependency was removed (remediation of review finding F1) because it pulled in
`chacha20`, `getrandom` and `rand`. The property tests now use a fixed-seed, NONCRYPTOGRAPHIC
SplitMix64 test-input generator written in `crates/cipherrep-reputation/tests/property.rs`.

Direct dependencies:
- `num-bigint` 0.5.1 (dev): independent BigInt reference in property tests.
- `serde` 1.0.230 (runtime): Deserialize trait for the strict JSON model.
- `serde_json` 1.0.157 (runtime): fixture parsing.

| crate | version | class | license | purpose | source | audit |
|---|---|---|---|---|---|---|
| autocfg | 1.5.2 | dev-only | Apache-2.0 OR MIT | build-script probe, transitive of num-traits (dev-only) | https://github.com/cuviper/autocfg | UNKNOWN |
| itoa | 1.0.19 | runtime | MIT OR Apache-2.0 | integer formatting, transitive of serde_json | https://github.com/dtolnay/itoa | UNKNOWN |
| memchr | 2.8.4 | runtime | Unlicense OR MIT | byte search, transitive of serde_json | https://github.com/BurntSushi/memchr | UNKNOWN |
| num-bigint | 0.5.1 | dev-only | MIT OR Apache-2.0 | independent BigInt reference in property tests | https://github.com/rust-num/num-bigint | UNKNOWN |
| num-integer | 0.1.47 | dev-only | MIT OR Apache-2.0 | transitive of num-bigint | https://github.com/rust-num/num-integer | UNKNOWN |
| num-traits | 0.2.19 | dev-only | MIT OR Apache-2.0 | transitive of num-bigint | https://github.com/rust-num/num-traits | UNKNOWN |
| proc-macro2 | 1.0.107 | dev-only | MIT OR Apache-2.0 | proc-macro support, transitive of serde_derive (dev-only) | https://github.com/dtolnay/proc-macro2 | UNKNOWN |
| quote | 1.0.47 | dev-only | MIT OR Apache-2.0 | proc-macro support, transitive of serde_derive (dev-only) | https://github.com/dtolnay/quote | UNKNOWN |
| serde | 1.0.230 | runtime | MIT OR Apache-2.0 | Deserialize trait for the strict JSON model | https://github.com/serde-rs/serde | UNKNOWN |
| serde_core | 1.0.230 | runtime | MIT OR Apache-2.0 | core serde traits, transitive of serde | https://github.com/serde-rs/serde | UNKNOWN |
| serde_derive | 1.0.230 | dev-only | MIT OR Apache-2.0 | derive macros, transitive of serde (dev-only) | https://github.com/serde-rs/serde | UNKNOWN |
| serde_json | 1.0.157 | runtime | MIT OR Apache-2.0 | parse fixture JSON files (conformance) | https://github.com/serde-rs/json | UNKNOWN |
| syn | 3.0.10 | dev-only | MIT OR Apache-2.0 | Rust parser for proc macros, transitive of serde_derive (dev-only) | https://github.com/dtolnay/syn | UNKNOWN |
| unicode-ident | 1.0.27 | dev-only | (MIT OR Apache-2.0) AND Unicode-3.0 | identifier tables, transitive of proc-macro2 (dev-only) | https://github.com/dtolnay/unicode-ident | UNKNOWN |
| zmij | 1.0.23 | runtime | MIT | float formatting, transitive of serde_json | https://github.com/dtolnay/zmij | UNKNOWN |

Workspace members (`cipherrep-types`, `cipherrep-reputation`, `cipherrep-verifier`, `cipherrep-lifecycle`,
`cipherrep-sdk`, `cipherrep-ffi`, `cipherrep-refapp`, `cipherrep-conformance`) are first-party and carry
`license = "UNLICENSED"` (the owner has not selected a license). `cipherrep-sdk`, `cipherrep-ffi`, and
`cipherrep-refapp` add zero new external dependencies beyond the `serde` and `serde_json` runtime crates
already locked above.

## Python tooling

Dependencies used by repository tooling. Each is pinned in the file that uses it.

## Python tooling: `tools/requirements.txt` (used by `tools/validate_schemas.py`)

Provenance: PyPI wheels/sdists, installed into a venv outside the repository with
`pip install -r tools/requirements.txt`. Versions are exact pins. The license is
read from each package's installed metadata (`License-Expression`).

| package | pinned version | license | upstream |
|---|---|---|---|
| jsonschema | 4.26.0 | MIT | https://github.com/python-jsonschema/jsonschema |
| attrs | 26.1.0 | MIT | https://github.com/python-attrs/attrs |
| jsonschema-specifications | 2025.9.1 | MIT | https://github.com/python-jsonschema/jsonschema-specifications |
| referencing | 0.37.0 | MIT | https://github.com/python-jsonschema/referencing |
| rpds-py | 2026.9.1 | MIT | https://github.com/crate-py/rpds |

No code is copied from these packages into the repository. The repository uses
them only through their public API (`Draft202012Validator.check_schema`,
`iter_errors`).
