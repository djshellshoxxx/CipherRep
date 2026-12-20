# Third-party notices

## Rust workspace (`crates/`)

Scope: Rust workspace under `crates/` (root `Cargo.toml`, `Cargo.lock` committed).

Method: versions are the exact resolved versions in `Cargo.lock`. Licenses are copied from the
`license` field of each crate's manifest as reported by `cargo metadata --locked` (not from license
files). Source URLs are the `repository` field from the same metadata. Audit status is UNKNOWN for
every dependency; nothing has been independently audited.

Classes:
- `runtime`: in the normal/build dependency closure of workspace products and
  the conformance runner (the boundary checker uses this graph classification).
  This includes proc-macro/compiler tooling used at build time; it does not mean
  each package executes in the browser. Binding macro purposes are named below.
- `dev-only`: appears only through dev-dependencies of `cipherrep-reputation` (`num-bigint`) or optional metadata retained in the lock.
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
| proc-macro2 | 1.0.107 | runtime | MIT OR Apache-2.0 | proc-macro support, used by wasm-bindgen macros and serde_derive | https://github.com/dtolnay/proc-macro2 | UNKNOWN |
| quote | 1.0.47 | runtime | MIT OR Apache-2.0 | proc-macro support, used by wasm-bindgen macros and serde_derive | https://github.com/dtolnay/quote | UNKNOWN |
| serde | 1.0.230 | runtime | MIT OR Apache-2.0 | Deserialize trait for the strict JSON model | https://github.com/serde-rs/serde | UNKNOWN |
| serde_core | 1.0.230 | runtime | MIT OR Apache-2.0 | core serde traits, transitive of serde | https://github.com/serde-rs/serde | UNKNOWN |
| serde_derive | 1.0.230 | dev-only | MIT OR Apache-2.0 | derive macros, transitive of serde (dev-only) | https://github.com/serde-rs/serde | UNKNOWN |
| serde_json | 1.0.157 | runtime | MIT OR Apache-2.0 | parse fixture JSON files (conformance) | https://github.com/serde-rs/json | UNKNOWN |
| syn | 3.0.10 | runtime | MIT OR Apache-2.0 | Rust parser for wasm-bindgen and serde proc macros | https://github.com/dtolnay/syn | UNKNOWN |
| unicode-ident | 1.0.27 | runtime | (MIT OR Apache-2.0) AND Unicode-3.0 | identifier tables, used by proc-macro2 and wasm-bindgen-shared | https://github.com/dtolnay/unicode-ident | UNKNOWN |
| zmij | 1.0.23 | runtime | MIT | float formatting, transitive of serde_json | https://github.com/dtolnay/zmij | UNKNOWN |

Workspace members (`cipherrep-types`, `cipherrep-reputation`, `cipherrep-verifier`, `cipherrep-lifecycle`,
`cipherrep-sdk`, `cipherrep-ffi`, `cipherrep-refapp`, `cipherrep-conformance`) are first-party and carry
`license = "UNLICENSED"` (the owner has not selected a license). `cipherrep-sdk`, `cipherrep-ffi`, and
`cipherrep-refapp` add zero new external dependencies beyond the `serde` and `serde_json` runtime crates
already locked above.

## Rust/WASM binding addition (ADR-0011)

The owner approved `cipherrep-wasm` as an UNLICENSED/private composition crate
and the exact `wasm-bindgen = "=0.2.130"` dependency. Existing locked versions are
unchanged. This adds seven external packages; every license below comes from
`cargo metadata --locked`. These declarations are not independent security audits.
The build graph also uses the existing proc-macro2, quote, syn and unicode-ident
versions; their classification above now reflects that use.

| crate | version | class | license | purpose | source | audit |
|---|---|---|---|---|---|---|
| bumpalo | 3.20.4 | runtime | MIT OR Apache-2.0 | wasm-bindgen macro allocation | https://github.com/fitzgen/bumpalo | UNKNOWN |
| cfg-if | 1.0.5 | runtime | MIT OR Apache-2.0 | target configuration for wasm-bindgen | https://github.com/rust-lang/cfg-if | UNKNOWN |
| rustversion | 1.0.23 | runtime | MIT OR Apache-2.0 | compiler-version detection | https://github.com/dtolnay/rustversion | UNKNOWN |
| wasm-bindgen | 0.2.130 | runtime | MIT OR Apache-2.0 | generated Rust/JavaScript ABI | https://github.com/wasm-bindgen/wasm-bindgen | UNKNOWN |
| wasm-bindgen-macro | 0.2.130 | runtime | MIT OR Apache-2.0 | export annotations | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro | UNKNOWN |
| wasm-bindgen-macro-support | 0.2.130 | runtime | MIT OR Apache-2.0 | export code generation | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support | UNKNOWN |
| wasm-bindgen-shared | 0.2.130 | runtime | MIT OR Apache-2.0 | ABI metadata shared by binding and generator | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared | UNKNOWN |

`wasm-bindgen-cli 0.2.130` is installed separately with `cargo install --locked`
and is not a dependency of the shipped SDK. Its upstream locked build graph is
separate from this workspace lockfile; the CLI declares MIT OR Apache-2.0.
The local installation reported upstream yanked build-lock entries
(serde/serde_core/serde_derive 1.0.229 and pin-project-lite 0.2.17) and future
compiler compatibility warnings in buf_redux/multipart. Those warnings do not
select or change the workspace's serde 1.0.230 and are not a security clearance.
No CLI code or CLI dependency graph is shipped in the generated browser package.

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
