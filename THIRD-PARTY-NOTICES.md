# Third-party notices

Scope: Rust workspace under `crates/` (root `Cargo.toml`, `Cargo.lock` committed).

Method: versions are the exact resolved versions in `Cargo.lock`. Licenses are copied from the
`license` field of each crate's manifest as reported by `cargo metadata` (not from license files).
Source URLs are the `repository` field from the same metadata. Audit status is UNKNOWN for every
dependency; nothing has been independently audited.

Classes:
- `runtime`: in the normal/build dependency graph of `cipherrep-conformance` (checked with `cargo tree -e normal,build`).
- `dev-only`: appears only through dev-dependencies (`proptest`, `num-bigint`) of `cipherrep-reputation`. Not in any shipped build.

No cryptographic library is a runtime dependency. `chacha20` and `getrandom` are transitive
dev-only crates of `proptest` (its random number generator). They are not used by project code.
This is flagged for owner review under the "no crypto dependencies" rule.

Direct dependencies:
- `proptest` 1.12.0 (dev): property-based tests.
- `num-bigint` 0.5.1 (dev): independent BigInt reference in property tests.
- `serde` 1.0.230 (runtime): Deserialize trait for the strict JSON model.
- `serde_json` 1.0.157 (runtime): fixture parsing.

| crate | version | class | license | purpose | source | audit |
|---|---|---|---|---|---|---|
| autocfg | 1.5.2 | dev-only | Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/cuviper/autocfg | UNKNOWN |
| bit-set | 0.11.1 | dev-only | Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/contain-rs/bit-vec | UNKNOWN |
| bit-vec | 0.10.2 | dev-only | Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/contain-rs/bit-vec | UNKNOWN |
| bitflags | 2.13.2 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/bitflags/bitflags | UNKNOWN |
| borsh | 1.9.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/near/borsh-rs | UNKNOWN |
| borsh-derive | 1.9.0 | dev-only | Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/near/borsh-rs | UNKNOWN |
| bytes | 1.12.2 | dev-only | MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/tokio-rs/bytes | UNKNOWN |
| cfg-if | 1.0.5 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-lang/cfg-if | UNKNOWN |
| cfg_aliases | 0.2.2 | dev-only | MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/katharostech/cfg_aliases | UNKNOWN |
| chacha20 | 0.10.2 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/RustCrypto/stream-ciphers | UNKNOWN |
| core_detect | 1.0.0 | dev-only | MIT/Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/thomcc/core_detect | UNKNOWN |
| cpufeatures | 0.3.2 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/RustCrypto/utils | UNKNOWN |
| equivalent | 1.0.3 | dev-only | Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/indexmap-rs/equivalent | UNKNOWN |
| errno | 0.3.15 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/lambda-fairy/rust-errno | UNKNOWN |
| fastrand | 2.5.0 | dev-only | Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/smol-rs/fastrand | UNKNOWN |
| fnv | 1.0.7 | dev-only | Apache-2.0 / MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/servo/rust-fnv | UNKNOWN |
| getrandom | 0.4.4 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-random/getrandom | UNKNOWN |
| hashbrown | 0.17.2 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-lang/hashbrown | UNKNOWN |
| indexmap | 2.15.0 | dev-only | Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/indexmap-rs/indexmap | UNKNOWN |
| itoa | 1.0.19 | runtime | MIT OR Apache-2.0 | Integer formatting (transitive of serde_json) | https://github.com/dtolnay/itoa | UNKNOWN |
| libc | 0.2.191 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-lang/libc | UNKNOWN |
| linux-raw-sys | 0.12.1 | dev-only | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/sunfishcode/linux-raw-sys | UNKNOWN |
| memchr | 2.8.4 | runtime | Unlicense OR MIT | Byte search (transitive of serde_json) | https://github.com/BurntSushi/memchr | UNKNOWN |
| num-bigint | 0.5.1 | dev-only | MIT OR Apache-2.0 | Independent BigInt reference in property tests (dev-only) | https://github.com/rust-num/num-bigint | UNKNOWN |
| num-integer | 0.1.47 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-num/num-integer | UNKNOWN |
| num-traits | 0.2.19 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-num/num-traits | UNKNOWN |
| once_cell | 1.21.4 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/matklad/once_cell | UNKNOWN |
| proc-macro-crate | 3.5.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/bkchr/proc-macro-crate | UNKNOWN |
| proc-macro2 | 1.0.107 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/dtolnay/proc-macro2 | UNKNOWN |
| proptest | 1.12.0 | dev-only | MIT OR Apache-2.0 | Property-based tests for cipherrep-reputation (dev-only) | https://github.com/proptest-rs/proptest | UNKNOWN |
| quick-error | 1.2.3 | dev-only | MIT/Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | http://github.com/tailhook/quick-error | UNKNOWN |
| quote | 1.0.47 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/dtolnay/quote | UNKNOWN |
| r-efi | 7.2.0 | dev-only | MIT OR Apache-2.0 OR LGPL-2.1-or-later | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/r-efi/r-efi | UNKNOWN |
| rand | 0.10.5 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-random/rand | UNKNOWN |
| rand_core | 0.10.1 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-random/rand_core | UNKNOWN |
| rand_xorshift | 0.5.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-random/rngs | UNKNOWN |
| regex-syntax | 0.8.12 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/rust-lang/regex | UNKNOWN |
| rustix | 1.1.6 | dev-only | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/bytecodealliance/rustix | UNKNOWN |
| rusty-fork | 0.3.1 | dev-only | MIT/Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/altsysrq/rusty-fork | UNKNOWN |
| serde | 1.0.230 | runtime | MIT OR Apache-2.0 | Deserialize trait for the strict JSON value model (conformance runner only) | https://github.com/serde-rs/serde | UNKNOWN |
| serde_core | 1.0.230 | runtime | MIT OR Apache-2.0 | Core serde traits (transitive of serde) | https://github.com/serde-rs/serde | UNKNOWN |
| serde_derive | 1.0.230 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/serde-rs/serde | UNKNOWN |
| serde_json | 1.0.157 | runtime | MIT OR Apache-2.0 | Parse fixture JSON files (conformance runner only) | https://github.com/serde-rs/json | UNKNOWN |
| syn | 3.0.10 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/dtolnay/syn | UNKNOWN |
| tempfile | 3.27.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/Stebalien/tempfile | UNKNOWN |
| toml_datetime | 1.1.3+spec-1.1.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/toml-rs/toml | UNKNOWN |
| toml_edit | 0.25.21+spec-1.1.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/toml-rs/toml | UNKNOWN |
| toml_parser | 1.1.7+spec-1.1.0 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/toml-rs/toml | UNKNOWN |
| unarray | 0.1.4 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/cameron1024/unarray | UNKNOWN |
| unicode-ident | 1.0.27 | dev-only | (MIT OR Apache-2.0) AND Unicode-3.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/dtolnay/unicode-ident | UNKNOWN |
| wait-timeout | 0.2.1 | dev-only | MIT/Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/alexcrichton/wait-timeout | UNKNOWN |
| windows-link | 0.2.1 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/microsoft/windows-rs | UNKNOWN |
| windows-sys | 0.61.2 | dev-only | MIT OR Apache-2.0 | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/microsoft/windows-rs | UNKNOWN |
| winnow | 1.0.5 | dev-only | MIT | transitive of proptest or num-bigint (dev-only; not in any shipped build) | https://github.com/winnow-rs/winnow | UNKNOWN |
| zmij | 1.0.23 | runtime | MIT | Float formatting (transitive of serde_json) | https://github.com/dtolnay/zmij | UNKNOWN |
