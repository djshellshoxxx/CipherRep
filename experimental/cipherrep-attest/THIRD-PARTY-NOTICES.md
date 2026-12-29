# Third-Party Notices — `experimental/cipherrep-attest`

Scope: Standalone isolated experimental Cargo workspace at `experimental/cipherrep-attest/`
(`experimental/cipherrep-attest/Cargo.toml` and `experimental/cipherrep-attest/Cargo.lock`).
This workspace is completely excluded from the root noncryptographic CipherRep workspace (`crates/`).

Method: Versions are the exact resolved versions in `experimental/cipherrep-attest/Cargo.lock`.
License strings are copied verbatim from the `license` field of each crate's manifest as reported
by `cargo metadata --format-version 1 --locked`.

Audit column: `UNKNOWN` indicates this repository has not performed its own independent audit of
the upstream crate.

## Complete Resolved External Crate Inventory (28 Crates)

| crate | version | class | license | purpose | source | audit |
|---|---|---|---|---|---|---|
| block-buffer | 0.10.4 | runtime | MIT OR Apache-2.0 | Buffer type for block processing of data | https://github.com/RustCrypto/utils | UNKNOWN |
| cfg-if | 1.0.5 | runtime | MIT OR Apache-2.0 | Conditional compilation macro | https://github.com/rust-lang/cfg-if | UNKNOWN |
| cpufeatures | 0.2.17 | runtime | MIT OR Apache-2.0 | Runtime CPU feature detection | https://github.com/RustCrypto/utils | UNKNOWN |
| crypto-common | 0.1.7 | runtime | MIT OR Apache-2.0 | Common cryptographic traits | https://github.com/RustCrypto/traits | UNKNOWN |
| curve25519-dalek | 4.1.4 | runtime | BSD-3-Clause | Curve25519 group operations | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek | UNKNOWN |
| curve25519-dalek-derive | 0.1.1 | runtime | MIT/Apache-2.0 | Proc macro for curve25519-dalek | https://github.com/dalek-cryptography/curve25519-dalek | UNKNOWN |
| digest | 0.10.7 | runtime | MIT OR Apache-2.0 | Hash and MAC traits | https://github.com/RustCrypto/traits | UNKNOWN |
| ed25519 | 2.2.3 | runtime | Apache-2.0 OR MIT | Ed25519 signature types | https://github.com/RustCrypto/signatures/tree/master/ed25519 | UNKNOWN |
| ed25519-dalek | 2.2.0 | runtime | BSD-3-Clause | Ed25519 signing and strict verification | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek | UNKNOWN |
| fiat-crypto | 0.2.9 | runtime | MIT OR Apache-2.0 OR BSD-1-Clause | Formally generated finite-field arithmetic | https://github.com/mit-plv/fiat-crypto | UNKNOWN |
| generic-array | 0.14.7 | runtime | MIT | Generic fixed-length arrays | https://github.com/fizyk20/generic-array.git | UNKNOWN |
| hkdf | 0.12.4 | runtime | MIT OR Apache-2.0 | HKDF-SHA256 domain-separated key derivation | https://github.com/RustCrypto/KDFs/ | UNKNOWN |
| hmac | 0.12.1 | runtime | MIT OR Apache-2.0 | HMAC-SHA256 (transitive of hkdf) | https://github.com/RustCrypto/MACs | UNKNOWN |
| libc | 0.2.192 | runtime | MIT OR Apache-2.0 | Platform C bindings | https://github.com/rust-lang/libc | UNKNOWN |
| proc-macro2 | 1.0.113 | runtime | MIT OR Apache-2.0 | Proc-macro token support | https://github.com/dtolnay/proc-macro2 | UNKNOWN |
| quote | 1.0.47 | runtime | MIT OR Apache-2.0 | Quasi-quoting for proc macros | https://github.com/dtolnay/quote | UNKNOWN |
| rand_core | 0.6.4 | runtime | MIT OR Apache-2.0 | Injectable cryptographic RNG traits | https://github.com/rust-random/rand | UNKNOWN |
| rustc_version | 0.4.1 | runtime | MIT OR Apache-2.0 | Build-script rustc version probe | https://github.com/djc/rustc-version-rs | UNKNOWN |
| semver | 1.0.28 | runtime | MIT OR Apache-2.0 | SemVer parser (build-time) | https://github.com/dtolnay/semver | UNKNOWN |
| sha2 | 0.10.9 | runtime | MIT OR Apache-2.0 | SHA-256 hash function | https://github.com/RustCrypto/hashes | UNKNOWN |
| signature | 2.2.0 | runtime | Apache-2.0 OR MIT | Cryptographic signature traits | https://github.com/RustCrypto/traits/tree/master/signature | UNKNOWN |
| subtle | 2.6.1 | runtime | BSD-3-Clause | Constant-time equality primitives | https://github.com/dalek-cryptography/subtle | UNKNOWN |
| syn | 2.0.119 | runtime | MIT OR Apache-2.0 | Rust syntax parser (build-time) | https://github.com/dtolnay/syn | UNKNOWN |
| typenum | 1.20.1 | runtime | MIT OR Apache-2.0 | Type-level integers | https://github.com/paholg/typenum | UNKNOWN |
| unicode-ident | 1.0.27 | runtime | (MIT OR Apache-2.0) AND Unicode-3.0 | Unicode identifier tables (build-time) | https://github.com/dtolnay/unicode-ident | UNKNOWN |
| version_check | 0.9.5 | runtime | MIT/Apache-2.0 | Compiler version check (build-time) | https://github.com/SergioBenitez/version_check | UNKNOWN |
| zeroize | 1.9.2 | runtime | Apache-2.0 OR MIT | Volatile memory zeroization on drop | https://github.com/RustCrypto/utils | UNKNOWN |
| zeroize_derive | 1.5.0 | runtime | Apache-2.0 OR MIT | Zeroize derive macro (build-time) | https://github.com/RustCrypto/utils | UNKNOWN |

First-party workspace member `cipherrep-attest` `0.1.0` carries `license = "UNLICENSED"` (the owner has not selected a project license).
