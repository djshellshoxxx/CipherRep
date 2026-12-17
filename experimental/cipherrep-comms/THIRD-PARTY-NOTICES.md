# Third-Party Notices — `experimental/cipherrep-comms`

Scope: Standalone isolated experimental Cargo workspace at `experimental/cipherrep-comms/`
(`experimental/cipherrep-comms/Cargo.toml` and `experimental/cipherrep-comms/Cargo.lock`).
This workspace is completely excluded from the root noncryptographic CipherRep workspace (`crates/`).

Method: Versions are the exact resolved versions in `experimental/cipherrep-comms/Cargo.lock`.
License strings are copied verbatim from the `license` field of each crate's manifest as reported
by `cargo metadata --all-features --format-version 1 --locked`. Source URLs are the `repository`
field from the same metadata.

Note on Cargo legacy dual-license syntax: `curve25519-dalek-derive` (`0.1.1`) and `version_check`
(`0.9.5`) specify `MIT/Apache-2.0` in their crate manifests (Cargo's pre-SPDX-2.1 slash syntax for
`MIT OR Apache-2.0`); both MIT and Apache-2.0 are allowlisted permissive licenses. Every single
one of the 41 resolved external crates is permissively licensed under MIT, Apache-2.0,
BSD-3-Clause, or `(MIT OR Apache-2.0) AND Unicode-3.0` (zero copyleft or proprietary licenses).

Classes:
- `runtime`: Present in the default-feature dependency graph (`cargo metadata --locked`).
- `optional-feature`: Pulled in only when the optional `os-rng` feature (`rand_core/getrandom`) is enabled.

Audit column: `UNKNOWN` indicates this repository has not performed its own independent audit of
the upstream crate (even where third-party public audits exist upstream).

## Direct Dependencies

- `aes` `0.8.4` (`runtime`): AES-256 block cipher (direct Cargo feature unification enabling `zeroize` on expanded round keys).
- `aes-gcm` `0.10.3` (`runtime`): AES-256-GCM AEAD (96-bit nonce) with `zeroize` feature.
- `chacha20poly1305` `0.10.1` (`runtime`): XChaCha20-Poly1305 AEAD (192-bit nonce) with `zeroize`.
- `ghash` `0.5.1` (`runtime`): GHASH universal hash (direct Cargo feature unification enabling `zeroize`).
- `hkdf` `0.12.4` (`runtime`): HKDF-SHA256 domain-separated key derivation.
- `hmac` `0.12.1` (`runtime` transitive via `hkdf`; direct optional dep under `experimental-otp-research`): HMAC-SHA256 authentication.
- `poly1305` `0.8.0` (`runtime`): Poly1305 MAC (direct Cargo feature unification enabling `zeroize`).
- `polyval` `0.6.2` (`runtime`): POLYVAL universal hash (direct Cargo feature unification enabling `zeroize`).
- `rand_core` `0.6.4` (`runtime`; optional `getrandom` feature under `os-rng`): Injectable cryptographic RNG traits (`RngCore`, `CryptoRng`, optional `OsRng`).
- `sha2` `0.10.9` (`runtime`): SHA-256 digest for HKDF/HMAC.
- `subtle` `2.6.1` (`runtime`): Constant-time equality and comparison primitives (`ConstantTimeEq`, `ConstantTimeLess`, `Choice`).
- `x25519-dalek` `2.0.1` (`runtime`): X25519 Diffie-Hellman with `static_secrets` and `zeroize`.
- `zeroize` `1.9.2` (`runtime`): Memory zeroization (`Zeroize`, `ZeroizeOnDrop`, `Zeroizing`, derive macros).

## Complete Resolved External Crate Inventory (41 Crates)

| crate | version | class | license | purpose | source | audit |
|---|---|---|---|---|---|---|
| aead | 0.5.2 | runtime | MIT OR Apache-2.0 | AEAD trait definitions (transitive of chacha20poly1305, aes-gcm) | https://github.com/RustCrypto/traits | UNKNOWN |
| aes | 0.8.4 | runtime | MIT OR Apache-2.0 | AES-256 block cipher (direct `zeroize` feature unification for aes-gcm) | https://github.com/RustCrypto/block-ciphers | UNKNOWN |
| aes-gcm | 0.10.3 | runtime | Apache-2.0 OR MIT | AES-256-GCM authenticated encryption | https://github.com/RustCrypto/AEADs | UNKNOWN |
| block-buffer | 0.10.4 | runtime | MIT OR Apache-2.0 | Fixed-size block buffering (transitive of sha2, digest) | https://github.com/RustCrypto/utils | UNKNOWN |
| cfg-if | 1.0.5 | runtime | MIT OR Apache-2.0 | Conditional compilation macro (transitive of sha2, curve25519-dalek, getrandom) | https://github.com/rust-lang/cfg-if | UNKNOWN |
| chacha20 | 0.9.1 | runtime | Apache-2.0 OR MIT | ChaCha20/XChaCha20 stream cipher (transitive of chacha20poly1305) | https://github.com/RustCrypto/stream-ciphers | UNKNOWN |
| chacha20poly1305 | 0.10.1 | runtime | Apache-2.0 OR MIT | XChaCha20-Poly1305 authenticated encryption | https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305 | UNKNOWN |
| cipher | 0.4.4 | runtime | MIT OR Apache-2.0 | Block/stream cipher traits (transitive of chacha20poly1305, aes-gcm) | https://github.com/RustCrypto/traits | UNKNOWN |
| cpufeatures | 0.2.17 | runtime | MIT OR Apache-2.0 | Runtime CPU feature detection for SIMD/AES-NI (transitive of sha2, aes, polyval, chacha20) | https://github.com/RustCrypto/utils | UNKNOWN |
| crypto-common | 0.1.7 | runtime | MIT OR Apache-2.0 | Common RustCrypto traits (transitive of aead, cipher, digest) | https://github.com/RustCrypto/traits | UNKNOWN |
| ctr | 0.9.2 | runtime | MIT OR Apache-2.0 | CTR block cipher mode (transitive of aes-gcm) | https://github.com/RustCrypto/block-modes | UNKNOWN |
| curve25519-dalek | 4.1.3 | runtime | BSD-3-Clause | Curve25519 scalar multiplication backend (transitive of x25519-dalek) | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek | UNKNOWN |
| curve25519-dalek-derive | 0.1.1 | runtime | MIT/Apache-2.0 | Proc macro for target-feature dispatch (transitive of curve25519-dalek; MIT OR Apache-2.0) | https://github.com/dalek-cryptography/curve25519-dalek | UNKNOWN |
| digest | 0.10.7 | runtime | MIT OR Apache-2.0 | Hash and MAC traits (transitive of sha2, hmac, hkdf) | https://github.com/RustCrypto/traits | UNKNOWN |
| fiat-crypto | 0.2.9 | runtime | MIT OR Apache-2.0 OR BSD-1-Clause | Formally-generated finite-field arithmetic (transitive of curve25519-dalek) | https://github.com/mit-plv/fiat-crypto | UNKNOWN |
| generic-array | 0.14.7 | runtime | MIT | Generic fixed-length arrays (transitive of RustCrypto traits) | https://github.com/fizyk20/generic-array.git | UNKNOWN |
| getrandom | 0.2.17 | optional-feature | MIT OR Apache-2.0 | OS cryptographic randomness backend (only under `os-rng` feature) | https://github.com/rust-random/getrandom | UNKNOWN |
| ghash | 0.5.1 | runtime | Apache-2.0 OR MIT | GHASH universal hash (direct `zeroize` feature unification for aes-gcm) | https://github.com/RustCrypto/universal-hashes | UNKNOWN |
| hkdf | 0.12.4 | runtime | MIT OR Apache-2.0 | HKDF-SHA256 domain-separated key derivation | https://github.com/RustCrypto/KDFs/ | UNKNOWN |
| hmac | 0.12.1 | runtime | MIT OR Apache-2.0 | HMAC-SHA256 (transitive of hkdf; direct under `experimental-otp-research`) | https://github.com/RustCrypto/MACs | UNKNOWN |
| inout | 0.1.4 | runtime | MIT OR Apache-2.0 | In-place cipher buffer abstraction (transitive of cipher, aes, ctr) | https://github.com/RustCrypto/utils | UNKNOWN |
| libc | 0.2.191 | runtime | MIT OR Apache-2.0 | Platform C bindings (transitive of cpufeatures/getrandom) | https://github.com/rust-lang/libc | UNKNOWN |
| opaque-debug | 0.3.1 | runtime | MIT OR Apache-2.0 | Redacted Debug macro helper (transitive of polyval, universal-hash) | https://github.com/RustCrypto/utils | UNKNOWN |
| poly1305 | 0.8.0 | runtime | Apache-2.0 OR MIT | Poly1305 MAC (direct `zeroize` feature unification for chacha20poly1305) | https://github.com/RustCrypto/universal-hashes | UNKNOWN |
| polyval | 0.6.2 | runtime | Apache-2.0 OR MIT | POLYVAL universal hash (direct `zeroize` feature unification for ghash/aes-gcm) | https://github.com/RustCrypto/universal-hashes | UNKNOWN |
| proc-macro2 | 1.0.107 | runtime | MIT OR Apache-2.0 | Proc-macro token support (build-time, transitive of zeroize_derive, curve25519-dalek-derive) | https://github.com/dtolnay/proc-macro2 | UNKNOWN |
| quote | 1.0.47 | runtime | MIT OR Apache-2.0 | Quasi-quoting for proc macros (build-time, transitive of zeroize_derive, curve25519-dalek-derive) | https://github.com/dtolnay/quote | UNKNOWN |
| rand_core | 0.6.4 | runtime | MIT OR Apache-2.0 | Injectable `RngCore`/`CryptoRng` traits (and `OsRng` under `os-rng`) | https://github.com/rust-random/rand | UNKNOWN |
| rustc_version | 0.4.1 | runtime | MIT OR Apache-2.0 | Build-script rustc version probe (transitive of curve25519-dalek) | https://github.com/djc/rustc-version-rs | UNKNOWN |
| semver | 1.0.28 | runtime | MIT OR Apache-2.0 | SemVer parser (build-time, transitive of rustc_version) | https://github.com/dtolnay/semver | UNKNOWN |
| sha2 | 0.10.9 | runtime | MIT OR Apache-2.0 | SHA-256 hash function | https://github.com/RustCrypto/hashes | UNKNOWN |
| subtle | 2.6.1 | runtime | BSD-3-Clause | Constant-time equality and selection primitives | https://github.com/dalek-cryptography/subtle | UNKNOWN |
| syn | 2.0.119 | runtime | MIT OR Apache-2.0 | Rust syntax parser for proc macros (build-time, transitive of zeroize_derive, curve25519-dalek-derive) | https://github.com/dtolnay/syn | UNKNOWN |
| typenum | 1.20.1 | runtime | MIT OR Apache-2.0 | Type-level integers (transitive of generic-array) | https://github.com/paholg/typenum | UNKNOWN |
| unicode-ident | 1.0.27 | runtime | (MIT OR Apache-2.0) AND Unicode-3.0 | Identifier tables (build-time, transitive of proc-macro2) | https://github.com/dtolnay/unicode-ident | UNKNOWN |
| universal-hash | 0.5.1 | runtime | MIT OR Apache-2.0 | Universal hash traits (transitive of poly1305, ghash, polyval) | https://github.com/RustCrypto/traits | UNKNOWN |
| version_check | 0.9.5 | runtime | MIT/Apache-2.0 | Build-script compiler version check (transitive of generic-array; MIT OR Apache-2.0) | https://github.com/SergioBenitez/version_check | UNKNOWN |
| wasi | 0.11.1+wasi-snapshot-preview1 | optional-feature | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | WASI target bindings (transitive of getrandom on wasm32-wasi) | https://github.com/bytecodealliance/wasi | UNKNOWN |
| x25519-dalek | 2.0.1 | runtime | BSD-3-Clause | X25519 elliptic curve Diffie-Hellman | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek | UNKNOWN |
| zeroize | 1.9.2 | runtime | Apache-2.0 OR MIT | Volatile memory zeroization on drop | https://github.com/RustCrypto/utils | UNKNOWN |
| zeroize_derive | 1.5.0 | runtime | Apache-2.0 OR MIT | `#[derive(Zeroize, ZeroizeOnDrop)]` proc macro (build-time, transitive of zeroize) | https://github.com/RustCrypto/utils | UNKNOWN |

First-party workspace member `cipherrep-comms` `0.1.0` carries `license = "UNLICENSED"` (the owner has not selected a project license).
