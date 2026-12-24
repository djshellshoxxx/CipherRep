# Third-party notices: `cipherrep-dcbor/oracle-ciborium`

Scope: the standalone Cargo workspace in this directory (`Cargo.toml`, `Cargo.lock` committed). It is a
comparison oracle for the experiment and is not part of the root workspace or of the hand-written codec.

Method: versions are the exact resolved versions in `Cargo.lock`. Licenses are copied from the
`license` field of each crate's manifest as reported by `cargo metadata --locked`. Source URLs are the
`repository` field from the same metadata. Audit status is UNKNOWN for every dependency; this
repository has not audited any of them. All are in the normal or build dependency graph of the oracle
on at least one target. No code is copied from them into the repository.

Direct dependency: `ciborium` `=0.2.2` with `default-features = false` and `features = ["std"]`.

| crate | version | class | license | purpose | source | audit |
|---|---|---|---|---|---|---|
| cfg-if | 1.0.5 | runtime | MIT OR Apache-2.0 | target configuration, used by half | https://github.com/rust-lang/cfg-if | UNKNOWN |
| ciborium | 0.2.2 | runtime | Apache-2.0 | CBOR codec under comparison | https://github.com/enarx/ciborium | UNKNOWN |
| ciborium-io | 0.2.2 | runtime | Apache-2.0 | I/O traits of ciborium | https://github.com/enarx/ciborium | UNKNOWN |
| ciborium-ll | 0.2.2 | runtime | Apache-2.0 | low level headers of ciborium | https://github.com/enarx/ciborium | UNKNOWN |
| crunchy | 0.2.4 | runtime | MIT | loop unrolling, used by half on some targets | https://github.com/eira-fransham/crunchy | UNKNOWN |
| half | 2.7.1 | runtime | MIT OR Apache-2.0 | 16-bit floats, used by ciborium-ll | https://github.com/VoidStarKat/half-rs | UNKNOWN |
| proc-macro2 | 1.0.107 | build | MIT OR Apache-2.0 | proc-macro support | https://github.com/dtolnay/proc-macro2 | UNKNOWN |
| quote | 1.0.47 | build | MIT OR Apache-2.0 | proc-macro support | https://github.com/dtolnay/quote | UNKNOWN |
| serde | 1.0.230 | runtime | MIT OR Apache-2.0 | serialization traits used by ciborium | https://github.com/serde-rs/serde | UNKNOWN |
| serde_core | 1.0.230 | runtime | MIT OR Apache-2.0 | core serde traits | https://github.com/serde-rs/serde | UNKNOWN |
| serde_derive | 1.0.230 | build | MIT OR Apache-2.0 | derive macros | https://github.com/serde-rs/serde | UNKNOWN |
| syn | 2.0.119 | build | MIT OR Apache-2.0 | Rust parser for proc macros | https://github.com/dtolnay/syn | UNKNOWN |
| syn | 3.0.10 | build | MIT OR Apache-2.0 | Rust parser for proc macros | https://github.com/dtolnay/syn | UNKNOWN |
| unicode-ident | 1.0.27 | build | (MIT OR Apache-2.0) AND Unicode-3.0 | identifier tables, used by proc-macro2 and syn | https://github.com/dtolnay/unicode-ident | UNKNOWN |
| zerocopy | 0.8.66 | runtime | BSD-2-Clause OR Apache-2.0 OR MIT | byte conversions, used by half | https://github.com/google/zerocopy | UNKNOWN |
| zerocopy-derive | 0.8.66 | build | BSD-2-Clause OR Apache-2.0 OR MIT | derive macros of zerocopy | https://github.com/google/zerocopy | UNKNOWN |

The first-party package `cipherrep-dcbor-oracle` carries `license = "UNLICENSED"` (the owner has not
selected a license).
