# `cipherrep-dcbor` (isolated deterministic CBOR experiment)

> **Qualification status:** `experimental-unqualified`. Owner gate D4 is OPEN. This is NOT a wire
> format and nothing here decides one.

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep
portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

## What it is

[DR-0006](../../docs/research/crypto/DR-0006.md) section 8 asks for an experiment: encode synthetic
objects in several languages, compare the bytes, and run a negative corpus against a strict decoder.
This directory is that experiment. Its contract is [PROFILE.md](PROFILE.md). DR-0006 stays a proposal.

No crate, SDK or app may import or depend on this directory. There is no compatibility promise for its
bytes, error codes, limits, notation or labels.

| Path | Content |
|---|---|
| `src/`, `tests/` | Rust codec and line tool, no dependencies |
| `python/` | Python codec and line tool, standard library only |
| `js/` | JavaScript codec and line tool, no packages |
| `go/` | Go codec, line tool, fuzz targets and corpus export, standard library only |
| `vectors/` | shared vectors and their generator |
| `synthetic/` | placeholder record shapes, field numberings and framing variants |
| `harness/` | cross-language comparison and seeded differential fuzzing |
| `oracle-ciborium/` | separate workspace that compares `ciborium` with the codec |

## Running it

Run in this directory. Cargo downloads crates for `oracle-ciborium/` only; the rest needs no network.

```bash
# Rust codec
cargo test --locked
cargo build --release --locked
# Python, synthetic records and harness self-tests
python3 -I vectors/gen_vectors.py --check
python3 -I python/test_dcbor.py
python3 -I synthetic/test_synthetic.py
python3 -I harness/test_harness.py
# JavaScript
node --test js/test/dcbor.test.mjs
# Go
(cd go && go test ./... && go build -o ../target/dcbor-go-tool ./cmd/dcbor-tool)
# All four languages against the vectors, then on generated inputs
python3 -I harness/compare_dcbor.py --rust-bin target/release/dcbor_tool --go-bin target/dcbor-go-tool
python3 -I harness/fuzz_dcbor.py --cases 20000 --seed 1 --rust-bin target/release/dcbor_tool --go-bin target/dcbor-go-tool
# ciborium comparison
(cd oracle-ciborium && cargo build --release --locked)
python3 -I oracle-ciborium/compare_oracle.py --oracle-bin oracle-ciborium/target/release/cipherrep-dcbor-oracle --rust-bin target/release/dcbor_tool
```

`compare_dcbor.py --report FILE` writes the measurements as JSON.

## The ciborium comparison

DR-0006 section 8 step 1 names `ciborium` with a wrapper. `oracle-ciborium` runs it in three modes:
as it is (`raw`), with a whole-input and re-encode check (`reencode`), and with the data model, key
order and limits of the profile added (`strict`). `compare_oracle.py` fails if `strict` accepts or
rejects any input differently from the Rust codec. It reports, per error code of the codec, how many
rejected inputs the other two modes accept. For example, `raw` accepts the long form `1801`, and both
accept the duplicate key in `a201020103`. Only accept or reject is compared, not codes or offsets.
This does not admit `ciborium` anywhere else and does not decide DR-0005.

## Status and notices

- [SECURITY_STATUS.md](SECURITY_STATUS.md)
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and
  [oracle-ciborium/THIRD-PARTY-NOTICES.md](oracle-ciborium/THIRD-PARTY-NOTICES.md)
- [cipherrep.module.json](cipherrep.module.json)
