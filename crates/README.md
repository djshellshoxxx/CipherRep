# Rust reference implementation (planned)

> **PROVISIONAL.** The crate names below are the current planning names. A replacement set is PROPOSED in [ADR-0010](../docs/adr/0010-rust-workspace-crate-layout.md) (status PROPOSED, not accepted). If the owner accepts ADR-0010, these names are superseded and this file must be updated to match. Until then these names remain the only referenced names.

Proposed crates (provisional): cipherrep-core, cipherrep-crypto, cipherrep-credentials, cipherrep-prover, cipherrep-verifier. No crates or cryptographic algorithms have been implemented yet. Do not choose proof or encryption backends until the protocol's trust and completeness models are resolved.

Crate names must be reconciled with the CR-ENG-001 module table and the ADR-0010 layer map before any crate is created. Each crate needs a `cipherrep.module.json` manifest per [CR-ENG-002](../docs/engineering/CR-ENG-002-module-contract.md).
