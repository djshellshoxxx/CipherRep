# CipherRep EVM Verifier Interface Stub (BLOCKED BY D3)

Status: **CONTRACT-ONLY / BLOCKED** (per [targets/evm.md](../contracts/targets/evm.md) and
[contract.v0.json](../contracts/contract.v0.json)).

## Scope & Blockers

- [ICipherRepVerifier.sol](ICipherRepVerifier.sol) is an **interface-only placeholder** with
  zero implementation, zero deployment addresses, zero chain IDs, zero gas budgets, and zero
  cryptographic claims.
- Every operation for the `evm` target is blocked by open owner decision **D3** (cryptographic
  suite selection — on-chain verification applies only if and when D3 selects an
  on-chain-verifiable suite).
- Calldata/wire encoding is additionally blocked by **D4**, and public on-chain leakage,
  freshness, and revocation exposure are blocked by **D5**.
- The interface preserves the five distinct primary verifier statuses (`VALID`, `INVALID`,
  `UNSUPPORTED`, `STALE`, `INDETERMINATE`) so future implementations do not collapse them into
  a single boolean or generic revert.
