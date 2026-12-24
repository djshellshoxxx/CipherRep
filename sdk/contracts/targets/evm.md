# Target: EVM verifier (optional)

Status: CONTRACT-ONLY, and **BLOCKED**. This document is an interface stub. No Solidity code, no verifier contract, and no deployment exists. It applies only if and when D3 selects a suite that can be verified on-chain.

Contract source: [contract.v0.json](../contract.v0.json). Reference mapping: [rust.md](rust.md).

## Operations

| Operation | Status | Blocked by |
|---|---|---|
| `init` | blocked (interface stub only) | D3 |
| `negotiate_version` | blocked (interface stub only) | D3 |
| `load_policy` | blocked (interface stub only) | D3 |
| `evaluate_policy` | blocked (interface stub only) | D3 |
| `verify_presentation` | blocked | D3, D4 |
| `validate_credential` | blocked | D3, D4 |
| `lifecycle_apply_event` | blocked (interface stub only) | D3 |
| `conformance_run` | blocked (interface stub only) | D3 |
| `handle_release` | blocked (interface stub only) | D3 |
| `check_policy_binding` | blocked (interface stub only) | D3 |
| `check_freshness` | blocked (interface stub only) | D3 |
| `evaluate_pipeline` | blocked (interface stub only) | D3 |
| `evaluate_retention` | blocked (interface stub only) | D3 |
| `evaluate_diversity` | blocked (interface stub only) | D3 |
| `lifecycle_replay` | blocked (interface stub only) | D3 |

## Packaging

- Not packaged. A future package would contain a verifier contract and an off-chain client, both chosen only after D3.
- No deployment addresses, chain IDs or gas budgets are defined.

## Type mapping

- Not defined. The mapping to on-chain types (for example fixed-size words or calldata layout) depends on the suite selected by D3 and on D4 canonical encoding. Do not infer it from other targets.

## Error mapping

- Not defined. Contract error codes would map to revert reasons only after D3 defines the verifier interface. Verifier-status semantics (UNSUPPORTED, STALE, INDETERMINATE) must not be collapsed into a single revert.

## Memory and ownership

- Not applicable on-chain. Off-chain client ownership follows the reference mapping once a client exists.

## Init and lifetime

- Not defined. Chain state (snapshot roots, policy versions) is out of scope until D3 and D5 decide what is public.

## Async model

- Not defined. Transaction submission and confirmation are not modelled.

## Supported platforms

- None declared. No platform or chain is supported.

## Blocked

- Entire target: blocked by D3. A verifier that is practical on-chain depends on the suite chosen there.
- Verification of presentations and credentials: also D4 (canonical encoding) and D5 (public leakage and revocation exposure).
- Gas cost and proof verification cost: not measured; cannot be measured before D3.

## Conformance harness

- Not required until D3 selects an on-chain-verifiable suite. When unblocked, the harness must execute the same shared fixtures against the deployed verifier and report status and reason as the Rust runner does. Until then, no harness exists and no conformance claim is made.
