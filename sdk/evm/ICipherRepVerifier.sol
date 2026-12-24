// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// @title ICipherRepVerifier (CONTRACT-ONLY INTERFACE STUB — BLOCKED BY D3, D4, D5)
/// @notice Optional on-chain verifier interface placeholder matching sdk/contracts/targets/evm.md.
/// @dev NONCRYPTOGRAPHIC INTERFACE STUB ONLY.
///      - Entire EVM target is BLOCKED by open owner decision D3 (cryptographic suite selection).
///      - Canonical calldata/wire encoding is BLOCKED by D4.
///      - Public on-chain leakage, freshness, and revocation exposure are BLOCKED by D5.
///      - No implementation, no deployment address, no chain ID, and no cryptographic claim exist here.
interface ICipherRepVerifier {
    /// @notice Primary verifier outcome statuses (spec/verifier-outcomes.md).
    /// @dev UNSUPPORTED, STALE, and INDETERMINATE MUST NOT be collapsed into a single boolean or revert.
    ///      UNSPECIFIED is the zero value of an unset outcome. It is never a verdict and MUST be treated
    ///      as non-authorising. The remaining values match the C ABI CR_STATUS_* numbers 1 to 5.
    enum VerifierStatus {
        UNSPECIFIED,
        VALID,
        INVALID,
        UNSUPPORTED,
        STALE,
        INDETERMINATE
    }

    /// @notice Structured verifier outcome returned by future on-chain verification calls.
    struct VerificationOutcome {
        VerifierStatus status;
        bytes32 reasonCode;
        bytes32 policyId;
    }

    /// @notice Reverted whenever a blocked operation is called prior to D3/D4 resolution.
    error CapabilityUnavailable(string blockers);

    /// @notice Verify an opaque presentation against an audience, challenge, policy, and snapshot.
    /// @dev BLOCKED by D3 (suite), D4 (canonical encoding), and D5 (on-chain leakage policy).
    ///      Opaque bytes MUST NOT be parsed or accepted before those decisions are finalized.
    function verifyPresentation(
        bytes32 policyId,
        bytes32 audienceHash,
        bytes32 challengeHash,
        bytes32 snapshotRoot,
        bytes calldata opaquePresentation
    ) external view returns (VerificationOutcome memory outcome);

    /// @notice Validate an opaque credential encoding, signature, and revocation status.
    /// @dev BLOCKED by D3 (suite), D4 (canonical encoding), and D5 (revocation exposure).
    function validateCredential(
        bytes calldata opaqueCredential
    ) external view returns (VerificationOutcome memory outcome);
}
