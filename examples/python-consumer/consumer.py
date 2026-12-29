#!/usr/bin/env python3
"""Standalone external Python consumer for the CipherRep Python SDK (NONCRYPTOGRAPHIC / MOCK).

Imports only the public `cipherrep` package via PYTHONPATH (and `CIPHERREP_FFI_LIB`
when running outside the repository). Emits a machine-readable JSON summary with
`"mode": "MOCK"`. Never authorizes real claims; D3/D4 operations always fail closed
with `CapabilityUnavailableError`.
"""

from __future__ import annotations

import json
import sys

import cipherrep as cr


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def run() -> dict[str, object]:
    config = cr.ClientConfig(
        supported_major=1,
        known_critical_fields=["policy-id", "audience"],
        capabilities=["clock", "storage"],
        limits=cr.ResourceLimits(max_input_bytes=1024 * 1024, max_list_length=10_000),
    )

    policy_json = json.dumps(
        {
            "policy_id": "market-trade-v1",
            "domain_id": "marketplace.trade",
            "audience_id": "verifier-1",
            "allowed_suites": ["suite-a", "suite-b"],
            "threshold": 90,
            "minimum_count": 20,
            "max_snapshot_age": 100,
            "protocol_major": 1,
        }
    )

    with cr.init(config) as handle:
        ver = cr.negotiate_version(handle, 1, 0, ["policy-id"])
        _require(ver.status is cr.VerifierStatus.CONTINUE and ver.reason is None, "version gate failed")
        _require(not ver.authorizes_claim, "version gate must never authorize a claim")

        with cr.load_policy(handle, policy_json) as policy:
            _require(policy.policy_id == "market-trade-v1", "unexpected policy_id")

            # MOCK R0 pass & fail
            r0_pass = cr.evaluate_policy(handle, policy, [90] * 20)
            _require(
                r0_pass.status is cr.VerifierStatus.VALID
                and r0_pass.mock
                and not r0_pass.authorizes_claim,
                "expected MOCK R0 pass with mock=True and authorizes_claim=False",
            )

            r0_fail = cr.evaluate_policy(handle, policy, [90] * 19 + [89])
            _require(
                r0_fail.status is cr.VerifierStatus.INVALID
                and r0_fail.reason is cr.ErrorCode.POLICY_MISMATCH
                and r0_fail.mock,
                "expected MOCK R0 fail with POLICY_MISMATCH",
            )

            # Policy binding
            bind_res = cr.check_policy_binding(
                handle,
                policy,
                cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-a", "verifier-1"),
            )
            _require(
                bind_res.status is cr.VerifierStatus.CONTINUE and not bind_res.authorizes_claim,
                "policy binding failed",
            )

            # Freshness + replay detection
            pres = cr.FreshnessPresentation(
                issued_at=1000,
                expires_at=2000,
                snapshot_time=1450,
                challenge_id="c-new",
            )
            fresh_res = cr.check_freshness(handle, policy, pres, 1500, ["c-old"])
            _require(
                fresh_res.status is cr.VerifierStatus.CONTINUE and not fresh_res.authorizes_claim,
                "freshness check failed",
            )

            replay_pres = cr.FreshnessPresentation(
                issued_at=1000,
                expires_at=2000,
                snapshot_time=1450,
                challenge_id="c-old",
            )
            replay_res = cr.check_freshness(handle, policy, replay_pres, 1500, ["c-old"])
            replay_detected = (
                replay_res.status is cr.VerifierStatus.INVALID
                and replay_res.reason is cr.ErrorCode.REPLAYED_CHALLENGE
            )
            _require(replay_detected, "replay detection failed")

            # Lifecycle apply event + double-consume rejection
            step1 = cr.lifecycle_apply_event(
                handle,
                cr.LifecycleEvent(cr.LifecycleMachine.AUTHORIZATION, "created", "issued"),
            )
            _require(step1.next_state == "issued", "expected state 'issued'")

            step2 = cr.lifecycle_apply_event(
                handle,
                cr.LifecycleEvent(cr.LifecycleMachine.AUTHORIZATION, "issued", "consumed"),
            )
            _require(step2.next_state == "consumed", "expected state 'consumed'")

            double_blocked = False
            try:
                cr.lifecycle_apply_event(
                    handle,
                    cr.LifecycleEvent(cr.LifecycleMachine.AUTHORIZATION, "consumed", "consumed"),
                )
            except cr.ConflictError as exc:
                double_blocked = exc.code is cr.ErrorCode.AUTHORIZATION_ALREADY_CONSUMED
            _require(double_blocked, "double consume was not blocked")

            # Lifecycle replay (contribution valid path + authorization double-consume rejection)
            replay_ok = cr.lifecycle_replay(
                handle,
                cr.LifecycleMachine.CONTRIBUTION,
                ["validated", "included", "revoked"],
            )
            _require(
                replay_ok.status is cr.VerifierStatus.CONTINUE
                and replay_ok.reason is None
                and replay_ok.final_state == "revoked",
                "lifecycle_replay contribution trace did not reach 'revoked'",
            )
            replay_dup = cr.lifecycle_replay(
                handle,
                cr.LifecycleMachine.AUTHORIZATION,
                ["issued", "consumed", "consumed"],
            )
            _require(
                replay_dup.status is cr.VerifierStatus.INVALID
                and replay_dup.reason is cr.ErrorCode.DUPLICATE_AUTHORIZATION
                and replay_dup.final_state is None,
                "lifecycle_replay double-consume was not rejected with DUPLICATE_AUTHORIZATION",
            )

            # Noncryptographic P10 pipeline via typed API (must emit CONTINUE, never VALID)
            pipe_res = cr.evaluate_pipeline(
                handle,
                policy,
                cr.PipelineInput(
                    version=cr.VersionClaim(major=1, minor=0, critical_fields=["policy-id"]),
                    presented_binding=cr.PresentedBinding(
                        "market-trade-v1", "marketplace.trade", "suite-a", "verifier-1"
                    ),
                    presentation=pres,
                    now=1500,
                    lifecycle_traces=[
                        cr.PipelineLifecycleTrace(
                            cr.LifecycleMachine.AUTHORIZATION, ["issued", "consumed"]
                        )
                    ],
                    ratings=[90] * 20,
                ),
                ["c-old"],
            )
            _require(
                pipe_res.status is cr.VerifierStatus.CONTINUE
                and pipe_res.reason is None
                and pipe_res.mock
                and not pipe_res.authorizes_claim,
                "evaluate_pipeline must emit CONTINUE with mock=True and authorizes_claim=False",
            )

            # P11 counterparty diversity & native-provenance eligibility (CONTINUE, never VALID)
            div_policy = cr.DiversityPolicy(
                min_unique_counterparties=3,
                repeat_k=2,
                min_repeat_counterparties=2,
                per_counterparty_cap=2,
                min_saturated_depth=5,
                min_total_ratings=6,
            )
            div_contributions = [
                cr.DiversityContribution("cp-a", 90, cr.Provenance.NATIVE),
                cr.DiversityContribution("cp-a", 85, cr.Provenance.NATIVE),
                cr.DiversityContribution("cp-a", 80, cr.Provenance.NATIVE),
                cr.DiversityContribution("cp-b", 75, cr.Provenance.NATIVE),
                cr.DiversityContribution("cp-b", 70, cr.Provenance.NATIVE),
                cr.DiversityContribution("cp-c", 65, cr.Provenance.NATIVE),
            ]
            div_pass = cr.evaluate_diversity(handle, div_contributions, div_policy)
            _require(
                div_pass.status is cr.VerifierStatus.CONTINUE
                and div_pass.reason is None
                and div_pass.mock
                and not div_pass.authorizes_claim
                and div_pass.unique_counterparties == 3
                and div_pass.repeat_counterparties == 2
                and div_pass.saturated_depth == 5
                and div_pass.total_ratings == 6,
                "evaluate_diversity did not return expected CONTINUE metrics",
            )
            div_ext = cr.evaluate_diversity(
                handle,
                [*div_contributions, cr.DiversityContribution("cp-ext", 100, cr.Provenance.EXTERNAL)],
                div_policy,
            )
            _require(
                div_ext.status is cr.VerifierStatus.INVALID
                and div_ext.reason is cr.ErrorCode.INVALID_ELIGIBILITY
                and div_ext.mock
                and not div_ext.authorizes_claim,
                "evaluate_diversity did not reject external provenance with INVALID_ELIGIBILITY",
            )

            # CR-COM-001 retention via typed API: conversational purge vs ReputationEvidence preservation
            conv_res = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_send(60),
                    sent_at=1000,
                    read_at=1020,
                    now=1061,
                    requested_action=cr.RetentionAction.PURGE,
                ),
            )
            conversational_purged = (
                conv_res.status is cr.VerifierStatus.CONTINUE
                and conv_res.state is cr.RetentionState.PURGED
                and conv_res.mock
                and not conv_res.authorizes_claim
            )
            _require(conversational_purged, "expected conversational message purge")

            ev_eval = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.REPUTATION_EVIDENCE,
                    policy=cr.ExpiryPolicy.no_expiry(),
                    sent_at=1000,
                    read_at=None,
                    now=5000,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            ev_purge = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.REPUTATION_EVIDENCE,
                    policy=cr.ExpiryPolicy.no_expiry(),
                    sent_at=1000,
                    read_at=None,
                    now=5000,
                    requested_action=cr.RetentionAction.PURGE,
                ),
            )
            evidence_preserved = (
                ev_eval.status is cr.VerifierStatus.CONTINUE
                and ev_eval.state is cr.RetentionState.RETAINED
                and ev_purge.status is cr.VerifierStatus.INVALID
                and ev_purge.reason is cr.ErrorCode.POLICY_MISMATCH
                and ev_purge.state is None
            )
            _require(evidence_preserved, "ReputationEvidence was not preserved")

            # Blocked D3/D4 cryptographic operations must fail closed
            vp_code = ""
            try:
                cr.verify_presentation(
                    handle,
                    policy,
                    cr.PresentationInput(
                        presentation=b"opaque-presentation",
                        challenge=b"nonce",
                        audience="verifier-1",
                        snapshot=cr.SnapshotRef("snap-1", 1, "v1"),
                        now_unix_seconds=1_700_000_000,
                    ),
                )
            except cr.CapabilityUnavailableError as exc:
                _require(
                    exc.code is cr.ErrorCode.CAPABILITY_UNAVAILABLE
                    and exc.category is cr.ErrorCategory.CAPABILITY_UNAVAILABLE
                    and exc.blocked_by == ("D3", "D4"),
                    "unexpected verify_presentation error details",
                )
                vp_code = exc.code.value
            _require(vp_code == "CAPABILITY_UNAVAILABLE", "verify_presentation did not fail closed")

            vc_code = ""
            try:
                cr.validate_credential(handle, cr.CredentialInput(credential_bytes=b"opaque-credential"))
            except cr.CapabilityUnavailableError as exc:
                _require(
                    exc.code is cr.ErrorCode.CAPABILITY_UNAVAILABLE
                    and exc.category is cr.ErrorCategory.CAPABILITY_UNAVAILABLE
                    and exc.blocked_by == ("D3", "D4"),
                    "unexpected validate_credential error details",
                )
                vc_code = exc.code.value
            _require(vc_code == "CAPABILITY_UNAVAILABLE", "validate_credential did not fail closed")

            return {
                "consumer": "python",
                "mode": "MOCK",
                "authorizes_claim": False,
                "version_gate": ver.status.value,
                "policy_id": policy.policy_id,
                "r0_pass_status": r0_pass.status.value,
                "r0_pass_mock": r0_pass.mock,
                "r0_pass_authorizes_claim": r0_pass.authorizes_claim,
                "r0_fail_reason": r0_fail.reason.value if r0_fail.reason else "NONE",
                "policy_binding": bind_res.status.value,
                "freshness": fresh_res.status.value,
                "replay_detected": replay_detected,
                "lifecycle_next_state": step2.next_state,
                "lifecycle_double_consume_blocked": double_blocked,
                "lifecycle_replay_final_state": replay_ok.final_state,
                "pipeline_status": pipe_res.status.value,
                "diversity_gate": div_pass.status.value,
                "conversational_purged": conversational_purged,
                "evidence_preserved": evidence_preserved,
                "d3_d4_blocked": True,
                "verify_presentation_code": vp_code,
                "validate_credential_code": vc_code,
            }


def main() -> int:
    try:
        summary = run()
    except Exception as exc:
        print(f"python-consumer error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
