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

            # Noncryptographic P10-pipeline conformance check (CONTINUE, never VALID)
            pipe_fixture = json.dumps(
                {
                    "fixture_version": "0.2",
                    "fixture_id": "ext-py-pipeline",
                    "profile": "P10-pipeline",
                    "input": {
                        "version": {"local": {"major": 1, "known_critical": ["policy-id"]}, "message": {"major": 1, "minor": 0, "critical": ["policy-id"]}},
                        "policy": {
                            "verifier": {"policy_id": "market-trade-v1", "domain_id": "marketplace.trade", "allowed_suites": ["suite-a"], "audience_id": "verifier-1"},
                            "presentation": {"policy_id": "market-trade-v1", "domain_id": "marketplace.trade", "suite_id": "suite-a", "audience_id": "verifier-1"},
                        },
                        "freshness": {
                            "now": 1500,
                            "verifier": {"max_snapshot_age": 100, "seen_challenges": ["c-old"]},
                            "presentation": {"issued_at": 1000, "expires_at": 2000, "snapshot_time": 1450, "challenge_id": "c-new"},
                        },
                        "lifecycle": [{"machine": "authorization", "events": ["issued", "consumed"]}],
                        "arithmetic": {"ratings": [95, 90, 85], "threshold": 90, "minimum_count": 3},
                    },
                }
            )
            pipe_res = cr.conformance_run(handle, "P10-pipeline", pipe_fixture)
            _require(
                pipe_res.status is cr.VerifierStatus.CONTINUE and pipe_res.reason is None,
                "pipeline must return CONTINUE, never VALID",
            )

            # CR-COM-retention conformance checks: conversational purge vs ReputationEvidence preservation
            conv_purge_fixture = json.dumps(
                {
                    "fixture_version": "0.2",
                    "fixture_id": "ext-py-conv-purge",
                    "profile": "CR-COM-retention",
                    "input": {
                        "record_class": "conversational_message",
                        "policy": {"mode": "after_send", "ttl": 60},
                        "sent_at": 1000,
                        "read_at": 1020,
                        "now": 1061,
                        "requested_action": "purge",
                    },
                }
            )
            conv_res = cr.conformance_run(handle, "CR-COM-retention", conv_purge_fixture)
            conversational_purged = (
                conv_res.status is cr.VerifierStatus.CONTINUE and conv_res.final_state == "purged"
            )
            _require(conversational_purged, "expected conversational message purge")

            ev_eval_fixture = json.dumps(
                {
                    "fixture_version": "0.2",
                    "fixture_id": "ext-py-ev-eval",
                    "profile": "CR-COM-retention",
                    "input": {
                        "record_class": "reputation_evidence",
                        "policy": {"mode": "no_expiry"},
                        "sent_at": 1000,
                        "read_at": None,
                        "now": 5000,
                        "requested_action": "evaluate",
                    },
                }
            )
            ev_purge_fixture = json.dumps(
                {
                    "fixture_version": "0.2",
                    "fixture_id": "ext-py-ev-purge",
                    "profile": "CR-COM-retention",
                    "input": {
                        "record_class": "reputation_evidence",
                        "policy": {"mode": "no_expiry"},
                        "sent_at": 1000,
                        "read_at": None,
                        "now": 5000,
                        "requested_action": "purge",
                    },
                }
            )
            ev_eval = cr.conformance_run(handle, "CR-COM-retention", ev_eval_fixture)
            ev_purge = cr.conformance_run(handle, "CR-COM-retention", ev_purge_fixture)
            evidence_preserved = (
                ev_eval.status is cr.VerifierStatus.CONTINUE
                and ev_eval.final_state == "retained"
                and ev_purge.status is cr.VerifierStatus.INVALID
                and ev_purge.reason is cr.ErrorCode.POLICY_MISMATCH
                and ev_purge.final_state is None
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
                "pipeline_status": pipe_res.status.value,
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
