"""Unit and 177-fixture conformance tests for the CipherRep Python C-ABI binding."""

from __future__ import annotations

import ctypes
import dataclasses
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

_PYTHON_ROOT = Path(__file__).resolve().parents[1]
if str(_PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(_PYTHON_ROOT))

import cipherrep as cr  # noqa: E402
from cipherrep import _ffi  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

SAMPLE_POLICY = json.dumps(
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


def default_config() -> cr.ClientConfig:
    return cr.ClientConfig(
        supported_major=1,
        capabilities=["clock", "storage"],
        limits=cr.ResourceLimits(max_input_bytes=1024 * 1024, max_list_length=10_000),
        known_critical_fields=["policy-id", "audience"],
    )


class PythonSdkTests(unittest.TestCase):
    def test_error_codes_match_contract_v0_json(self) -> None:
        contract = json.loads((REPO_ROOT / "sdk" / "contracts" / "contract.v0.json").read_text(encoding="utf-8"))
        codes = [entry["code"] for entry in contract["errorModel"]["codes"]]
        self.assertEqual(len(codes), 22)
        self.assertEqual([e.value for e in cr.ErrorCode], codes)

    def test_init_and_handle_lifecycle(self) -> None:
        with cr.init(default_config()) as handle:
            res = cr.negotiate_version(handle, 1, 2, ["policy-id"])
            self.assertEqual(res.status, cr.VerifierStatus.CONTINUE)
            self.assertIsNone(res.reason)
            self.assertFalse(res.authorizes_claim)

        # Use after close must raise InvalidInputError, never UB
        with self.assertRaises(cr.InvalidInputError):
            cr.negotiate_version(handle, 1, 0, [])

    def test_safe_integer_validation_rejects_bool_and_unsafe_int(self) -> None:
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            with self.assertRaises(cr.InvalidInputError) as bctx:
                cr.negotiate_version(handle, True, 0, [])  # type: ignore[arg-type]
            self.assertEqual(bctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            with self.assertRaises(cr.InvalidInputError) as uctx:
                cr.negotiate_version(handle, cr.MAX_SAFE_INT + 1, 0, [])
            self.assertEqual(uctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            # AUD-015: evaluate_policy and check_freshness return INVALID/INVALID_ENCODING on unsafe ints
            ev_unsafe = cr.evaluate_policy(handle, policy, [cr.MAX_SAFE_INT + 1])
            self.assertEqual(ev_unsafe.status, cr.VerifierStatus.INVALID)
            self.assertEqual(ev_unsafe.reason, cr.ErrorCode.INVALID_ENCODING)

            ev_huge = cr.evaluate_policy(handle, policy, [1 << 100])
            self.assertEqual(ev_huge.status, cr.VerifierStatus.INVALID)
            self.assertEqual(ev_huge.reason, cr.ErrorCode.INVALID_ENCODING)

            fr_unsafe = cr.check_freshness(
                handle,
                policy,
                cr.FreshnessPresentation(1000, 2000, 1450, "c-new"),
                cr.MAX_SAFE_INT + 1,
                [],
            )
            self.assertEqual(fr_unsafe.status, cr.VerifierStatus.INVALID)
            self.assertEqual(fr_unsafe.reason, cr.ErrorCode.INVALID_ENCODING)

    def test_policy_load_evaluate_binding_and_freshness(self) -> None:
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            self.assertEqual(policy.policy_id, "market-trade-v1")

            r_ok = cr.evaluate_policy(handle, policy, [90] * 20)
            self.assertEqual(r_ok.status, cr.VerifierStatus.VALID)
            self.assertIsNone(r_ok.reason)
            self.assertTrue(r_ok.mock)
            self.assertFalse(r_ok.authorizes_claim)

            r_low = cr.evaluate_policy(handle, policy, [90] * 19 + [89])
            self.assertEqual(r_low.status, cr.VerifierStatus.INVALID)
            self.assertEqual(r_low.reason, cr.ErrorCode.POLICY_MISMATCH)

            bind_ok = cr.check_policy_binding(
                handle,
                policy,
                cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-a", "verifier-1"),
            )
            self.assertEqual(bind_ok.status, cr.VerifierStatus.CONTINUE)

            bind_suite = cr.check_policy_binding(
                handle,
                policy,
                cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-x", "verifier-1"),
            )
            self.assertEqual(bind_suite.status, cr.VerifierStatus.UNSUPPORTED)
            self.assertEqual(bind_suite.reason, cr.ErrorCode.UNSUPPORTED_SUITE)

            fresh = cr.check_freshness(
                handle,
                policy,
                cr.FreshnessPresentation(1000, 2000, 1450, "c-new"),
                1500,
                ["c-old"],
            )
            self.assertEqual(fresh.status, cr.VerifierStatus.CONTINUE)

            expired = cr.check_freshness(
                handle,
                policy,
                cr.FreshnessPresentation(1000, 2000, 1450, "c-new"),
                2000,
                ["c-old"],
            )
            self.assertEqual(expired.status, cr.VerifierStatus.STALE)
            self.assertEqual(expired.reason, cr.ErrorCode.EXPIRED_PRESENTATION)

        # Policy closed by context manager
        with cr.init(default_config()) as handle, self.assertRaises(cr.InvalidInputError):
            cr.evaluate_policy(handle, policy, [90] * 20)

    def test_load_policy_rejects_duplicate_keys_and_wrong_major(self) -> None:
        with cr.init(default_config()) as handle:
            dup = '{"policy_id":"a","policy_id":"b","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":1,"max_snapshot_age":0}'
            with self.assertRaises(cr.InvalidInputError) as ctx:
                cr.load_policy(handle, dup)
            self.assertEqual(ctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            wrong_major = '{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":1,"max_snapshot_age":0,"protocol_major":9}'
            with self.assertRaises(cr.UnsupportedError) as uctx:
                cr.load_policy(handle, wrong_major)
            self.assertEqual(uctx.exception.code, cr.ErrorCode.UNSUPPORTED_VERSION)

    def test_lifecycle_apply_event_and_double_consume(self) -> None:
        with cr.init(default_config()) as handle:
            res = cr.lifecycle_apply_event(
                handle,
                cr.LifecycleEvent(cr.LifecycleMachine.AUTHORIZATION, "created", "issued"),
            )
            self.assertEqual(res.next_state, "issued")
            self.assertFalse(res.idempotent_replay)

            with self.assertRaises(cr.ConflictError) as ctx:
                cr.lifecycle_apply_event(
                    handle,
                    cr.LifecycleEvent(cr.LifecycleMachine.AUTHORIZATION, "consumed", "consumed"),
                )
            self.assertEqual(ctx.exception.code, cr.ErrorCode.AUTHORIZATION_ALREADY_CONSUMED)
            self.assertEqual(ctx.exception.category, cr.ErrorCategory.CONFLICT)

            with self.assertRaises(cr.InvalidInputError) as itx:
                cr.lifecycle_apply_event(
                    handle,
                    cr.LifecycleEvent(cr.LifecycleMachine.CONTRIBUTION, "submitted", "included"),
                )
            self.assertEqual(itx.exception.code, cr.ErrorCode.INVALID_TRANSITION)

            # AUD-015: undecided B15 machines fail closed with CAPABILITY_UNAVAILABLE
            for machine, state, ev in (
                (cr.LifecycleMachine.SNAPSHOT, "collecting", "committed"),
                (cr.LifecycleMachine.PRESENTATION, "requested", "generated"),
            ):
                with self.assertRaises(cr.CapabilityUnavailableError) as bctx:
                    cr.lifecycle_apply_event(handle, cr.LifecycleEvent(machine, state, ev))
                self.assertEqual(bctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
                self.assertEqual(bctx.exception.blocked_by, ("B15",))

    def test_no_double_free_on_decode_error_aud_001(self) -> None:
        """AUD-001 regression: decode failure after first buffer is freed must NEVER double-free."""
        with cr.init(default_config()) as handle:
            real_free = handle._lib.cr_free_buffer
            freed_ptrs: list[int] = []

            def tracking_free(buf: _ffi.CrBuffer) -> None:
                if buf.data:
                    freed_ptrs.append(int(buf.data))
                real_free(buf)

            # 1) conformance_run allocates both fixture_id and final_state.
            # Fail decoding on the 2nd buffer AFTER the 1st buffer has already been freed!
            fx = json.dumps(
                {
                    "fixture_id": "life-ok-aud-001",
                    "profile": "P05-lifecycle",
                    "input": {"machine": "authorization", "events": ["issued"]},
                }
            )
            real_string_at = ctypes.string_at
            calls = {"n": 0}

            def fail_second_decode(ptr: int, size: int) -> bytes:
                calls["n"] += 1
                if calls["n"] == 2:
                    return b"\xff\xfe"  # invalid UTF-8 triggers UnicodeDecodeError inside consume_utf8_buffer
                return real_string_at(ptr, size)

            with (
                mock.patch.object(handle._lib, "cr_free_buffer", side_effect=tracking_free),
                mock.patch.object(ctypes, "string_at", side_effect=fail_second_decode),
            ):
                with self.assertRaises(UnicodeDecodeError):
                    cr.conformance_run(handle, "P05-lifecycle", fx)

            # Both buffers must be freed exactly once (no double-free, no leak).
            self.assertEqual(len(freed_ptrs), 2)
            self.assertEqual(len(set(freed_ptrs)), 2)

            # 2) lifecycle_apply_event fails UTF-8 decode on out.next_state -> freed exactly once.
            freed_ptrs.clear()
            with (
                mock.patch.object(handle._lib, "cr_free_buffer", side_effect=tracking_free),
                mock.patch.object(ctypes, "string_at", return_value=b"\xff\xfe"),
            ):
                with self.assertRaises(UnicodeDecodeError):
                    cr.lifecycle_apply_event(
                        handle,
                        cr.LifecycleEvent(cr.LifecycleMachine.AUTHORIZATION, "created", "issued"),
                    )

            self.assertEqual(len(freed_ptrs), 1)
            self.assertEqual(len(set(freed_ptrs)), 1)

    def test_embedded_nul_and_lone_surrogates_rejected_with_invalid_encoding_aud_006(self) -> None:
        """AUD-006 & AUD-015: embedded NUL and lone surrogates fail closed with INVALID_ENCODING."""
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            # Embedded NUL in policy_id must NEVER pass check_policy_binding as CONTINUE
            with self.assertRaises(cr.InvalidInputError) as pctx:
                cr.check_policy_binding(
                    handle,
                    policy,
                    cr.PresentedBinding("market-trade-v1\x00spoofed", "marketplace.trade", "suite-a", "verifier-1"),
                )
            self.assertEqual(pctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            # Embedded NUL in challenge_id must NEVER collide with "c-old"
            with self.assertRaises(cr.InvalidInputError) as fctx:
                cr.check_freshness(
                    handle,
                    policy,
                    cr.FreshnessPresentation(1000, 2000, 1450, "c-old\x00distinct"),
                    1500,
                    ["c-old"],
                )
            self.assertEqual(fctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            # Embedded NUL in seen_challenges rejected
            with self.assertRaises(cr.InvalidInputError) as sctx:
                cr.check_freshness(
                    handle,
                    policy,
                    cr.FreshnessPresentation(1000, 2000, 1450, "c-new"),
                    1500,
                    ["c-old\x00extra"],
                )
            self.assertEqual(sctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            # Embedded NUL in policy JSON IDs rejected at cr_policy_load
            nul_pol = '{"policy_id":"market-trade-v1\\u0000spoofed","domain_id":"d","audience_id":"v","allowed_suites":["s"],"threshold":50,"minimum_count":1,"max_snapshot_age":0}'
            with self.assertRaises(cr.InvalidInputError) as npctx:
                cr.load_policy(handle, nul_pol)
            self.assertEqual(npctx.exception.code, cr.ErrorCode.INVALID_ENCODING)

            # Lone surrogates map to InvalidInputError(INVALID_ENCODING), never raw UnicodeEncodeError
            with self.assertRaises(cr.InvalidInputError) as l1:
                cr.negotiate_version(handle, 1, 0, ["bad\ud800field"])
            self.assertEqual(l1.exception.code, cr.ErrorCode.INVALID_ENCODING)

            with self.assertRaises(cr.InvalidInputError) as l2:
                cr.load_policy(handle, '{"policy_id":"bad\ud800"}')
            self.assertEqual(l2.exception.code, cr.ErrorCode.INVALID_ENCODING)

            with self.assertRaises(cr.InvalidInputError) as l3:
                cr.check_policy_binding(
                    handle,
                    policy,
                    cr.PresentedBinding("bad\ud800", "marketplace.trade", "suite-a", "verifier-1"),
                )
            self.assertEqual(l3.exception.code, cr.ErrorCode.INVALID_ENCODING)

    def test_seen_challenges_enforces_max_list_length_aud_007(self) -> None:
        tight = cr.ClientConfig(
            supported_major=1,
            capabilities=["clock"],
            limits=cr.ResourceLimits(max_input_bytes=1024 * 1024, max_list_length=2),
            known_critical_fields=[],
        )
        with cr.init(tight) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            with self.assertRaises(cr.InvalidInputError) as ctx:
                cr.check_freshness(
                    handle,
                    policy,
                    cr.FreshnessPresentation(1000, 2000, 1450, "c-new"),
                    1500,
                    ["c-1", "c-2", "c-3"],
                )
            self.assertEqual(ctx.exception.code, cr.ErrorCode.INVALID_INPUT)

    def test_blocked_d3_d4_operations_fail_closed(self) -> None:
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            with self.assertRaises(cr.CapabilityUnavailableError) as vp_ctx:
                cr.verify_presentation(
                    handle,
                    policy,
                    cr.PresentationInput(
                        presentation=b"opaque",
                        challenge=b"nonce",
                        audience="verifier-1",
                        snapshot=cr.SnapshotRef("snap-1", 1, "v1"),
                        now_unix_seconds=1700000000,
                    ),
                )
            self.assertEqual(vp_ctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
            self.assertEqual(vp_ctx.exception.blocked_by, ("D3", "D4"))

            with self.assertRaises(cr.CapabilityUnavailableError) as vc_ctx:
                cr.validate_credential(handle, cr.CredentialInput(credential_bytes=b"opaque"))
            self.assertEqual(vc_ctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
            self.assertEqual(vc_ctx.exception.blocked_by, ("D3", "D4"))

    def test_conformance_matches_all_fixtures(self) -> None:
        files = sorted(
            p for p in FIXTURES_DIR.rglob("*.json") if "schema" not in p.relative_to(FIXTURES_DIR).parts
        )
        self.assertEqual(len(files), 177)
        with cr.init(default_config()) as handle:
            for path in files:
                raw = path.read_bytes()
                doc = json.loads(raw.decode("utf-8"))
                got = cr.conformance_run(handle, doc["profile"], raw)
                self.assertEqual(got.fixture_id, doc["fixture_id"], str(path))
                self.assertEqual(got.status.value, doc["expected"]["status"], str(path))
                expected_reason = doc["expected"].get("reason")
                self.assertEqual(got.reason.value if got.reason else None, expected_reason, str(path))
                expected_final = doc["expected"].get("final_state")
                self.assertEqual(got.final_state, expected_final, str(path))

    def test_evaluate_pipeline_stages_precedence_and_security(self) -> None:
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            base = cr.PipelineInput(
                version=cr.VersionClaim(major=1, minor=0, critical_fields=["policy-id"]),
                presented_binding=cr.PresentedBinding(
                    policy_id="market-trade-v1",
                    domain_id="marketplace.trade",
                    suite_id="suite-a",
                    audience_id="verifier-1",
                ),
                presentation=cr.FreshnessPresentation(
                    issued_at=1000,
                    expires_at=2000,
                    snapshot_time=1450,
                    challenge_id="c-new",
                ),
                now=1500,
                lifecycle_traces=[
                    cr.PipelineLifecycleTrace(cr.LifecycleMachine.AUTHORIZATION, ["issued", "consumed"]),
                    cr.PipelineLifecycleTrace(cr.LifecycleMachine.CONTRIBUTION, ["validated", "included"]),
                ],
                ratings=[90] * 20,
            )

            # All-pass yields CONTINUE (never VALID) and never authorizes a claim
            ok = cr.evaluate_pipeline(handle, policy, base, ["c-old"])
            self.assertEqual(ok.status, cr.VerifierStatus.CONTINUE)
            self.assertNotEqual(ok.status, cr.VerifierStatus.VALID)
            self.assertIsNone(ok.reason)
            self.assertTrue(ok.mock)
            self.assertFalse(ok.authorizes_claim)

            # Version failure precedes policy/freshness/lifecycle/arithmetic
            bad_ver = cr.PipelineInput(
                version=cr.VersionClaim(major=2, minor=0, critical_fields=["policy-id"]),
                presented_binding=cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-a", "wrong-aud"),
                presentation=base.presentation,
                now=2500,
                lifecycle_traces=base.lifecycle_traces,
                ratings=base.ratings,
            )
            r_ver = cr.evaluate_pipeline(handle, policy, bad_ver, ["c-old"])
            self.assertEqual(r_ver.status, cr.VerifierStatus.UNSUPPORTED)
            self.assertEqual(r_ver.reason, cr.ErrorCode.UNSUPPORTED_VERSION)

            # Policy binding failure precedes freshness
            bad_suite = cr.PipelineInput(
                version=base.version,
                presented_binding=cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-x", "verifier-1"),
                presentation=base.presentation,
                now=2500,
                lifecycle_traces=base.lifecycle_traces,
                ratings=base.ratings,
            )
            r_suite = cr.evaluate_pipeline(handle, policy, bad_suite, ["c-old"])
            self.assertEqual(r_suite.status, cr.VerifierStatus.UNSUPPORTED)
            self.assertEqual(r_suite.reason, cr.ErrorCode.UNSUPPORTED_SUITE)

            # Freshness replay failure precedes lifecycle/arithmetic
            replayed = cr.PipelineInput(
                version=base.version,
                presented_binding=base.presented_binding,
                presentation=cr.FreshnessPresentation(1000, 2000, 1450, "c-old"),
                now=1500,
                lifecycle_traces=base.lifecycle_traces,
                ratings=[10] * 20,
            )
            r_rep = cr.evaluate_pipeline(handle, policy, replayed, ["c-old"])
            self.assertEqual(r_rep.status, cr.VerifierStatus.INVALID)
            self.assertEqual(r_rep.reason, cr.ErrorCode.REPLAYED_CHALLENGE)

            # Lifecycle duplicate authorization precedes arithmetic
            dup_lc = cr.PipelineInput(
                version=base.version,
                presented_binding=base.presented_binding,
                presentation=base.presentation,
                now=1500,
                lifecycle_traces=[
                    cr.PipelineLifecycleTrace(cr.LifecycleMachine.AUTHORIZATION, ["issued", "consumed", "consumed"])
                ],
                ratings=[10] * 20,
            )
            r_lc = cr.evaluate_pipeline(handle, policy, dup_lc, ["c-old"])
            self.assertEqual(r_lc.status, cr.VerifierStatus.INVALID)
            self.assertEqual(r_lc.reason, cr.ErrorCode.DUPLICATE_AUTHORIZATION)

            # B15 undecided lifecycle machine fails closed with CapabilityUnavailableError
            b15_in = cr.PipelineInput(
                version=base.version,
                presented_binding=base.presented_binding,
                presentation=base.presentation,
                now=1500,
                lifecycle_traces=[cr.PipelineLifecycleTrace(cr.LifecycleMachine.SNAPSHOT, ["committed"])],
                ratings=base.ratings,
            )
            with self.assertRaises(cr.CapabilityUnavailableError) as b15_ctx:
                cr.evaluate_pipeline(handle, policy, b15_in, ["c-old"])
            self.assertEqual(b15_ctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
            self.assertEqual(b15_ctx.exception.blocked_by, ("B15",))

            # Arithmetic failure surfaces when earlier gates pass
            low_arith = cr.PipelineInput(
                version=base.version,
                presented_binding=base.presented_binding,
                presentation=base.presentation,
                now=1500,
                lifecycle_traces=base.lifecycle_traces,
                ratings=[90] * 19 + [89],
            )
            r_arith = cr.evaluate_pipeline(handle, policy, low_arith, ["c-old"])
            self.assertEqual(r_arith.status, cr.VerifierStatus.INVALID)
            self.assertEqual(r_arith.reason, cr.ErrorCode.POLICY_MISMATCH)

            # Unsafe integer returns INVALID / INVALID_ENCODING; bool raises InvalidInputError(INVALID_ENCODING)
            unsafe_in = cr.PipelineInput(
                version=base.version,
                presented_binding=base.presented_binding,
                presentation=base.presentation,
                now=cr.MAX_SAFE_INT + 1,
                lifecycle_traces=(),
                ratings=base.ratings,
            )
            r_unsafe = cr.evaluate_pipeline(handle, policy, unsafe_in, [])
            self.assertEqual(r_unsafe.status, cr.VerifierStatus.INVALID)
            self.assertEqual(r_unsafe.reason, cr.ErrorCode.INVALID_ENCODING)

            # AUD-006: embedded NUL and lone surrogates fail closed with INVALID_ENCODING
            nul_binding = cr.PipelineInput(
                version=base.version,
                presented_binding=cr.PresentedBinding("market-trade-v1\x00spoof", "marketplace.trade", "suite-a", "verifier-1"),
                presentation=base.presentation,
                now=1500,
                lifecycle_traces=(),
                ratings=base.ratings,
            )
            with self.assertRaises(cr.InvalidInputError) as n1:
                cr.evaluate_pipeline(handle, policy, nul_binding, [])
            self.assertEqual(n1.exception.code, cr.ErrorCode.INVALID_ENCODING)

            with self.assertRaises(cr.InvalidInputError) as n2:
                cr.evaluate_pipeline(handle, policy, base, ["c-old\x00extra"])
            self.assertEqual(n2.exception.code, cr.ErrorCode.INVALID_ENCODING)

            surr_ver = cr.PipelineInput(
                version=cr.VersionClaim(1, 0, ["bad\ud800field"]),
                presented_binding=base.presented_binding,
                presentation=base.presentation,
                now=1500,
                lifecycle_traces=(),
                ratings=base.ratings,
            )
            with self.assertRaises(cr.InvalidInputError) as s1:
                cr.evaluate_pipeline(handle, policy, surr_ver, [])
            self.assertEqual(s1.exception.code, cr.ErrorCode.INVALID_ENCODING)

        # AUD-007: max_list_length enforced on seen_challenges and ratings
        tight = cr.ClientConfig(
            supported_major=1,
            capabilities=["clock"],
            limits=cr.ResourceLimits(max_input_bytes=4096, max_list_length=2),
            known_critical_fields=[],
        )
        with cr.init(tight) as t_handle, cr.load_policy(t_handle, SAMPLE_POLICY) as t_policy:
            small_in = cr.PipelineInput(
                version=cr.VersionClaim(1, 0, []),
                presented_binding=cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-a", "verifier-1"),
                presentation=cr.FreshnessPresentation(1000, 2000, 1450, "c-new"),
                now=1500,
                lifecycle_traces=(),
                ratings=[90, 95],
            )
            with self.assertRaises(cr.InvalidInputError) as lim_seen:
                cr.evaluate_pipeline(t_handle, t_policy, small_in, ["c-1", "c-2", "c-3"])
            self.assertEqual(lim_seen.exception.code, cr.ErrorCode.INVALID_INPUT)

    def test_evaluate_retention_and_evidence_preservation(self) -> None:
        with cr.init(default_config()) as handle:
            # Conversational AfterSend before boundary -> retained, early purge rejected
            before = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_send(60),
                    sent_at=1000,
                    now=1059,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(before.status, cr.VerifierStatus.CONTINUE)
            self.assertIsNone(before.reason)
            self.assertEqual(before.state, cr.RetentionState.RETAINED)
            self.assertTrue(before.mock)
            self.assertFalse(before.authorizes_claim)

            early_purge = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_send(60),
                    sent_at=1000,
                    now=1059,
                    requested_action=cr.RetentionAction.PURGE,
                ),
            )
            self.assertEqual(early_purge.status, cr.VerifierStatus.INVALID)
            self.assertEqual(early_purge.reason, cr.ErrorCode.INVALID_TRANSITION)
            self.assertIsNone(early_purge.state)

            # AfterSend at boundary -> eligible / purged
            eligible = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_send(60),
                    sent_at=1000,
                    now=1060,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(eligible.status, cr.VerifierStatus.CONTINUE)
            self.assertEqual(eligible.state, cr.RetentionState.EXPIRED_PURGE_ELIGIBLE)

            purged = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_send(60),
                    sent_at=1000,
                    now=1060,
                    requested_action=cr.RetentionAction.PURGE,
                ),
            )
            self.assertEqual(purged.status, cr.VerifierStatus.CONTINUE)
            self.assertEqual(purged.state, cr.RetentionState.PURGED)

            # AfterRead: unread stays retained, read + ttl purges
            ar_unread = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_read(30),
                    sent_at=1000,
                    read_at=None,
                    now=5000,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(ar_unread.status, cr.VerifierStatus.CONTINUE)
            self.assertEqual(ar_unread.state, cr.RetentionState.RETAINED)

            ar_purged = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_read(30),
                    sent_at=1000,
                    read_at=1020,
                    now=1050,
                    requested_action=cr.RetentionAction.PURGE,
                ),
            )
            self.assertEqual(ar_purged.status, cr.VerifierStatus.CONTINUE)
            self.assertEqual(ar_purged.state, cr.RetentionState.PURGED)

            # CR-COM-001 ReputationEvidence preservation: NoExpiry evaluate retained; expiry/purge -> POLICY_MISMATCH
            ev_ok = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.REPUTATION_EVIDENCE,
                    policy=cr.ExpiryPolicy.no_expiry(),
                    sent_at=1000,
                    now=5000,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(ev_ok.status, cr.VerifierStatus.CONTINUE)
            self.assertEqual(ev_ok.state, cr.RetentionState.RETAINED)

            ev_expiry = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.REPUTATION_EVIDENCE,
                    policy=cr.ExpiryPolicy.after_read(30),
                    sent_at=1000,
                    read_at=1010,
                    now=5000,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(ev_expiry.status, cr.VerifierStatus.INVALID)
            self.assertEqual(ev_expiry.reason, cr.ErrorCode.POLICY_MISMATCH)
            self.assertIsNone(ev_expiry.state)

            ev_purge = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.REPUTATION_EVIDENCE,
                    policy=cr.ExpiryPolicy.no_expiry(),
                    sent_at=1000,
                    now=5000,
                    requested_action=cr.RetentionAction.PURGE,
                ),
            )
            self.assertEqual(ev_purge.status, cr.VerifierStatus.INVALID)
            self.assertEqual(ev_purge.reason, cr.ErrorCode.POLICY_MISMATCH)
            self.assertIsNone(ev_purge.state)

            # Safe int boundary no-wrap & unsafe integer -> INVALID / INVALID_ENCODING
            safe_max = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.after_send(100),
                    sent_at=cr.MAX_SAFE_INT,
                    now=cr.MAX_SAFE_INT,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(safe_max.status, cr.VerifierStatus.CONTINUE)
            self.assertEqual(safe_max.state, cr.RetentionState.RETAINED)

            unsafe_ts = cr.evaluate_retention(
                handle,
                cr.RetentionInput(
                    record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                    policy=cr.ExpiryPolicy.no_expiry(),
                    sent_at=cr.MAX_SAFE_INT + 1,
                    now=cr.MAX_SAFE_INT + 1,
                    requested_action=cr.RetentionAction.EVALUATE,
                ),
            )
            self.assertEqual(unsafe_ts.status, cr.VerifierStatus.INVALID)
            self.assertEqual(unsafe_ts.reason, cr.ErrorCode.INVALID_ENCODING)

            # AUD-006: embedded NUL and lone surrogates rejected with INVALID_ENCODING
            with self.assertRaises(cr.InvalidInputError) as rn:
                cr.evaluate_retention(
                    handle,
                    cr.RetentionInput(
                        record_class="conversational_message\x00x",
                        policy=cr.ExpiryPolicy.no_expiry(),
                        sent_at=1000,
                        now=1000,
                        requested_action=cr.RetentionAction.EVALUATE,
                    ),
                )
            self.assertEqual(rn.exception.code, cr.ErrorCode.INVALID_ENCODING)

            with self.assertRaises(cr.InvalidInputError) as rs:
                cr.evaluate_retention(
                    handle,
                    cr.RetentionInput(
                        record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                        policy=cr.ExpiryPolicy.no_expiry(),
                        sent_at=1000,
                        now=1000,
                        requested_action="evaluate\ud800",
                    ),
                )
            self.assertEqual(rs.exception.code, cr.ErrorCode.INVALID_ENCODING)

    def test_evaluate_retention_no_double_free_aud_001(self) -> None:
        """AUD-001 regression: decode failure on evaluate_retention final_state must NEVER double-free."""
        with cr.init(default_config()) as handle:
            real_free = handle._lib.cr_free_buffer
            freed_ptrs: list[int] = []

            def tracking_free(buf: _ffi.CrBuffer) -> None:
                if buf.data:
                    freed_ptrs.append(int(buf.data))
                real_free(buf)

            with (
                mock.patch.object(handle._lib, "cr_free_buffer", side_effect=tracking_free),
                mock.patch.object(ctypes, "string_at", return_value=b"\xff\xfe"),
            ):
                with self.assertRaises(UnicodeDecodeError):
                    cr.evaluate_retention(
                        handle,
                        cr.RetentionInput(
                            record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                            policy=cr.ExpiryPolicy.after_send(60),
                            sent_at=1000,
                            now=1060,
                            requested_action=cr.RetentionAction.PURGE,
                        ),
                    )

            self.assertEqual(len(freed_ptrs), 1)
            self.assertEqual(len(set(freed_ptrs)), 1)

    def test_w4_aud_015_no_expiry_ttl_and_zero_copy_blocked_d3_d4(self) -> None:
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            # NO_EXPIRY with any explicit ttl fails closed with INVALID / INVALID_ENCODING
            for bad_ttl in (60, 0, -1):
                res = cr.evaluate_retention(
                    handle,
                    cr.RetentionInput(
                        record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
                        policy=cr.ExpiryPolicy(mode=cr.ExpiryMode.NO_EXPIRY, ttl=bad_ttl),
                        sent_at=1000,
                        now=1500,
                        requested_action=cr.RetentionAction.EVALUATE,
                    ),
                )
                self.assertEqual(res.status, cr.VerifierStatus.INVALID)
                self.assertEqual(res.reason, cr.ErrorCode.INVALID_ENCODING)
                self.assertIsNone(res.state)

            # Blocked D3/D4 operations must NOT copy opaque byte payloads into ctypes buffers
            with mock.patch.object(cr, "make_u8_buffer", side_effect=AssertionError("unexpected payload copy")):
                with self.assertRaises(cr.CapabilityUnavailableError) as vp_ctx:
                    cr.verify_presentation(
                        handle,
                        policy,
                        cr.PresentationInput(
                            presentation=b"x" * 1024,
                            challenge=b"y" * 256,
                            audience="verifier-1",
                            snapshot=cr.SnapshotRef("snap-1", 1, "v1"),
                            now_unix_seconds=1700000000,
                        ),
                    )
                self.assertEqual(vp_ctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
                self.assertEqual(vp_ctx.exception.blocked_by, ("D3", "D4"))

                with self.assertRaises(cr.CapabilityUnavailableError) as vc_ctx:
                    cr.validate_credential(handle, cr.CredentialInput(credential_bytes=b"z" * 1024))
                self.assertEqual(vc_ctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
                self.assertEqual(vc_ctx.exception.blocked_by, ("D3", "D4"))

    def test_evaluate_diversity_matches_diversity_fixtures(self) -> None:
        ran = 0
        with cr.init(default_config()) as handle:
            for path in sorted((FIXTURES_DIR / "diversity").glob("*.json")):
                doc = json.loads(path.read_text(encoding="utf-8"))
                contributions = doc["input"]["contributions"]
                if not isinstance(contributions, list):
                    continue  # not expressible through the typed API
                with self.subTest(doc["fixture_id"]):
                    res = cr.evaluate_diversity(
                        handle,
                        [cr.DiversityContribution(**c) for c in contributions],
                        cr.DiversityPolicy(**doc["input"]["policy"]),
                    )
                    self.assertEqual(res.status.value, doc["expected"]["status"])
                    self.assertEqual(res.reason.value if res.reason else None, doc["expected"].get("reason"))
                    self.assertTrue(res.mock)
                    self.assertFalse(res.authorizes_claim)
                ran += 1
        self.assertEqual(ran, 21)

    def test_evaluate_diversity_metrics_limits_and_redaction(self) -> None:
        native = cr.Provenance.NATIVE
        rows = [
            cr.DiversityContribution("cp-a", 90, native),
            cr.DiversityContribution("cp-a", 90, native),
            cr.DiversityContribution("cp-b", 0, native),
        ]
        policy = cr.DiversityPolicy(2, 2, 1, 1, 2, 3)
        self.assertNotIn("cp-a", repr(rows))
        with cr.init(default_config()) as handle:
            res = cr.evaluate_diversity(handle, rows, policy)
            self.assertEqual(
                (res.unique_counterparties, res.repeat_counterparties, res.saturated_depth, res.total_ratings),
                (2, 1, 2, 3),
            )
            unsafe = [cr.DiversityContribution("cp-a", cr.MAX_SAFE_INT + 1, native)]
            res = cr.evaluate_diversity(handle, unsafe, policy)
            self.assertEqual(res.reason, cr.ErrorCode.INVALID_ENCODING)
            with self.assertRaises(cr.InvalidInputError):
                cr.evaluate_diversity(handle, [cr.DiversityContribution("cp\x00a", 1, native)], policy)
        tight = cr.ClientConfig(supported_major=1, capabilities=[], limits=cr.ResourceLimits(max_input_bytes=64, max_list_length=1))
        with cr.init(tight) as handle:
            with self.assertRaises(cr.InvalidInputError):
                cr.evaluate_diversity(handle, rows, policy)

    def test_evaluate_diversity_rejects_iterators_and_bare_strings(self) -> None:
        native = cr.Provenance.NATIVE
        rows = (
            cr.DiversityContribution("cp-a", 90, native),
            cr.DiversityContribution("cp-a", 85, native),
            cr.DiversityContribution("cp-b", 80, native),
        )
        policy = cr.DiversityPolicy(2, 2, 1, 2, 3, 3)
        with cr.init(default_config()) as handle:
            # Valid tuple sequence succeeds with exact metrics.
            res = cr.evaluate_diversity(handle, rows, policy)
            self.assertEqual(res.status, cr.VerifierStatus.CONTINUE)
            self.assertIsNone(res.reason)
            self.assertTrue(res.mock)
            self.assertFalse(res.authorizes_claim)
            self.assertEqual(
                (res.unique_counterparties, res.repeat_counterparties, res.saturated_depth, res.total_ratings),
                (2, 1, 3, 3),
            )

            # Generators, iterators, bare strings/bytes, and non-sequences fail closed with INVALID_ENCODING.
            bad_inputs: tuple[object, ...] = (
                iter(rows),
                (r for r in rows),
                "",
                "cp-a",
                b"",
                b"cp-a",
                bytearray(b"cp-a"),
                memoryview(b"cp-a"),
                None,
                42,
                set(rows),
                {},
            )
            for bad in bad_inputs:
                with self.subTest(bad=type(bad).__name__), self.assertRaises(cr.InvalidInputError) as ctx:
                    cr.evaluate_diversity(handle, bad, policy)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, cr.ErrorCode.INVALID_ENCODING)


class ReadmePolicyTests(unittest.TestCase):
    def test_first_program_policy_loads(self) -> None:
        readme = (REPO_ROOT / "sdk" / "README.md").read_text(encoding="utf-8")
        _, heading, section = readme.partition("\n## First program\n")
        self.assertTrue(heading, "sdk/README.md has no First program section")
        document = section.partition("```json\n")[2].partition("```")[0]
        client = cr.init(default_config())
        try:
            policy = cr.load_policy(client, document)
            try:
                self.assertEqual(policy.policy_id, json.loads(document)["policy_id"])
            finally:
                policy.close()
        finally:
            client.close()


class NativeFaultTests(unittest.TestCase):
    """A library fault must not be reported as bad caller input."""

    def test_internal_and_unknown_values_raise_native_library_error(self) -> None:
        with cr.init(default_config()) as handle:
            lib = handle._lib
            for rc in (-2, -1, 999):
                with self.assertRaises(cr.NativeLibraryError) as ctx:
                    cr._raise_for_rc(lib, rc)
                self.assertEqual(ctx.exception.rc, rc)
                self.assertNotIsInstance(ctx.exception, cr.CipherRepError)
            for decode in (cr._decode_error_code, cr._decode_category):
                with self.assertRaises(cr.NativeLibraryError):
                    decode(lib, 999)
            with self.assertRaises(cr.NativeLibraryError):
                cr._decode_status(999)
            with self.assertRaises(cr.NativeLibraryError):
                cr._decode_checks(0x20)

    def test_unknown_retention_state_label_is_a_native_library_error(self) -> None:
        request = cr.RetentionInput(
            record_class=cr.RecordClass.CONVERSATIONAL_MESSAGE,
            policy=cr.ExpiryPolicy.after_send(60),
            sent_at=1000,
            now=1060,
            requested_action=cr.RetentionAction.PURGE,
        )
        with cr.init(default_config()) as handle:
            with mock.patch.object(cr, "consume_utf8_buffer", return_value="archived"):
                with self.assertRaises(cr.NativeLibraryError):
                    cr.evaluate_retention(handle, request)

    def test_limits_apply_before_the_version_number_range(self) -> None:
        config = cr.ClientConfig(supported_major=1, limits=cr.ResourceLimits(1024, 0), capabilities=[])
        with cr.init(config) as handle:
            for major, minor in ((cr.MAX_SAFE_INT + 1, 0), (1, -(1 << 70))):
                with self.assertRaises(cr.InvalidInputError) as over:
                    cr.negotiate_version(handle, major, minor, ["policy-id"])
                self.assertEqual(over.exception.code, cr.ErrorCode.INVALID_INPUT)
                with self.assertRaises(cr.InvalidInputError) as unsafe:
                    cr.negotiate_version(handle, major, minor)
                self.assertEqual(unsafe.exception.code, cr.ErrorCode.INVALID_ENCODING)

    def test_internal_panic_code_from_an_operation(self) -> None:
        with cr.init(default_config()) as handle:
            with mock.patch.object(handle._lib, "cr_negotiate_version_ex", return_value=-2):
                with self.assertRaises(cr.NativeLibraryError):
                    cr.negotiate_version(handle, 1, 0)


class LoadFailureTests(unittest.TestCase):
    def assert_unavailable(self, *needles: str, **kwargs: str) -> None:
        with self.assertRaises(cr.CapabilityUnavailableError) as ctx:
            cr.init(default_config(), **kwargs)
        self.assertEqual(ctx.exception.code, cr.ErrorCode.CAPABILITY_UNAVAILABLE)
        for needle in needles:
            self.assertIn(needle, str(ctx.exception))

    def test_missing_library(self) -> None:
        self.assert_unavailable("no-such-libcipherrep.so", library_path="/nonexistent/no-such-libcipherrep.so")

    def test_missing_symbol(self) -> None:
        class OldLibrary:
            """Has the version function and nothing else."""

            def __init__(self) -> None:
                self.cr_abi_version = mock.Mock(return_value=_ffi.CR_ABI_VERSION)

        with mock.patch.object(ctypes, "CDLL", return_value=OldLibrary()):
            self.assert_unavailable("old.so", "cr_init", library_path="old.so")

    def test_wrong_abi_version(self) -> None:
        fake = mock.MagicMock()
        fake.cr_abi_version.return_value = 0x00000002
        with mock.patch.object(ctypes, "CDLL", return_value=fake):
            self.assert_unavailable("other.so", "0x00000002", library_path="other.so")


class ResultDetailTests(unittest.TestCase):
    """checks_passed and policy_id match what the Rust facade reports."""

    def assert_detail(self, result: cr.VerificationResult, checks: tuple[str, ...], policy_id: str | None) -> None:
        self.assertEqual(result.checks_passed, checks, result)
        self.assertEqual(result.policy_id, policy_id, result)

    def test_checks_passed_and_policy_id_for_every_operation(self) -> None:
        pid = "market-trade-v1"
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            self.assert_detail(cr.negotiate_version(handle, 1, 0), ("version_gate",), None)
            self.assert_detail(cr.negotiate_version(handle, 2, 0), (), None)

            self.assert_detail(cr.evaluate_policy(handle, policy, [90] * 20), ("mock_r0_arithmetic",), pid)
            self.assert_detail(cr.evaluate_policy(handle, policy, [1] * 20), (), pid)

            binding = cr.PresentedBinding(pid, "marketplace.trade", "suite-a", "verifier-1")
            bad_binding = cr.PresentedBinding(pid, "marketplace.trade", "suite-x", "verifier-1")
            self.assert_detail(cr.check_policy_binding(handle, policy, binding), ("policy_binding",), pid)
            self.assert_detail(cr.check_policy_binding(handle, policy, bad_binding), (), pid)

            presentation = cr.FreshnessPresentation(1000, 2000, 1450, "c-new")
            self.assert_detail(cr.check_freshness(handle, policy, presentation, 1500), ("freshness",), pid)
            self.assert_detail(cr.check_freshness(handle, policy, presentation, 2000), (), pid)

            stages = ("version_gate", "policy_binding", "freshness")
            traces = [cr.PipelineLifecycleTrace(cr.LifecycleMachine.AUTHORIZATION, ["issued", "consumed"])]
            for given, checks in (
                (traces, (*stages, "lifecycle", "mock_r0_arithmetic")),
                ([], (*stages, "mock_r0_arithmetic")),
            ):
                for rating, expected in ((90, checks), (1, ())):
                    pipeline = cr.PipelineInput(
                        cr.VersionClaim(1, 0), binding, presentation, 1500, [rating] * 20, given
                    )
                    self.assert_detail(cr.evaluate_pipeline(handle, policy, pipeline), expected, pid)

    def test_detail_and_result_structs_differ_in_size(self) -> None:
        self.assertNotEqual(ctypes.sizeof(_ffi.CrVerificationDetail), ctypes.sizeof(_ffi.CrVerificationResult))

    def test_new_fields_are_defaulted(self) -> None:
        result = cr.VerificationResult(cr.VerifierStatus.CONTINUE, None)
        self.assertEqual((result.checks_passed, result.policy_id), ((), None))


class LifecycleReplayTests(unittest.TestCase):
    def test_replay_matches_lifecycle_fixtures(self) -> None:
        ran = 0
        with cr.init(default_config()) as handle:
            for path in sorted(FIXTURES_DIR.rglob("*.json")):
                doc = json.loads(path.read_text(encoding="utf-8"))
                if doc.get("profile") != "P05-lifecycle" or doc["fixture_id"] == "life-unknown-member":
                    continue  # a typed call has no place for an extra member
                machine = doc["input"]["machine"]
                if machine not in ("authorization", "contribution"):
                    continue
                got = cr.lifecycle_replay(handle, machine, doc["input"]["events"])
                want = doc["expected"]
                self.assertEqual(got.status.value, want["status"], str(path))
                self.assertEqual(got.reason.value if got.reason else None, want.get("reason"), str(path))
                self.assertEqual(got.final_state, want.get("final_state"), str(path))
                ran += 1
        self.assertGreater(ran, 0)

    def test_a_single_string_is_not_a_list_of_strings(self) -> None:
        # Python would iterate its characters, so a replayed challenge would not be found.
        pres = cr.FreshnessPresentation(issued_at=1000, expires_at=2000, snapshot_time=1450, challenge_id="c-old")
        base = cr.PipelineInput(
            version=cr.VersionClaim(major=1, minor=0),
            presented_binding=cr.PresentedBinding("market-trade-v1", "marketplace.trade", "suite-a", "verifier-1"),
            presentation=pres,
            now=1500,
            ratings=[95, 95],
            lifecycle_traces=[],
        )
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            for run in (
                lambda seen: cr.check_freshness(handle, policy, pres, 1500, seen),
                lambda seen: cr.evaluate_pipeline(handle, policy, base, seen),
            ):
                self.assertEqual(run(["c-old"]).reason, cr.ErrorCode.REPLAYED_CHALLENGE)
                for bad in ("c-old", "", b"c-old", b""):
                    with self.subTest(bad=bad), self.assertRaises(cr.InvalidInputError) as ctx:
                        run(bad)
                    self.assertEqual(ctx.exception.code, cr.ErrorCode.INVALID_ENCODING)
            for bad in ("issued", "", b"issued", b""):
                trace = cr.PipelineLifecycleTrace(machine=cr.LifecycleMachine.AUTHORIZATION, events=bad)
                for call in (
                    lambda: cr.evaluate_pipeline(handle, policy, dataclasses.replace(base, lifecycle_traces=[trace])),
                    lambda: cr.negotiate_version(handle, 1, 0, bad),
                    lambda: cr.init(dataclasses.replace(default_config(), capabilities=bad)),
                    lambda: cr.init(dataclasses.replace(default_config(), known_critical_fields=bad)),
                ):
                    with self.subTest(bad=bad), self.assertRaises(cr.InvalidInputError):
                        call()
                replay = cr.lifecycle_replay(handle, cr.LifecycleMachine.AUTHORIZATION, bad)
                self.assertEqual(
                    (replay.status, replay.reason, replay.final_state),
                    (cr.VerifierStatus.INVALID, cr.ErrorCode.INVALID_ENCODING, None),
                )

    def test_one_shot_iterators_are_refused(self) -> None:
        # An iterator is empty when it is used again, so the second call would check nothing.
        pres = cr.FreshnessPresentation(issued_at=1000, expires_at=2000, snapshot_time=1450, challenge_id="c-old")
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:

            def pipeline(traces, ratings=(95,) * 20) -> cr.VerificationResult:
                return cr.evaluate_pipeline(
                    handle,
                    policy,
                    cr.PipelineInput(
                        version=cr.VersionClaim(major=1, minor=0),
                        presented_binding=cr.PresentedBinding(
                            "market-trade-v1", "marketplace.trade", "suite-a", "verifier-1"
                        ),
                        presentation=pres,
                        now=1500,
                        ratings=ratings,
                        lifecycle_traces=traces,
                    ),
                )

            refused = cr.PipelineLifecycleTrace("authorization", ("issued", "consumed", "consumed"))
            self.assertEqual(pipeline((refused,)).reason, cr.ErrorCode.DUPLICATE_AUTHORIZATION)
            for call in (
                lambda: pipeline(iter([refused])),
                lambda: pipeline([cr.PipelineLifecycleTrace("authorization", iter(["issued"]))]),
                lambda: cr.check_freshness(handle, policy, pres, 1500, (c for c in ["c-old"])),
                lambda: cr.negotiate_version_claim(handle, cr.VersionClaim(1, 0, map(str, ["unknown"]))),
                lambda: cr.lifecycle_replay(handle, "authorization", iter(["issued"])),
                lambda: cr.evaluate_policy(handle, policy, iter([95] * 20)),
                lambda: pipeline((), iter([95] * 20)),
            ):
                with self.subTest(call=call), self.assertRaises(cr.InvalidInputError) as ctx:
                    call()
                self.assertEqual(ctx.exception.code, cr.ErrorCode.INVALID_ENCODING)
            for seen in (("c-old",), {"c-old"}, {"c-old": 1}.keys()):
                self.assertEqual(
                    cr.check_freshness(handle, policy, pres, 1500, seen).reason, cr.ErrorCode.REPLAYED_CHALLENGE
                )

    def test_a_handle_of_the_other_kind_is_refused(self) -> None:
        pres = cr.FreshnessPresentation(issued_at=1000, expires_at=2000, snapshot_time=1450, challenge_id="c")
        with cr.init(default_config()) as handle, cr.load_policy(handle, SAMPLE_POLICY) as policy:
            for call in (
                lambda: cr.negotiate_version(policy, 1, 0),
                lambda: cr.load_policy(policy, SAMPLE_POLICY),
                lambda: cr.lifecycle_replay(policy, "authorization"),
                lambda: cr.evaluate_policy(policy, handle, [95]),
                lambda: cr.evaluate_policy(handle, handle, [95]),
                lambda: cr.check_freshness(handle, handle, pres, 1500),
                lambda: cr.negotiate_version(None, 1, 0),
            ):
                with self.subTest(call=call), self.assertRaises(cr.InvalidInputError) as ctx:
                    call()
                self.assertIn("must be a", str(ctx.exception))

    def test_replay_outcomes_and_failures(self) -> None:
        with cr.init(default_config()) as handle:
            empty = cr.lifecycle_replay(handle, cr.LifecycleMachine.AUTHORIZATION)
            self.assertEqual((empty.status, empty.final_state), (cr.VerifierStatus.CONTINUE, "created"))

            double = cr.lifecycle_replay(
                handle, cr.LifecycleMachine.AUTHORIZATION, ["issued", "consumed", "consumed"]
            )
            self.assertEqual(double.status, cr.VerifierStatus.INVALID)
            self.assertEqual(double.reason, cr.ErrorCode.DUPLICATE_AUTHORIZATION)
            self.assertIsNone(double.final_state)

            for machine in (cr.LifecycleMachine.SNAPSHOT, cr.LifecycleMachine.PRESENTATION):
                with self.assertRaises(cr.CapabilityUnavailableError) as ctx:
                    cr.lifecycle_replay(handle, machine, [])
                self.assertEqual(ctx.exception.blocked_by, ("B15",))

            for machine, events in (("nonsense", []), ("authorization", ["issued"] * 10_001)):
                with self.assertRaises(cr.InvalidInputError) as ictx:
                    cr.lifecycle_replay(handle, machine, events)
                self.assertEqual(ictx.exception.code, cr.ErrorCode.INVALID_INPUT)


class MetadataTests(unittest.TestCase):
    def test_client_metadata(self) -> None:
        with cr.init(default_config()) as handle:
            self.assertEqual(handle.supported_major, 1)
            self.assertEqual(handle.limits, cr.ResourceLimits(1024 * 1024, 10_000))
            self.assertEqual(handle.capabilities, ("clock", "storage"))

    def test_policy_metadata_round_trips_multibyte_ids(self) -> None:
        for suites in ([], ["suite-\u00e9", "\u65b9\u5f0f-b"]):
            document = {
                "policy_id": "pol-\u00fc",
                "domain_id": "dom-\u5e02\u5834",
                "audience_id": "aud-\U0001f512",
                "allowed_suites": suites,
                "threshold": 75,
                "minimum_count": 3,
                "max_snapshot_age": 0,
            }
            with cr.init(default_config()) as handle, cr.load_policy(handle, json.dumps(document)) as policy:
                for name in ("policy_id", "domain_id", "audience_id", "threshold", "minimum_count", "max_snapshot_age"):
                    self.assertEqual(getattr(policy, name), document[name], name)
                self.assertEqual(policy.allowed_suites, tuple(suites))

    def test_negotiate_version_claim(self) -> None:
        with cr.init(default_config()) as handle:
            self.assertEqual(
                cr.negotiate_version_claim(handle, cr.VersionClaim(1, 0, ["audience"])),
                cr.VersionDecision(True, None),
            )
            self.assertEqual(
                cr.negotiate_version_claim(handle, cr.VersionClaim(1, 0, ["unknown"])),
                cr.VersionDecision(False, cr.ErrorCode.UNSUPPORTED_CRITICAL_FIELD),
            )
        with self.assertRaises(cr.InvalidInputError):
            cr.negotiate_version_claim(handle, cr.VersionClaim(1, 0))

    def test_known_profiles_match_the_rust_facade(self) -> None:
        source = (REPO_ROOT / "crates" / "cipherrep-sdk" / "src" / "conformance.rs").read_text(encoding="utf-8")
        block = source.split("pub const KNOWN_PROFILES: &[&str] = &[", 1)[1].split("];", 1)[0]
        self.assertEqual(list(cr.KNOWN_PROFILES), block.split('"')[1::2])


class HandleThreadingTests(unittest.TestCase):
    def test_close_waits_for_a_call_in_flight(self) -> None:
        handle = cr.init(default_config())
        freed = threading.Event()
        real_free = handle._free

        def tracking_free(ptr: object) -> None:
            freed.set()
            real_free(ptr)

        handle._free = tracking_free
        with handle._borrow():
            closer = threading.Thread(target=handle.close)
            closer.start()
            self.assertFalse(freed.wait(0.2))
        closer.join(5)
        self.assertFalse(closer.is_alive())
        self.assertTrue(freed.is_set())
        with self.assertRaises(cr.InvalidInputError):
            cr.negotiate_version(handle, 1, 0)

    def test_interrupted_close_can_be_retried(self) -> None:
        handle = cr.init(default_config())
        freed: list[object] = []
        real_free = handle._free

        def tracking_free(ptr: object) -> None:
            freed.append(ptr)
            real_free(ptr)

        handle._free = tracking_free
        with mock.patch.object(handle._cond, "wait_for", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                handle.close()
        self.assertEqual(freed, [])
        with self.assertRaises(cr.InvalidInputError):
            cr.negotiate_version(handle, 1, 0)
        handle.close()
        handle.close()
        self.assertEqual(len(freed), 1)

    def test_close_while_other_threads_call(self) -> None:
        for target in ("client", "policy"):
            handle = cr.init(default_config())
            policy = cr.load_policy(handle, SAMPLE_POLICY)
            started = threading.Barrier(5)
            unexpected: list[BaseException] = []

            def worker() -> None:
                started.wait()
                try:
                    for _ in range(2000):
                        result = cr.evaluate_policy(handle, policy, [90] * 20)
                        if result.status is not cr.VerifierStatus.VALID:
                            raise AssertionError(result)
                except cr.InvalidInputError as exc:
                    if "already been closed" not in str(exc):
                        unexpected.append(exc)
                except BaseException as exc:  # noqa: BLE001 - report it on the main thread
                    unexpected.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for thread in threads:
                thread.start()
            started.wait()
            (handle if target == "client" else policy).close()
            for thread in threads:
                thread.join(60)
                self.assertFalse(thread.is_alive())
            self.assertEqual(unexpected, [])
            policy.close()
            handle.close()


if __name__ == "__main__":
    unittest.main()
