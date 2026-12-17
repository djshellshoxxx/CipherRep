"""Unit and 144-fixture conformance tests for the CipherRep Python C-ABI binding."""

from __future__ import annotations

import ctypes
import json
import sys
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

    def test_conformance_matches_all_144_fixtures(self) -> None:
        files = sorted(
            p for p in FIXTURES_DIR.rglob("*.json") if "schema" not in p.relative_to(FIXTURES_DIR).parts
        )
        self.assertEqual(len(files), 144)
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


if __name__ == "__main__":
    unittest.main()
