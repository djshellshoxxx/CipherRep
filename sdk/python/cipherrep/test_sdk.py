"""Unit and 107-fixture conformance tests for the CipherRep Python C-ABI binding."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_PYTHON_ROOT = Path(__file__).resolve().parents[1]
if str(_PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(_PYTHON_ROOT))

import cipherrep as cr  # noqa: E402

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
        with cr.init(default_config()) as handle:
            with self.assertRaises(cr.InvalidInputError):
                cr.negotiate_version(handle, True, 0, [])  # type: ignore[arg-type]
            with self.assertRaises(cr.InvalidInputError):
                cr.negotiate_version(handle, cr.MAX_SAFE_INT + 1, 0, [])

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

    def test_conformance_matches_all_107_fixtures(self) -> None:
        files = sorted(
            p for p in FIXTURES_DIR.rglob("*.json") if "schema" not in p.relative_to(FIXTURES_DIR).parts
        )
        self.assertEqual(len(files), 107)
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
