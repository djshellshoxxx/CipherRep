"""Runs tests/sdk-parity/vectors.json through the Python binding over the C ABI.

An unknown op or member fails the run, so a case cannot be half-read by one target.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_PYTHON_ROOT = Path(__file__).resolve().parents[1]
if str(_PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(_PYTHON_ROOT))

import cipherrep as cr  # noqa: E402

VECTORS = Path(__file__).resolve().parents[3] / "tests" / "sdk-parity" / "vectors.json"


def members(value: dict, *allowed: str) -> dict:
    unknown = set(value) - set(allowed)
    if unknown:
        raise AssertionError(f"unknown member(s) {sorted(unknown)}")
    return value


def client(config: dict) -> cr.ClientHandle:
    c = members(config, "supportedMajor", "knownCriticalFields", "capabilities", "maxInputBytes", "maxListLength")
    return cr.init(
        cr.ClientConfig(
            supported_major=c["supportedMajor"],
            known_critical_fields=c["knownCriticalFields"],
            capabilities=c["capabilities"],
            limits=cr.ResourceLimits(c["maxInputBytes"], c["maxListLength"]),
        )
    )


def binding(value: dict) -> cr.PresentedBinding:
    v = members(value, "policyId", "domainId", "suiteId", "audienceId")
    return cr.PresentedBinding(v["policyId"], v["domainId"], v["suiteId"], v["audienceId"])


def freshness(value: dict) -> cr.FreshnessPresentation:
    v = members(value, "issuedAt", "expiresAt", "snapshotTime", "challengeId")
    return cr.FreshnessPresentation(v["issuedAt"], v["expiresAt"], v["snapshotTime"], v["challengeId"])


def pipeline(value: dict) -> cr.PipelineInput:
    v = members(value, "version", "presentedBinding", "presentation", "now", "lifecycleTraces", "ratings")
    version = members(v["version"], "major", "minor", "criticalFields")
    traces = [members(t, "machine", "events") for t in v["lifecycleTraces"]]
    return cr.PipelineInput(
        version=cr.VersionClaim(version["major"], version["minor"], version["criticalFields"]),
        presented_binding=binding(v["presentedBinding"]),
        presentation=freshness(v["presentation"]),
        now=v["now"],
        ratings=v["ratings"],
        lifecycle_traces=[cr.PipelineLifecycleTrace(t["machine"], t["events"]) for t in traces],
    )


def verdict(result: cr.VerificationResult) -> dict:
    if not result.mock or result.authorizes_claim:
        raise AssertionError("result is not marked mock")
    return {
        "status": result.status.value,
        "reason": result.reason.value if result.reason else None,
        "checksPassed": list(result.checks_passed),
        "policyId": result.policy_id,
    }


def run(handle: cr.ClientHandle, op: str, data: dict, policy: cr.PolicyHandle | None) -> dict:
    if op == "negotiate_version":
        v = members(data, "major", "minor", "criticalFields")
        return verdict(cr.negotiate_version(handle, v["major"], v["minor"], v["criticalFields"]))
    if op == "load_policy":
        with cr.load_policy(handle, members(data, "document")["document"]) as loaded:
            return {
                "policyId": loaded.policy_id,
                "domainId": loaded.domain_id,
                "audienceId": loaded.audience_id,
                "allowedSuites": list(loaded.allowed_suites),
                "threshold": loaded.threshold,
                "minimumCount": loaded.minimum_count,
                "maxSnapshotAge": loaded.max_snapshot_age,
            }
    if op == "evaluate_policy":
        return verdict(cr.evaluate_policy(handle, policy, members(data, "ratings")["ratings"]))
    if op == "check_policy_binding":
        return verdict(cr.check_policy_binding(handle, policy, binding(data)))
    if op == "check_freshness":
        v = members(data, "presentation", "now", "seenChallenges")
        return verdict(
            cr.check_freshness(handle, policy, freshness(v["presentation"]), v["now"], v["seenChallenges"])
        )
    if op == "lifecycle_apply_event":
        v = members(data, "machine", "currentState", "event")
        result = cr.lifecycle_apply_event(handle, cr.LifecycleEvent(v["machine"], v["currentState"], v["event"]))
        return {"nextState": result.next_state, "idempotentReplay": result.idempotent_replay}
    if op == "lifecycle_replay":
        v = members(data, "machine", "events")
        result = cr.lifecycle_replay(handle, v["machine"], v["events"])
        return {
            "status": result.status.value,
            "reason": result.reason.value if result.reason else None,
            "finalState": result.final_state,
        }
    if op == "evaluate_pipeline":
        v = members(data, "input", "seenChallenges")
        return verdict(cr.evaluate_pipeline(handle, policy, pipeline(v["input"]), v["seenChallenges"]))
    if op == "evaluate_retention":
        v = members(data, "recordClass", "policy", "sentAt", "readAt", "now", "requestedAction")
        p = members(v["policy"], "mode", "ttl")
        result = cr.evaluate_retention(
            handle,
            cr.RetentionInput(
                record_class=v["recordClass"],
                policy=cr.ExpiryPolicy(p["mode"], p.get("ttl")),
                sent_at=v["sentAt"],
                read_at=v.get("readAt"),
                now=v["now"],
                requested_action=v["requestedAction"],
            ),
        )
        if not result.mock:
            raise AssertionError("result is not marked mock")
        return {
            "status": result.status.value,
            "reason": result.reason.value if result.reason else None,
            "state": result.state.value if result.state else None,
        }
    if op == "evaluate_diversity":
        v = members(data, "contributions", "policy")
        rows = [members(r, "counterpartyId", "rating", "provenance") for r in v["contributions"]]
        p = members(
            v["policy"],
            "minUniqueCounterparties",
            "repeatK",
            "minRepeatCounterparties",
            "perCounterpartyCap",
            "minSaturatedDepth",
            "minTotalRatings",
        )
        result = cr.evaluate_diversity(
            handle,
            [cr.DiversityContribution(r["counterpartyId"], r["rating"], r["provenance"]) for r in rows],
            cr.DiversityPolicy(
                min_unique_counterparties=p["minUniqueCounterparties"],
                repeat_k=p["repeatK"],
                min_repeat_counterparties=p["minRepeatCounterparties"],
                per_counterparty_cap=p["perCounterpartyCap"],
                min_saturated_depth=p["minSaturatedDepth"],
                min_total_ratings=p["minTotalRatings"],
            ),
        )
        if not result.mock:
            raise AssertionError("result is not marked mock")
        return {
            "status": result.status.value,
            "reason": result.reason.value if result.reason else None,
            "uniqueCounterparties": result.unique_counterparties,
            "repeatCounterparties": result.repeat_counterparties,
            "saturatedDepth": result.saturated_depth,
            "totalRatings": result.total_ratings,
        }
    if op == "verify_presentation":
        members(data)
        blocked = cr.PresentationInput(b"\x00", b"\x00", "a", cr.SnapshotRef("s", 0, "v"), 0)
        return verdict(cr.verify_presentation(handle, policy, blocked))
    if op == "validate_credential":
        members(data)
        return verdict(cr.validate_credential(handle, cr.CredentialInput(b"\x00")))
    raise AssertionError(f"unknown op {op}")


class SharedParityTests(unittest.TestCase):
    def test_shared_vectors(self) -> None:
        file = members(json.loads(VECTORS.read_text(encoding="utf-8")), "format", "status", "caseCount", "cases")
        self.assertEqual(file["format"], "cipherrep.sdk-parity.v0")
        # Loads case policies, so that case limits apply only to the operation under test.
        loader = client(
            {
                "supportedMajor": 1,
                "knownCriticalFields": [],
                "capabilities": [],
                "maxInputBytes": 65536,
                "maxListLength": 256,
            }
        )
        self.addCleanup(loader.close)
        executed = skipped = 0
        for case in file["cases"]:
            members(case, "id", "op", "client", "policy", "input", "expect", "notExpressible")
            if "python" in members(case.get("notExpressible", {}), "rust", "python", "go", "wasm"):
                skipped += 1
                continue
            executed += 1
            with self.subTest(case["id"]), client(case["client"]) as handle:
                policy = cr.load_policy(loader, json.dumps(case["policy"])) if "policy" in case else None
                try:
                    actual = run(handle, case["op"], case["input"], policy)
                except cr.CipherRepError as error:
                    actual = {"error": error.code.value}
                    if error.blocked_by:
                        actual["blockedBy"] = list(error.blocked_by)
                finally:
                    if policy is not None:
                        policy.close()
                self.assertEqual(actual, case["expect"])
        self.assertEqual(executed + skipped, file["caseCount"])


if __name__ == "__main__":
    unittest.main()
