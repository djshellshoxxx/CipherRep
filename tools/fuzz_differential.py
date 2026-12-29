#!/usr/bin/env python3
"""Cross-language differential fuzzer across Python, Node, and Rust evaluators (stdlib only).

MOD-11 robustness harness (NONCRYPTOGRAPHIC mock profiles only). Generates deterministic
randomized valid, boundary, and adversarial malformed fixture files across ALL 9 profiles:
  - R0-arithmetic
  - P06-version-gate
  - P02-policy-binding
  - P02-freshness
  - P05-lifecycle
  - P10-pipeline
  - CR-COM-retention
  - P11-diversity-confidence
  - P13-claim-scope

Runs Python (`tools/check_fixtures.py --list`), Node (`tools/check_fixtures.mjs --list`),
and Rust (`cipherrep-conformance --json`) over the generated corpus and asserts:
  1. 100% exact 3-way `(status, reason, final_state)` agreement on every case.
  2. Non-overclaim invariant: all 8 non-R0 profiles (`profile != R0-arithmetic`) NEVER emit `VALID`.
  3. Raw lexical strict I-JSON rejections (`-0`, duplicate keys, lone surrogates, `1e0`) and `__proto__`/`constructor` keys agree 3-way.
  3. Zero parse errors, missing cases, or evaluator errors.

On ANY divergence, prints the exact minimal reproducer JSON and exits 1 (fail closed).

Usage: fuzz_differential.py [--cases N] [--seed S] [--rust-bin PATH]
Exit: 0 all cases agree; 1 divergence or non-overclaim violation; 2 setup/usage error.
"""

from __future__ import annotations

import argparse
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import check_fixtures as cf  # noqa: E402
import compare_evaluators as ce  # noqa: E402

SAFE_MAX = cf.SAFE_MAX
DEFAULT_CASES = 500
DEFAULT_SEED = 20261221

PROFILES = (
    "R0-arithmetic",
    "P06-version-gate",
    "P02-policy-binding",
    "P02-freshness",
    "P05-lifecycle",
    "P10-pipeline",
    "CR-COM-retention",
    "P11-diversity-confidence",
    "P13-claim-scope",
)


class SetupError(Exception):
    """Setup or environment error (exit 2)."""


def _rand_ident(rng: random.Random) -> str:
    pool = (
        "alpha",
        "beta-1",
        "suite-a",
        "suite-b",
        "verifier-1",
        "market-trade-v1",
        "marketplace.trade",
        "Alpha",
        " alpha",
        "alpha ",
        "caf\u00e9",
        "cafe\u0301",
        "__proto__",
        "constructor",
        "toString",
        "x",
    )
    if rng.random() < 0.75:
        return rng.choice(pool)
    length = rng.randint(1, 12)
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789-_.") for _ in range(length))


def _rand_bad_val(rng: random.Random):
    return rng.choice([
        None,
        True,
        False,
        "",
        "not-an-int",
        "123",
        1.5,
        -0.5,
        -1,
        -SAFE_MAX,
        SAFE_MAX,
        [],
        {},
        [""],
        [None],
        [True],
    ])


def _gen_r0(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    if mode == 0:
        # Valid pass
        t = rng.randint(0, 100)
        m = rng.randint(1, 10)
        n = rng.randint(m, m + 10)
        ratings = [rng.randint(t, 100) for _ in range(n)]
        return {"ratings": ratings, "threshold": t, "minimum_count": m}
    if mode == 1:
        # Boundary pass/fail near T*N or M
        t = rng.choice([0, 1, 50, 90, 100])
        m = rng.randint(1, 6)
        n = rng.choice([0, max(1, m - 1), m, m + 1])
        ratings = [t] * n
        if n > 0 and t > 0 and rng.random() < 0.5:
            ratings[-1] = t - 1
        return {"ratings": ratings, "threshold": t, "minimum_count": m}
    if mode == 2:
        # Random valid-typed out-of-range or semantic values
        t = rng.choice([-1, 0, 50, 100, 101])
        m = rng.choice([-1, 0, 1, 3, 5])
        n = rng.randint(0, 8)
        ratings = [rng.choice([-1, 0, 50, 100, 101]) for _ in range(n)]
        return {"ratings": ratings, "threshold": t, "minimum_count": m}
    # Adversarial malformed
    inp = {
        "ratings": rng.choice([[90, 90], [], _rand_bad_val(rng), [90, _rand_bad_val(rng)]]),
        "threshold": rng.choice([50, _rand_bad_val(rng)]),
        "minimum_count": rng.choice([1, _rand_bad_val(rng)]),
    }
    if rng.random() < 0.25 and inp:
        inp.pop(rng.choice(list(inp.keys())))
    return inp


def _gen_p06(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    known = [_rand_ident(rng) for _ in range(rng.randint(0, 3))]
    local_major = rng.choice([0, 1, 2, SAFE_MAX])
    if mode == 0:
        crit = rng.sample(known, k=rng.randint(0, len(known)))
        loc = {"major": local_major}
        if rng.random() < 0.8:
            loc["known_critical"] = known
        return {
            "local": loc,
            "message": {"major": local_major, "minor": rng.choice([0, 1, 9, SAFE_MAX]), "critical": crit},
        }
    if mode == 1:
        # Semantic version / critical mismatches & precedence
        msg_major = rng.choice([local_major, 0, 1, 2, 3])
        crit = known + (["unknown-ext"] if rng.random() < 0.6 else [])
        return {
            "local": {"major": local_major, "known_critical": known},
            "message": {"major": msg_major, "minor": rng.randint(0, 5), "critical": crit},
        }
    # Adversarial malformed
    loc = {
        "major": rng.choice([1, _rand_bad_val(rng)]),
        "known_critical": rng.choice([[], ["ext"], _rand_bad_val(rng)]),
    }
    if rng.random() < 0.2:
        loc.pop("known_critical", None)
    elif rng.random() < 0.2:
        loc.pop("major", None)
    msg = {
        "major": rng.choice([1, _rand_bad_val(rng)]),
        "minor": rng.choice([0, _rand_bad_val(rng)]),
        "critical": rng.choice([[], ["ext"], _rand_bad_val(rng)]),
    }
    if rng.random() < 0.2:
        msg.pop(rng.choice(list(msg.keys())))
    if rng.random() < 0.15:
        return {"local": _rand_bad_val(rng), "message": msg}
    return {"local": loc, "message": msg}


def _gen_p02_policy(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    pid = _rand_ident(rng)
    did = _rand_ident(rng)
    aid = _rand_ident(rng)
    suites = [_rand_ident(rng) for _ in range(rng.randint(1, 3))]
    if mode == 0:
        return {
            "verifier": {
                "policy_id": pid,
                "domain_id": did,
                "audience_id": aid,
                "allowed_suites": suites,
            },
            "presentation": {
                "policy_id": pid,
                "domain_id": did,
                "suite_id": rng.choice(suites),
                "audience_id": aid,
            },
        }
    if mode == 1:
        # Mismatch / subtle identifier difference / empty allowlist
        if rng.random() < 0.25:
            suites = []
        return {
            "verifier": {
                "policy_id": pid,
                "domain_id": did,
                "audience_id": aid,
                "allowed_suites": suites,
            },
            "presentation": {
                "policy_id": pid if rng.random() < 0.5 else _rand_ident(rng),
                "domain_id": did if rng.random() < 0.5 else _rand_ident(rng),
                "suite_id": rng.choice(suites) if (suites and rng.random() < 0.5) else _rand_ident(rng),
                "audience_id": aid if rng.random() < 0.5 else _rand_ident(rng),
            },
        }
    # Adversarial malformed
    ver = {
        "policy_id": rng.choice([pid, _rand_bad_val(rng)]),
        "domain_id": rng.choice([did, _rand_bad_val(rng)]),
        "audience_id": rng.choice([aid, _rand_bad_val(rng)]),
        "allowed_suites": rng.choice([suites, [], _rand_bad_val(rng)]),
    }
    pres = {
        "policy_id": rng.choice([pid, _rand_bad_val(rng)]),
        "domain_id": rng.choice([did, _rand_bad_val(rng)]),
        "suite_id": rng.choice([suites[0], _rand_bad_val(rng)]),
        "audience_id": rng.choice([aid, _rand_bad_val(rng)]),
    }
    if rng.random() < 0.2:
        ver.pop(rng.choice(list(ver.keys())))
    if rng.random() < 0.2:
        pres.pop(rng.choice(list(pres.keys())))
    return {"verifier": ver, "presentation": pres}


def _gen_p02_freshness(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    if mode == 0:
        iat = rng.randint(0, 10_000)
        exp = iat + rng.randint(1, 5_000)
        now = rng.randint(iat, exp - 1)
        maxage = rng.randint(0, 2_000)
        snap = rng.randint(max(0, now - maxage), now)
        cid = _rand_ident(rng)
        seen = [_rand_ident(rng) for _ in range(rng.randint(0, 3))]
        seen = [s for s in seen if s != cid]
        return {
            "now": now,
            "verifier": {"max_snapshot_age": maxage, "seen_challenges": seen},
            "presentation": {
                "issued_at": iat,
                "expires_at": exp,
                "snapshot_time": snap,
                "challenge_id": cid,
            },
        }
    if mode == 1:
        # Exact boundaries & SAFE_MAX ticks & precedence
        if rng.random() < 0.2:
            iat = SAFE_MAX - 100
            exp = SAFE_MAX - 1
            now = rng.choice([iat, iat - 1, exp - 1, exp])
            snap = rng.choice([now, now - 10, now + 1])
            maxage = rng.choice([0, 10, SAFE_MAX])
        else:
            iat = 1000
            exp = rng.choice([999, 1000, 2000, 2000, 2000])
            now = rng.choice([999, 1000, 1500, 1999, 2000, 2500])
            snap = rng.choice([900, 1400, 1399, 1500, 1501])
            maxage = rng.choice([0, 100])
        cid = rng.choice(["c-new", "c-old"])
        seen = rng.choice([[], ["c-old"], ["x", "c-old"]])
        return {
            "now": now,
            "verifier": {"max_snapshot_age": maxage, "seen_challenges": seen},
            "presentation": {
                "issued_at": iat,
                "expires_at": exp,
                "snapshot_time": snap,
                "challenge_id": cid,
            },
        }
    # Adversarial malformed
    ver = {
        "max_snapshot_age": rng.choice([100, _rand_bad_val(rng)]),
        "seen_challenges": rng.choice([[], ["c-1"], _rand_bad_val(rng)]),
    }
    pres = {
        "issued_at": rng.choice([1000, _rand_bad_val(rng)]),
        "expires_at": rng.choice([1000, 2000, _rand_bad_val(rng)]),
        "snapshot_time": rng.choice([1000, _rand_bad_val(rng)]),
        "challenge_id": rng.choice(["c-1", _rand_bad_val(rng)]),
    }
    return {
        "now": rng.choice([1500, _rand_bad_val(rng)]),
        "verifier": ver if rng.random() > 0.1 else _rand_bad_val(rng),
        "presentation": pres if rng.random() > 0.1 else _rand_bad_val(rng),
    }


def _gen_p05_lifecycle(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    auth_events = ["issued", "consumed", "expired", "revoked"]
    contrib_events = ["validated", "included", "rejected", "superseded", "revoked"]
    if mode == 0:
        if rng.random() < 0.5:
            traces = [
                [],
                ["issued"],
                ["issued", "consumed"],
                ["issued", "expired"],
                ["issued", "revoked"],
            ]
            return {"machine": "authorization", "events": rng.choice(traces)}
        traces = [
            [],
            ["validated"],
            ["validated", "included"],
            ["validated", "rejected"],
            ["validated", "included", "superseded"],
            ["validated", "included", "revoked"],
        ]
        return {"machine": "contribution", "events": rng.choice(traces)}
    if mode == 1:
        # Valid event vocabularies in random/invalid transition orders (incl double consume)
        if rng.random() < 0.5:
            ev = [rng.choice(auth_events) for _ in range(rng.randint(1, 4))]
            if rng.random() < 0.4:
                ev = ["issued", "consumed", "consumed"]
            return {"machine": "authorization", "events": ev}
        ev = [rng.choice(contrib_events) for _ in range(rng.randint(1, 4))]
        return {"machine": "contribution", "events": ev}
    # Adversarial malformed (initial state names as events, unknown machine/event, wrong types)
    machine = rng.choice(["authorization", "contribution", "snapshot", "unknown", _rand_bad_val(rng)])
    ev_pool = auth_events + contrib_events + ["created", "submitted", "bogus", "", 1, None]
    events = rng.choice([
        [rng.choice(ev_pool) for _ in range(rng.randint(1, 3))],
        _rand_bad_val(rng),
    ])
    return {"machine": machine, "events": events}


def _gen_p10_pipeline(rng: random.Random) -> dict:
    ver = _gen_p06(rng) if rng.random() < 0.6 else {
        "local": {"major": 1, "known_critical": ["policy-id", "audience"]},
        "message": {"major": 1, "minor": 0, "critical": ["policy-id"]},
    }
    pol = _gen_p02_policy(rng) if rng.random() < 0.6 else {
        "verifier": {
            "policy_id": "market-trade-v1",
            "domain_id": "marketplace.trade",
            "allowed_suites": ["suite-a"],
            "audience_id": "verifier-1",
        },
        "presentation": {
            "policy_id": "market-trade-v1",
            "domain_id": "marketplace.trade",
            "suite_id": "suite-a",
            "audience_id": "verifier-1",
        },
    }
    fr = _gen_p02_freshness(rng) if rng.random() < 0.6 else {
        "now": 1500,
        "verifier": {"max_snapshot_age": 100, "seen_challenges": ["c-old"]},
        "presentation": {
            "issued_at": 1000,
            "expires_at": 2000,
            "snapshot_time": 1450,
            "challenge_id": "c-new",
        },
    }
    arith = _gen_r0(rng) if rng.random() < 0.6 else {
        "ratings": [95, 90, 85],
        "threshold": 90,
        "minimum_count": 3,
    }
    inp: dict = {
        "version": ver,
        "policy": pol,
        "freshness": fr,
        "arithmetic": arith,
    }
    lc_choice = rng.randrange(4)
    if lc_choice == 1:
        inp["lifecycle"] = []
    elif lc_choice == 2:
        inp["lifecycle"] = [_gen_p05_lifecycle(rng) for _ in range(rng.randint(1, 2))]
    elif lc_choice == 3:
        inp["lifecycle"] = _rand_bad_val(rng)

    # Occasional unknown extra key or missing sub-object to test strict only_keys
    if rng.random() < 0.12:
        inp["unexpected_extra"] = True
    elif rng.random() < 0.1 and isinstance(inp.get("arithmetic"), dict):
        inp["arithmetic"]["extra_field"] = 1
    elif rng.random() < 0.08:
        inp.pop(rng.choice(["version", "policy", "freshness", "arithmetic"]))
    return inp


def _gen_retention(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    if mode == 0:
        # Valid non-encoding cases
        rc = rng.choice(["conversational_message", "reputation_evidence"])
        if rc == "reputation_evidence":
            pol = {"mode": "no_expiry"} if rng.random() < 0.7 else {"mode": "after_send", "ttl": 10}
            act = rng.choice(["evaluate", "purge"])
            sent = rng.randint(0, 10_000)
            now = sent + rng.randint(0, 5_000)
            inp = {"record_class": rc, "policy": pol, "sent_at": sent, "now": now, "requested_action": act}
            if rng.random() < 0.4:
                inp["read_at"] = rng.choice([None, rng.randint(sent, now)])
            return inp
        pol_mode = rng.choice(["no_expiry", "after_send", "after_read"])
        sent = rng.randint(0, 10_000)
        ttl = rng.randint(0, 500)
        read_at = None if (pol_mode == "after_read" and rng.random() < 0.3) else sent + rng.randint(0, 200)
        base = read_at if (pol_mode == "after_read" and read_at is not None) else sent
        now = base + ttl + rng.choice([-1, 0, 1, 50])
        if now < sent:
            now = sent
        if read_at is not None and read_at > now:
            read_at = now
        pol = {"mode": "no_expiry"} if pol_mode == "no_expiry" else {"mode": pol_mode, "ttl": ttl}
        act = rng.choice(["evaluate", "purge"])
        inp = {"record_class": rc, "policy": pol, "sent_at": sent, "now": now, "requested_action": act}
        if read_at is not None or rng.random() < 0.5:
            inp["read_at"] = read_at
        return inp
    if mode == 1:
        # SAFE_MAX boundary no-wrap & exact boundary checks
        pol_mode = rng.choice(["after_send", "after_read", "no_expiry"])
        pol = {"mode": "no_expiry"} if pol_mode == "no_expiry" else {"mode": pol_mode, "ttl": 100}
        return {
            "record_class": rng.choice(["conversational_message", "reputation_evidence"]),
            "policy": pol,
            "sent_at": SAFE_MAX,
            "read_at": rng.choice([None, SAFE_MAX]),
            "now": SAFE_MAX,
            "requested_action": rng.choice(["evaluate", "purge"]),
        }
    # Adversarial malformed & out-of-range
    pol = rng.choice([
        {"mode": "no_expiry"},
        {"mode": "no_expiry", "ttl": 10},
        {"mode": "after_send"},
        {"mode": "after_send", "ttl": -1},
        {"mode": "after_read", "ttl": _rand_bad_val(rng)},
        {"mode": "unknown", "ttl": 5},
        {"mode": "after_send", "ttl": 5, "extra": 1},
        _rand_bad_val(rng),
    ])
    inp = {
        "record_class": rng.choice(["conversational_message", "reputation_evidence", "other", _rand_bad_val(rng)]),
        "policy": pol,
        "sent_at": rng.choice([1000, -1, _rand_bad_val(rng)]),
        "read_at": rng.choice([None, 999, 1000, 1500, 2001, _rand_bad_val(rng)]),
        "now": rng.choice([999, 1000, 2000, _rand_bad_val(rng)]),
        "requested_action": rng.choice(["evaluate", "purge", "delete", _rand_bad_val(rng)]),
    }
    if rng.random() < 0.15:
        inp["extra"] = 1
    elif rng.random() < 0.15:
        inp.pop(rng.choice(list(inp.keys())))
    return inp


def _gen_p11_diversity(rng: random.Random) -> dict:
    mode = rng.randrange(4)
    provs = ("native", "imported", "legacy", "external", "wrapped")
    if mode == 0:
        # Valid passing native distribution (U, R_k, D, T all satisfied -> CONTINUE)
        u_count = rng.randint(1, 5)
        repeat_k = rng.randint(2, 3)
        cap = rng.randint(1, 4)
        contribs = []
        r_count = 0
        sat_depth = 0
        for i in range(u_count):
            cp = f"cp-{i}"
            cnt = rng.randint(1, cap + 2)
            if cnt >= repeat_k:
                r_count += 1
            sat_depth += min(cnt, cap)
            for _ in range(cnt):
                contribs.append({
                    "counterparty_id": cp,
                    "rating": rng.choice([0, 50, 90, 100, rng.randint(0, 100)]),
                    "provenance": "native",
                })
        return {
            "policy": {
                "min_unique_counterparties": rng.randint(1, u_count),
                "repeat_k": repeat_k,
                "min_repeat_counterparties": rng.randint(0, r_count),
                "per_counterparty_cap": cap,
                "min_saturated_depth": rng.randint(1, sat_depth),
                "min_total_ratings": rng.randint(1, len(contribs)),
            },
            "contributions": contribs,
        }
    if mode == 1:
        # Boundary / concentrated / broad-shallow / opaque IDs / non-native eligibility
        sub = rng.randrange(4)
        policy = {
            "min_unique_counterparties": rng.choice([1, 2, 3, 5, SAFE_MAX]),
            "repeat_k": rng.choice([2, 3, SAFE_MAX]),
            "min_repeat_counterparties": rng.choice([0, 1, 2, 3]),
            "per_counterparty_cap": rng.choice([1, 2, 3, 5]),
            "min_saturated_depth": rng.choice([1, 3, 5, 10]),
            "min_total_ratings": rng.choice([1, 3, 6, 12]),
        }
        if sub == 0:
            # Non-native provenance mixed into otherwise valid contributions
            contribs = [
                {"counterparty_id": "cp-a", "rating": 90, "provenance": "native"},
                {"counterparty_id": "cp-b", "rating": 80, "provenance": rng.choice(provs[1:])},
            ]
        elif sub == 1:
            # Opaque counterparty IDs (case, whitespace, Unicode NFC vs NFD)
            cps = ["Alice", "alice", " Alice", "Alice ", "caf\u00e9", "cafe\u0301"]
            contribs = [
                {"counterparty_id": rng.choice(cps), "rating": rng.choice([0, 50, 100]), "provenance": "native"}
                for _ in range(rng.randint(1, 8))
            ]
        elif sub == 2:
            # Concentrated single counterparty or empty contributions
            n = rng.choice([0, 1, 8])
            contribs = [{"counterparty_id": "cp-only", "rating": 95, "provenance": "native"} for _ in range(n)]
        else:
            # Broad shallow or mixed counts
            contribs = [
                {
                    "counterparty_id": _rand_ident(rng),
                    "rating": rng.randint(0, 100),
                    "provenance": rng.choice(["native", "native", "native", rng.choice(provs)]),
                }
                for _ in range(rng.randint(1, 10))
            ]
        return {"policy": policy, "contributions": contribs}
    if mode == 2:
        # Valid-typed encoding errors and encoding-before-eligibility precedence
        policy = {
            "min_unique_counterparties": rng.choice([0, -1, 1, 2]),
            "repeat_k": rng.choice([0, 1, -2, 2]),
            "min_repeat_counterparties": rng.choice([-1, 0, 1]),
            "per_counterparty_cap": rng.choice([0, -1, 2]),
            "min_saturated_depth": rng.choice([0, -1, 1]),
            "min_total_ratings": rng.choice([0, -1, 1]),
        }
        contribs = [
            {
                "counterparty_id": rng.choice(["", "cp-1"]),
                "rating": rng.choice([-1, 0, 100, 101]),
                "provenance": rng.choice(["native", "imported", "Native", "csv", ""]),
            }
            for _ in range(rng.randint(1, 3))
        ]
        return {"policy": policy, "contributions": contribs}
    # Adversarial malformed: wrong types, missing keys, extra keys
    policy: object = {
        "min_unique_counterparties": rng.choice([1, _rand_bad_val(rng)]),
        "repeat_k": rng.choice([2, _rand_bad_val(rng)]),
        "min_repeat_counterparties": rng.choice([0, _rand_bad_val(rng)]),
        "per_counterparty_cap": rng.choice([2, _rand_bad_val(rng)]),
        "min_saturated_depth": rng.choice([1, _rand_bad_val(rng)]),
        "min_total_ratings": rng.choice([1, _rand_bad_val(rng)]),
    }
    if isinstance(policy, dict) and rng.random() < 0.2:
        policy["extra_pol"] = 1
    elif isinstance(policy, dict) and rng.random() < 0.2:
        policy.pop(rng.choice(list(policy.keys())))
    elif rng.random() < 0.15:
        policy = _rand_bad_val(rng)
    item: object = {
        "counterparty_id": rng.choice(["cp-1", _rand_bad_val(rng)]),
        "rating": rng.choice([90, _rand_bad_val(rng)]),
        "provenance": rng.choice(["native", "external", _rand_bad_val(rng)]),
    }
    if isinstance(item, dict) and rng.random() < 0.2:
        item["extra_item"] = True
    elif isinstance(item, dict) and rng.random() < 0.2:
        item.pop(rng.choice(list(item.keys())))
    contribs: object = rng.choice([[item], [], _rand_bad_val(rng)])
    inp: dict = {"policy": policy, "contributions": contribs}
    if rng.random() < 0.15:
        inp[rng.choice(["extra_top", "__proto__", "constructor"])] = 1
    elif rng.random() < 0.15:
        inp.pop(rng.choice(list(inp.keys())))
    return inp


def _rand_hex(rng: random.Random, lo: int, hi: int) -> str:
    n = rng.randint(lo, hi)
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _gen_p13_claim_scope(rng: random.Random) -> dict:
    mode = rng.randint(0, 3)
    provs = ("imported", "legacy", "external", "wrapped")
    if mode in (0, 1):
        # Well-formed semantic cases covering all 5 semantic outcomes:
        # sub=0: CONTINUE, sub=1: INVALID_ELIGIBILITY, sub=2: POLICY_MISMATCH,
        # sub=3: DUPLICATE_AUTHORIZATION, sub=4: AGGREGATE_MISMATCH.
        sub = 0 if mode == 0 else rng.randint(1, 4)
        dom = _rand_ident(rng)
        pol = _rand_ident(rng)
        ep = _rand_ident(rng)
        issuers = [_rand_ident(rng) for _ in range(rng.randint(1, 3))]
        n = rng.randint(2, 5) if sub in (3, 4) else rng.randint(0, 5)
        if sub in (1, 2) and n == 0:
            n = 1
        contribs = [
            {
                "domain_id": dom,
                "policy_id": pol,
                "epoch_id": ep,
                "issuer_id": rng.choice(issuers),
                "auth_ref": f"auth-{idx}",
                "provenance": "native",
                "contribution_digest": _rand_hex(rng, 16, 64),
            }
            for idx in range(n)
        ]
        if sub == 1:
            contribs[rng.randrange(n)]["provenance"] = rng.choice(provs)
        elif sub == 2:
            if rng.random() < 0.25:
                issuers = []
            else:
                target = contribs[rng.randrange(n)]
                field = rng.choice(["domain_id", "policy_id", "epoch_id", "issuer_id"])
                target[field] = target[field] + "-mismatch"
        elif sub == 3:
            contribs[1]["auth_ref"] = contribs[0]["auth_ref"]
        computed = cf._mock_claim_scope_digest(contribs) or ("0" * 16)
        exp_cnt = len(contribs)
        exp_dig = computed
        if sub == 4:
            if rng.random() < 0.5:
                exp_cnt = len(contribs) + rng.choice([1, 2])
            else:
                exp_dig = "0" * 16 if computed != "0" * 16 else "1" * 16
        return {
            "declared": {
                "domain_id": dom,
                "policy_id": pol,
                "epoch_id": ep,
                "accepted_issuers": issuers,
                "expected_count": exp_cnt,
                "expected_digest": exp_dig,
            },
            "contributions": contribs,
        }
    if mode == 2:
        # Encoding errors mixed with semantic failures to exercise precedence.
        contribs = [
            {
                "domain_id": rng.choice(["", "dom-a", "dom-b"]),
                "policy_id": rng.choice(["", "pol-a"]),
                "epoch_id": rng.choice(["", "ep-1"]),
                "issuer_id": rng.choice(["", "iss-1"]),
                "auth_ref": rng.choice(["", "auth-0"]),
                "provenance": rng.choice(["native", "imported", "Native", "csv", ""]),
                "contribution_digest": rng.choice([_rand_hex(rng, 16, 64), "ABCDEF0123456789", "0123456789abcde", "0" * 65]),
            }
            for _ in range(rng.randint(1, 3))
        ]
        return {
            "declared": {
                "domain_id": rng.choice(["", "dom-a"]),
                "policy_id": rng.choice(["", "pol-a"]),
                "epoch_id": rng.choice(["", "ep-1"]),
                "accepted_issuers": rng.choice([[], ["iss-1"], ["iss-1", ""]]),
                "expected_count": rng.choice([-1, 0, 2, 2**32]),
                "expected_digest": rng.choice([_rand_hex(rng, 16, 16), "ABCDEF0123456789", "0123456789abcde", "0" * 17]),
            },
            "contributions": contribs,
        }
    # Adversarial malformed: wrong types, missing keys, extra keys.
    decl: object = {
        "domain_id": rng.choice(["dom-a", _rand_bad_val(rng)]),
        "policy_id": rng.choice(["pol-a", _rand_bad_val(rng)]),
        "epoch_id": rng.choice(["ep-1", _rand_bad_val(rng)]),
        "accepted_issuers": rng.choice([["iss-1"], _rand_bad_val(rng)]),
        "expected_count": rng.choice([1, _rand_bad_val(rng)]),
        "expected_digest": rng.choice([_rand_hex(rng, 16, 16), _rand_bad_val(rng)]),
    }
    if isinstance(decl, dict) and rng.random() < 0.2:
        decl["extra_decl"] = 1
    elif isinstance(decl, dict) and rng.random() < 0.2:
        decl.pop(rng.choice(list(decl.keys())))
    elif rng.random() < 0.15:
        decl = _rand_bad_val(rng)
    item: object = {
        "domain_id": rng.choice(["dom-a", _rand_bad_val(rng)]),
        "policy_id": rng.choice(["pol-a", _rand_bad_val(rng)]),
        "epoch_id": rng.choice(["ep-1", _rand_bad_val(rng)]),
        "issuer_id": rng.choice(["iss-1", _rand_bad_val(rng)]),
        "auth_ref": rng.choice(["auth-0", _rand_bad_val(rng)]),
        "provenance": rng.choice(["native", "legacy", _rand_bad_val(rng)]),
        "contribution_digest": rng.choice([_rand_hex(rng, 16, 32), _rand_bad_val(rng)]),
    }
    if isinstance(item, dict) and rng.random() < 0.2:
        item["extra_item"] = True
    elif isinstance(item, dict) and rng.random() < 0.2:
        item.pop(rng.choice(list(item.keys())))
    contribs: object = rng.choice([[item], [], _rand_bad_val(rng)])
    inp: dict = {"declared": decl, "contributions": contribs}
    if rng.random() < 0.15:
        inp[rng.choice(["extra_top", "__proto__", "constructor"])] = 1
    elif rng.random() < 0.15:
        inp.pop(rng.choice(list(inp.keys())))
    return inp


GENERATORS = {
    "R0-arithmetic": _gen_r0,
    "P06-version-gate": _gen_p06,
    "P02-policy-binding": _gen_p02_policy,
    "P02-freshness": _gen_p02_freshness,
    "P05-lifecycle": _gen_p05_lifecycle,
    "P10-pipeline": _gen_p10_pipeline,
    "CR-COM-retention": _gen_retention,
    "P11-diversity-confidence": _gen_p11_diversity,
    "P13-claim-scope": _gen_p13_claim_scope,
}


UNKNOWN_MEMBER_SUFFIX = "-unknown-member"


def _objects(node):
    """Every JSON object in `node`, outermost first."""
    if isinstance(node, dict):
        yield node
        node = list(node.values())
    if isinstance(node, list):
        for child in node:
            yield from _objects(child)


def _add_unknown_member(rng: random.Random, inp: dict) -> None:
    """Insert one member that no profile defines into a random object of `inp`."""
    name = rng.choice(["criticals", "skew", "epoch", "weights", "__proto__", "constructor"])
    rng.choice(list(_objects(inp)))[name] = rng.choice([1, "x", [], None])


def generate_corpus(out_dir: Path, num_cases: int, seed: int) -> dict[str, tuple[str, Path, dict]]:
    """Generate `num_cases` deterministic fixtures across all 9 profiles into `out_dir`."""
    if num_cases < 1:
        raise SetupError(f"--cases must be >= 1, got {num_cases}")
    rng = random.Random(seed)
    corpus: dict[str, tuple[str, Path, dict]] = {}
    for idx in range(num_cases):
        profile = PROFILES[idx % len(PROFILES)]
        kind = cf.KIND_FOR_PROFILE[profile]
        fid = f"fuzz-{idx:04d}-{profile.lower()}"
        inp = GENERATORS[profile](rng)
        # Roughly one case in eight, spread over all profiles.
        if rng.random() < 0.125:
            _add_unknown_member(rng, inp)
            fid += UNKNOWN_MEMBER_SUFFIX
        res = cf.EVALUATORS[profile](inp)
        status, reason = res[0], res[1]
        final = res[2] if len(res) > 2 else None
        expected: dict[str, object] = {"status": status}
        if reason is not None:
            expected["reason"] = reason
        if final is not None:
            expected["final_state"] = final
        doc = {
            "fixture_version": "0.1",
            "fixture_id": fid,
            "profile": profile,
            "kind": kind,
            "input": inp,
            "expected": expected,
        }
        p = out_dir / f"{fid}.json"
        p.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
        corpus[fid] = (profile, p, doc)
    return corpus


def run_evaluators(fixtures_dir: Path, rust_bin: str | None = None) -> tuple[dict[str, dict], list[str]]:
    """Run Python, Node, and Rust evaluators on `fixtures_dir`."""
    node = shutil.which("node")
    if not node:
        raise SetupError("node not found on PATH")
    fdir = str(fixtures_dir)
    if rust_bin:
        rust_cmd = [rust_bin, "--fixtures", fdir, "--json"]
    else:
        rust_cmd = [
            "cargo",
            "run",
            "-q",
            "--locked",
            "--offline",
            "-p",
            "cipherrep-conformance",
            "--",
            "--fixtures",
            fdir,
            "--json",
        ]
    cmds = {
        "python": [sys.executable, "-I", str(TOOLS / "check_fixtures.py"), "--list", "--fixtures", fdir],
        "node": [node, str(TOOLS / "check_fixtures.mjs"), "--list", "--fixtures", fdir],
        "rust": rust_cmd,
    }
    parsers = {"python": ce.parse_tsv, "node": ce.parse_tsv, "rust": ce.parse_jsonl}
    outputs: dict[str, dict] = {}
    parse_errors: list[str] = []
    for name, cmd in cmds.items():
        try:
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
        except OSError as exc:
            raise SetupError(f"{name}: cannot execute {cmd[0]}: {exc}") from exc
        if proc.returncode not in (0, 1):
            raise SetupError(f"{name}: exit {proc.returncode}: {proc.stderr.strip()[-400:]}")
        outputs[name], errs = parsers[name](name, proc.stdout)
        parse_errors.extend(errs)
    return outputs, parse_errors


def verify_agreement(
    corpus: dict[str, tuple[str, Path, dict]],
    outputs: dict[str, dict],
    parse_errors: list[str],
) -> list[dict[str, object]]:
    """Assert 100% 3-way agreement and non-overclaim across all cases."""
    divergences: list[dict[str, object]] = []
    names = ("python", "node", "rust")

    for err in parse_errors:
        divergences.append({"fixture_id": "(parse)", "reason": err, "verdicts": {}, "reproducer": None})

    for fid in sorted(corpus):
        profile, _, doc = corpus[fid]
        verdicts = {n: outputs.get(n, {}).get(fid) for n in names}
        reasons: list[str] = []
        for n, v in verdicts.items():
            if v is None:
                reasons.append(f"missing in {n}")
            elif v[0] in ("ERROR", None):
                reasons.append(f"evaluator error in {n}: {v}")
        present = [v for v in verdicts.values() if v is not None]
        if len(set(present)) > 1:
            reasons.append("3-way evaluator disagreement")
        if fid.endswith(UNKNOWN_MEMBER_SUFFIX):
            # Agreement alone cannot catch a gap that all three evaluators share.
            for n, v in verdicts.items():
                if v is not None and v[:2] != ("INVALID", "INVALID_ENCODING"):
                    reasons.append(f"unknown member accepted by {n}: {v}")
        if profile != "R0-arithmetic":
            for n, v in verdicts.items():
                if v is not None and v[0] == "VALID":
                    reasons.append(f"non-overclaim violation: {profile} emitted VALID in {n}")
        if reasons:
            divergences.append({
                "fixture_id": fid,
                "profile": profile,
                "reason": "; ".join(reasons),
                "verdicts": verdicts,
                "reproducer": json.dumps(doc, indent=2, sort_keys=True),
            })

    extra_ids = {k for o in outputs.values() for k in o} - set(corpus)
    for fid in sorted(extra_ids):
        divergences.append({
            "fixture_id": fid,
            "reason": "unexpected extra fixture_id in evaluator output",
            "verdicts": {n: outputs.get(n, {}).get(fid) for n in names},
            "reproducer": None,
        })
    return divergences


def generate_lexical_ijson_cases(seed: int) -> list[tuple[str, bytes]]:
    """Generate deterministic raw-byte strict I-JSON adversarial cases."""
    rng = random.Random(seed ^ 0x5A5A5A5A)
    cases: list[tuple[str, bytes]] = [
        (
            "neg-zero-r0",
            b'{"fixture_version":"0.1","fixture_id":"lex-neg-zero","profile":"R0-arithmetic",'
            b'"kind":"arithmetic-mock","input":{"ratings":[90],"threshold":-0,"minimum_count":1},'
            b'"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}\n',
        ),
        (
            "dup-key-top",
            b'{"fixture_version":"0.1","fixture_id":"lex-dup-top","profile":"R0-arithmetic",'
            b'"profile":"P06-version-gate","kind":"arithmetic-mock",'
            b'"input":{"ratings":[90],"threshold":90,"minimum_count":1},'
            b'"expected":{"status":"VALID"}}\n',
        ),
        (
            "dup-key-nested",
            b'{"fixture_version":"0.1","fixture_id":"lex-dup-nested","profile":"R0-arithmetic",'
            b'"kind":"arithmetic-mock",'
            b'"input":{"ratings":[90],"threshold":90,"threshold":0,"minimum_count":1},'
            b'"expected":{"status":"VALID"}}\n',
        ),
        (
            "lone-surrogate-high",
            b'{"fixture_version":"0.1","fixture_id":"lex-surr-hi","profile":"P02-policy-binding",'
            b'"kind":"policy-binding-mock",'
            b'"input":{"verifier":{"policy_id":"\\uD800","domain_id":"d","audience_id":"a","allowed_suites":["s"]},'
            b'"presentation":{"policy_id":"p","domain_id":"d","suite_id":"s","audience_id":"a"}},'
            b'"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}\n',
        ),
        (
            "lone-surrogate-low",
            b'{"fixture_version":"0.1","fixture_id":"lex-surr-lo","profile":"P02-freshness",'
            b'"kind":"freshness-mock",'
            b'"input":{"now":10,"verifier":{"max_snapshot_age":5,"seen_challenges":["\\uDFFF"]},'
            b'"presentation":{"issued_at":0,"expires_at":20,"snapshot_time":5,"challenge_id":"c"}},'
            b'"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}\n',
        ),
        (
            "exp-int-r0",
            b'{"fixture_version":"0.1","fixture_id":"lex-exp-int","profile":"R0-arithmetic",'
            b'"kind":"arithmetic-mock","input":{"ratings":[90],"threshold":1e0,"minimum_count":1},'
            b'"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}\n',
        ),
        (
            "frac-int-r0",
            b'{"fixture_version":"0.1","fixture_id":"lex-frac-int","profile":"R0-arithmetic",'
            b'"kind":"arithmetic-mock","input":{"ratings":[90.0],"threshold":90,"minimum_count":1},'
            b'"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}\n',
        ),
    ]
    # Add seeded randomized lexical mutations across profiles
    mutations = [
        ("neg-zero", '"threshold":-0'),
        ("exp-int", '"threshold":1e2'),
        ("dup-key-nested", '"threshold":90,"threshold":10'),
        ("lone-surrogate", '"extra":"\\uD801"'),
    ]
    for i in range(4):
        tag, frag = rng.choice(mutations)
        payload = (
            f'{{"fixture_version":"0.1","fixture_id":"lex-rand-{i}","profile":"R0-arithmetic",'
            f'"kind":"arithmetic-mock","input":{{"ratings":[90],{frag},"minimum_count":1}},'
            f'"expected":{{"status":"VALID"}}}}\n'
        ).encode("utf-8")
        cases.append((f"{tag}-rand-{i}", payload))
    return cases


def verify_lexical_ijson(seed: int = DEFAULT_SEED, rust_bin: str | None = None) -> list[dict[str, object]]:
    """Assert Python, Node, and Rust all reject raw lexical strict I-JSON mutations."""
    node = shutil.which("node")
    if not node:
        raise SetupError("node not found on PATH")
    cases = generate_lexical_ijson_cases(seed)
    divergences: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="cipherrep-lex-fuzz-") as td:
        lex_dir = Path(td)
        files: list[tuple[str, Path, bytes]] = []
        for idx, (label, raw_bytes) in enumerate(cases):
            p = lex_dir / f"{idx:02d}-{label}.json"
            p.write_bytes(raw_bytes)
            files.append((label, p, raw_bytes))

        file_args = [str(p) for _, p, _ in files]
        py_cmd = [sys.executable, "-I", str(TOOLS / "check_fixtures.py"), "--parse-only", *file_args]
        nd_cmd = [node, str(TOOLS / "check_fixtures.mjs"), "--parse-only", *file_args]
        rust_cmd = (
            [rust_bin, "--fixtures", str(lex_dir), "--json"]
            if rust_bin
            else [
                "cargo",
                "run",
                "-q",
                "--locked",
                "--offline",
                "-p",
                "cipherrep-conformance",
                "--",
                "--fixtures",
                str(lex_dir),
                "--json",
            ]
        )

        for name, cmd in (("python", py_cmd), ("node", nd_cmd)):
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
            if proc.returncode == 0:
                divergences.append({
                    "fixture_id": f"(lexical-{name})",
                    "reason": f"{name} --parse-only exited 0 on invalid strict I-JSON batch",
                    "verdicts": {name: proc.stdout.strip()},
                    "reproducer": None,
                })
                continue
            lines = proc.stdout.splitlines()
            for label, p, raw_bytes in files:
                prefix = f"{p}:"
                if not any(ln.startswith(prefix) and "invalid JSON" in ln for ln in lines):
                    divergences.append({
                        "fixture_id": label,
                        "reason": f"{name} accepted invalid strict I-JSON mutation",
                        "verdicts": {name: "ACCEPTED"},
                        "reproducer": raw_bytes.decode("utf-8", errors="replace"),
                    })

        rproc = subprocess.run(rust_cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
        if rproc.returncode != 1:
            divergences.append({
                "fixture_id": "(lexical-rust)",
                "reason": f"rust conformance expected exit 1 on invalid strict I-JSON batch, got {rproc.returncode}",
                "verdicts": {"rust": rproc.stderr.strip()[-300:]},
                "reproducer": None,
            })
        else:
            rlines = [ln for ln in rproc.stdout.splitlines() if ln.strip()]
            if len(rlines) != len(files):
                divergences.append({
                    "fixture_id": "(lexical-rust)",
                    "reason": f"rust emitted {len(rlines)} JSON lines for {len(files)} lexical cases",
                    "verdicts": {},
                    "reproducer": None,
                })
            for (label, _, raw_bytes), rline in zip(files, rlines):
                try:
                    robj = json.loads(rline)
                except ValueError:
                    robj = {}
                st = robj.get("status")
                rsn = robj.get("reason")
                is_numeric_lex = label.startswith(("neg-zero", "exp-int", "frac-int"))
                rejected_cleanly = (st is None) or (
                    is_numeric_lex and st == "INVALID" and rsn == "INVALID_ENCODING"
                )
                if not rejected_cleanly:
                    divergences.append({
                        "fixture_id": label,
                        "reason": f"rust did not reject invalid strict I-JSON mutation (status={st}, reason={rsn})",
                        "verdicts": {"rust": robj},
                        "reproducer": raw_bytes.decode("utf-8", errors="replace"),
                    })

    return divergences


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cross-language differential fuzzer (Python/Node/Rust).")
    ap.add_argument("--cases", type=int, default=DEFAULT_CASES, help=f"number of fuzz cases (default: {DEFAULT_CASES})")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED, help=f"deterministic RNG seed (default: {DEFAULT_SEED})")
    ap.add_argument("--rust-bin", help="prebuilt cipherrep-conformance binary (default: cargo run --locked --offline)")
    args = ap.parse_args(argv)

    try:
        if args.cases < 1:
            raise SetupError(f"--cases must be >= 1, got {args.cases}")
        if args.rust_bin and not Path(args.rust_bin).is_file():
            raise SetupError(f"--rust-bin does not exist: {args.rust_bin}")
        with tempfile.TemporaryDirectory(prefix="cipherrep-diff-fuzz-") as td:
            corpus = generate_corpus(Path(td), args.cases, args.seed)
            outputs, parse_errors = run_evaluators(Path(td), rust_bin=args.rust_bin)
            divergences = verify_agreement(corpus, outputs, parse_errors)
        divergences.extend(verify_lexical_ijson(args.seed, rust_bin=args.rust_bin))
    except SetupError as exc:
        print(f"fuzz_differential.py: {exc}", file=sys.stderr)
        return 2

    counts: dict[str, int] = {p: 0 for p in PROFILES}
    for profile, _, _ in corpus.values():
        counts[profile] += 1

    if divergences:
        print(f"FAIL: {len(divergences)} differential fuzz divergence(s) (seed={args.seed}, cases={args.cases})")
        for d in divergences[:5]:
            print(f"DIVERGENCE {d['fixture_id']}: {d['reason']}")
            if d["verdicts"]:
                print(f"  verdicts: {d['verdicts']}")
            if d["reproducer"]:
                print(f"  minimal reproducer JSON:\n{d['reproducer']}")
        return 1

    breakdown = ", ".join(f"{p}={counts[p]}" for p in PROFILES)
    print(f"PASS: {args.cases}/{args.cases} differential fuzz cases agree 3-way (python==node==rust; + lexical I-JSON mutations; seed={args.seed}; {breakdown})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
