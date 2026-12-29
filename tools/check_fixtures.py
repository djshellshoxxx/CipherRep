#!/usr/bin/env python3
"""P08 fixture checker and R0 arithmetic mock reference evaluator (stdlib only).

NONCRYPTOGRAPHIC. This evaluates the integer arithmetic of spec/reputation-arithmetic-v0.md
only. It proves nothing about encrypted aggregation, completeness or proofs, and its output
MUST NOT be used as a verifier result in any real deployment.

Checks, failing closed:
  * every tests/fixtures/**/*.json conforms to the (subset of JSON Schema) fixture schema
  * fixture_version 0.2 fixtures carry a spec_ref naming an existing spec line range, and
    reasons agree with the status the spec gives them (REASON_STATUS)
  * fixture_id matches the file name and is unique
  * the mock evaluator reproduces each fixture's expected status/reason

Strict parsing (PROVISIONAL, see tests/README.md): duplicate object keys, integers outside
[-(2^53-1), 2^53-1], fraction/exponent notation for integral values, and NaN/Infinity are
rejected as invalid JSON. Run with --parse-only FILE... to apply only the parse gate
(used by tools/selftest_evaluators.py).
"""
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
SCHEMA = FIXTURES / "schema" / "fixture-v0.1.schema.json"
MAX_N = 2**32 - 1  # provisional bound for the mock only; real bound is pinned by a later suite
SAFE_MAX = 2**53 - 1  # I-JSON (RFC 7493) integer range; PROVISIONAL for fixture inputs


def _integer(s):
    if s == "-0":
        raise ValueError("negative zero (-0) is not permitted in strict I-JSON")
    n = int(s)
    if not -SAFE_MAX <= n <= SAFE_MAX:
        raise ValueError(f"integer outside safe integer range [-(2^53-1), 2^53-1]: {s}")
    return n


def _fraction_or_exponent(s):
    x = float(s)
    if not math.isfinite(x):
        raise ValueError(f"non-finite number: {s}")
    if x.is_integer():
        raise ValueError(f"integers must not use fraction/exponent notation (cross-language hazard): {s}")
    return x


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constant(name):
    raise ValueError(f"non-JSON constant {name}")


# Count JSON containers, matching the Rust strict parser (127 accepted, 128 rejected).
MAX_JSON_DEPTH = 127


def _check_tree(root):
    stack = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (list, dict)) and depth >= MAX_JSON_DEPTH:
            raise ValueError("JSON nesting depth exceeds maximum limit")
        if isinstance(node, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in node):
                raise ValueError("lone UTF-16 surrogate is not permitted in strict I-JSON")
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node)
        elif isinstance(node, dict):
            for k, v in node.items():
                stack.append((k, depth + 1))
                stack.append((v, depth + 1))


def load_strict(data):
    """Invalid UTF-8 is INVALID JSON (PROVISIONAL, see tests/README.md)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("invalid UTF-8") from None
    return _load_strict_text(text)


def _load_strict_text(text):
    """Parse fixture JSON, failing closed on the strictness rules above."""
    try:
        parsed = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_int=_integer,
                            parse_float=_fraction_or_exponent, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("JSON nesting depth exceeds maximum limit") from None
    _check_tree(parsed)
    return parsed


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _only_keys(obj, allowed):
    return isinstance(obj, dict) and set(obj).issubset(allowed)


def evaluate_r0(inp):
    """Return (status, reason). Out-of-domain input is INVALID_ENCODING, never accepted."""
    if not _only_keys(inp, {"ratings", "threshold", "minimum_count"}):
        return "INVALID", "INVALID_ENCODING"
    ratings = inp.get("ratings")
    t, m = inp.get("threshold"), inp.get("minimum_count")
    if not isinstance(ratings, list) or not is_int(t) or not is_int(m):
        return "INVALID", "INVALID_ENCODING"
    if not all(is_int(r) and 0 <= r <= 100 for r in ratings):
        return "INVALID", "INVALID_ENCODING"
    if not (0 <= t <= 100) or m < 1 or len(ratings) > MAX_N:
        return "INVALID", "INVALID_ENCODING"
    n, s = len(ratings), sum(ratings)
    if n >= m and n > 0 and s >= t * n and 0 <= s <= 100 * n:
        return "VALID", None
    return "INVALID", "POLICY_MISMATCH"


def evaluate_gate(inp):
    """P06 version/critical-field gate (mock). CONTINUE means 'not rejected', never VALID."""
    if not _only_keys(inp, {"local", "message"}):
        return "INVALID", "INVALID_ENCODING"
    local, msg = inp.get("local"), inp.get("message")
    if not (_only_keys(local, {"major", "known_critical"}) and _only_keys(msg, {"major", "minor", "critical"})):
        return "INVALID", "INVALID_ENCODING"
    local_major = local.get("major")
    known = local.get("known_critical") if "known_critical" in local else []
    major, minor, crit = msg.get("major"), msg.get("minor"), msg.get("critical")
    if not (is_int(local_major) and local_major >= 0
            and is_int(major) and major >= 0 and is_int(minor) and minor >= 0):
        return "INVALID", "INVALID_ENCODING"
    if not isinstance(crit, list) or not all(isinstance(c, str) and c != "" for c in crit):
        return "INVALID", "INVALID_ENCODING"
    if not isinstance(known, list) or not all(isinstance(k, str) and k != "" for k in known):
        return "INVALID", "INVALID_ENCODING"
    if major != local_major:
        return "UNSUPPORTED", "UNSUPPORTED_VERSION"
    if any(c not in known for c in crit):
        return "UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD"
    return "CONTINUE", None


LIFECYCLE = {
    "authorization": (
        "created",
        {"issued", "consumed", "expired", "revoked"},
        {"created": {"issued"}, "issued": {"consumed", "expired", "revoked"}},
    ),
    "contribution": (
        "submitted",
        {"validated", "included", "rejected", "superseded", "revoked"},
        {"submitted": {"validated"}, "validated": {"included", "rejected"},
         "included": {"superseded", "revoked"}},
    ),
}


def evaluate_lifecycle(inp):
    """P05 lifecycle replay (mock). Provisional edges from spec/lifecycle-contracts.md."""
    if not _only_keys(inp, {"machine", "events"}):
        return "INVALID", "INVALID_ENCODING", None
    machine, events = inp.get("machine"), inp.get("events")
    if not isinstance(machine, str) or machine not in LIFECYCLE or not isinstance(events, list) or not all(isinstance(e, str) for e in events):
        return "INVALID", "INVALID_ENCODING", None
    start, valid_events, edges = LIFECYCLE[machine]
    if not all(e in valid_events for e in events):
        return "INVALID", "INVALID_ENCODING", None
    state = start
    for e in events:
        if e not in edges.get(state, set()):
            if machine == "authorization" and state == "consumed" and e == "consumed":
                return "INVALID", "DUPLICATE_AUTHORIZATION", None
            return "INVALID", "INVALID_TRANSITION", None
        state = e
    return "CONTINUE", None, state


POLICY_KEYS = ("policy_id", "domain_id", "audience_id")


def evaluate_policy(inp):
    """P02 policy binding (mock). Identifiers are opaque; compared exactly, never normalized."""
    if not _only_keys(inp, {"verifier", "presentation"}):
        return "INVALID", "INVALID_ENCODING"
    ver, pres = inp.get("verifier"), inp.get("presentation")
    if not (_only_keys(ver, {"policy_id", "domain_id", "allowed_suites", "audience_id"})
            and _only_keys(pres, {"policy_id", "domain_id", "suite_id", "audience_id"})):
        return "INVALID", "INVALID_ENCODING"
    ids = [ver.get(k) for k in POLICY_KEYS] + [pres.get(k) for k in POLICY_KEYS + ("suite_id",)]
    allowed = ver.get("allowed_suites")
    if not all(isinstance(i, str) and i != "" for i in ids):
        return "INVALID", "INVALID_ENCODING"
    if not isinstance(allowed, list) or not all(isinstance(a, str) and a != "" for a in allowed):
        return "INVALID", "INVALID_ENCODING"
    if pres["suite_id"] not in allowed:
        return "UNSUPPORTED", "UNSUPPORTED_SUITE"
    if pres["domain_id"] != ver["domain_id"] or pres["policy_id"] != ver["policy_id"]:
        return "INVALID", "POLICY_MISMATCH"
    if pres["audience_id"] != ver["audience_id"]:
        return "INVALID", "AUDIENCE_MISMATCH"
    return "CONTINUE", None


def evaluate_freshness(inp):
    """P02 freshness/replay (mock). Integer seconds; validity window is [issued_at, expires_at)."""
    if not _only_keys(inp, {"now", "verifier", "presentation"}):
        return "INVALID", "INVALID_ENCODING"
    now, ver, pres = inp.get("now"), inp.get("verifier"), inp.get("presentation")
    if not (_only_keys(ver, {"max_snapshot_age", "seen_challenges"})
            and _only_keys(pres, {"issued_at", "expires_at", "snapshot_time", "challenge_id"})):
        return "INVALID", "INVALID_ENCODING"
    iat, exp, snap, cid = (pres.get(k) for k in ("issued_at", "expires_at", "snapshot_time", "challenge_id"))
    maxage, seen = ver.get("max_snapshot_age"), ver.get("seen_challenges")
    if not all(is_int(x) and x >= 0 for x in (now, iat, exp, snap, maxage)) or exp <= iat:
        return "INVALID", "INVALID_ENCODING"
    if not (isinstance(cid, str) and cid != "") or not isinstance(seen, list) or not all(isinstance(c, str) and c != "" for c in seen):
        return "INVALID", "INVALID_ENCODING"
    if now < iat or snap > now:
        return "INVALID", "NOT_YET_VALID"
    if now >= exp:
        return "STALE", "EXPIRED_PRESENTATION"
    if now - snap > maxage:
        return "STALE", "STALE_SNAPSHOT"
    if cid in seen:
        return "INVALID", "REPLAYED_CHALLENGE"
    return "CONTINUE", None


def _ident(x):
    return isinstance(x, str) and x != ""


def _ident_list(x):
    return isinstance(x, list) and all(_ident(i) for i in x)


def evaluate_pipeline(inp):
    """P10 end-to-end noncryptographic verification pipeline (mock, PROVISIONAL).

    Validates all sub-object encodings first, then runs version -> policy ->
    freshness -> optional lifecycle -> R0 arithmetic in fail-closed order.
    All-pass MUST return CONTINUE (never VALID; crypto gated on D1/D3/D4).
    """
    if not _only_keys(inp, {"version", "policy", "freshness", "lifecycle", "arithmetic"}):
        return "INVALID", "INVALID_ENCODING"
    ver_blk = inp.get("version")
    pol_blk = inp.get("policy")
    fr_blk = inp.get("freshness")
    arith_blk = inp.get("arithmetic")
    if not (_only_keys(ver_blk, {"local", "message"})
            and _only_keys(pol_blk, {"verifier", "presentation"})
            and _only_keys(fr_blk, {"now", "verifier", "presentation"})
            and _only_keys(arith_blk, {"ratings", "threshold", "minimum_count"})):
        return "INVALID", "INVALID_ENCODING"

    # 1. Decode version (P06)
    loc, msg = ver_blk.get("local"), ver_blk.get("message")
    if not (_only_keys(loc, {"major", "known_critical"})
            and _only_keys(msg, {"major", "minor", "critical"})):
        return "INVALID", "INVALID_ENCODING"
    loc_major = loc.get("major")
    known = loc.get("known_critical") if "known_critical" in loc else []
    msg_major, msg_minor, crit = msg.get("major"), msg.get("minor"), msg.get("critical")
    if not (is_int(loc_major) and loc_major >= 0 and _ident_list(known)
            and is_int(msg_major) and msg_major >= 0
            and is_int(msg_minor) and msg_minor >= 0 and _ident_list(crit)):
        return "INVALID", "INVALID_ENCODING"

    # 2. Decode policy binding (P02)
    pv, pp = pol_blk.get("verifier"), pol_blk.get("presentation")
    if not (_only_keys(pv, {"policy_id", "domain_id", "allowed_suites", "audience_id"})
            and _only_keys(pp, {"policy_id", "domain_id", "suite_id", "audience_id"})):
        return "INVALID", "INVALID_ENCODING"
    p_ids = [pv.get(k) for k in POLICY_KEYS] + [pp.get(k) for k in POLICY_KEYS + ("suite_id",)]
    allowed_suites = pv.get("allowed_suites")
    if not all(_ident(i) for i in p_ids) or not _ident_list(allowed_suites):
        return "INVALID", "INVALID_ENCODING"

    # 3. Decode freshness (P02) — half-open [issued_at, expires_at) requires expires_at > issued_at
    now = fr_blk.get("now")
    fv, fp = fr_blk.get("verifier"), fr_blk.get("presentation")
    if not (_only_keys(fv, {"max_snapshot_age", "seen_challenges"})
            and _only_keys(fp, {"issued_at", "expires_at", "snapshot_time", "challenge_id"})):
        return "INVALID", "INVALID_ENCODING"
    iat, exp, snap, cid = (fp.get(k) for k in ("issued_at", "expires_at", "snapshot_time", "challenge_id"))
    maxage, seen = fv.get("max_snapshot_age"), fv.get("seen_challenges")
    if not all(is_int(x) and x >= 0 for x in (now, iat, exp, snap, maxage)) or exp <= iat:
        return "INVALID", "INVALID_ENCODING"
    if not _ident(cid) or not _ident_list(seen):
        return "INVALID", "INVALID_ENCODING"

    # 4. Decode optional lifecycle preconditions (P05)
    lc_results = []
    if "lifecycle" in inp:
        lc_entries = inp["lifecycle"]
        if not isinstance(lc_entries, list):
            return "INVALID", "INVALID_ENCODING"
        for entry in lc_entries:
            if not _only_keys(entry, {"machine", "events"}):
                return "INVALID", "INVALID_ENCODING"
            st, rs, _ = evaluate_lifecycle(entry)
            if st == "INVALID" and rs == "INVALID_ENCODING":
                return "INVALID", "INVALID_ENCODING"
            lc_results.append((st, rs))

    # 5. Decode arithmetic (R0) including encoding bounds before executing gates
    ratings = arith_blk.get("ratings")
    t, m = arith_blk.get("threshold"), arith_blk.get("minimum_count")
    if not isinstance(ratings, list) or not is_int(t) or not is_int(m):
        return "INVALID", "INVALID_ENCODING"
    if not all(is_int(r) and 0 <= r <= 100 for r in ratings):
        return "INVALID", "INVALID_ENCODING"
    if not (0 <= t <= 100) or m < 1 or len(ratings) > MAX_N:
        return "INVALID", "INVALID_ENCODING"

    # Gate 1: version
    if msg_major != loc_major:
        return "UNSUPPORTED", "UNSUPPORTED_VERSION"
    if any(c not in known for c in crit):
        return "UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD"

    # Gate 2: policy binding
    if pp["suite_id"] not in allowed_suites:
        return "UNSUPPORTED", "UNSUPPORTED_SUITE"
    if pp["domain_id"] != pv["domain_id"] or pp["policy_id"] != pv["policy_id"]:
        return "INVALID", "POLICY_MISMATCH"
    if pp["audience_id"] != pv["audience_id"]:
        return "INVALID", "AUDIENCE_MISMATCH"

    # Gate 3: freshness & replay
    if now < iat or snap > now:
        return "INVALID", "NOT_YET_VALID"
    if now >= exp:
        return "STALE", "EXPIRED_PRESENTATION"
    if now - snap > maxage:
        return "STALE", "STALE_SNAPSHOT"
    if cid in seen:
        return "INVALID", "REPLAYED_CHALLENGE"

    # Gate 4: lifecycle preconditions
    for st, rs in lc_results:
        if st != "CONTINUE":
            return st, rs

    # Gate 5: R0 arithmetic (all-pass normalizes to CONTINUE, never VALID)
    st, rs = evaluate_r0(arith_blk)
    if st != "VALID":
        return st, rs
    return "CONTINUE", None


def evaluate_retention(inp):
    """CR-COM-001 message expiry and evidence retention evaluator (mock, PROVISIONAL)."""
    if not _only_keys(inp, {"record_class", "policy", "sent_at", "read_at", "now", "requested_action"}):
        return "INVALID", "INVALID_ENCODING", None
    rc = inp.get("record_class")
    act = inp.get("requested_action")
    pol = inp.get("policy")
    sent_at, now = inp.get("sent_at"), inp.get("now")
    read_at = inp.get("read_at") if "read_at" in inp else None
    if rc not in ("conversational_message", "reputation_evidence"):
        return "INVALID", "INVALID_ENCODING", None
    if act not in ("evaluate", "purge"):
        return "INVALID", "INVALID_ENCODING", None
    if not (is_int(sent_at) and sent_at >= 0 and is_int(now) and now >= sent_at):
        return "INVALID", "INVALID_ENCODING", None
    if read_at is not None and not (is_int(read_at) and sent_at <= read_at <= now):
        return "INVALID", "INVALID_ENCODING", None
    if not isinstance(pol, dict):
        return "INVALID", "INVALID_ENCODING", None
    mode = pol.get("mode")
    if mode == "no_expiry":
        if set(pol) != {"mode"}:
            return "INVALID", "INVALID_ENCODING", None
        ttl = None
    elif mode in ("after_send", "after_read"):
        if set(pol) != {"mode", "ttl"}:
            return "INVALID", "INVALID_ENCODING", None
        ttl = pol.get("ttl")
        if not (is_int(ttl) and ttl >= 0):
            return "INVALID", "INVALID_ENCODING", None
    else:
        return "INVALID", "INVALID_ENCODING", None

    # CR-COM-001 evidence separation: conversational expiry or purge forbidden on reputation_evidence
    if rc == "reputation_evidence":
        if mode != "no_expiry" or act == "purge":
            return "INVALID", "POLICY_MISMATCH", None
        return "CONTINUE", None, "retained"

    if mode == "no_expiry":
        expired = False
    elif mode == "after_send":
        expired = now >= sent_at + ttl
    else:
        expired = read_at is not None and now >= read_at + ttl

    state = "expired_purge_eligible" if expired else "retained"
    if act == "evaluate":
        return "CONTINUE", None, state
    if state == "expired_purge_eligible":
        return "CONTINUE", None, "purged"
    return "INVALID", "INVALID_TRANSITION", None


DIVERSITY_PROVENANCES = frozenset({"native", "imported", "legacy", "external", "wrapped"})
DIVERSITY_POLICY_KEYS = frozenset({
    "min_unique_counterparties",
    "repeat_k",
    "min_repeat_counterparties",
    "per_counterparty_cap",
    "min_saturated_depth",
    "min_total_ratings",
})


def evaluate_diversity(inp):
    """P11 relationship-diversity and native-issuance confidence evaluator (mock, PROVISIONAL).

    Candidate integer metrics only (never calibrated fraud probabilities, never proves
    non-collusion, and all-pass returns CONTINUE, never VALID).
    """
    if not _only_keys(inp, {"policy", "contributions"}):
        return "INVALID", "INVALID_ENCODING"
    pol = inp.get("policy")
    contribs = inp.get("contributions")
    if not _only_keys(pol, DIVERSITY_POLICY_KEYS) or len(pol) != len(DIVERSITY_POLICY_KEYS):
        return "INVALID", "INVALID_ENCODING"
    u_min = pol.get("min_unique_counterparties")
    repeat_k = pol.get("repeat_k")
    r_min = pol.get("min_repeat_counterparties")
    cap = pol.get("per_counterparty_cap")
    d_min = pol.get("min_saturated_depth")
    t_min = pol.get("min_total_ratings")
    if not (is_int(u_min) and u_min >= 1
            and is_int(repeat_k) and repeat_k >= 2
            and is_int(r_min) and r_min >= 0
            and is_int(cap) and cap >= 1
            and is_int(d_min) and d_min >= 1
            and is_int(t_min) and t_min >= 1):
        return "INVALID", "INVALID_ENCODING"
    if not isinstance(contribs, list) or len(contribs) > MAX_N:
        return "INVALID", "INVALID_ENCODING"

    # Pass 1: validate ALL contribution encodings BEFORE native-provenance eligibility checks.
    for item in contribs:
        if not _only_keys(item, {"counterparty_id", "rating", "provenance"}) or len(item) != 3:
            return "INVALID", "INVALID_ENCODING"
        cp, rating, prov = item.get("counterparty_id"), item.get("rating"), item.get("provenance")
        if not _ident(cp) or not (is_int(rating) and 0 <= rating <= 100):
            return "INVALID", "INVALID_ENCODING"
        if not isinstance(prov, str) or prov not in DIVERSITY_PROVENANCES:
            return "INVALID", "INVALID_ENCODING"

    # Pass 2: native-issuance eligibility check (spec/native-issuance-policy.md).
    for item in contribs:
        if item["provenance"] != "native":
            return "INVALID", "INVALID_ELIGIBILITY"

    # Pass 3: exact opaque counterparty aggregation (no case folding/trimming/normalization).
    counts = {}
    for item in contribs:
        cp = item["counterparty_id"]
        counts[cp] = counts.get(cp, 0) + 1
    u = len(counts)
    t = len(contribs)
    r_k = sum(1 for cnt in counts.values() if cnt >= repeat_k)
    d = sum(min(cnt, cap) for cnt in counts.values())

    # Pass 4: threshold evaluation (all-pass returns CONTINUE, never VALID).
    if u >= u_min and r_k >= r_min and d >= d_min and t >= t_min:
        return "CONTINUE", None
    return "INVALID", "POLICY_MISMATCH"


MOCK_SCOPE_HEX_RE = re.compile(r"^[0-9a-f]+$")
MOCK_FNV1A64_OFFSET = 0xCBF29CE484222325
MOCK_FNV1A64_PRIME = 0x100000001B3
MOCK_FNV1A64_MASK = (1 << 64) - 1
MOCK_SCOPE_PREFIX = b"cipherrep.mock.p13.v0\x00"


def _fnv1a64_bytes(h, raw):
    for b in raw:
        h = ((h ^ b) * MOCK_FNV1A64_PRIME) & MOCK_FNV1A64_MASK
    return h


def _mock_claim_scope_digest(contribs):
    h = _fnv1a64_bytes(MOCK_FNV1A64_OFFSET, MOCK_SCOPE_PREFIX)
    h = _fnv1a64_bytes(h, len(contribs).to_bytes(8, "big"))
    for item in contribs:
        for field in (
            "domain_id",
            "policy_id",
            "epoch_id",
            "issuer_id",
            "auth_ref",
            "contribution_digest",
        ):
            raw = item[field].encode("utf-8")
            if len(raw) > 0xFFFFFFFF:
                return None
            h = _fnv1a64_bytes(h, len(raw).to_bytes(4, "big"))
            h = _fnv1a64_bytes(h, raw)
    return f"{h:016x}"


def _is_lower_hex(v, lo, hi):
    return isinstance(v, str) and lo <= len(v) <= hi and bool(MOCK_SCOPE_HEX_RE.fullmatch(v))


def evaluate_claim_scope(inp):
    """P13-claim-scope noncryptographic claim-scope integrity evaluator (PROVISIONAL).

    Strict precedence (spec/claim-scope-integrity.md):
      1. Encoding (closed objects, exact integer bounds, hex syntax, provenance vocabulary).
      2. Native provenance -> INVALID/INVALID_ELIGIBILITY.
      3. Non-empty accepted_issuers + verbatim scope & issuer binding -> INVALID/POLICY_MISMATCH.
      4. Unique verbatim auth_ref -> INVALID/DUPLICATE_AUTHORIZATION.
      5. Exact count and noncryptographic FNV-1a-64 mock_set_digest -> INVALID/AGGREGATE_MISMATCH.
      6. All-pass -> CONTINUE (never VALID; D1/D3/D4/OD-C9 open).
    """
    if not _only_keys(inp, ("declared", "contributions")) or len(inp) != 2:
        return "INVALID", "INVALID_ENCODING"
    decl = inp["declared"]
    contribs = inp["contributions"]
    decl_keys = (
        "domain_id",
        "policy_id",
        "epoch_id",
        "accepted_issuers",
        "expected_count",
        "expected_digest",
    )
    if not _only_keys(decl, decl_keys) or len(decl) != len(decl_keys):
        return "INVALID", "INVALID_ENCODING"
    d_dom, d_pol, d_ep = decl["domain_id"], decl["policy_id"], decl["epoch_id"]
    issuers = decl["accepted_issuers"]
    exp_cnt = decl["expected_count"]
    exp_dig = decl["expected_digest"]
    if not (_ident(d_dom) and _ident(d_pol) and _ident(d_ep)):
        return "INVALID", "INVALID_ENCODING"
    if not isinstance(issuers, list) or not all(_ident(x) for x in issuers):
        return "INVALID", "INVALID_ENCODING"
    if not (is_int(exp_cnt) and 0 <= exp_cnt <= 2**32 - 1):
        return "INVALID", "INVALID_ENCODING"
    if not _is_lower_hex(exp_dig, 16, 16):
        return "INVALID", "INVALID_ENCODING"
    if not isinstance(contribs, list) or len(contribs) > 2**32 - 1:
        return "INVALID", "INVALID_ENCODING"

    item_keys = (
        "domain_id",
        "policy_id",
        "epoch_id",
        "issuer_id",
        "auth_ref",
        "provenance",
        "contribution_digest",
    )
    for item in contribs:
        if not _only_keys(item, item_keys) or len(item) != len(item_keys):
            return "INVALID", "INVALID_ENCODING"
        if not (
            _ident(item["domain_id"])
            and _ident(item["policy_id"])
            and _ident(item["epoch_id"])
            and _ident(item["issuer_id"])
            and _ident(item["auth_ref"])
        ):
            return "INVALID", "INVALID_ENCODING"
        if not isinstance(item["provenance"], str) or item["provenance"] not in DIVERSITY_PROVENANCES:
            return "INVALID", "INVALID_ENCODING"
        if not _is_lower_hex(item["contribution_digest"], 16, 64):
            return "INVALID", "INVALID_ENCODING"

    computed_digest = _mock_claim_scope_digest(contribs)
    if computed_digest is None:
        return "INVALID", "INVALID_ENCODING"

    # Pass 2: native provenance.
    for item in contribs:
        if item["provenance"] != "native":
            return "INVALID", "INVALID_ELIGIBILITY"

    # Pass 3: non-empty trusted issuer allow-list and verbatim scope match.
    if not issuers:
        return "INVALID", "POLICY_MISMATCH"
    accepted = set(issuers)
    for item in contribs:
        if (
            item["domain_id"] != d_dom
            or item["policy_id"] != d_pol
            or item["epoch_id"] != d_ep
            or item["issuer_id"] not in accepted
        ):
            return "INVALID", "POLICY_MISMATCH"

    # Pass 4: one-use authorization reference uniqueness.
    seen_auth = set()
    for item in contribs:
        ref = item["auth_ref"]
        if ref in seen_auth:
            return "INVALID", "DUPLICATE_AUTHORIZATION"
        seen_auth.add(ref)

    # Pass 5: declared count and noncryptographic metadata checksum match.
    if len(contribs) != exp_cnt or computed_digest != exp_dig:
        return "INVALID", "AGGREGATE_MISMATCH"

    # Pass 6: all noncryptographic scope checks passed -> CONTINUE (never VALID).
    return "CONTINUE", None


# Reason -> outcome mapping that the spec states (spec/verifier-outcomes.md:7,8,19-24 and
# tests/README.md:9). Each reason here may only appear with the given status.
REASON_STATUS = {
    "UNSUPPORTED_VERSION": "UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD": "UNSUPPORTED",
    "UNSUPPORTED_SUITE": "UNSUPPORTED",
    "EXPIRED_PRESENTATION": "STALE", "STALE_SNAPSHOT": "STALE",
    "AUDIENCE_MISMATCH": "INVALID", "POLICY_MISMATCH": "INVALID", "INVALID_ENCODING": "INVALID",
    "INVALID_ELIGIBILITY": "INVALID",
    "INVALID_TRANSITION": "INVALID", "NOT_YET_VALID": "INVALID", "REPLAYED_CHALLENGE": "INVALID",
}
SPEC_REF_RE = re.compile(r"^spec/([a-z0-9-]+\.md):([0-9]+)(?:-([0-9]+))?$")


def check_provenance(doc, rel, errors):
    """fixture_version 0.2 requires spec_ref; spec_ref must name an existing spec line range."""
    ref = doc.get("spec_ref")
    if doc["fixture_version"] == "0.2" and ref is None:
        errors.append(f"{rel}: fixture_version 0.2 requires spec_ref")
    if ref is not None:
        m = SPEC_REF_RE.match(ref)
        if not m:
            errors.append(f"{rel}: malformed spec_ref {ref!r}")
        else:
            spec = ROOT / "spec" / m.group(1)
            lines = len(spec.read_text(encoding="utf-8").splitlines()) if spec.is_file() else 0
            start, end = int(m.group(2)), int(m.group(3) or m.group(2))
            if not spec.is_file() or not 1 <= start <= end <= lines:
                errors.append(f"{rel}: spec_ref {ref!r} does not name an existing line range")
    status, reason = doc["expected"]["status"], doc["expected"].get("reason")
    if status in ("VALID", "CONTINUE") and reason is not None:
        errors.append(f"{rel}: {status} must not carry a reason ({reason})")
    if reason in REASON_STATUS and REASON_STATUS[reason] != status:
        errors.append(f"{rel}: reason {reason} requires status {REASON_STATUS[reason]}, not {status}")


EVALUATORS = {
    "R0-arithmetic": evaluate_r0,
    "P06-version-gate": evaluate_gate,
    "P05-lifecycle": evaluate_lifecycle,
    "P02-policy-binding": evaluate_policy,
    "P02-freshness": evaluate_freshness,
    "P10-pipeline": evaluate_pipeline,
    "CR-COM-retention": evaluate_retention,
    "P11-diversity-confidence": evaluate_diversity,
    "P13-claim-scope": evaluate_claim_scope,
}
KIND_FOR_PROFILE = {
    "R0-arithmetic": "arithmetic-mock",
    "P06-version-gate": "version-gate-mock",
    "P05-lifecycle": "lifecycle-mock",
    "P02-policy-binding": "policy-binding-mock",
    "P02-freshness": "freshness-mock",
    "P10-pipeline": "pipeline-mock",
    "CR-COM-retention": "retention-mock",
    "P11-diversity-confidence": "diversity-mock",
    "P13-claim-scope": "claim-scope-mock",
}


def check_schema(doc, schema, where, errors):
    """Minimal validator covering the keywords used by our schema (including if/then/else)."""
    t = schema.get("type")
    if t == "object" and not isinstance(doc, dict):
        errors.append(f"{where}: expected object")
        return
    if t == "string" and not isinstance(doc, str):
        errors.append(f"{where}: expected string")
        return
    if "const" in schema and (doc != schema["const"] or type(doc) is not type(schema["const"])):
        errors.append(f"{where}: expected {schema['const']!r}")
    if "enum" in schema and not any(doc == item and type(doc) is type(item) for item in schema["enum"]):
        errors.append(f"{where}: {doc!r} not in {schema['enum']}")
    if isinstance(doc, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in doc:
                errors.append(f"{where}: missing required {k}")
        if schema.get("additionalProperties") is False:
            for k in doc:
                if k not in props:
                    errors.append(f"{where}: unknown member {k}")
        for k, sub in props.items():
            if k in doc:
                check_schema(doc[k], sub, f"{where}.{k}", errors)
    elif isinstance(doc, str):
        if "pattern" in schema and not re.search(schema["pattern"], doc):
            errors.append(f"{where}: does not match {schema['pattern']}")
    if "if" in schema:
        branch_errors = []
        check_schema(doc, schema["if"], where, branch_errors)
        if not branch_errors:
            if "then" in schema:
                check_schema(doc, schema["then"], where, errors)
        elif "else" in schema:
            check_schema(doc, schema["else"], where, errors)


def parse_only(files):
    if not files:
        print("usage: check_fixtures.py --parse-only FILE...")
        return 2
    bad = 0
    for f in files:
        try:
            load_strict(Path(f).read_bytes())
        except (ValueError, OSError) as e:
            print(f"{f}: invalid JSON: {e}")
            bad += 1
    return 1 if bad else 0


def _field(x):
    """TSV cell: None -> '-', tabs and newlines flattened to spaces."""
    if x is None:
        return "-"
    return str(x).replace("\t", " ").replace("\r", " ").replace("\n", " ")


def list_fixtures(base):
    """--list: print each fixture's COMPUTED outcome (evaluator output, not the expected block)
    as TSV: <fixture_id>\\t<status>\\t<reason or ->\\t<final_state or ->, sorted by path relative
    to base. A fixture that cannot be parsed or evaluated prints <stem>\\tERROR\\t<message>\\t-
    and makes the exit code 1. Computed-vs-expected mismatches are findings: stderr only.
    Evaluator-only: the fixture schema is NOT checked here (normal mode does that), and the
    expected block is read only to produce stderr findings, never to decide a TSV row.
    The schema is excluded by its location under base (base/schema/), so a relocated copy of
    the fixture tree is handled like the real one. A missing or non-directory base is a usage
    error: nothing on stdout, message on stderr, exit 2."""
    base = Path(base)
    if not base.is_dir():
        print(f"check_fixtures.py: --fixtures is not a directory: {base}", file=sys.stderr)
        return 2
    schema_rel = (Path("schema") / SCHEMA.name).as_posix()
    paths = sorted((p for p in base.rglob("*.json") if p.relative_to(base).as_posix() != schema_rel),
                   key=lambda p: p.relative_to(base).as_posix())
    ok = True
    for p in paths:
        rel = p.relative_to(base).as_posix()
        try:
            doc = load_strict(p.read_bytes())
            res = EVALUATORS[doc["profile"]](doc["input"])
            status, reason = res[0], res[1]
            final = res[2] if len(res) > 2 else None
            fid = doc["fixture_id"]
        except Exception as e:  # any parse/evaluation failure of one fixture is reported, not fatal
            ok = False
            print(f"{_field(p.stem)}\tERROR\t{_field(f'{type(e).__name__}: {e}')}\t-")
            continue
        print(f"{_field(fid)}\t{_field(status)}\t{_field(reason)}\t{_field(final)}")
        try:
            exp = doc["expected"]
            want = (exp["status"], exp.get("reason"), exp.get("final_state"))
        except Exception as e:  # comparison-only defect: a finding, not an evaluation ERROR
            print(f"{rel}: cannot read expected block ({type(e).__name__}: {e})", file=sys.stderr)
            continue
        if (status, reason, final) != want:
            print(f"{rel}: evaluator gave {(status, reason, final)}, fixture expects {want}", file=sys.stderr)
    return 0 if ok else 1


def main(argv):
    if "--parse-only" in argv:
        return parse_only([a for a in argv if a != "--parse-only"])
    base = FIXTURES
    if "--fixtures" in argv:
        i = argv.index("--fixtures")
        if i + 1 >= len(argv):
            print("usage: check_fixtures.py [--list] [--fixtures DIR]", file=sys.stderr)
            return 2
        base = Path(argv[i + 1])
    if "--list" in argv:
        return list_fixtures(base)
    if not base.is_dir():
        print(f"check_fixtures.py: --fixtures is not a directory: {base}", file=sys.stderr)
        return 2
    errors = []
    schema = load_strict(SCHEMA.read_bytes())
    seen = {}
    dedupe = {}
    schema_rel = (Path("schema") / SCHEMA.name).as_posix()
    paths = sorted(
        (p for p in base.rglob("*.json") if p.relative_to(base).as_posix() != schema_rel),
        key=lambda p: p.relative_to(base).as_posix(),
    )
    for p in paths:
        p_res = p.resolve()
        rel = p_res.relative_to(ROOT) if p_res.is_relative_to(ROOT) else p.relative_to(base)
        try:
            doc = load_strict(p.read_bytes())
        except ValueError as e:
            errors.append(f"{rel}: invalid JSON: {e}")
            continue
        before = len(errors)
        check_schema(doc, schema, str(rel), errors)
        if len(errors) != before:
            continue
        check_provenance(doc, rel, errors)
        if doc["fixture_id"] != p.stem:
            errors.append(f"{rel}: fixture_id does not match file name")
        if doc["fixture_id"] in seen:
            errors.append(f"{rel}: duplicate fixture_id (also {seen[doc['fixture_id']]})")
        seen[doc["fixture_id"]] = rel
        if KIND_FOR_PROFILE[doc["profile"]] != doc["kind"]:
            errors.append(f"{rel}: kind does not match profile")
            continue
        if doc["expected"]["status"] == "CONTINUE" and doc["profile"] == "R0-arithmetic":
            errors.append(f"{rel}: CONTINUE only allowed for gate-style mock fixtures")
        if doc["expected"]["status"] == "VALID" and doc["profile"] != "R0-arithmetic":
            errors.append(f"{rel}: {doc['kind']} must never expect VALID (noncryptographic gate profiles use CONTINUE)")
        res = EVALUATORS[doc["profile"]](doc["input"])
        status, reason = res[0], res[1]
        final = res[2] if len(res) > 2 else None
        exp = doc["expected"]
        got, want = (status, reason, final), (exp["status"], exp.get("reason"), exp.get("final_state"))
        if got != want:
            errors.append(f"{rel}: evaluator gave {got}, fixture expects {want}")
        # Regression guard (R4 C2 review F2): a fixture that repeats another's profile, input and
        # expected adds no coverage. Notes/ids may differ; the checked tuple may not repeat.
        dup_key = (doc["profile"], json.dumps(doc["input"], sort_keys=True), json.dumps(exp, sort_keys=True))
        if dup_key in dedupe:
            errors.append(f"{rel}: duplicates {dedupe[dup_key]} (same profile, input and expected)")
        dedupe.setdefault(dup_key, rel)
    for e in errors:
        print(e)
    print(f"checked {len(paths)} fixture(s); {len(errors)} finding(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
