#!/usr/bin/env python3
"""Synthetic record shapes for the CipherRep dCBOR experiment (stdlib only).

Experimental and unqualified. It does not decide owner gate D4. The record and
member names are those of spec/message-contracts.md. They give shape coverage
only: the field registry is open (OD-C1), and every value, field number, label
and time form here is a placeholder.

Writes ../vectors/synthetic-records.json. The bytes come from the Python codec,
so these vectors compare implementations with each other. Only the UNKNOWN_KEY
offsets are computed apart from a decoder.

Usage: records.py [--check]
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "python"))
import dcbor  # noqa: E402

OUTPUT = HERE.parent / "vectors" / "synthetic-records.json"
LABEL_PREFIX = "cipherrep.exp.dcbor.v0."
SOURCE = "spec/message-contracts.md record shapes, synthetic values"
LIMITS = {"max_input_len": 65536, "max_depth": 32, "max_items": 1024, "max_string_len": 65536}
SEEDS = (1, 2, 3, 4, 5)
FIELD_NUMBERS = 300  # spans the 1, 2 and 3 byte key heads

RECORDS = {name: tuple(members.split()) for name, members in (
    ("Authorization",
     "version suite domain issuer event_commitment one_use_scope policy validity signature"),
    ("RatingCredential",
     "version suite authorization_reference rating_commitment issuer signature validity"),
    ("EncryptedContribution",
     "version suite domain epoch ciphertext rating_commitment scoped_nullifier validity_evidence"),
    ("AggregateSnapshot",
     "version suite domain epoch policy eligible_set_root aggregate_ciphertext"
     " count_representation completeness_evidence"),
    ("PresentationRequest",
     "version accepted_suites audience challenge policy expiration"),
    ("ReputationPresentation",
     "version suite snapshot_reference policy public_inputs proof audience challenge expiration"),
    ("VerificationResult",
     "status reason_code accepted_policy snapshot_reference"),
)}


def label(record):
    """The experiment-local context label of a record."""
    return LABEL_PREFIX + record


def blob(name, size):
    """Repeatable filler bytes from SHA-256 counter output."""
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"exp-blob/{name}/{counter}".encode("ascii")).digest()
        counter += 1
    return out[:size]


def field_map(record, seed):
    """Return {member: field number} for one seeded numbering. Nothing here is a registry."""
    numbers = {}
    for member in RECORDS[record]:
        digest = hashlib.sha256(f"exp-field/{seed}/{record}/{member}".encode("ascii")).digest()
        number = int.from_bytes(digest[:2], "big") % FIELD_NUMBERS
        while number in numbers.values():
            number = (number + 1) % FIELD_NUMBERS
        numbers[member] = number
    return numbers


def value_of(record, member):
    """The placeholder value of one member."""
    policy = dcbor.Map((("name", "synthetic-policy"),
                        ("rules", dcbor.Map((("minimum", 2**53 - 1), ("open", False), ("note", None))))))
    # Time encoding is undecided (OD-T1, OD-C5): a uint pair and a uint stand in.
    fixed = {
        "version": 0,
        "suite": "synthetic-suite",
        "accepted_suites": ("synthetic-suite", "synthetic-suite-2"),
        "domain": "synthetic-domain",
        "audience": "synthetic-audience",
        "status": "synthetic-status",
        "reason_code": "synthetic-reason",
        "policy": policy,
        "accepted_policy": policy,
        "validity": (2**53 - 1, 2**53),
        "expiration": 2**64 - 1,
        "epoch": 2**53,
        "count_representation": 2**64 - 1,
    }
    if member in fixed:
        return fixed[member]
    name = f"{record}/{member}"
    if member == "public_inputs":
        return (blob(name + "/0", 32), blob(name + "/1", 32))
    wide = ("signature", "proof", "ciphertext", "aggregate_ciphertext",
            "completeness_evidence", "validity_evidence")
    return blob(name, 64 if member in wide else 32)


def variants():
    """Yield (case id, record, {member: key}) for every numbering and the text-keyed form."""
    for record, members in RECORDS.items():
        for seed in SEEDS:
            yield f"exp-seed-{seed}/{record}", record, field_map(record, seed)
        yield f"exp-text/{record}", record, {member: member for member in members}


def _limits():
    return dcbor.Limits(**LIMITS)


def _enc(value):
    return dcbor.encode(value, _limits())


def unknown_keys(keys):
    """Return {position: key outside keys} sorting before, between and after them.

    A position is left out when no such key exists, as before field number 0.
    """
    encoded = sorted(_enc(key) for key in keys)
    low, high = encoded[0], encoded[-1]
    if all(type(key) is int for key in keys):
        candidates = list(range(FIELD_NUMBERS + 1))
    else:
        candidates = ["", *(key + "x" for key in sorted(keys, key=_enc)), "x" * 64]
    found = {}
    for key in candidates:
        here = _enc(key)
        if key in keys:
            continue
        position = "before" if here < low else "after" if here > high else "between"
        found.setdefault(position, key)
    return found


def cases():
    out = []
    for name, record, keys in variants():
        entries = [(key, value_of(record, member)) for member, key in keys.items()]
        encoded = _enc(dcbor.Map(tuple(entries)))
        canonical = dcbor.decode(encoded, _limits())
        out.append({"id": name, "source": SOURCE, "op": "roundtrip",
                    "value": dcbor.format_value(canonical), "hex": encoded.hex(),
                    "sha256": hashlib.sha256(encoded).hexdigest()})
        allowed = dcbor.format_value(tuple(sorted(keys.values(), key=_enc)))
        closed = {"source": SOURCE, "op": "closed-map", "allowed": allowed}
        out.append({"id": f"{name}/closed", **closed, "hex": encoded.hex()})
        for position, extra in unknown_keys(set(keys.values())).items():
            widened = sorted([*entries, (extra, 0)], key=lambda entry: _enc(entry[0]))
            preceding = widened[:[key for key, _ in widened].index(extra)]
            # A map head is one byte below 24 entries.
            offset = 1 + sum(len(_enc(k)) + len(_enc(v)) for k, v in preceding)
            out.append({"id": f"{name}/unknown-{position}", **closed,
                        "hex": _enc(dcbor.Map(tuple(widened))).hex(),
                        "error": "UNKNOWN_KEY", "offset": offset})
    return out


def text():
    head = json.dumps({"format": "cipherrep.exp.dcbor.vectors.v0",
                       "status": "experimental-unqualified; does not decide D4",
                       "limits": LIMITS}, indent=1)
    body = ",\n".join("  " + json.dumps(case) for case in cases())
    return head[:-2] + ',\n "cases": [\n' + body + "\n ]\n}\n"


def main(argv):
    if argv not in ([], ["--check"]):
        print("usage: records.py [--check]", file=sys.stderr)
        return 2
    data = text().encode("ascii")
    if not argv:
        OUTPUT.write_bytes(data)
    elif not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
        print(f"{OUTPUT.name}: differs from the generated content", file=sys.stderr)
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
