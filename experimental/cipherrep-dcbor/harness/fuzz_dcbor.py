#!/usr/bin/env python3
"""Differential fuzzing of the dCBOR prototype implementations (stdlib only).

Experimental and unqualified. It does not decide owner gate D4. This is seeded
black-box input generation, not coverage-guided fuzzing.

Usage: fuzz_dcbor.py --cases N [--seed S] [--corpus HEXFILE]
           --rust-bin PATH --go-bin PATH [--node node] [--require python,node,go,rust]
Exit: 0 no divergence; 1 divergence or crash; 2 setup error.

Always run: every 1 and 2 byte input, and every triple over STRUCTURAL. Then N
seeded cases, and each line of the corpus file (an empty line is the empty
input). Replies must be identical, an accepted input must re-encode to itself,
its strict prefixes must be rejected, and no tool may crash.
"""
import argparse
import itertools
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "python"))
import compare_dcbor as compare  # noqa: E402
import dcbor  # noqa: E402

STRUCTURAL = bytes.fromhex("0001171819203840415860617880818298a0a1a2b8c0f4f6f7f8f9ff1c5fc3bf")
LIMITS = (65536, 32, 1024, 65536)
SMALL_LIMITS = (16, 2, 3, 4)
GENERATOR_LIMITS = dcbor.Limits(max_input_len=65536, max_depth=32, max_items=1024, max_string_len=65536)
BATCH = 50000
MAX_MINIMIZED = 5


def exhaustive():
    for width in (1, 2):
        for value in itertools.product(range(256), repeat=width):
            yield bytes(value)
    for value in itertools.product(STRUCTURAL, repeat=3):
        yield bytes(value)


def random_value(rng, depth=0):
    kind = rng.randrange(8 if depth < 4 else 6)
    if kind == 0:
        return rng.choice((True, False, None))
    if kind in (1, 2):
        bits = rng.choice((4, 5, 8, 16, 32, 53, 63, 64))
        number = rng.getrandbits(bits)
        return number if kind == 1 else -1 - number
    if kind == 3:
        return bytes(rng.getrandbits(8) for _ in range(rng.choice((0, 1, 4, 5, 23, 24))))
    if kind in (4, 5):
        return "".join(rng.choice("a0 \x00\x7f\u00e9\u20ac\ufeff\uffff\U0001f600")
                       for _ in range(rng.choice((0, 1, 2, 5, 24))))
    size = rng.choice((0, 1, 2, 3, 4, 5))
    if kind == 6:
        return tuple(random_value(rng, depth + 1) for _ in range(size))
    keys = {}
    for _ in range(size):
        key = random_value(rng, 4)
        if type(key) in (int, str):
            keys[(type(key), key)] = key
    return dcbor.Map(tuple((key, random_value(rng, depth + 1)) for key in keys.values()))


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.randrange(4)):
        kind = rng.randrange(5)
        at = rng.randrange(len(data) + 1)
        if kind == 0 and at < len(data):
            data[at] = rng.getrandbits(8)
        elif kind == 1 and at < len(data):
            data[at] ^= 1 << rng.randrange(8)
        elif kind == 2:
            del data[at:]
        elif kind == 3:
            data.insert(at, rng.choice(STRUCTURAL))
        elif kind == 4:
            data += data[at:at + rng.randrange(1, 9)]
    return bytes(data)


def shuffled_notation(rng, value):
    """Notation with map entries in a random order, now and then with a defect."""
    roll = rng.randrange(200)
    if roll == 0:
        return "i18446744073709551616"
    if roll == 1:
        return "i-18446744073709551617"
    if roll == 2:
        return "tff"
    if type(value) is tuple:
        return " ".join(["[", *(shuffled_notation(rng, item) for item in value), "]"])
    if type(value) is not dcbor.Map:
        return dcbor.format_value(value)
    entries = [f"{shuffled_notation(rng, k)} {shuffled_notation(rng, v)}" for k, v in value.entries]
    if entries and rng.randrange(20) == 0:
        entries.append(rng.choice(entries))  # a duplicate key
    if rng.randrange(50) == 0:
        entries.append(rng.choice(("T N", "b00 N", "[ ] N", "{ } i1")))  # a forbidden key type
    rng.shuffle(entries)
    return " ".join(["{", *entries, "}"])


def generated(rng, count):
    """Yield (limits, request) pairs: three byte cases, then one value case."""
    for index in range(count):
        limits = SMALL_LIMITS if index % 8 >= 4 else LIMITS
        value = random_value(rng)
        if index % 4 == 3:
            yield limits, "E\t" + shuffled_notation(rng, value)
            continue
        data = mutate(rng, dcbor.encode(value, GENERATOR_LIMITS))
        yield limits, "D\t" + data.hex()
        if type(value) is dcbor.Map and value.entries:
            keys = [k for k, _ in value.entries if rng.randrange(4)]
            yield limits, f"K\t{dcbor.format_value(tuple(keys))}\t{data.hex()}"


class Differential:
    def __init__(self, runner):
        self.runner = runner
        self.seen = {}  # (limits, request) -> the common reply
        self.divergences = []
        self.crashes = []
        self.count = 0

    def replies(self, limits, requests):
        """Return {name: replies} with None for the replies of a crashed tool."""
        out = {}
        for name in self.runner.commands:
            try:
                out[name] = self.runner.run(name, limits, requests)[0]
            except compare.Crash as e:
                single, again = self.runner.isolate(name, limits, requests)
                self.crashes.append({"implementation": name, "reason": (again or e).reason,
                                     "oom": (again or e).oom, "requests": single[:3]})
                out[name] = [None] * len(requests)
        return out

    def run(self, limits, requests, expect=None):
        """Send the new requests and check the replies.

        expect(request, reply) returns a broken invariant or None.
        """
        requests = [r for r in dict.fromkeys(requests) if (limits, r) not in self.seen]
        for start in range(0, len(requests), BATCH):
            batch = requests[start:start + BATCH]
            self.count += len(batch)
            answered = self.replies(limits, batch)
            for index, request in enumerate(batch):
                got = {name: replies[index] for name, replies in answered.items()}
                self.seen[limits, request] = None
                if None in got.values():
                    continue  # reported as a crash
                first = next(iter(got.values()))
                if len(set(got.values())) > 1:
                    problem = "replies differ"
                else:
                    self.seen[limits, request] = first
                    problem = invariant(request, first) or (expect and expect(request, first))
                if problem:
                    self.report(limits, request, got, problem)

    def report(self, limits, request, got, problem):
        item = {"problem": problem, "limits": list(limits), "request": request, "replies": got}
        if len(self.divergences) < MAX_MINIMIZED and request.startswith(("D\t", "K\t")):
            item["minimized"] = self.minimize(limits, request, problem)
        self.divergences.append(item)

    def minimize(self, limits, request, problem):
        """Greedily remove byte spans of the input while the same problem remains."""
        head, hexed = request.rsplit("\t", 1)

        def check(data):
            line = f"{head}\t{data.hex()}"
            answered = self.replies(limits, [line])
            got = {name: replies[0] for name, replies in answered.items()}
            if None in got.values():
                return None
            differ = len(set(got.values())) > 1
            still = differ if problem == "replies differ" else not differ and \
                invariant(line, next(iter(got.values()))) == problem
            return got if still else None

        data = minimize_bytes(bytes.fromhex(hexed), lambda candidate: check(candidate) is not None)
        return {"hex": data.hex(), "replies": check(data)}

    def follow_up(self, limits):
        """Strict prefixes of accepted inputs are rejected; an encoding is accepted."""
        prefixes, encodings = [], []
        for (used, request), reply in list(self.seen.items()):
            if used != limits or not reply or not reply.startswith("OK\t"):
                continue
            if request.startswith("D\t"):
                data = request[2:]
                prefixes += [f"D\t{data[:end]}" for end in range(0, len(data), 2)]
            elif request.startswith("E\t"):
                encodings.append(f"D\t{reply[3:]}")
        for request in encodings:
            reply = self.seen.get((limits, request))
            if reply and not reply.startswith("OK\t"):
                self.report(limits, request, {"all": reply}, "encoder output is rejected")
        self.run(limits, encodings,
                 lambda _, reply: None if reply.startswith("OK\t") else "encoder output is rejected")
        for request in prefixes:
            reply = self.seen.get((limits, request))
            if reply and reply.startswith("OK\t"):
                self.report(limits, request, {"all": reply}, "strict prefix is accepted")
        self.run(limits, prefixes,
                 lambda _, reply: "strict prefix is accepted" if reply.startswith("OK\t") else None)


def invariant(request, reply):
    """The broken property of one reply on its own, or None."""
    if request.startswith("D\t") and reply.startswith("OK\t") and reply.split("\t")[-1] != request[2:]:
        return "accepted input does not re-encode to itself"
    return None


def minimize_bytes(data, fails):
    """Remove spans, longest first, for as long as fails() stays true."""
    size = len(data) // 2 or 1
    while size:
        at = 0
        while at + size <= len(data):
            candidate = data[:at] + data[at + size:]
            if fails(candidate):
                data = candidate
            else:
                at += 1
        size //= 2
    return data


def fuzz(runner, cases, seed, corpus=()):
    """Run all inputs and return the fuzz part of a report."""
    harness = Differential(runner)
    harness.run(LIMITS, ["D\t" + data.hex() for data in exhaustive()])
    by_limits = {LIMITS: [], SMALL_LIMITS: []}
    for limits, request in generated(random.Random(seed), cases):
        by_limits[limits].append(request)
    by_limits[LIMITS] += ["D\t" + line for line in corpus]
    for limits, requests in by_limits.items():
        harness.run(limits, requests)
        harness.follow_up(limits)
    return {"cases": cases, "seed": seed, "corpus_lines": len(corpus), "requests_per_implementation": harness.count,
            "divergences": len(harness.divergences), "first_divergences": harness.divergences[:MAX_MINIMIZED],
            "crash_details": harness.crashes}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    compare.add_tool_arguments(parser)
    parser.add_argument("--cases", type=int, required=True)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--corpus", type=Path, help="lowercase hex, one input per line")
    args = parser.parse_args(argv)
    try:
        runner = compare.Runner(compare.build_commands(args), args.timeout)
        corpus = []
        if args.corpus:
            corpus = args.corpus.read_text(encoding="ascii").splitlines()
            for number, line in enumerate(corpus, 1):
                try:
                    dcbor.parse_hex(line)
                except dcbor.NotationError:
                    raise compare.SetupError(f"corpus line {number} is not lowercase hex") from None
        result = fuzz(runner, args.cases, args.seed, corpus)
    except (compare.SetupError, OSError, UnicodeDecodeError) as e:
        print(f"setup error: {e}", file=sys.stderr)
        return 2
    crashes = result.pop("crash_details")
    for item in result["first_divergences"]:
        print("DIVERGENCE", json.dumps(item))
    for item in crashes[:MAX_MINIMIZED]:
        print("CRASH", json.dumps(item))
    print(f"seed {args.seed}, {args.cases} generated cases, {result['requests_per_implementation']} requests "
          f"per implementation: {result['divergences']} divergences, {len(crashes)} crashes")
    failed = bool(result["divergences"] or crashes)
    print("FAIL" if failed else "ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
