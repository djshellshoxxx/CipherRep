#!/usr/bin/env python3
"""Compare the dCBOR prototype implementations over the shared vectors (stdlib only).

Experimental and unqualified. It does not decide owner gate D4 and recommends
nothing. The line tool protocol is in ../PROFILE.md.

Usage: compare_dcbor.py --rust-bin PATH --go-bin PATH [--node node]
           [--require python,node,go,rust] [--vectors DIR] [--report FILE]
           [--fuzz-cases N] [--seed S] [--timeout SECONDS]
Exit: 0 all agree; 1 divergence or crash; 2 setup error. A required
implementation that is missing is a setup error, never a skip.
SHA-256 is a fingerprint for comparing bytes. Timings are indicative only.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "synthetic"))
import framing  # noqa: E402
import records  # noqa: E402

NOTE = "experimental-unqualified; does not decide D4"
FORMAT = "cipherrep.exp.dcbor.vectors.v0"
NAMES = ("python", "node", "go", "rust")
LIMIT_NAMES = ("max_input_len", "max_depth", "max_items", "max_string_len")
MEMBERS = {  # op: (required, optional), besides id, source and op
    "roundtrip": ({"value", "hex", "sha256"}, {"diag"}),
    "encode": ({"value", "hex"}, {"diag"}),
    "decode-error": ({"hex", "error", "offset", "rfc_class"}, {"diag"}),
    "encode-error": ({"value", "error"}, {"diag"}),
    "closed-map": ({"allowed", "hex"}, {"error", "offset", "diag"}),
}
RECORDS_FILE = "synthetic-records.json"
TIMED_REQUESTS = 20_000
TIMED_RUNS = 3
OOM = re.compile(rb"out of memory|MemoryError|memory allocation|cannot allocate", re.I)


class SetupError(Exception):
    """Exit 2."""


class Crash(Exception):
    """A tool that did not answer a batch as the protocol requires."""

    def __init__(self, reason, oom=False):
        super().__init__(reason)
        self.reason = reason
        self.oom = oom


class Runner:
    """Runs line tools and keeps the resource totals."""

    def __init__(self, commands, timeout):
        self.commands = commands
        self.timeout = timeout
        self.cpu = Counter()
        self.peak_rss_kib = Counter()

    def command(self, name, limits):
        flags = [part for key, value in zip(LIMIT_NAMES, limits)
                 for part in ("--" + key.replace("_", "-"), str(value))]
        return [*self.commands[name], *flags]

    def run(self, name, limits, requests):
        """Return (replies, wall seconds, CPU seconds), or raise Crash."""
        data = "".join(line + "\n" for line in requests).encode("ascii")
        with tempfile.TemporaryFile() as stdin, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            stdin.write(data)
            stdin.seek(0)
            start = time.monotonic()
            process = subprocess.Popen(self.command(name, limits), stdin=stdin, stdout=out, stderr=err)
            expired = threading.Event()

            def expire():
                expired.set()
                process.kill()

            timer = threading.Timer(self.timeout, expire)
            timer.start()
            try:
                # wait4 gives the CPU time of this child alone.
                _, status, usage = os.wait4(process.pid, 0)
            finally:
                timer.cancel()
            wall = time.monotonic() - start
            process.returncode = code = os.waitstatus_to_exitcode(status)
            out.seek(0)
            err.seek(0)
            output, errors = out.read(), err.read()
        cpu = usage.ru_utime + usage.ru_stime
        self.cpu[name] += cpu
        oom = bool(OOM.search(errors)) or (code == -signal.SIGKILL and not expired.is_set())
        if expired.is_set():
            raise Crash(f"timeout after {self.timeout} s")
        if code != 0:
            tail = errors.decode("utf-8", "replace").strip()[-300:]
            raise Crash(f"exit {code}: {tail}", oom)
        replies = output.split(b"\n")
        if replies.pop() != b"" or len(replies) != len(requests):
            raise Crash(f"{len(replies)} replies to {len(requests)} requests")
        try:
            return [reply.decode("ascii") for reply in replies], wall, cpu
        except UnicodeDecodeError:
            raise Crash("reply is not ASCII") from None

    def isolate(self, name, limits, requests):
        """Bisect a batch that crashes down to the fewest requests that still do."""
        crash = None
        while len(requests) > 1:
            half = len(requests) // 2
            for part in (requests[:half], requests[half:]):
                try:
                    self.run(name, limits, part)
                except Crash as e:
                    requests, crash = part, e
                    break
            else:
                break  # neither half crashes alone
        return requests, crash

    def sample_peak_rss(self, name, limits, requests):
        """Linux only: the VmHWM of the tool once it has had the whole batch, in KiB.

        ru_maxrss is not used: it includes the memory of this process at spawn time.
        """
        data = "".join(line + "\n" for line in requests).encode("ascii")
        with tempfile.TemporaryFile() as out:
            process = subprocess.Popen(self.command(name, limits), stdin=subprocess.PIPE,
                                       stdout=out, stderr=subprocess.DEVNULL)
            timer = threading.Timer(self.timeout, process.kill)
            timer.start()
            try:
                process.stdin.write(data)
                process.stdin.flush()
                time.sleep(0.2)  # let it take the last of the pipe before reading the peak
                status = Path(f"/proc/{process.pid}/status").read_text(encoding="ascii", errors="replace")
                found = re.search(r"^VmHWM:\s+(\d+) kB$", status, re.M)
                if found:
                    self.peak_rss_kib[name] = max(self.peak_rss_kib[name], int(found[1]))
            except OSError:
                pass  # not Linux, or the tool is gone: the batch run reports crashes
            finally:
                # Deliver EOF even when RSS sampling is unavailable. Otherwise a
                # normal line tool waits for more input until the timeout kills it.
                try:
                    process.stdin.close()
                except OSError:
                    pass  # the child may already have closed its end of the pipe
                try:
                    process.wait()
                finally:
                    timer.cancel()


def build_commands(args):
    """Return {name: argv prefix} for the required implementations, or raise SetupError."""
    names = args.require.split(",")
    if not names or len(set(names)) != len(names) or not set(names) <= set(NAMES):
        raise SetupError(f"--require takes distinct names from {','.join(NAMES)}")

    def program(name, value):
        found = shutil.which(value) if value else None
        if not found:
            raise SetupError(f"{name} is required but there is no executable for it")
        return found

    commands = {}
    for name in names:
        if name == "python":
            commands[name] = [sys.executable, "-I", str(ROOT / "python" / "dcbor_tool.py")]
        elif name == "node":
            commands[name] = [program(name, args.node), str(ROOT / "js" / "dcbor-tool.mjs")]
        else:
            commands[name] = [program(name, args.go_bin if name == "go" else args.rust_bin)]
    return commands


def add_tool_arguments(parser):
    parser.add_argument("--rust-bin")
    parser.add_argument("--go-bin")
    parser.add_argument("--node", default="node")
    parser.add_argument("--require", default=",".join(NAMES))
    parser.add_argument("--timeout", type=float, default=120.0, help="seconds per tool run")


def load_vectors(directory):
    """Return [(file name, sha256, limits tuple, cases)] for the files of this format."""
    loaded, seen = [], set()
    for path in sorted(directory.glob("*.json")):
        raw = path.read_bytes()
        try:
            doc = json.loads(raw)
            if doc.get("format") != FORMAT:
                print(f"note: {path.name}: other format, skipped", file=sys.stderr)
                continue
            if set(doc) != {"format", "status", "limits", "cases"} or set(doc["limits"]) != set(LIMIT_NAMES):
                raise ValueError("unknown or missing member")
            for case in doc["cases"]:
                required, optional = MEMBERS[case["op"]]
                members = set(case) - {"id", "source", "op"}
                if not required <= members <= required | optional or "source" not in case:
                    raise ValueError(f"unknown or missing member in {case.get('id')}")
                if case["op"] == "closed-map" and ("error" in case) != ("offset" in case):
                    raise ValueError(f"error and offset go together in {case['id']}")
                if case["id"] in seen:
                    raise ValueError(f"duplicate case id {case['id']}")
                seen.add(case["id"])
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise SetupError(f"{path.name}: {e!r}") from None
        loaded.append((path.name, hashlib.sha256(raw).hexdigest(),
                       tuple(doc["limits"][name] for name in LIMIT_NAMES), doc["cases"]))
    if not any(cases for *_, cases in loaded):
        raise SetupError(f"no vector cases in {directory}")
    return loaded


def sha(hexed):
    return hashlib.sha256(bytes.fromhex(hexed)).hexdigest()


def checks_for(name, file_name, case):
    """Return [(request, expected reply, kind)] for one case and one implementation."""
    op = case["op"]
    error = f"ERR\t{case.get('error')}\t{case.get('offset', '-')}"
    if op == "roundtrip":
        out = [(f"E\t{case['value']}", f"OK\t{case['hex']}", "encode"),
               (f"D\t{case['hex']}", f"OK\t{case['value']}\t{case['hex']}", "decode"),
               (f"S\t{case['hex']}", "OK\t-" if name == "rust" else f"OK\t{case['sha256']}", "digest")]
        if file_name == RECORDS_FILE:
            context = records.label(case["id"].rsplit("/", 1)[1]).encode("ascii")
            for mode in framing.MODES:
                framed = framing.frame(mode, context, bytes.fromhex(case["hex"])).hex()
                out.append((f"S\t{framed}", "OK\t-" if name == "rust" else f"OK\t{sha(framed)}", "framed"))
        return out
    if op == "encode":
        return [(f"E\t{case['value']}", f"OK\t{case['hex']}", "encode")]
    if op == "decode-error":
        return [(f"D\t{case['hex']}", error, "reject")]
    if op == "encode-error":
        return [(f"E\t{case['value']}", error, "encode-error")]
    return [(f"K\t{case['allowed']}\t{case['hex']}", error if "error" in case else "OK", "closed-map")]


def versions(runner, divergences):
    found = {}
    for name in runner.commands:
        try:
            [reply], _, _ = runner.run(name, (0, 0, 0, 0), ["V"])
        except Crash as e:
            divergences.append({"id": "version", "implementation": name, "got": f"crash: {e.reason}"})
            continue
        fields = reply.split("\t")
        if len(fields) == 3 and fields[:2] == ["OK", name] and fields[2]:
            found[name] = fields[2]
        else:
            divergences.append({"id": "version", "implementation": name, "expected": f"OK\t{name}\t...",
                                "got": reply})
    return found


def group_by_limits(vectors):
    batches = {}
    for file_name, _, limits, cases in vectors:
        batches.setdefault(limits, []).extend((file_name, case) for case in cases)
    return batches


def measure(runner, vectors):
    """Return the mean time per request, without process start-up.

    Each batch is repeated to TIMED_REQUESTS requests and run TIMED_RUNS times. The medians
    of the empty runs are subtracted. A figure within the spread of the empty runs is None.
    """
    timing = {}
    for name in runner.commands:
        total, spread, count = [0.0, 0.0], [0.0, 0.0], 0
        for limits, cases in group_by_limits(vectors).items():
            requests = [check[0] for file_name, case in cases for check in checks_for(name, file_name, case)]
            if not requests:
                continue
            batch = requests * -(-TIMED_REQUESTS // len(requests))
            count += len(batch)
            empty = [runner.run(name, limits, [])[1:] for _ in range(TIMED_RUNS)]
            full = [runner.run(name, limits, batch)[1:] for _ in range(TIMED_RUNS)]
            for i in (0, 1):
                base = [run[i] for run in empty]
                total[i] += statistics.median(run[i] for run in full) - statistics.median(base)
                spread[i] += max(base) - min(base)
        wall, cpu = (round(1e6 * t / count, 2) if t > s else None for t, s in zip(total, spread))
        timing[name] = {"mean_wall_us_per_request": wall, "mean_cpu_us_per_request": cpu,
                        "requests_per_run": count, "runs": TIMED_RUNS}
    return timing


def compare(runner, vectors):
    """Run every case on every implementation and return the report body."""
    divergences, crashes = [], []
    found = versions(runner, divergences)
    stats = {name: Counter() for name in runner.commands}
    by_code = {name: {} for name in runner.commands}
    by_class = {name: {} for name in runner.commands}
    totals = Counter()
    batches = group_by_limits(vectors)
    for name in runner.commands:
        for limits, cases in batches.items():
            items = [(case, *check) for file_name, case in cases for check in checks_for(name, file_name, case)]
            requests = [request for _, request, _, _ in items]
            try:
                replies, _, _ = runner.run(name, limits, requests)
            except Crash as e:
                single, again = runner.isolate(name, limits, requests)
                crashes.append({"implementation": name, "reason": (again or e).reason, "oom": (again or e).oom,
                                "requests": single[:3]})
                replies = [None] * len(requests)
            else:
                runner.sample_peak_rss(name, limits, requests)
            for (case, request, expected, kind), reply in zip(items, replies):
                if reply is not None and reply != expected:
                    divergences.append({"id": case["id"], "implementation": name, "request": request,
                                        "expected": expected, "got": reply})
                tally(stats[name], by_code[name], by_class[name], case, kind, expected, reply)
    for limits, cases in batches.items():
        for file_name, case in cases:
            totals["cases"] += 1
            totals[case["op"]] += 1
    report = {
        "status": NOTE,
        "implementations": found,
        "limits": [dict(zip(LIMIT_NAMES, limits)) for limits in batches],
        "vector_files": {file_name: digest for file_name, digest, _, _ in vectors},
        "cases": dict(totals),
        "positive": {name: {"byte_match": f"{s['encode_ok']}/{s['encode']}",
                            "sha256_match": f"{s['sha_ok']}/{s['sha']}",
                            "framed_native_digest_match":
                                None if name == "rust" else f"{s['framed_ok']}/{s['framed']}"}
                     for name, s in stats.items()},
        "negative": {name: {"rejected": f"{s['rejected']}/{s['negative']}",
                            "exact_code_and_offset": f"{s['exact']}/{s['negative']}",
                            "by_code": by_code[name], "by_rfc_class": by_class[name]}
                     for name, s in stats.items()},
    }
    return report, divergences, crashes


def tally(stats, by_code, by_class, case, kind, expected, reply):
    ok = reply == expected
    if kind == "encode" and case["op"] in ("roundtrip", "encode"):
        stats["encode"] += 1
        stats["encode_ok"] += ok
        if case["op"] == "roundtrip":
            # The digest of the bytes this implementation returned, taken by the harness.
            stats["sha"] += 1
            stats["sha_ok"] += bool(reply and reply.startswith("OK\t")
                                    and re.fullmatch(r"(?:[0-9a-f]{2})*", reply[3:])
                                    and sha(reply[3:]) == case["sha256"])
    elif kind == "framed":
        stats["framed"] += 1
        stats["framed_ok"] += ok
    elif kind in ("reject", "encode-error", "closed-map") and expected.startswith("ERR"):
        rejected = bool(reply and reply.startswith("ERR\t"))
        stats["negative"] += 1
        stats["rejected"] += rejected
        stats["exact"] += ok
        groups = [(by_code, case["error"])]
        groups.append((by_class, case.get("rfc_class", case["op"])))
        for table, key in groups:
            entry = table.setdefault(key, {"rejected": 0, "total": 0})
            entry["total"] += 1
            entry["rejected"] += rejected


def resources(runner, crashes):
    seconds = sum(runner.cpu.values())
    return {
        "cpu_seconds": {name: round(value, 3) for name, value in runner.cpu.items()},
        "cpu_hours_total": round(seconds / 3600, 6),
        "crashes": len(crashes),
        "oom": sum(crash["oom"] for crash in crashes),
        "crash_details": crashes,
        # Sampled from /proc over the vector batches; empty where there is no /proc.
        "peak_rss_kib": dict(runner.peak_rss_kib),
    }


def commit_id():
    try:
        done = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return "-"
    return done.stdout.strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    add_tool_arguments(parser)
    parser.add_argument("--vectors", type=Path, default=ROOT / "vectors")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--fuzz-cases", type=int, help="also run fuzz_dcbor.py and add it to the report")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    try:
        runner = Runner(build_commands(args), args.timeout)
        vectors = load_vectors(args.vectors)
        report, divergences, crashes = compare(runner, vectors)
        fuzz = None
        if args.fuzz_cases is not None:
            import fuzz_dcbor  # imports this module, so not at the top
            fuzz = fuzz_dcbor.fuzz(runner, args.fuzz_cases, args.seed)
            crashes += fuzz.pop("crash_details")
        timing = None
        if args.report and not crashes:
            try:
                # Its own runner, so that timing runs stay out of the CPU totals.
                timing = measure(Runner(build_commands(args), args.timeout), vectors)
            except Crash as e:
                crashes.append({"implementation": "-", "reason": f"timing run: {e.reason}", "oom": e.oom,
                                "requests": []})
        report |= {"timing_indicative_not_a_benchmark": timing, "commit": commit_id(), "fuzz": fuzz, "coverage_guided_fuzzing": "not run by this harness",
                   **resources(runner, crashes), "divergences": divergences}
        if args.report:
            args.report.write_text(json.dumps(report, indent=1) + "\n", encoding="ascii")
    except (SetupError, OSError) as e:
        print(f"setup error: {e}", file=sys.stderr)
        return 2
    for item in divergences[:20]:
        print("DIVERGENCE", json.dumps(item))
    for item in crashes[:20]:
        print("CRASH", json.dumps(item))
    failed = bool(divergences or crashes or (fuzz and fuzz["divergences"]))
    print(f"{report['cases']['cases']} cases, implementations {','.join(runner.commands)}: "
          f"{len(divergences)} divergences, {len(crashes)} crashes")
    print("FAIL" if failed else "ok")
    return 1 if failed else 0


if __name__ == "__main__":
    # fuzz_dcbor imports compare_dcbor; let it find this module under that name.
    sys.modules.setdefault("compare_dcbor", sys.modules[__name__])
    sys.path.insert(0, str(HERE))
    sys.exit(main())
