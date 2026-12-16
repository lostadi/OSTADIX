#!/usr/bin/env python3
"""Replay private 226V artifacts on Linux with Python 3.11+ and util-linux taskset.

Use the original native-host directory, including the separately saved package
payloads, and the November debug test executable. No rebuild or package install.
"""
import argparse
import hashlib
import json
import math
import os
import platform
import re
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from context226 import snapshot

CPU = 4
HASHES = {
    "tests": "8351414af109d706cde510c998f231a8eb72131879a5cf83344e10605196b060",
    "gzip_stock": "2ba6fd35db5f0b5561e56b97124a08b067464b795e8e08278367f23dc539d549",
    "gzip_native": "ac85f57b53fa6a870097b2e989222ef185550c367908dff6822ac65c8b57788d",
    "python_stock": "52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41",
    "python_native": "b678cd08d9f1c1632f3e13ed3acc8d07b543aef7465ad0c0b431d5fbd4e487ea",
    "corpus": "01864a18fe1281c95030a1c998dc6433fc49fc5755b5c9188f4f5fb1e543fb5e",
    "worker": "31342f9e383e9485f7d0e8b9665322d96fe74d47a73493c31dc094d433ed2db8",
}
EXPECTED = {
    "gzip": "ca74f9cd29aca6d2c1442c80634f910c516eebbe008b9687548d4a69edbab386",
    "numeric": "384000564",
    "json": "62ed554c28f7a046cc74f6c167611cbb49e08519f251fe697bafc5d7d7999207",
}
GRAPH = "hgraph::solve::incremental_tests::"
DOM = "ocore::native_verify::tests::"
SCHED = "scheduler::tests::"
CHECKS = [
    GRAPH + "incremental_passes_match_full_scan_facts_and_budget_diagnostics",
    GRAPH + "reverse_chain_propagation_visits_grow_linearly",
    DOM + "dominance_matches_independent_node_removal_oracle",
    SCHED + "execute_batch_deduplicates_shared_sources_and_keeps_first_payload",
]
BENCH = {
    "graph": GRAPH + "benchmark_reverse_chain_solver",
    "dominance": DOM + "native_dominance_query_benchmark",
    "scheduler": SCHED + "benchmark_request_batch",
}
PATTERNS = {
    "graph": r"reversed chain: 2000 edges; incremental (\S+), 11998 visits; full scan (\S+), 8004000 visits",
    "dominance": r"native dominance 32768 blocks/queries: cached=(\S+), parent_walk=(\S+)",
    "scheduler": r"request batch: 10000 requests with 8192-byte sources in (\S+)",
}
FIELDS = {"graph": ["incremental", "full_scan"], "dominance": ["cached", "parent_walk"],
          "scheduler": ["batch"]}


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def parse_rust(text, name, kind=None):
    require("test " + name + " ..." in text and
            "test result: ok. 1 passed; 0 failed; 0 ignored;" in text, "expected one passing test")
    if kind is None:
        return {}
    hits = list(re.finditer(PATTERNS[kind], text))
    require(len(hits) == 1, "missing or unexpected benchmark values")
    times = {}
    for field, token in zip(FIELDS[kind], hits[0].groups(), strict=True):
        match = re.fullmatch(r"(\d+(?:\.\d+)?)(ns|µs|us|ms|s)", token)
        require(match is not None, "invalid Rust duration")
        value, unit = match.groups()
        seconds = float(value) * {"ns": 1e-9, "µs": 1e-6, "us": 1e-6, "ms": 1e-3, "s": 1}[unit]
        require(math.isfinite(seconds) and seconds > 0, "invalid elapsed time")
        times[field] = seconds
    return times


def throttles():
    root = Path("/sys/devices/system/cpu")
    return {p: int(p.read_text()) for p in root.glob("cpu*/thermal_throttle/*_throttle_count")}


def describe(values):
    return dict(min_s=min(values), median_s=statistics.median(values), max_s=max(values))


def replay(args, report, tmp):
    measurement = args.base / "measurements/postboot-20261022"
    home = args.base / "toolchain-packages/payload/python3.14/usr"
    paths = dict(tests=args.tests, corpus=measurement / "source-corpus.bin",
                 worker=measurement / "workload.py", gzip_stock=Path("/usr/bin/gzip"),
                 gzip_native=args.base / "packages/cohort/root/usr/bin/gzip",
                 python_stock=Path("/usr/bin/python3.14"), python_native=home / "bin/python3.14")
    for key, expected in HASHES.items():
        report["stage"] = "verify " + key
        actual = sha(paths[key])
        report["sha256"][key] = actual
        require(actual == expected, "SHA-256 mismatch for " + key)
    report["stage"] = "preflight"
    require(platform.machine() == "x86_64" and CPU in os.sched_getaffinity(0), "requires x86-64 and CPU 4")
    sensors = [p for hw in Path("/sys/class/hwmon").glob("hwmon*")
               if (hw / "name").is_file() and (hw / "name").read_text().strip() == "coretemp"
               for p in hw.glob("temp*_input")]
    require(sensors, "requires coretemp sensors")
    env = dict(PATH="/usr/bin:/bin", LC_ALL="C", PYTHONHASHSEED="0", PYTHONDONTWRITEBYTECODE="1",
               PROPTEST_RNG_SEED="226", PROPTEST_DISABLE_FAILURE_PERSISTENCE="1",
               HOME=str(tmp), TMPDIR=str(tmp))
    pyenv = dict(env, PYTHONHOME=str(home), LD_LIBRARY_PATH=":".join(
        str(p / "lib/x86_64-linux-gnu") for p in (home, args.base / "apt/tools/usr")))
    stdout = tmp / "stdout"

    def temp():
        return max(int(sensor.read_text()) for sensor in sensors) / 1000

    def run(label, command, environment=env):
        report["stage"] = label
        deadline = time.monotonic() + 30
        while temp() > 89:
            require(time.monotonic() < deadline, "above 89 C at start for 30 s")
            time.sleep(0.5)
        row = {"label": label, "peak_c": temp(), "valid": False}
        report["trials"].append(row)
        before = throttles()
        done = threading.Event()
        errors = []

        def monitor():
            try:
                while not done.wait(0.05):
                    row["peak_c"] = max(row["peak_c"], temp())
                    require(row["peak_c"] < 95, "sample reached 95 C")
                    require(time.monotonic() - start < 60, "60 s timeout")
            except Exception as exc:
                errors.append(exc)
                child.kill()

        with stdout.open("wb") as out, (tmp / "stderr").open("wb") as err:
            start = time.monotonic()
            child = subprocess.Popen(["/usr/bin/taskset", "-c", str(CPU), *command], env=environment,
                                     cwd=tmp, stdout=out, stderr=err)
            observer = threading.Thread(target=monitor, daemon=True)
            observer.start()
            try:
                row["exit"] = child.wait()
                row["wall_s"] = time.monotonic() - start
            finally:
                done.set()
                if child.poll() is None:
                    child.kill()
                    child.wait()
                observer.join()
        row["peak_c"] = max(row["peak_c"], temp())
        after = throttles()
        row["throttle_changed"] = (before != after) if before and after else None
        if errors:
            raise errors[0]
        require(row["peak_c"] < 95, "sample reached 95 C")
        require(not row["throttle_changed"], "throttle counters changed")
        require(row["exit"] == 0, "child exited unsuccessfully")
        return row

    def rust(name, kind=None):
        flags = ["--ignored"] if kind else []
        row = run(name, [paths["tests"], "--exact", name, "--test-threads=1", "--nocapture", *flags])
        text = stdout.read_text() + "\n" + (tmp / "stderr").read_text()
        row["seconds"] = parse_rust(text, name, kind)
        row["valid"] = True
        return row["seconds"]

    for name in CHECKS:
        rust(name)
    report["checks_passed"] = len(CHECKS)
    summary = report["summary"]
    for kind, name in BENCH.items():
        samples = [rust(name, kind) for _ in range(3)]
        summary[kind] = {f: describe([s[f] for s in samples]) for f in FIELDS[kind]}
        print(kind, summary[kind], flush=True)
    for kind, expected in EXPECTED.items():
        data = {"stock": [], "native": []}
        for pair in range(-2, 8):
            for variant in (("stock", "native") if pair % 2 == 0 else ("native", "stock")):
                label = f"{kind}/{pair}/{variant}"
                if kind == "gzip":
                    row = run(label, [paths["gzip_" + variant], "-n", "-6", "-c", paths["corpus"]])
                    require(stdout.stat().st_size == 3122949 and sha(stdout) == expected, "gzip output mismatch")
                    elapsed = row["wall_s"]
                else:
                    row = run(label, [paths["python_" + variant], "-s", "-P", paths["worker"], kind],
                              pyenv if variant == "native" else env)
                    parsed = json.loads(stdout.read_text())
                    require(parsed["workload"] == kind and parsed["result"] == expected, "Python output mismatch")
                    elapsed = parsed["workload_seconds"]
                    require(math.isfinite(elapsed) and elapsed > 0, "invalid Python timer")
                row.update(valid=True, warmup=pair < 0, pair=pair, elapsed_s=elapsed)
                if pair >= 0:
                    data[variant].append(elapsed)
        stats = {v: describe(samples) for v, samples in data.items()}
        stats["median_paired_change_pct"] = statistics.median(
            100 * (n/s - 1) for s, n in zip(data["stock"], data["native"], strict=True))
        stats["change_percent"] = 100 * (stats["native"]["median_s"] / stats["stock"]["median_s"] - 1)
        stats["native_faster_pairs"] = sum(n < s for s, n in zip(data["stock"], data["native"], strict=True))
        summary[kind] = stats
        print(kind, stats, flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", required=True, type=Path, help="original target/native-host")
    ap.add_argument("--tests", required=True, type=Path, help="November ostadix-api debug test binary")
    ap.add_argument("--output", required=True, type=Path, help="new JSON file")
    args = ap.parse_args()
    args.base, args.tests = args.base.resolve(), args.tests.resolve()
    report = {"schema": "ostadix.226v.replay/v1", "status": "incomplete", "cpu": CPU,
              "kernel": platform.release(), "isa": platform.machine(), "runner_python": platform.python_version(),
              "before": snapshot(), "expected": EXPECTED, "max_start_c": 89, "stop_c": 95,
              "sha256": {"runner": sha(Path(__file__)),
                         "context": sha(Path(__file__).with_name("context226.py"))}, "trials": [], "summary": {}}
    with args.output.open("x", encoding="utf-8") as output:
        try:
            with tempfile.TemporaryDirectory(prefix="226v-") as tmp:
                replay(args, report, Path(tmp))
            report.update(status="complete", stage="done")
        except BaseException as error:
            report["error"] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
            raise
        finally:
            report["after"] = snapshot()
            report["peak_c"] = max((r["peak_c"] for r in report["trials"]), default=None)
            json.dump(report, output, indent=2, allow_nan=False)
            output.write("\n")


if __name__ == "__main__":
    main()
