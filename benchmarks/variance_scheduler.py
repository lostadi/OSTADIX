#!/usr/bin/env python3
"""Paired, end-to-end benchmark for admitted O worker scheduling.

Example from the repository root:
python3 benchmarks/variance_scheduler.py --stock /tmp/stock-O \
    --candidate target/release/O --rounds 9 --out /tmp/variance.jsonl
Both executables must be built with the same flags. Runs the actual O CLI,
one fresh process per sample. The benchmark needs working Python shims.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
# Source SHA-256, independent expected outputs and worker count from d7f073cc.
CASES = json.loads((ROOT / "benchmarks/variance-scheduler/reference.json").read_text())


def plan(binary, cases, seed):
    """Resolve the O graph once, outside every timed interval."""
    request = json.dumps(dict(cases=cases, seed=seed))
    env = dict(os.environ, O_VPS_REQUEST=request, O_LANG_ROOT=str(ROOT),
               O_BACKENDS_DIR=str(ROOT / "backends"), PYTHONDONTWRITEBYTECODE="1")
    output = subprocess.check_output(
        [binary, "--quiet", "--executor", "graph", Path(__file__).with_suffix(".O"),
         ROOT / "backends"], env=env, text=True, timeout=60)
    # The candidate cannot choose its own oracle, drop trials or reorder cases.
    plans = json.loads(output)
    rng = random.Random(seed)
    for name, ((source, expected, workers), orders) in zip(cases, plans, strict=True):
        identity = [hashlib.sha256(source.encode()).hexdigest(), expected, workers]
        if json.dumps(identity) != json.dumps(CASES[name]):
            raise ValueError(f"wrong workload for {name}")
        reference = list(map(list, itertools.permutations(("stock", "ordinal", "critical", "variance"))))
        rng.shuffle(reference)
        if orders != reference:
            raise ValueError(f"wrong schedule for {name}")
    return plans


def measure(binary, policy, workers, path, expected):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("O_GRAPH_", "O_EXECUTOR", "O_LIFECYCLE_TRACE"))}
    env.update(O_LANG_ROOT=str(ROOT), O_BACKENDS_DIR=str(ROOT / "backends"),
               PYTHONDONTWRITEBYTECODE="1", O_VPS_DIR=str(path.parent))
    if policy != "stock":
        env["O_GRAPH_SCHEDULER"] = policy
    stamps = [path.parent / str(i) for i in range(len(expected))]
    for stamp in stamps:
        stamp.unlink(missing_ok=True)
    cmd = [binary, "--json", "--executor", "graph", "--workers", str(workers),
           path, ROOT / "backends"]
    start = time.monotonic_ns()
    result = subprocess.run(cmd, cwd=path.parent, env=env, capture_output=True,
                            text=True, timeout=60)
    elapsed = (time.monotonic_ns() - start) / 1e6
    if result.returncode:
        raise RuntimeError(result.stderr[-1500:] + result.stdout[-1500:])
    data = json.loads(result.stdout)
    evidence = data["execution_evidence"]
    inline = not expected
    if inline:
        values = data["value"]["v"]["utf8"]
    else:
        values = [int(v["v"]["v"]) for v in data["value"]["v"]]
    if (not data["ok"] or evidence["execution_mode"] != "graph"
            or values != ("c-d" if inline else expected)):
        raise RuntimeError((policy, values, expected))
    events = evidence["trace"]["events"]
    tasks = {e["plan_node"] for e in events
             if e["event"] == "finished" and e["value_type"] == "number"}
    order = [e["plan_node"] for e in events if e["event"] == "started"
             and e["plan_node"] in tasks]
    if inline:
        # Each of 15 renderers starts after the pre-materialized literals.
        order = [e["plan_node"] for e in events if e["event"] == "started"][-15:]
    elif len(order) != sum(expected) or len(tasks) != len(order):
        raise ValueError(f"unexpected number of hosted tasks: {order}")
    ends = [(int(stamp.read_text()) - start) / 1e6 for stamp in stamps]
    return dict(policy=policy, workers=workers, wall_ms=elapsed,
                endpoint_ms=ends, variance_ms2=statistics.pvariance(ends) if ends else None,
                started=order, digest=evidence["result_content_identity"])


def benchmark(args):
    bins = {"stock": args.stock.resolve(), "ordinal": args.candidate.resolve(),
            "critical": args.candidate.resolve(), "variance": args.candidate.resolve()}
    hashes = {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in bins.items()}
    plans = plan(args.candidate.resolve(), args.cases, args.seed)
    with tempfile.TemporaryDirectory() as td, args.out.open("x") as output:
        path = Path(td) / "bench.O"
        print(json.dumps(dict(binary_sha256=hashes, seed=args.seed, rounds=args.rounds,
                              system=platform.system(), arch=platform.machine(),
                              python=platform.python_version())), file=output, flush=True)
        for case, ((source, expected, workers), orders) in zip(args.cases, plans, strict=True):
            path.write_text(source)
            digests = set()
            measured = {k: [] for k in bins}
            for i in range(-1, args.rounds):
                for policy in orders[i % len(orders)]:
                    row = measure(bins[policy], policy, workers, path, expected)
                    digests.add(row["digest"])
                    if len(digests) != 1:
                        raise ValueError(f"output mismatch in {case}")
                    if i >= 0:
                        measured[policy].append(row["wall_ms"])
                        print(json.dumps(dict(case=case, trial=i, **row)), file=output, flush=True)
            print(case, {k: round(statistics.median(t), 2) for k, t in measured.items()},
                  flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--seed", type=int, default=27)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--cases", nargs="+", choices=CASES, default=list(CASES))
    options = parser.parse_args()
    if options.rounds < 1:
        parser.error("--rounds must be positive")
    benchmark(options)
