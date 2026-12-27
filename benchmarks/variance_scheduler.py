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
# integer = chain depth. A tuple is a nested join over its child chains.
CASES = {
    "cpu-late": ("cpu", [1, 1, 1, 1, 4], 2),
    "cpu-early": ("cpu", [4, 1, 1, 1, 1], 2),
    "compile-late": ("compile", [1, 1, 1, 1, 4], 2),
    "join": ("cpu", [1, 1, 1, 1, 3, (4, 1)], 2),
    "balanced": ("cpu", [1, 1, 1, 1, 1, 1], 2),
    "serial": ("cpu", [4], 2),
    "delay-late": ("wait", [1, 1, 1, 1, 4], 2),
    "inline-join": ("inline", [], 2),
    "wide": ("cpu", [1, 1, 1, 1, 1, 1, 1, 1, 4], 4),
}
WORK = {
    "cpu": """checksum = sum((i * 17 + 3) % 997 for i in range(400000))
if checksum != 199192834:
    raise RuntimeError("wrong checksum")""",
    "compile": """src = "v0 = 0\\n" + "".join(f"v{i+1} = v{i} + 1\\n" for i in range(10000))
code = compile(src, "generated", "exec")
if len(code.co_names) != 10001:
    raise RuntimeError("wrong symbol count")""",
    "wait": "time.sleep(0.03)",
}


def program(kind, shape):
    def node(depth, endpoint=None):
        if isinstance(depth, tuple):
            value = " + ".join(node(d) for d in depth)
        else:
            value = node(depth - 1) if depth > 1 else "0"
        stamp = ""
        if endpoint is not None:
            stamp = (f'\nwith open(os.path.join(os.environ["O_VPS_DIR"], "{endpoint}"), "w") as f:'
                     '\n    f.write(str(time.monotonic_ns()))')
        return (f"python^(\nimport os, time\nprev = {value}\n{WORK[kind]}"
                f"\n__oval_result__ = prev + 1{stamp}\n)_python")
    body = ",\n".join(node(depth, i) for i, depth in enumerate(shape))
    return "autonomous(batch(\n" + body + "\n))\n"



def inline_program():
    def wrap(text, depth):
        for _ in range(depth):
            text = "text^(" + text + ")_text"
        return text
    roots = [wrap("a", 1)] * 4 + [wrap("b", 3), wrap(wrap("c", 6) + "-" + wrap("d", 1), 1)]
    return "\n".join(roots) + "\n"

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
    rng = random.Random(args.seed)
    with tempfile.TemporaryDirectory() as td, args.out.open("x") as output:
        path = Path(td) / "bench.O"
        print(json.dumps(dict(binary_sha256=hashes, seed=args.seed, rounds=args.rounds,
                              system=platform.system(), arch=platform.machine(),
                              python=platform.python_version())), file=output, flush=True)
        for case in args.cases:
            kind, shape, workers = CASES[case]
            path.write_text(inline_program() if kind == "inline" else program(kind, shape))
            expected = [sum(d) + 1 if isinstance(d, tuple) else d for d in shape]
            digests = set()
            measured = {k: [] for k in bins}
            orders = list(itertools.permutations(bins))
            rng.shuffle(orders)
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
