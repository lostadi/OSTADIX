#!/usr/bin/env python3
"""Compare two user-space GCC targets. Requires Linux x86-64 and Python 3.10+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import struct
import subprocess
import tempfile

from context226 import snapshot

HERE = Path(__file__).resolve().parent
INPUT = hashlib.shake_256(b"OSTADIX / 226V / v1").digest(65536)
FLAGS = {"generic": ["-march=x86-64", "-mtune=generic"], "native": ["-march=native"]}
LOOPS = {"masks": 4096, "fnv1a": 256}
U64 = (1 << 64) - 1


def sha(data):
    return hashlib.sha256(data).hexdigest()


def oracles(data):
    """Find the lowest available ID by scanning, independently of the C ctz."""
    masks = 0
    for i, (ready, busy) in enumerate(struct.iter_unpack("<QQ", data)):
        pool = (ready & ~busy) | (1 << (i % 64))
        first = next(j for j in range(64) if (pool >> j) & 1)
        masks += pool.bit_count() * 64 + first
    h = 0xcbf29ce484222325
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & U64
    return {"masks": masks, "fnv1a": h}


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def temperature():
    values = [read(sensor) for sensor in SENSORS]
    return max((int(v) / 1000 for v in values if v), default=None)


SENSORS = [sensor for chip in Path("/sys/class/hwmon").glob("hwmon*")
           if read(chip / "name") == "coretemp" for sensor in chip.glob("temp*_input")]


def run(args, cwd, data=None):
    result = subprocess.run(args, cwd=cwd, input=data, capture_output=True,
                            env=dict(os.environ, LC_ALL="C"), timeout=30)
    if result.returncode:
        raise RuntimeError(f"{' '.join(args)} exited {result.returncode}")
    return result.stdout.decode()


def build(tmp, variant):
    flags = ["-std=c11", "-O2", *FLAGS[variant]]
    command = ["gcc", *flags, "cpu.c", "-o", variant]
    run(command, tmp)
    query = ["gcc", *flags, "-Q", "--help=target"]
    targets = re.findall(r"^\s*-(march|mtune)=\s+(\S+)", run(query, tmp), re.M)
    code = {}
    for name in LOOPS:
        args = ["objdump", "-d", "--no-show-raw-insn", "--disassemble=" + name, variant]
        asm = run(args, tmp)
        ops = re.findall(r"^\s*[0-9a-f]+:\s+(\w+)", asm, re.M)
        if not ops:
            raise RuntimeError("missing disassembly for " + name)
        code[name] = {"command": args, "mnemonics": ops,
                      "popcount_helper": "<__popcountdi2" in asm}
    return {"command": command, "query": query, "resolved": dict(targets),
            "binary_sha256": sha((tmp / variant).read_bytes()), "assembly": code}


def validate(row, cpu, expected):
    if row["cpu_before"] != cpu or row["cpu_after"] != cpu:
        raise ValueError("CPU affinity mismatch")
    if row["checksum"] != expected["checksum"] or row["value"] != expected["value"]:
        raise ValueError("checksum mismatch")
    if row["ns"] <= 0:
        raise ValueError("invalid elapsed time")


def summarize(pairs):
    def stats(key):
        times = [pair[key] for pair in pairs]
        mid = statistics.median(times)
        return {"median_ns": mid, "mad_ns": statistics.median(abs(t - mid) for t in times),
                "min_ns": min(times), "max_ns": max(times)}
    changes = [100 * (p["native"] / p["generic"] - 1) for p in pairs]
    return {**{key: stats(key) for key in FLAGS}, "pairs": len(pairs),
            "median_paired_change_pct": statistics.median(changes),
            "native_wins": sum(x < 0 for x in changes)}


def measure(tmp, report, cpu, name):
    loops = report["loops"][name]
    expected = report["expected"][name]
    pairs = []
    for phase, count in (("warmup", report["warmups"]), ("measured", report["pairs"])):
        for i in range(count):
            pair = {}
            for key in (list(FLAGS) if i % 2 == 0 else list(reversed(FLAGS))):
                args = ["./" + key, str(cpu), name, str(loops)]
                row = {"cpu": cpu, "workload": name, "phase": phase, "pair": i + 1,
                       "variant": key, "command": args, "before_C": temperature()}
                report["trials"].append(row)
                if (row["before_C"] or 0) >= 95:
                    raise RuntimeError("hot CPU, allow cooling before retry")
                start, end, ns, checksum, value = run(args, tmp, INPUT).split()
                row.update(cpu_before=int(start), cpu_after=int(end), ns=int(ns),
                           checksum=checksum, value=value, after_C=temperature())
                validate(row, cpu, expected)
                if (row["after_C"] or 0) >= 95:
                    raise RuntimeError("hot CPU, allow cooling before retry")
                pair[key] = row["ns"]
            if phase == "measured":
                pairs.append(pair)
    return {"cpu": cpu, "workload": name, **summarize(pairs)}


def benchmark(tmp, report, cpus, smoke):
    source = (HERE / "cpu.c").read_bytes()
    (tmp / "cpu.c").write_bytes(source)
    loops = {"masks": 8, "fnv1a": 2} if smoke else LOOPS
    # A repeated sum modulo 2**64 loses high bits for even loop counts.
    # Verify the last pass in full as well as the aggregate of all passes.
    expected = {k: {"value": f"{v:016x}", "checksum": f"{v * loops[k] & U64:016x}"}
                for k, v in oracles(INPUT).items()}
    report.update(schema=1, smoke=smoke, cpus=cpus, loops=loops,
                  pairs=2 if smoke else 12, warmups=2, clock="CLOCK_MONOTONIC_RAW",
                  input_sha256=sha(INPUT), expected=expected,
                  semantic_sha256=sha(json.dumps(expected, sort_keys=True).encode()),
                  c_sha256=sha(source), context_sha256=sha((HERE / "context226.py").read_bytes()),
                  runner_sha256=sha(Path(__file__).read_bytes()),
                  machine=platform.machine(), kernel=platform.release(),
                  cpu_model=re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(),
                                      re.M).group(1),
                  pmu_cpus={k: read(f"/sys/bus/event_source/devices/{k}/cpus")
                            for k in ("cpu_core", "cpu_atom")},
                  governor={cpu: read(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor")
                            for cpu in cpus},
                  ac_online=[read(p / "online") for p in Path("/sys/class/power_supply").glob("*")
                             if read(p / "type") == "Mains"],
                  gcc=run(["gcc", "--version"], tmp).splitlines()[0],
                  objdump=run(["objdump", "--version"], tmp).splitlines()[0],
                  python=platform.python_version(), builds={}, trials=[], summary=[])
    for key in FLAGS:
        report["builds"][key] = build(tmp, key)
    report["before"] = snapshot()
    for cpu in cpus:
        for name in LOOPS:
            report["summary"].append(measure(tmp, report, cpu, name))
    report["after"] = snapshot()
    report["status"] = "ok"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpus", required=True, help="comma-separated allowed CPU IDs")
    parser.add_argument("--output", required=True, type=Path, help="new JSON file")
    parser.add_argument("--smoke", action="store_true", help="short correctness check only")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("requires Linux x86-64")
    if not re.fullmatch(r"[0-9]+(,[0-9]+)*", args.cpus):
        parser.error("expected comma-separated CPU IDs")
    cpus = [int(x) for x in args.cpus.split(",")]
    if len(set(cpus)) != len(cpus) or set(cpus) - os.sched_getaffinity(0):
        parser.error("choose distinct CPUs in the current affinity mask")
    report = {"status": "incomplete"}
    with args.output.open("x") as out:
        try:
            with tempfile.TemporaryDirectory() as tmp:
                benchmark(Path(tmp), report, cpus, args.smoke)
        except (RuntimeError, ValueError) as exc:
            report["error"] = str(exc)
            raise
        finally:
            json.dump(report, out, indent=2)
            out.write("\n")
    print("Checks passed." if args.smoke else json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
