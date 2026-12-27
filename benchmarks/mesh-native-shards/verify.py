#!/usr/bin/env python3
from pathlib import Path
import json
import re
import sys

MASK = (1 << 64) - 1

def mix(x):
    x = ((x ^ (x >> 30)) * 0xbf58476d1ce4e5b9) & MASK
    x = ((x ^ (x >> 27)) * 0x94d049bb133111eb) & MASK
    return x ^ (x >> 31)

def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: verify.py RUN_STDOUT MESH_TRACE")
    rows = re.findall(r"shard=(\d+) compiler_isa=(\w+) checksum=(\d+)", Path(sys.argv[1]).read_text())
    if len(rows) != 4 or {int(row[0]) for row in rows} != set(range(4)):
        raise SystemExit("missing or duplicate shard results")
    result = 0
    for shard, arch, checksum in rows:
        reference = 0
        for i in range(int(shard) * 250000, (int(shard) + 1) * 250000):
            reference ^= mix(i)
        if int(checksum) != reference:
            raise SystemExit(f"incorrect shard {shard} ({arch})")
        result ^= int(checksum)
    trace = json.loads(Path(sys.argv[2]).read_text())
    events = trace["events"]
    if any(event["event"] == "local_fallback" for event in events):
        raise SystemExit("local fallback is not a distributed result")
    dispatches = {event["route_id"]: event["node_id"] for event in events if event["event"] == "dispatched"}
    settled = {event["route_id"]: event["node_id"] for event in events if event["event"] == "settled" and event["succeeded"]}
    if set(dispatches) != {f"shard-{i}" for i in range(4)} or settled != dispatches:
        raise SystemExit("missing dispatched and settled remote actors")
    print(f"exact checksum={result}, distinct authenticated nodes={len(set(settled.values()))}")
    print("compiler architectures:", ", ".join(sorted({row[1] for row in rows})))

if __name__ == "__main__":
    main()
