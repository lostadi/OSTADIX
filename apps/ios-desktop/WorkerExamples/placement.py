#!/usr/bin/env python3
"""Generate a seeded Placement.O job and verify a Wasm worker's output."""

import argparse
from itertools import product
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
FOOTER = "WASM32 · 6 O statements · 5 JS stages · 5 bindings"


def source(seed):
    """Render the program without evaluating it on the controller."""
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise ValueError("Seed must be an unsigned 32-bit integer")
    template = (ROOT / "Placement.O").read_text(encoding="utf-8")
    if template.count("123456789") != 1:
        raise ValueError("Expected one seed in Placement.O")
    return template.replace("123456789", str(seed))


def reference(seed):
    """Independent brute-force search over all 128 placements."""
    state = seed

    def draw(n):
        nonlocal state
        state = (1664525 * state + 1013904223) % (2**32)
        return (state // 256) % n

    costs = [(70 + draw(131), 35 + draw(91), 1 + draw(4)) for _ in range(7)]
    cap = 6 + draw(5)
    baseline = sum(cpu for cpu, _, _ in costs)
    choices = []
    for plan in product((0, 1), repeat=7):
        energy = sum(row[2] for row, d in zip(costs, plan) if d)
        if energy > cap:
            continue
        moves = sum(a != b for a, b in zip((0,) + plan, plan + (0,)))
        latency = sum(row[d] for row, d in zip(costs, plan)) + 35 * moves
        # At equal latency the last layer's device is the most significant bit.
        choices.append((latency, plan[::-1], energy, moves))
    best, reverse, energy, moves = min(choices)
    stages = " ".join(("CPU", "GPU")[d] for d in reversed(reverse))
    return (
        f"Inference placement  seed {seed}\n{stages}\n"
        f"GPU energy  {energy}/{cap} units\nTransfers  {moves}\n"
        f"Modeled latency  {best} us\nCPU only  {baseline} us\n"
        f"Saved  {baseline - best} us"
    )


def verify(seed, output):
    """Check exact result, guest stage counts and optional Wasmi fuel line."""
    lines = output.rstrip("\n").split("\n")
    if lines and lines[-1].startswith("Wasm fuel used:"):
        match = re.fullmatch(r"Wasm fuel used: ([0-9]+) / ([0-9]+)", lines.pop())
        if not match or not 0 < int(match[1]) <= int(match[2]):
            raise ValueError("Invalid fuel record")
    if "\n".join(lines) != reference(seed) + "\n\n" + FOOTER:
        raise ValueError("Worker output disagrees with the exhaustive search or Wasm footer")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("seed", type=int)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--source", action="store_true", help="Write the .O source to stdout")
    mode.add_argument("--verify", action="store_true", help="Check worker stdout from stdin")
    args = p.parse_args()
    if not 0 <= args.seed < 2**32:
        p.error("Seed must be an unsigned 32-bit integer")
    if args.source:
        sys.stdout.write(source(args.seed))
    elif args.verify:
        try:
            verify(args.seed, sys.stdin.read())
        except ValueError as exc:
            p.error(str(exc))
        print("PASS  Wasm output agrees with the independent search over 128 placements")
    else:
        print(reference(args.seed))


if __name__ == "__main__":
    main()
