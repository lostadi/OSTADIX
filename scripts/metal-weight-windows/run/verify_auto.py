#!/usr/bin/env python3
"""Offline replay for Mistral 2407 Q4_K_M Metal workers. Python 3.10+.

    python3 -B verify_auto.py [--self-test] /path/to/arm [/another/arm ...]

Each arm contains record.json, steps.jsonl, scores.bin, log or placement.txt,
and numbered trace/plan files. Auto workers also save N.decision.json.
Checks the model-derived minimum and applied schedule. Pass --profile with the
raw ReuseProfile JSON to independently recompute the service costs. It cannot
establish the completeness of the submitted trace, actual page eviction,
the minimum physical RAM requirement or inference speed parity.
"""
import argparse
from array import array
from hashlib import sha256
from itertools import groupby
import json
import math
from pathlib import Path
import re
import struct
import sys

GIB = 1 << 30
PAGE = 16384
SHARDS = [39965180608, 33254446272]
DIGESTS = ["fbb8f14d7af39355c93ec98001cbde60f63ad2396331f240e6daaeef65c44d92",
           "0b4558293226dd4e24a1d757c8f174fb245f582c2d3d891062b6c852bb7c8de5"]
PROMPT = "[INST] What is the capital of France? [/INST]"
PILOT = ["fe73827acd13c4d3972729d07dbc2d189ff76cd4636e1464f3810772c297267e",
         "6abd36791e66edd3305d3ccbbde1339f570c25538a5cf27b04223b5e59aee703"]
SCORES = struct.Struct("<32768f")


def need(value, message):
    if not value:
        raise ValueError(message)


def uint(x):
    return type(x) is int and x >= 0


def read(path):
    return json.loads(path.read_bytes())


def lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def fences(trace):
    """Paint every touched whole file page in operation order, including aliases.

    Page-rounded operand endpoints also define the indivisible spans for
    grouping. The last partial page of a shard cannot be invalidated.
    """
    need(trace["shard_bytes"] == SHARDS and trace["page_bytes"] == PAGE,
         "shard sizes or page size disagree")
    need(all(trace[k] is True for k in ("complete_reads", "fenced_reads", "immutable_mapping")),
         "missing immutable, ordered and complete read contract")
    threshold = trace["group_bytes"]
    need(uint(threshold) and threshold > 0 and threshold % PAGE == 0, "bad grouping")
    reads = trace["reads"]
    need(0 < len(reads) <= 131072 and sum(map(len, reads)) <= 262144, "bad trace dimensions")
    last = [array("i", [-1]) * (n // PAGE) for n in SHARDS]
    ends = [set() for _ in SHARDS]
    for op, uses in enumerate(reads):
        need(len(uses) <= 128, "too many operands")
        for sh, off, size in uses:
            need(all(map(uint, (sh, off, size))) and sh < len(SHARDS) and size > 0
                 and off + size <= SHARDS[sh], f"invalid read at operation {op}")
            lo, hi = off // PAGE, min(len(last[sh]), (off + size + PAGE - 1) // PAGE)
            if lo < hi:
                last[sh][lo:hi] = array("i", [op]) * (hi - lo)
                ends[sh].update((lo, hi))

    spans = []
    for sh, boundaries in enumerate(ends):
        edges = sorted(boundaries)
        for start, stop in zip(edges, edges[1:]):
            op = last[sh][start]
            if op >= 0:
                spans.append((op, sh, start * PAGE, (stop - start) * PAGE))
    spans.sort()
    need(spans, "no releasable pages")
    grouped, pending, count = [], [], 0
    for i, (op, sh, off, size) in enumerate(spans, 1):
        pending.append((sh, off, size))
        count += size
        if count >= threshold or i == len(spans):
            for s, a, n in sorted(pending):
                if grouped and grouped[-1][:2] == (op, s) and sum(grouped[-1][2:]) == a:
                    _, _, pos, length = grouped.pop()
                    grouped.append((op, s, pos, length + n))
                else:
                    grouped.append((op, s, a, n))
            pending, count = [], 0
    return grouped


def plan_check(grouped, rows, keep):
    """Require exact grouped coverage, last readers and monotone release prefix."""
    touched = sum(r[3] for r in grouped)
    need(uint(keep) and keep <= touched and keep % PAGE == 0, "invalid keep_bytes")
    need(len(grouped) == len(rows), "missing or duplicated plan spans")
    available = touched - keep
    cuts, releases = set(), 0
    for i, (expected, actual) in enumerate(zip(grouped, rows), 1):
        count = min(available, expected[3])
        need(actual == (*expected, count), f"wrong fence, span or prefix at row {i}")
        if count:
            cuts.add(expected[0])
            releases += 1
            available -= count
    need(available == 0, "release budget unaccounted")
    return touched, (len(cuts), releases, touched - keep)


def decision_check(trace, grouped, d, successor, profile):
    """Check integer-page optimality via inequalities, without the Rust inverse."""
    layout = [trace[k] for k in ("shard_bytes", "page_bytes", "group_bytes", "fenced_reads",
                                  "immutable_mapping", "complete_reads", "reads")]
    digest = sha256(json.dumps(layout, separators=(",", ":")).encode()).hexdigest()
    size = sum(g[3] for g in grouped)
    largest = max(sum(g[3] for g in rows) for _, rows in groupby(grouped, key=lambda g: g[0]))
    keep = d["keep_bytes"]
    need(d["layout_sha256"] == digest and d["has_successor"] is successor,
         "layout or inference horizon changed")
    need(uint(keep) and keep % PAGE == 0 and keep <= size and d["covered_bytes"] == size
         and d["eligible_bytes"] == size-keep and d["largest_window_bytes"] == largest,
         "wrong decision geometry")
    cold, hot, target = (d[k] for k in ("cold_pass_ns", "hot_pass_ns", "deadline_ns"))
    need(all(uint(x) and 0 < x < 2**64 for x in (cold, hot, target)), "bad service cost")
    if profile is not None:
        p = profile
        need(p["layout_sha256"] == digest and p["deadline_ns"] == target
             and p["ram_bytes"] == 64*GIB and 0 <= p["non_model_bytes"] <= p["ram_bytes"],
             "profile binding failed")
        need(min(keep+largest, size) <= p["ram_bytes"]-p["non_model_bytes"], "infeasible RAM screen")
        need(all(uint(p[k]) for k in ("nonread_ns", "release_ns", "cold_read_ns", "hot_probe_ns",
                                      "hot_probe_bytes")) and min(p["cold_read_ns"], p["hot_probe_ns"],
                                                                 p["hot_probe_bytes"]) > 0,
             "missing service observations")
        fixed = p["nonread_ns"] + p["release_ns"]
        need(cold == fixed+p["cold_read_ns"] and hot == fixed-(-size*p["hot_probe_ns"]//p["hot_probe_bytes"]),
             "model costs disagree with calibration")
    if not successor:
        need(keep == 0 and d["predicted_next_ns"] is None and d["one_page_less_ns"] is None,
             "terminal pass retained weights")
        return

    def elapsed(n):
        return (cold*(size-n) + hot*n + size-1)//size

    need(elapsed(keep) == d["predicted_next_ns"] <= target, "modeled deadline missed")
    if keep:
        need(elapsed(keep-PAGE) == d["one_page_less_ns"] > target, "not the minimum modeled suffix")
    else:
        need(d["one_page_less_ns"] is None, "nonexistent smaller suffix")


def audit_meter(directory, r):
    s, before, after = r["samples"], r["before"], r["after"]
    meter = directory / "meter.jsonl"
    if meter.is_file():
        need(lines(meter) == s, "meter copy differs from record")
    need(len(s) >= 2 and len({(v["pid"], v["start_id"]) for v in s}) == 1
         and s[0]["pid"] > 0 and s[0]["start_id"] > 0, "missing or mixed workers")
    all_rows = [before, *s, after]
    for v in all_rows:
        need((v["model_bytes"], v["ram"], v["page_size"]) == (sum(SHARDS), 64 * GIB, PAGE),
             "wrong checkpoint, RAM or page geometry")
        need(v["pressure"] == 1 and 0 <= v["speculative"] <= v["free"] <= v["ram"]
             and 0 <= v["wired"] <= v["ram"], "abnormal pressure or invalid memory counters")
        cached = v["model_cached"]
        if cached is not None:
            need(uint(cached) and cached <= v["ram"] and cached % PAGE == 0
                 and v["probe_ns"] > 0, "bad residency sample")
    need(all(a["t_ns"] < b["t_ns"] for a, b in zip(all_rows, all_rows[1:])),
         "non-monotonic time")
    need(all(a[k] <= b[k] for a, b in zip(s, s[1:]) for k in ("read_bytes", "write_bytes")),
         "decreasing process I/O counters")
    need(before["model_cached"] <= 4 << 20 and after["model_cached"] is not None,
         "missing final sample or non-cold start")
    need(all(v["phys_footprint"] < 8*GIB and v["wired"] < before["wired"] + 10*GIB
             and v["swap_used"] < before["swap_used"] + GIB
             and 0 <= (v["swapouts"]-before["swapouts"])*PAGE < GIB for v in s),
         "worker pressure guard exceeded")
    need((after["t_ns"] - before["t_ns"])/1e9 >= sum(r["seconds"])
         and (s[-1]["t_ns"]-s[0]["t_ns"])/1e9 >= sum(r["seconds"])-5,
         "meter span does not cover inference")
    probes = [v["model_cached"] for v in s if v["model_cached"] is not None]
    need(len(probes) >= 2 and max(probes) > before["model_cached"], "missing cache measurements")
    return dict(samples=len(s), probes=len(probes), peak_model_cached=max(probes),
                peak_host_occupied=max(v["ram"] - v["free"] for v in s),
                peak_including_speculative=max(v["ram"] - v["free"] + v["speculative"] for v in s),
                peak_worker_footprint=max(v["peak_phys_footprint"] for v in s),
                worker_read_bytes=s[-1]["read_bytes"], swapout_pages=after["swapouts"]-before["swapouts"])


def check_score(row, token, digest):
    values = SCORES.unpack(row)
    need(sha256(row).hexdigest() == digest and all(map(math.isfinite, values))
         and uint(token) and values.index(max(values)) == token, "invalid FP32 scores, digest or token")


def audit_arm(directory, shared, profile=None):
    r = read(directory / "record.json")
    mode, prompt, steps = r["mode"], r["prompt"], r["steps"]
    need(mode in ("direct", "legacy", "scheduled", "auto") and r["ok"] is True,
         "unrecognized or failed arm")
    need(r["model_sha"] == DIGESTS and r["shape"] == [512, 64, 8] and r["placement"] == "Metal"
         and re.fullmatch("[a-fA-F0-9]{64}", r["build_sha"]), "unidentified model or build")
    h = r["header"]
    need((h["params"], h["layers"], h["vocab"]) == (122610069504, 88, 32768)
         and 0 < h["prompt_tokens"] <= 64 and isinstance(prompt, str) and prompt,
         "invalid model dimensions or prompt")
    log = directory / "log"
    if not log.is_file():
        log = directory / "placement.txt"
    placement = log.read_text(errors="replace")
    need("MTL0 (Apple M1 Max)" in placement and "offloaded 89/89 layers to GPU" in placement,
         "missing Apple Metal placement")
    need(2 <= len(steps) <= 128 and lines(directory / "steps.jsonl") == [h, *steps]
         and all(len(r[k]) == len(steps) for k in ("tokens", "hashes", "seconds")),
         "step count or raw step records disagree")
    scores = (directory / "scores.bin").read_bytes()
    need(len(scores) == len(steps) * SCORES.size, "wrong FP32 score count")
    counter = dict(metal_checks=0, timed_checks=0, metal_bytes=0, cuts=0, rows=0, advised=0)
    budgets, coverage = [], []
    for j, step in enumerate(steps):
        stem = str(j + 1)
        row = scores[j*SCORES.size:(j+1)*SCORES.size]
        check_score(row, r["tokens"][j], r["hashes"][j])
        need(step["token"] == r["tokens"][j] and 0 < step["sec"] == r["seconds"][j]
             and math.isfinite(step["sec"]), f"invalid timing or token at step {stem}")
        need(all(uint(step[k]) for k in counter), "invalid worker counters")
        delta = {k: step[k] - counter[k] for k in counter}
        need(0 < delta["timed_checks"] <= delta["metal_checks"]
             and delta["metal_bytes"] > sum(SHARDS)*0.95, f"missing Metal work at step {stem}")
        trace = read(directory / (stem + ".json"))
        hint = trace.pop("keep_bytes", None)
        if mode == "auto":
            need(hint is None, "auto arm received an explicit retention argument")
            decision = read(directory / (stem + ".decision.json"))
            keep = decision["keep_bytes"]
        else:
            keep = hint
            if "keep_gib" in r and r["keep_gib"] is not None:
                need(keep == r["keep_gib"] * GIB, "control budget mismatch")
        need(trace["group_bytes"] == r["group_bytes"], "group threshold mismatch")
        plan = [tuple(map(int, line.split())) for line in (directory / (stem + ".plan")).read_text().splitlines()]
        graph = json.dumps(trace, sort_keys=True, separators=(",", ":")).encode()
        previous = shared.get((prompt, j))
        if previous:
            prior_row, prior_graph, grouped = previous
            need(row == prior_row, f"same prompt, different FP32 scores at step {stem}")
            need(graph == prior_graph, f"same prompt, different graph at step {stem}")
        else:
            grouped = fences(trace)
            shared[prompt, j] = row, graph, grouped
        if mode == "auto":
            decision_check(trace, grouped, decision, j+1 < len(steps), profile)
        touched, counts = plan_check(grouped, plan, keep)
        if mode == "direct":
            counts = (0, 0, 0)
        need(counts == (delta["cuts"], delta["rows"], delta["advised"]),
             f"worker release counters disagree at step {stem}")
        budgets.append(keep)
        coverage.append(touched)
        counter = {k: step[k] for k in counter}
    need(r.get("cuts", counter["cuts"]) == counter["cuts"] and sum(r["seconds"]) <= r["elapsed"],
         "wrong cut count or wall time")
    pilot = None
    if prompt == PROMPT:
        pilot = r["tokens"][:2] == [1183, 6333] and r["hashes"][:2] == PILOT
    return dict(arm=directory.name, mode=mode, pilot_prefix_matches=pilot, tokens=r["tokens"],
                seconds=r["seconds"], touched_bytes=coverage, plan_keep_bytes=budgets,
                applied_advice_bytes=counter["advised"], meter=audit_meter(directory, r))


def self_test(directory):
    """Negative controls and one simulated auto decision in memory. No evidence writes."""
    trace = read(directory / "1.json")
    grouped = fences(trace)
    rows = [tuple(map(int, line.split())) for line in (directory / "1.plan").read_text().splitlines()]
    keep = sum(r[3] - r[4] for r in rows)
    touched, _ = plan_check(grouped, rows, keep)
    op, shard, start, size, prefix = rows[0]
    for bad in (rows[1:], rows + [rows[-1]],
                [(op-1, shard, start, size, prefix), *rows[1:]],
                [(op, shard, start, size, prefix ^ PAGE), *rows[1:]]):
        try:
            plan_check(grouped, bad, keep)
        except ValueError:
            continue
        raise ValueError("corrupt plan accepted")
    alias = dict(trace, group_bytes=PAGE,
                 reads=[[[0, 0, 2*PAGE]], [[0, 0, 1]], [[1, SHARDS[1]-1, 1]]])
    need(fences(alias) == [(0, 0, PAGE, PAGE), (1, 0, 0, PAGE)], "aliases or partial EOF")
    plan_check(grouped, [(*g, PAGE if i == 0 else 0) for i, g in enumerate(grouped)], touched-PAGE)
    scores = bytearray((directory / "scores.bin").read_bytes()[:SCORES.size])
    scores[0] ^= 1
    r = read(directory / "record.json")
    try:
        check_score(scores, r["tokens"][0], r["hashes"][0])
    except ValueError:
        return
    raise ValueError("corrupt scores accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arms", type=Path, nargs="+", help="worker output directories")
    parser.add_argument("--self-test", action="store_true", help="run additional corruption checks")
    parser.add_argument("--profile", type=Path, help="raw ReuseProfile JSON used by the auto workers")
    args = parser.parse_args()
    profile = read(args.profile) if args.profile else None
    if args.self_test:
        self_test(args.arms[0])
    shared, reports, workers = {}, [], set()
    for directory in args.arms:
        try:
            report = audit_arm(directory, shared, profile)
            first = read(directory / "record.json")["samples"][0]
            worker = first["pid"], first["start_id"]
            need(worker not in workers, "duplicate worker")
            workers.add(worker)
            reports.append(report)
        except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error) as exc:
            raise ValueError(f"{directory.name} — {exc}") from exc
    if profile is not None:
        need(any(r["mode"] == "auto" for r in reports), "--profile given without an auto arm")
    print(json.dumps(dict(verified=True, self_test=args.self_test, profile_checked=profile is not None, arms=reports,
                          compared_score_rows=sum(len(r["tokens"]) for r in reports)-len(shared)),
                     indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error) as exc:
        sys.exit(f"Verification failed. {exc}")
