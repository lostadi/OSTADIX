"""Time the parser's entry points on every shape at growing sizes and report
the shapes whose cost for each byte grows with their size.

usage: scaling.py PROBE WORKDIR OUT.json [--sizes 8192,32768,131072]
                  [--jobs 3] [--timeout 60] [--repeats 3]
                  [--only NAME_PREFIX] [--again EARLIER.json]
                  [--family shapes|review|reviewer]

The probe reports processor time, which a busy machine lengthens much less
than elapsed time but still lengthens. It reports the fastest of the runs it
makes; the other runs are not kept. Work that is linear in the source
costs about the same for each byte at every size; quadratic work costs twice
as much for each byte whenever the source doubles. A shape is reported as
growing when its cost for each byte rose at every step and ended at least
half as much again as it began. --again measures only the shapes an earlier
run reported, so that a chance reading can be told from a real one.
"""

import argparse
import json
import os
import resource
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shapes  # noqa: E402

ENTRY_POINTS = ("parse_ns", "origins_ns", "escape_ns")


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))


def measure(probe, path, timeout, repeats):
    try:
        done = subprocess.run(
            [probe, "time", str(path), str(repeats)],
            capture_output=True, timeout=timeout, preexec_fn=limits, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    if done.returncode != 0:
        return {"status": f"exit {done.returncode}",
                "stderr": done.stderr.decode("utf-8", "replace")[-300:]}
    fields = done.stdout.decode().split()
    return {"status": "ok", **{fields[i]: int(fields[i + 1]) for i in range(0, len(fields), 2)}}


def one_shape(arguments, name, context, unit):
    rows = []
    for size in arguments.sizes:
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "%02x" % ord(ch) for ch in name)
        path = Path(arguments.workdir) / f"{safe}-{size}.O"
        path.write_bytes(shapes.build(context, unit, size))
        row = measure(arguments.probe, path, arguments.timeout, arguments.repeats)
        row["size"] = size
        rows.append(row)
        path.unlink()
        if row["status"] != "ok":
            break
    return {"name": name, "context": context[0], "unit": unit, "rows": rows}


def per_byte(rows, key):
    """Nanoseconds for one byte of the source as it was actually built."""
    return [row[key] / row["bytes"] for row in rows if row["status"] == "ok"]


def grows(rows, key):
    """Whether the cost for each byte rose at every step and ended at least
    half as much again as it began. Readings under a fifth of a millisecond
    are too short to mean anything."""
    if any(row["status"] != "ok" for row in rows):
        return True
    if rows[0][key] < 200_000 and rows[-1][key] < 2_000_000:
        return False
    costs = per_byte(rows, key)
    return all(a < b for a, b in zip(costs, costs[1:])) and costs[-1] >= 1.5 * costs[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("probe")
    parser.add_argument("workdir")
    parser.add_argument("out")
    parser.add_argument("--sizes", default="4096,8192,16384,32768")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--only", default="")
    parser.add_argument("--again", default="")
    parser.add_argument("--family", default="shapes", choices=("shapes", "review", "reviewer"))
    arguments = parser.parse_args()
    arguments.sizes = [int(size) for size in arguments.sizes.split(",")]
    os.makedirs(arguments.workdir, exist_ok=True)

    family = {"shapes": shapes.all_shapes, "review": shapes.review_shapes,
              "reviewer": shapes.reviewer_shapes}[arguments.family]()
    todo = [shape for shape in family if shape[0].startswith(arguments.only)]
    if arguments.again:
        earlier = json.loads(Path(arguments.again).read_text())
        wanted = {shape["name"] for shape in earlier["shapes"] if shape["growing"]}
        todo = [shape for shape in todo if shape[0] in wanted]
    load_before = os.getloadavg()
    with ThreadPoolExecutor(arguments.jobs) as pool:
        results = list(pool.map(lambda shape: one_shape(arguments, *shape), todo))

    for result in results:
        result["ns_per_byte"] = {
            key: [round(cost, 1) for cost in per_byte(result["rows"], key)] for key in ENTRY_POINTS}
        result["growing"] = [key for key in ENTRY_POINTS if grows(result["rows"], key)]
        result["not_ok"] = [row["status"] for row in result["rows"] if row["status"] != "ok"]

    summary = {}
    for key in ENTRY_POINTS:
        costs = [(max(r["ns_per_byte"][key], default=0), r["name"]) for r in results]
        last = [(r["rows"][-1].get(key, 0), r["name"]) for r in results if not r["not_ok"]]
        summary[key] = {
            "highest_ns_per_byte": max(costs, default=(0, ""))[0],
            "highest_ns_per_byte_shape": max(costs, default=(0, ""))[1],
            "slowest_ms_at_largest_size": round(max(last, default=(0, ""))[0] / 1e6, 1),
            "slowest_shape_at_largest_size": max(last, default=(0, ""))[1],
            "shapes_growing": sum(1 for r in results if key in r["growing"]),
        }
    Path(arguments.out).write_text(json.dumps({
        "sizes": arguments.sizes, "repeats": arguments.repeats, "jobs": arguments.jobs,
        "load_average_before": load_before, "load_average_after": os.getloadavg(),
        "shapes_measured": len(results),
        "shapes_not_completed": sum(1 for r in results if r["not_ok"]),
        "summary": summary, "shapes": results}, indent=1))

    growing = [r for r in results if r["growing"]]
    print(f"{len(results)} shapes at {arguments.sizes}: {len(growing)} grow or did not complete")
    for key, row in summary.items():
        print(f"  {key[:-3]:8} highest {row['highest_ns_per_byte']:.0f} ns/byte "
              f"({row['highest_ns_per_byte_shape']}); slowest at the largest size "
              f"{row['slowest_ms_at_largest_size']} ms ({row['slowest_shape_at_largest_size']}); "
              f"growing {row['shapes_growing']}")
    for result in growing[:80]:
        costs = " ".join(f"{key[:-3]}={result['ns_per_byte'][key]}" for key in result["growing"])
        print(f"  {result['name']:20} {result['unit']!r:22} {costs} {' '.join(result['not_ok'])}")


if __name__ == "__main__":
    main()
