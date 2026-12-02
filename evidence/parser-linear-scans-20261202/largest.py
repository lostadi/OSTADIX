"""Time chosen shapes at one large size with two builds of the probe.

usage: largest.py OLD_PROBE NEW_PROBE WORKDIR OUT.json [--bytes 1048576]
                  [--timeout 300] [--repeats 3] SHAPE_NAME...

A shape name is CONTEXT/INDEX as scaling.py prints it, or review/INDEX for one
of the reviewers' shapes. The old build is given
one run and the time limit; a run that passes the limit is recorded as not
finished, with the limit.
"""

import argparse
import json
import os
import resource
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shapes  # noqa: E402


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))


def measure(probe, path, timeout, repeats):
    started = time.monotonic()
    try:
        done = subprocess.run([probe, "time", str(path), str(repeats)], capture_output=True,
                              timeout=timeout, preexec_fn=limits, check=False)
    except subprocess.TimeoutExpired:
        return {"status": "not finished", "limit_seconds": timeout}
    if done.returncode != 0:
        return {"status": f"exit {done.returncode}"}
    fields = done.stdout.decode().split()
    row = {fields[i]: int(fields[i + 1]) for i in range(0, len(fields), 2)}
    return {"status": "ok", "elapsed_seconds": round(time.monotonic() - started, 2),
            **{key[:-3] + "_ms": round(value / 1e6, 2) for key, value in row.items()
               if key.endswith("_ns")}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("old_probe")
    parser.add_argument("new_probe")
    parser.add_argument("workdir")
    parser.add_argument("out")
    parser.add_argument("--bytes", type=int, default=1 << 20)
    parser.add_argument("--timeout", type=float, default=300)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("names", nargs="+")
    arguments = parser.parse_args()
    os.makedirs(arguments.workdir, exist_ok=True)

    known = {name: (context, unit) for name, context, unit in shapes.all_shapes()}
    known.update({name: (context, unit) for name, context, unit in shapes.review_shapes()})
    rows = []
    for name in arguments.names:
        context, unit = known[name]
        path = Path(arguments.workdir) / "largest.O"
        path.write_bytes(shapes.build(context, unit, arguments.bytes))
        row = {"name": name, "context": context[0], "unit": unit,
               "bytes": path.stat().st_size,
               "new": measure(arguments.new_probe, path, arguments.timeout, arguments.repeats),
               "old": measure(arguments.old_probe, path, arguments.timeout, 1)}
        path.unlink()
        rows.append(row)
        print(json.dumps(row))
        sys.stdout.flush()
    Path(arguments.out).write_text(json.dumps(
        {"bytes": arguments.bytes, "timeout_seconds": arguments.timeout,
         "load_average": os.getloadavg(), "shapes": rows}, indent=1))


if __name__ == "__main__":
    main()
