#!/usr/bin/env python3
"""Differential tests for olangc --tensor-retention, using Python 3.10+ and NumPy.

All inputs to the trusted local compiler are generated here. The emitted step
is measured at the end of the forward pass. Only live, private array payloads
count, excluding inputs, weights, targets, returned logits and Python metadata.
This measures neither peak process memory nor end-to-end training throughput.
"""
import argparse
import ast
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile

for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
            "VECLIB_MAXIMUM_THREADS", "BLIS_NUM_THREADS"):
    os.environ[key] = "1"

import numpy as np

FULL = (4096, (32, 128, 128, 128, 128, 128, 128, 16))
ODD = (131, (11, 37, 39, 37, 39, 37, 39, 7))
POLICIES = {"first_only": (0,), "first_and_head": (0, 6), "all": tuple(range(7))}


def fixture(batch, sizes):
    rng = np.random.default_rng(20261221)
    x = rng.standard_normal((batch, sizes[0]), dtype=np.float32)
    y = rng.standard_normal((batch, sizes[-1]), dtype=np.float32)
    x[0] = 0  # derivative at zero
    weights = [rng.standard_normal((u, v), dtype=np.float32) * np.float32((2 / u) ** 0.5)
               for u, v in zip(sizes, sizes[1:])]
    return x, y, weights


def program(shape, requested):
    """Unroll an ordinary dense training step. There are no storage directives."""
    batch, sizes = shape
    lines = ["def step(x, target, w0, w1, w2, w3, w4, w5, w6):"]
    for i in range(6):
        value = "x" if i == 0 else f"h{i - 1}"
        lines.extend([f"    z{i} = {value} @ w{i}", f"    h{i} = np.maximum(z{i}, 0)"])
    lines.extend(["    logits = h5 @ w6", "    diff = logits - target",
                  f"    d6 = diff * {1 / (batch * sizes[-1])!r}"])
    for i in reversed(range(7)):
        if i in requested:
            value = "x" if i == 0 else f"h{i - 1}"
            lines.append(f"    g{i} = {value}.T @ d{i}")
        if i:
            lines.extend([f"    e{i - 1} = d{i} @ w{i}.T",
                          f"    d{i - 1} = e{i - 1} * (h{i - 1} > 0)"])
    lines.append("    dx = d0 @ w0.T")
    lines.append("    return " + ", ".join(["logits", "dx", *(f"g{i}" for i in requested)]))
    return "python^(\nimport numpy as np\n" + "\n".join(lines) + "\n)_python\n"


def reference(x, target, weights, requested):
    """Independent loop implementation with a full tape, no packing."""
    states = [x]
    for w in weights[:-1]:
        states.append(np.maximum(states[-1] @ w, 0))
    logits = states[-1] @ weights[-1]
    delta = (logits - target) * np.float32(1 / target.size)
    grads = {}
    for i in reversed(range(len(weights))):
        if i in requested:
            grads[i] = states[i].T @ delta
        delta = delta @ weights[i].T
        if i:
            delta *= states[i] > 0
    return logits, delta, *(grads[i] for i in requested)


def observations(outputs, target, weights, requested):
    logits, dx, *grads = outputs
    residual = logits - target
    loss = np.mean(residual * residual, dtype=np.float64) * 0.5
    gradient = dict(zip(requested, grads, strict=True))
    updated = [w - np.float32(0.01) * gradient[i] if i in gradient else w
               for i, w in enumerate(weights)]
    return logits, loss, dx, *grads, *updated


def identical(expected, actual):
    for i, (a, b) in enumerate(zip(expected, actual, strict=True)):
        if (a.shape != b.shape or a.dtype != b.dtype or not np.isfinite(a).all()
                or a.tobytes() != b.tobytes()):
            raise AssertionError(f"observable {i} differs")


def compile_step(compiler, path, source, packed, snapshot=None):
    path.write_text(source, encoding="utf-8")
    run = subprocess.run([compiler, str(path), "--tensor-retention"],
                         text=True, capture_output=True, timeout=60)
    if run.returncode:
        raise RuntimeError(run.stderr)
    report = json.loads(run.stderr)
    if report["schema"] != "ostadix.tensor-retention/v1":
        raise AssertionError(report)
    names = sorted(item["value"] for item in report["packed"])
    if names != sorted(packed) or run.stdout.count("np.packbits(") != len(packed):
        raise AssertionError((packed, names, run.stdout))
    text = run.stdout.strip()
    if not text.startswith("python^(") or not text.endswith(")_python"):
        raise AssertionError("expected one ordinary Python block")
    tree = ast.parse(text[len("python^("):-len(")_python")])
    if snapshot is not None:
        # Take a view of the real live locals, without retaining arrays beyond this point.
        fn, = (node for node in tree.body if isinstance(node, ast.FunctionDef))
        boundary, = (i for i, node in enumerate(fn.body) if isinstance(node, ast.Assign)
                     and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "diff")
        fn.body.insert(boundary, ast.parse("_snapshot(locals())").body[0])
    namespace = {"_snapshot": snapshot}
    exec(compile(tree, "<generated kernel>", "exec"), namespace)
    return namespace["step"]


def check(compiler, path, data, shape, requested):
    x, target, weights = data
    batch, sizes = shape
    full = {f"h{i}" for i in range(6) if i + 1 in requested}
    packed = {f"h{i}" for i in range(6)} - full
    measured = []

    def snapshot(scope):
        excluded = {"x", "target", "logits", *(f"w{i}" for i in range(7))}
        live = {k: a for k, a in scope.items() if k not in excluded and isinstance(a, np.ndarray)}
        floats = {k for k, a in live.items() if a.dtype == np.float32}
        if floats != full or len(live) != 6:
            raise AssertionError(("retained intermediates", tuple(live), full))
        if any(not a.flags.owndata or a.dtype not in (np.float32, np.uint8) for a in live.values()):
            raise AssertionError("unexpected storage or view")
        if len({id(a) for a in live.values()}) != len(live):
            raise AssertionError("aliased storage")
        measured.append(sum(a.nbytes for a in live.values()))

    step = compile_step(compiler, path, program(shape, requested), packed, snapshot)
    want = reference(x, target, weights, requested)
    got = step(x, target, *weights)
    identical(observations(want, target, weights, requested),
              observations(got, target, weights, requested))
    counts = [batch * width for width in sizes[1:-1]]
    expected = sum(4 * n if i + 1 in requested else (n + 7) // 8 for i, n in enumerate(counts))
    if measured != [expected]:
        raise AssertionError(("saved bytes", measured, expected))
    return {"packed": len(packed), "full_tape_bytes": 4 * sum(counts),
            "retained_bytes": measured[0], "bytewise_equal": True}


def all_subsets(compiler, path, shape):
    data = fixture(*shape)
    for subset in itertools.product((False, True), repeat=7):
        requested = tuple(i for i, enabled in enumerate(subset) if enabled)
        check(compiler, path, data, shape, requested)
    return 128


def shifted_controls(compiler, path):
    """No ReLU, different naming and threshold. Vary only the returned tuple."""
    body = """python^(
import numpy as np
def step(a, b):
    signal = a + b
    scale = signal * b
    offset = scale + a
    scaled = offset * (signal < 2.5)
"""
    a = np.arange(15, dtype=np.float32).reshape(3, 5).copy()
    b = np.full_like(a, 0.5)
    signal = a + b
    offset = signal * b + a
    expected = offset * (signal < 2.5)
    for extra, observed, packed in (("offset", offset, {"signal"}), ("signal", signal, set())):
        step = compile_step(compiler, path, body + f"    return scaled, {extra}\n)_python\n", packed)
        identical((expected, observed), step(a, b))
    return 2


def boundary_controls(compiler, path):
    header = "python^(\nimport numpy as np\ndef step(x, y):\n"
    end = "\n)_python\n"
    def source(expr):
        return header + "    a = x + y\n    b = a * y\n    c = " + expr + "\n    return c" + end
    # Numeric threshold deduplication, repetition and exclusive bounds.
    finite = np.array([[-0., 0., -3., 2., 3., 4., 2**-125, -(2**-125), 5.]], dtype=np.float32)
    zeros = np.full_like(finite, -0.)
    for op in (">", "<", "==", "!=", "<=", ">="):
        # Compare exact values including signed zeros, without treating bool as uint8.
        expr = f"b * (a {op} 0)"
        fn = compile_step(compiler, path, source(expr), {"a"})
        for x, y in [(finite, zeros), (zeros, finite), (finite, finite),
                     (np.empty((2, 0), np.float32), np.empty((2, 0), np.float32))]:
            a = x + y
            pred = {">": np.greater, "<": np.less, "==": np.equal, "!=": np.not_equal,
                    "<=": np.less_equal, ">=": np.greater_equal}[op]
            identical(((a * y) * pred(a, 0),), (fn(x, y),))
    duplicate = source("b * (a > 0)").replace("    return c", "    e = c * (a > 0)\n    return e")
    fn = compile_step(compiler, path, duplicate, {"a"})
    a = finite + finite
    identical(((a * finite) * (a > 0) * (a > 0),), (fn(finite, finite),))
    invalid = [finite.astype(np.float64), finite.view(type("View", (np.ndarray,), {})),
               finite[0], finite[:, ::2], np.asfortranarray(np.ones((3, 3), np.float32))]
    for value in invalid:
        try:
            fn(value, value)
        except TypeError:
            continue
        raise AssertionError("accepted unsupported tensor")
    # An observation outside the supported scalar model preserves the original.
    compile_step(compiler, path, source("b * (a > 0.1)"), set())
    # These source shapes are outside the closed, pure tensor profile.
    bad = [
        source("b * callback(a)"), source("b * (a > x)"), source("a.T"),
        source("np.maximum(a, 0, out=a)"), source("b * a").replace("b =", "a ="),
        source("a").replace("    c = a", "    c = a[0]"),
        source("b * a").replace("step(x,", "step(np,"),
        source("b * a").replace("step(x,", "step(_ot_x,"),
        source("b * a").replace("step(x,", "step(ｃｌａｓｓ,").replace("x + y", "ｃｌａｓｓ + y"),
        source("b * a").replace("def step", "@f\ndef step"),
        source("b * a").replace("python^(", "python[1]^(").replace(")_python", ")_python[1]"),
        source("b * a") + "python^(print(1))_python",
    ]
    for doc in bad:
        path.write_text(doc, encoding="utf-8")
        run = subprocess.run([compiler, str(path), "--tensor-retention"],
                             capture_output=True, text=True, timeout=30)
        if run.returncode == 0 or run.stdout or "panicked" in run.stderr:
            raise AssertionError(("expected clean refusal", doc, run))
    return dict(threshold_ops=6, argument_refusals=len(invalid), source_refusals=len(bad))


def run_hosted(compiler, path):
    """Run unmodified generated function bodies inside the OSTADIX script runtime."""
    src = program(ODD, POLICIES["first_and_head"])
    path.write_text(src, encoding="utf-8")
    opt = subprocess.check_output([compiler, str(path), "--tensor-retention"],
                                  text=True, stderr=subprocess.PIPE)
    rng = """rng = np.random.default_rng(115)
sizes = [11, 37, 39, 37, 39, 37, 39, 7]
x = rng.standard_normal((131, 11), dtype=np.float32)
y = rng.standard_normal((131, 7), dtype=np.float32)
ws = [rng.standard_normal((u,v), dtype=np.float32) for u,v in zip(sizes,sizes[1:])]
"""
    # Compare in one host process. No helper needs the original training script.
    probe = (src.strip().removesuffix(")_python") + "ref = step\n" +
             opt.strip().removeprefix("python^(").removesuffix(")_python") + rng +
             "expected = ref(x, y, *ws)\nactual = step(x, y, *ws)\n"
             "if len(expected) != len(actual) or any(a.dtype != b.dtype or a.shape != b.shape "
             "or a.tobytes() != b.tobytes() for a, b in zip(expected, actual)):\n"
             "    raise AssertionError('hosted execution mismatch')\n"
             "print('retention-equal')\n)_python\n")
    path.write_text(probe, encoding="utf-8")
    out = subprocess.check_output([compiler, str(path), "--target", "script"], text=True, timeout=60)
    if "retention-equal" not in out:
        raise AssertionError(out)
    return "bytewise_equal"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="olangc")
    parser.add_argument("--emit-example", type=Path, help="write the first-only input and exit")
    parser.add_argument("--exhaustive", action="store_true", help="all 128 subsets, odd widths")
    parser.add_argument("--exhaustive-full", action="store_true", help="all 128 subsets, 4096 rows")
    args = parser.parse_args()
    if args.emit_example:
        args.emit_example.write_text(program(FULL, POLICIES["first_only"]), encoding="utf-8")
        return
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "kernel.O"
        data = fixture(*FULL)
        results = {name: check(args.compiler, path, data, FULL, req)
                   for name, req in POLICIES.items()}
        results["shifted_controls"] = shifted_controls(args.compiler, path)
        results["controls"] = boundary_controls(args.compiler, path)
        results["hosted"] = run_hosted(args.compiler, path)
        if args.exhaustive:
            results["odd_subsets"] = all_subsets(args.compiler, path, ODD)
        if args.exhaustive_full:
            results["full_subsets"] = all_subsets(args.compiler, path, FULL)
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
