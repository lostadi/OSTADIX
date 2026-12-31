#!/usr/bin/env python3
"""Compare original and emitted .O programs on the actual hosted backends.

Enumerate all input bytes through hand-written maps. At each crossing check
the image of the prefix and the ordered observations of the complete suffix,
independently of the producer's sample and the compiler's class numbering.
"""
import argparse
import base64
import os
import json
from pathlib import Path
import re
import subprocess
import tempfile


DYNAMIC = 'import os\nlist(bytes.fromhex(os.environ["OSTADIX_INPUT_HEX"]))'
ODD = [(197 * i + 91) % 256 for i in range(257)]
PY, JS = "python", "javascript"


def reader(lang, expr, source):
    if lang == JS:
        return f"javascript^( ({source}).map(x => {expr}) )_javascript"
    return f"python^( [{expr} for x in ({source})] )_python"


def program(data, *exprs):
    result = f"python^(\n{data}\n)_python"
    for i, expr in enumerate(exprs):
        result = reader(JS if i % 2 == 0 else PY, expr, result)
    return result + "\n"


def cases():
    # Permute all 256 values, then append one. Non-byte widths need padding.
    odd = str(ODD)
    for m in (2, 3, 5, 11, 17, 37, 91, 129):
        yield f"mod{m}", program(odd, f"x % {m}"), [lambda x, n=m: x % n]
    yield "irregular", program(odd, "((x * x + 7) % 31) & 13"), [
        lambda x: ((x*x + 7) % 31) & 13,
    ]
    yield "constant", program(odd, "x - x"), [lambda x: 0]
    yield "identity", program(odd, "x"), [lambda x: x]
    yield "predicate", program("[255, 0, 1, 8, 9, 4, 17]", "x > 8"), [lambda x: x > 8]
    yield "empty", program("list(range(256)) * 0", "x % 7"), [lambda x: x % 7]
    yield "one", program("[255]", "x % 7"), [lambda x: x % 7]
    # Same JavaScript reader as the next case. What changes is its consumer.
    yield "local", program("list(range(256)) * 2", "x % 16"), [lambda x: x % 16]
    yield "nonlocal", program("list(range(256)) * 2", "x % 16", "x % 2"), [
        lambda x: x % 16, lambda x: x % 2,
    ]
    # A predicate constant on the image needs zero bits at both cuts.
    yield "unreachable", program(odd, "x % 16", "x > 15"), [
        lambda x: x % 16, lambda x: x > 15,
    ]
    yield "mixed", program(odd, "(x * 17 + 3) % 11", "x % 17"), [
        lambda x: (x * 17 + 3) % 11, lambda x: x % 17,
    ]
    yield "keep_second", program(odd, "x % 3", "x"), [lambda x: x % 3, lambda x: x]
    yield "identity16", program("[9]", "x % 16", "x"), [lambda x: x % 16, lambda x: x]
    yield "sparse", program(odd, "17 + 9 * (x % 5)", "x"), [
        lambda x: 17 + 9 * (x % 5), lambda x: x,
    ]
    yield "singleton", program(odd, "211", "x"), [lambda x: 211, lambda x: x]
    # The third domain is {37, 40, 43, 46}, not the image of the second
    # map on all bytes. Only two of the four values remain distinguishable.
    yield "three_hops", program(odd, "x % 4", "37 + 3 * (x % 16)", "x % 2"), [
        lambda x: x % 4, lambda x: 37 + 3 * (x % 16), lambda x: x % 2,
    ]


PARITY = (PY, "x % 2", lambda x: x % 2)
MOD4 = (JS, "x % 4", lambda x: x % 4)
MOD3 = (JS, "x % 3", lambda x: x % 3)
IDENTITY = (PY, "x", lambda x: x)


def fork(data, steps, branches):
    lines = ["O^(", f"let xs = python^(\n{data}\n)_python"]
    prev = "xs"
    for i, (lang, expr, _) in enumerate(steps):
        name = ("ys", "zs")[i]
        lines.append(f"let {name} = " + reader(lang, expr, prev))
        prev = name
    outputs = [reader(lang, expr, prev) for lang, expr, _ in branches]
    return "\n".join(lines + ["all(" + ", ".join(outputs) + ")", ")_O\n"])


def forks():
    # Correlated observations use two bits, independent residues need three.
    yield "correlated", [], [PARITY, MOD4]
    yield "independent", [], [PARITY, MOD3]
    yield "raw_observer", [], [PARITY, MOD4, IDENTITY]
    yield "four_readers", [], [PARITY, MOD4, MOD3, (PY, "x > 127", lambda x: x > 127)]
    yield "private_middle", [(JS, "x % 16", lambda x: x % 16)], [PARITY, MOD3]
    yield "private_sparse", [(JS, "9 + 4 * (x % 3)", lambda x: 9 + 4 * (x % 3))], [
        PARITY, (JS, "x > 17", lambda x: x > 17),
    ]
    yield "private_identity", [MOD4], [PARITY, IDENTITY]
    yield "private_constant", [MOD4], [
        (PY, "x > 3", lambda x: x > 3), (JS, "x & 4", lambda x: x & 4),
    ]
    yield "dynamic_fork", [MOD4, (PY, "11 + 3 * x % 16", lambda x: 11 + 3 * x % 16)], [
        PARITY, MOD4,
    ]


def refusal_cases():
    # Compile only. No rejected document is sent to the runtime.
    yield "indentation", 'javascript^( (python^( import os\nlist(bytes.fromhex(os.environ["OSTADIX_INPUT_HEX"])) )_python).map(x => x % 2) )_javascript\n'
    yield "negative_zero", program("[1, 2]", "(0 - x) % 1")
    yield "bool_intermediate", program("[1, 2]", "x > 0", "x % 2")
    yield "newline", program("[1, 2]", "x % 2").replace("=> x", "=>\n x")
    yield "non_byte", program("[0, 256]", "x % 2")
    yield "partial", program("[1]", "x % x")
    yield "opaque", program("[1, 2]", "Math.abs(x)")
    yield "index", program("[1, 2]", "x + i")
    yield "non_byte_intermediate", program("[0]", "x + 1", "x % 2")
    yield "persistent", program("[1, 2]", "x % 2").replace("python^(", "python[7]^(").replace(
        ")_python", ")_python[7]")
    yield "extra_root", program("[1, 2]", "x % 2") + "python^( 1 )_python\n"
    base = fork("[1, 2]", [], [PARITY, MOD4])
    for name in ("Number", "__oval_result__", "__o_expression_value__", "await", "require", "this"):
        yield "reserved_" + name, base.replace("xs", name)
    yield "inline_member", fork("[1, 2]", [], [PARITY, IDENTITY]).replace("all(", "all(O^(extra)_O, ")
    yield "public_store", base.removeprefix("O^(\n").removesuffix(")_O\n")
    yield "extra_observer", base.replace("all(", "python^( xs )_python\nall(")
    yield "escape", base.replace(")_O\n", "$xs\n)_O\n")
    yield "unmodeled_member", base.replace("all(", "all($xs, ")
    yield "splice", base.replace("(xs)", "($xs)")
    yield "opaque_member", base.replace("x % 4", "Math.abs(x)")
    yield "negative_member", base.replace("x % 4", "x - 1")
    yield "unbound", base.replace("(xs)", "(missing)", 1)
    yield "partial_member", base.replace("x % 4", "x % x")
    yield "any", base.replace("all(", "any(")
    yield "race", base.replace("all(", "race(")


def apply_maps(x, maps):
    for transform in maps:
        x = transform(x)
    return x


def check_model(name, cuts, steps, branches=()):
    """Check each reader edge and the common codebook of its producer."""
    if len(cuts) != len(steps) + len(branches):
        raise AssertionError((name, "cut count", len(cuts), len(steps) + len(branches)))
    if len({c["crossing"] for c in cuts}) != len(cuts):
        raise AssertionError((name, "repeated crossing"))
    domain = set(range(256))
    widths = []
    source_lang = PY
    for i in range(len(steps) + bool(branches)):
        # All branches see the final private binding, in source order.
        suffix = [f for _, f in steps[i:]]
        outputs = [f for _, f in branches]
        signatures = {}
        for x in domain:
            y = apply_maps(x, suffix)
            signatures[x] = tuple(f(y) for f in outputs) if branches else y
        classes = len(set(signatures.values()))
        bits = (classes - 1).bit_length()
        readers = steps[i:i + 1] or branches
        for j, (lang, transform) in enumerate(readers):
            cut = cuts[i + j]
            widths.append(bits)
            codes, reps = cut["encoder"], cut["representatives"]
            if (len(codes) != 256 or len(reps) != classes
                    or any(type(v) is not int for v in codes + reps + cut["reachable"])
                    or not set(reps) <= domain
                    or {codes[x] for x in domain} != set(range(classes))
                    or any(code != 0 for x, code in enumerate(codes) if x not in domain)):
                raise AssertionError((name, i, j, "invalid codebook"))
            for x in domain:
                code = codes[x]
                if signatures[reps[code]] != signatures[x] or codes[reps[code]] != code:
                    raise AssertionError((name, i, j, x, "wrong representative"))
            expected = {
                "reachable": sorted(domain), "classes": classes,
                "immediate_classes": len({transform(x) for x in domain}),
                "bits_per_element": bits, "rewritten": bits < 8,
                "from": source_lang, "to": lang,
            }
            if branches:
                # In fork() each let contributes Store, guest, text, newline.
                # The final all() precedes its pairs of guest and text nodes.
                expected.update(value=2 + 4*i, producer=3 + 4*i, reader=7 + 4*i + 2*j)
                if j:
                    expected.update(encoder=cuts[i]["encoder"],
                                    representatives=cuts[i]["representatives"])
            for key, value in expected.items():
                if cut[key] != value or type(cut[key]) is not type(value):
                    raise AssertionError((name, i, j, key, value, cut[key]))
        if i < len(steps):
            source_lang, transform = steps[i]
            domain = {transform(x) for x in domain}
    return widths


def group_output(runtime, path, data, steps, branches):
    env = dict(os.environ, OSTADIX_INPUT_HEX=bytes(data).hex())
    run = subprocess.run([runtime, "--json", path], capture_output=True, env=env, timeout=30)
    if run.returncode:
        raise AssertionError((path, run.returncode, run.stderr[:1024]))
    result = json.loads(run.stdout)["value"]
    if result["t"] != "group" or result["mode"] != "all":
        raise AssertionError((path, "expected ordered group", result["t"]))
    values = [apply_maps(x, [f for _, f in steps]) for x in data]
    expected = []
    for _, observe in branches:
        row = []
        for x in values:
            v = observe(x)
            row.append({"t": "bool", "v": v} if type(v) is bool else
                       {"t": "number", "v": {"kind": "int", "v": str(v)}})
        expected.append({"t": "list", "v": row})
    if result["members"] != expected:
        raise AssertionError((path, len(data), "wrong ordered group members"))
    return result


def runtime_output(runtime, path):
    run = subprocess.run([runtime, path], capture_output=True, timeout=30)
    if run.returncode:
        raise AssertionError((path, run.returncode, run.stderr[:1024]))
    result = re.sub(rb"\n[ \t]*\d+(?:\.\d+)?[ \t]*(?:ns|us|ms|s)\s*\Z", b"", run.stdout).rstrip()
    if not result:
        raise AssertionError(("empty runtime output", path, run.stderr[:512]))
    return result


def verify(args, directory):
    source = directory / "input.O"
    emitted = directory / "emitted.O"

    def compile_program(text):
        source.write_text(text, encoding="utf-8")
        return subprocess.run([args.compiler, source, "--boundary-retention"],
                              capture_output=True, timeout=30)

    def compile_checked(name, text, steps, branches=()):
        run = compile_program(text)
        if run.returncode:
            raise AssertionError((name, run.stderr[:1024]))
        report = json.loads(run.stderr)
        if report["schema"] != "ostadix.boundary-retention/v2":
            raise AssertionError((name, "report schema", report["schema"]))
        widths = check_model(name, report["cuts"], steps, branches)
        if min(widths) < 8 and run.stdout.strip() == source.read_bytes().strip():
            raise AssertionError((name, "claimed rewrite emitted identical program"))
        if min(widths) == 8 and run.stdout.strip() != source.read_bytes().strip():
            raise AssertionError((name, "unexpected full-width rewrite"))
        emitted.write_bytes(run.stdout)
        return widths

    passed, rejected = {}, []
    for name, text, transforms in cases():
        steps = [(JS if i % 2 == 0 else PY, f) for i, f in enumerate(transforms)]
        widths = compile_checked(name, text, steps)
        before, after = (runtime_output(args.runtime, path) for path in (source, emitted))
        if before != after:
            raise AssertionError((name, "runtime mismatch", before[:512], after[:512]))
        passed[name] = widths

    for name, stages, readers in forks():
        dynamic = name == "dynamic_fork"
        text = fork(DYNAMIC if dynamic else ODD, stages, readers)
        steps = [(lang, f) for lang, _, f in stages]
        branches = [(lang, f) for lang, _, f in readers]
        passed[name] = compile_checked(name, text, steps, branches)
        for data in ([[], [255, 0, 128, 251, 253], ODD] if dynamic else [ODD]):
            before, after = (group_output(args.runtime, path, data, steps, branches)
                             for path in (source, emitted))
            if before != after:
                raise AssertionError((name, len(data), "group value mismatch"))

    # Two different subtrees use the same dynamic source. Order the leaves
    # oppositely to their parents to catch accidental dependence on DFS order.
    tree = """O^(
let xs = python^(
import os
list(bytes.fromhex(os.environ["OSTADIX_INPUT_HEX"]))
)_python
let lo = javascript^( (xs).map(x => x % 16) )_javascript
let hi = python^( [x % 32 for x in xs] )_python
all(javascript^( hi.map(x => x & 16) )_javascript, python^( [x % 4 for x in (lo)] )_python)
)_O
"""
    run = compile_program(tree)
    if run.returncode:
        raise AssertionError(("subtrees", run.stderr[:1024]))
    cuts = json.loads(run.stderr)["cuts"]
    widths = [c["bits_per_element"] for c in cuts]
    if (widths != [3, 3, 2, 1] or cuts[0]["encoder"] != cuts[1]["encoder"]
            or run.stdout.count(b"OSTADIX_INPUT_HEX") != 1):
        raise AssertionError(("subtrees", widths))
    emitted.write_bytes(run.stdout)
    outcomes = [(JS, lambda x: x & 16), (PY, lambda x: x % 4)]
    for data in ([], [0, 19, 22, 250, 255], ODD):
        for path in (source, emitted):
            group_output(args.runtime, path, data, [], outcomes)
    # Verify the physical shared payload independently of the two decoders.
    block = re.search(r"python\^\(.*?\)_python", emitted.read_text(), re.DOTALL)
    if block is None:
        raise AssertionError("missing shared producer")
    sender = directory / "shared.O"
    sender.write_text(block.group(0), encoding="utf-8")
    env = dict(os.environ, OSTADIX_INPUT_HEX=bytes(ODD).hex())
    observed = subprocess.run([args.runtime, "--json", sender], env=env, capture_output=True,
                              timeout=30, check=True)
    payload = json.loads(observed.stdout)["value"]["v"]["utf8"]
    codes = [((x & 16) >> 2) | (x % 4) for x in ODD]
    packed = sum(code << (3 * i) for i, code in enumerate(codes))
    expected = base64.b64encode(packed.to_bytes((3 * len(ODD) + 7) // 8, "little")).decode()
    if payload != f"q:{len(ODD)}:{expected}":
        raise AssertionError(("shared payload", payload[:80]))
    passed["subtrees"] = widths

    # A raw observer requires the source at full width even when another
    # branch is compressible. The common source must stay an ordinary list.
    mixed = """O^(
let xs = python^(list(range(256)))_python
let ys = javascript^( xs.map(x => x % 16) )_javascript
all(python^( [x for x in xs] )_python, python^( [x % 2 for x in ys] )_python)
)_O
"""
    run = compile_program(mixed)
    if run.returncode:
        raise AssertionError(("mixed_width", run.stderr[:1024]))
    cuts = json.loads(run.stderr)["cuts"]
    widths = [c["bits_per_element"] for c in cuts]
    if widths != [8, 8, 1] or [c["rewritten"] for c in cuts] != [False, False, True]:
        raise AssertionError(("mixed_width", widths))
    emitted.write_bytes(run.stdout)
    for path in (source, emitted):
        group_output(args.runtime, path, range(256), [], [(PY, lambda x: x), (PY, lambda x: x % 2)])
    passed["mixed_width"] = widths

    for name, text in refusal_cases():
        run = compile_program(text)
        if run.returncode <= 0 or run.stdout.strip() or not run.stderr.strip() or b"panicked" in run.stderr:
            raise AssertionError((name, "expected clean refusal", run.returncode, run.stderr[:512]))
        rejected.append(name)
    # Compile once, execute on fresh data, then isolate each generated
    # sender to check the actual application payload, including padding.
    compile_checked("dynamic", program(DYNAMIC, "x % 16", "x % 2"),
                    [(JS, lambda x: x % 16), (PY, lambda x: x % 2)])
    compiled = emitted.read_text(encoding="utf-8")
    senders = []
    for lang in ("python", "javascript"):
        start = compiled.rindex(lang + "^(")
        end = compiled.index(")_" + lang, start) + len(lang) + 2
        sender = directory / (lang + ".O")
        sender.write_text(compiled[start:end] + "\n", encoding="utf-8")
        senders.append(sender)
    payloads = []
    for n in (0, 9, 4096):
        data = bytes((i*197 + 91) % 256 for i in range(n))
        os.environ["OSTADIX_INPUT_HEX"] = data.hex()
        before = runtime_output(args.runtime, source)
        if before != runtime_output(args.runtime, emitted):
            raise AssertionError(("runtime input mismatch", n))
        expected = sum((byte % 2) << i for i, byte in enumerate(data))
        expected = expected.to_bytes((n+7)//8, "little")
        tag = "q:" + str(n) + ":" + base64.b64encode(expected).decode()
        for sender in senders:
            received = runtime_output(args.runtime, sender).decode()
            if received not in (tag, json.dumps(tag)):
                raise AssertionError((n, sender.name, received[:80], tag[:80]))
        payloads.append({"elements": n, "packed_bytes_per_cut": len(expected),
                         "tagged_ascii_bytes_per_cut": len(tag)})
    print(json.dumps({"runtime_inputs": payloads, "hosted_equal": len(passed), "bits": passed, "refused": rejected}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="target/debug/olangc")
    parser.add_argument("--runtime", default="target/debug/O")
    with tempfile.TemporaryDirectory(prefix="ostadix-boundary-") as folder:
        verify(parser.parse_args(), Path(folder))
