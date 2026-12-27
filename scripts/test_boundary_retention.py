#!/usr/bin/env python3
"""Compare original and emitted .O programs on the actual hosted backends.

Each oracle below is a hand-written function for the *complete suffix* of
a crossing. It computes the number of distinct outputs over all byte inputs
independently of the producer's sample and of the compiler's class numbering.
"""
import argparse
import base64
import os
import json
from pathlib import Path
import re
import subprocess
import tempfile


def program(data, js, py=None):
    inner = f"python^(\n{data}\n)_python"
    result = f"javascript^( ({inner}).map(x => {js}) )_javascript"
    if py is not None:
        result = f"python^( [{py} for x in ({result})] )_python"
    return result + "\n"


def cases():
    # Permute all 256 values, then append one. Non-byte widths need padding.
    odd = str([(197 * i + 91) % 256 for i in range(257)])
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
        lambda x: x % 2, lambda x: x % 2,
    ]
    # A different width at each cut and a zero-bit first cut. This also
    # distinguishes the declared byte domain from reachable second inputs.
    yield "unreachable", program(odd, "x % 16", "x > 15"), [
        lambda x: False, lambda x: x > 15,
    ]
    yield "mixed", program(odd, "(x * 17 + 3) % 11", "x % 17"), [
        lambda x: (x * 17 + 3) % 11, lambda x: x % 17,
    ]
    yield "keep_second", program(odd, "x % 3", "x"), [lambda x: x % 3, lambda x: x]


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

    passed, rejected = {}, []
    for name, text, observers in cases():
        run = compile_program(text)
        if run.returncode:
            raise AssertionError((name, run.stderr[:1024]))
        cuts = json.loads(run.stderr)["cuts"]
        if len(cuts) != len(observers):
            raise AssertionError((name, "cut count", len(cuts), len(observers)))
        widths = []
        langs = ("python", "javascript", "python")
        for i, observe in enumerate(observers):
            classes = len({observe(x) for x in range(256)})
            bits = (classes - 1).bit_length()
            widths.append(bits)
            codes = cuts[i]["encoder"]
            reps = cuts[i]["representatives"]
            if len(codes) != 256 or len(reps) != classes or set(codes) != set(range(classes)):
                raise AssertionError((name, i, "invalid codebook"))
            for x, code in enumerate(codes):
                if observe(reps[code]) != observe(x) or codes[reps[code]] != code:
                    raise AssertionError((name, i, x, "wrong representative"))
            expected = {"classes": classes, "bits_per_element": bits, "rewritten": bits < 8,
                        "from": langs[i], "to": langs[i + 1]}
            for key, value in expected.items():
                if cuts[i][key] != value or type(cuts[i][key]) is not type(value):
                    raise AssertionError((name, i, key, value, cuts[i][key]))
        if min(widths) < 8 and run.stdout.strip() == source.read_bytes().strip():
            raise AssertionError((name, "claimed rewrite emitted identical program"))
        emitted.write_bytes(run.stdout)
        before, after = (runtime_output(args.runtime, path) for path in (source, emitted))
        if before != after:
            raise AssertionError((name, "runtime mismatch", before[:512], after[:512]))
        passed[name] = widths

    for name, text in refusal_cases():
        run = compile_program(text)
        if run.returncode <= 0 or run.stdout.strip() or not run.stderr.strip() or b"panicked" in run.stderr:
            raise AssertionError((name, "expected clean refusal", run.returncode, run.stderr[:512]))
        rejected.append(name)
    # Compile once, execute on fresh data, then isolate each generated
    # sender to check the actual application payload, including padding.
    dynamic = 'import os\nlist(bytes.fromhex(os.environ["OSTADIX_INPUT_HEX"]))'
    text = program(dynamic, "x % 16", "x % 2")
    run = compile_program(text)
    if run.returncode:
        raise AssertionError(("dynamic source", run.stderr[:1024]))
    emitted.write_bytes(run.stdout)
    compiled = run.stdout.decode()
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
