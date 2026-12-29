#!/usr/bin/env python3
"""Test the returns guide, discovery and actual O values via a local stdio MCP."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from smoke_ostadix_mcp import (
    PROTOCOL_VERSION, ResponseReader, SmokeError, _content_object,
    _native_execute_result, _send,
)


def exercise(proc, evaluator, compiler):
    replies = ResponseReader(proc.stdout)
    serial = 0

    def request(method, params):
        nonlocal serial
        serial += 1
        _send(proc, dict(jsonrpc="2.0", id=serial, method=method, params=params))
        return replies.response(serial, 35)

    def call(name, **args):
        return _content_object(request("tools/call", {"name": name, "arguments": args}))

    request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                           "clientInfo": {"name": "return-tests", "version": "1"}})
    _send(proc, dict(jsonrpc="2.0", method="notifications/initialized", params={}))
    resolved = {c["id"]: c["resolved_path"] for c in call("o_capabilities")["commands"]}
    for name, binary in (("O", evaluator), ("olangc", compiler)):
        if not resolved.get(name) or not Path(resolved[name]).samefile(binary):
            raise SmokeError(f"catalog did not select requested {name}")
    print("PASS selected evaluator and compiler", flush=True)
    guide = call("o_guide", topic="returns")["guide"]
    uri = "ostadix://guide/returns"
    if uri not in {item["uri"] for item in request("resources/list", {})["resources"]}:
        raise SmokeError("returns guide not listed")
    if request("resources/read", {"uri": uri})["contents"][0]["text"] != guide:
        raise SmokeError("guide resource and o_guide disagree")
    print("PASS guide resource and tool agree", flush=True)
    for spelling in ("$[x]^(expr)^$[x]", "$[x]^{expr}_$", "$^{expr}_$"):
        if spelling not in guide:
            raise SmokeError(f"missing spelling {spelling}")
    catalog = call("o_capabilities", query="returns")
    recipe, = (x for x in catalog["recipes"] if x["id"] == "returns-v1")
    if recipe["mcp"]["tool"] != "o_execute" or recipe["expected_integers"] != [14, 7, 7]:
        raise SmokeError("invalid returns recipe")
    print("PASS guide and recipe", flush=True)

    def value(x):
        if x is None:
            return {"t": "null"}
        if isinstance(x, int):
            return {"t": "number", "v": {"kind": "int", "v": str(x)}}
        if isinstance(x, str):
            return {"t": "text", "v": {"encoding": "utf-8", "utf8": x}}
        return {"t": "list", "v": [value(item) for item in x]}

    def check(label, source, expected=None, error=None, **options):
        result = _native_execute_result(call("o_execute", source=source, **options))
        if error:
            if result.get("ok") or error not in result.get("error", ""):
                raise SmokeError(f"{label}: {str(result)[:800]}")
        elif not result.get("ok") or result.get("value") != value(expected):
            raise SmokeError(f"{label}: got {result.get('value')}, {result.get('error')}")
        print("PASS", label, repr(expected) if not error else "rejected", flush=True)

    header = "# ostadix: returns-v1\n"
    probe = recipe["mcp"]["arguments"]["source"]
    check("catalog program", probe, [14, 7, 7])
    check("admitted program", probe, [14, 7, 7], mode="admitted")
    check("one guest call, inside function", header + """O^(
let y = python^(
    calls = []
    def f(x):
        calls.append(x)
        return x
    def double(x):
        return 2 * $[inner]^(f(x))^$[inner]
    [double(7), len(calls)]
)_python
python^([$y, $inner])_python
)_O""", [[14, 1], 7])
    check("short circuit, last write and fallback", header + """O^(
let y = python^(
    False and $[missed]^{1 / 0}_$
    False and $^{1 / 0}_$
    for i in range(3):
        $[last]^(i)^$[last]
    9
)_python
python^([$y, $missed, $last])_python
)_O""", [9, None, 2])
    check("snapshot and object identity", header + """O^(
let y = python^(
    data = [1]
    same = $[before]^{data}_$
    same.append(2)
    data
)_python
python^([$y, $before])_python
)_O""", [[1, 2], [1]])
    check("route", header + """O^(
let route = python^(
    leg = sql^(SELECT 4;)_sql
    total = $[distance]^(sum([3, leg]))^$[distance]
    ["A", "C", "B"]
)_python
python^([$route, $distance])_python
)_O""", [["A", "C", "B"], 7])
    check("primary null", header + """python^(
    print("log")
    $[answer]^{3}_$
    $^{None}_$
    42
)_python""", None)
    check("ordinary insertion", header + """O^(
let y = python^(6)_python
let z = python^($[x]^($y + 1)^$[x] * 2)_python
python^([$z, $x])_python
)_O""", [14, 7])
    check("capture fidelity", header + """O^(
let y = python^(
    $[n]^(2**64 + 1)^$[n]
    $[s]^{"007"}_$
    $[c]^(complex(0.1, 0.2))^$[c]
    $[z]^{-0.0}_$
    1
)_python
python^(
    import struct
    c = $c
    [$n, $s, type(c).__name__, struct.pack(">ddd", c.real, c.imag, $z).hex()]
)_python
)_O""", [18446744073709551617, "007", "complex", "3fb999999999999a3fc999999999999a8000000000000000"])
    check("mismatched names", header + "python^($[x]^(1)^$[y])_python", error="expected x")
    check("unsupported index", header + "python[1]^($^{2}_$)_python[1]", error="fresh Python")
    check("failed capture", header + "python^($[x]^(object())^$[x])_python", error="unsupported-value")
    check("legacy XOR", "javascript^(const $ = [5], x = 0; console.log($[x]^(3.5)^$[x]);)_javascript", 3)
    check("literal", header + "python^('$[x]^(1)^$[x]')_python", "$[x]^(1)^$[x]")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mcp", type=Path, required=True)
    parser.add_argument("--evaluator", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, help="defaults to olangc beside evaluator")
    args = parser.parse_args()
    evaluator = args.evaluator.resolve(strict=True)
    compiler = (args.compiler or evaluator.with_name("olangc")).resolve(strict=True)
    # Unified execution resolves the catalog, independently of legacy OLANG.
    # Stage only the selected binaries without replacing any installed tools.
    with TemporaryDirectory(prefix="ostadix-returns-") as temp:
        root = Path(temp)
        repo = Path(__file__).resolve().parents[1]
        for name in ("Cargo.toml", "backends", "examples"):
            (root / name).symlink_to(repo / name, target_is_directory=(repo / name).is_dir())
        binaries = root / "target" / "debug"
        binaries.mkdir(parents=True)
        (binaries / "O").symlink_to(evaluator)
        (binaries / "olangc").symlink_to(compiler)
        run(args.mcp, root, evaluator, compiler)


def run(mcp, root, evaluator, compiler):
    env = dict(os.environ, O_LANG_ROOT=str(root), O_BACKENDS_DIR=str(root / "backends"),
               OLANG=str(evaluator), O_LANG_EVALUATOR_BIN=str(evaluator),
               O_LANG_OLANGC_BIN=str(compiler))
    with subprocess.Popen([str(mcp.resolve(strict=True))], cwd=root, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            exercise(proc, evaluator, compiler)
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        if proc.returncode:
            raise SmokeError(f"MCP exited {proc.returncode}")


if __name__ == "__main__":
    main()
