#!/usr/bin/env python3
"""Run the supplied WASI module through Wasmtime. Use --node for Node 20+ WASI."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import reference

ROOT = Path(__file__).resolve().parent
NODE = """
const {WASI} = require('node:wasi');
const wasi = new WASI({version:'preview1', returnOnExit:true});
const moduleBytes = require('node:fs').readFileSync(process.argv[1]);
const instance = new WebAssembly.Instance(new WebAssembly.Module(moduleBytes),
                                         wasi.getImportObject());
process.exitCode = wasi.start(instance);
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", action="store_true", help="Use Node's WASI host")
    parser.add_argument("--module", type=Path, default=ROOT / "ostadix.wasm",
                        help="WASI module to verify (defaults to ostadix.wasm)")
    args = parser.parse_args()
    wasm = args.module
    host = ["node", "--no-warnings", "-e", NODE] if args.node else ["wasmtime", "run"]

    def run(source, *, reject=None, statements=7, stages=6):
        result = subprocess.run([*host, str(wasm)], input=source, encoding="utf-8",
                                capture_output=True, timeout=30)
        if reject:
            if result.returncode != 1 or result.stdout or reject not in result.stderr:
                raise SystemExit(f"Expected rejection {reject!r}, got {result}")
            return
        footer = (f"\n\nWASM32 · {statements} O statements · {stages} JS stages · "
                  f"{statements - 1} bindings\n")
        if result.returncode or not result.stdout.endswith(footer):
            raise SystemExit(f"Unexpected WASI result: {result.stdout!r} {result.stderr!r}")
        return result.stdout[:-len(footer)]

    answers = {"Routes.O": reference.routes(), "Geometry.O": reference.geometry()}
    if json.loads((ROOT / "expected.json").read_text("utf-8")) != answers:
        raise SystemExit("expected.json disagrees with independent Python calculations")
    for name, expected in answers.items():
        actual = run((ROOT / name).read_text("utf-8"))
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected!r}, got {actual!r}")
        print(f"PASS  {name} matches Python and expected.json")

    geometry = (ROOT / "Geometry.O").read_text("utf-8")
    changed = run(geometry.replace("[-4,-12,2]", "[-4,-12,10]", 1))
    if "Centroid  4, -2, 8" not in changed.splitlines():
        raise SystemExit(f"Incorrect centroid after mutation: {changed!r}")
    print("PASS  Changing one depth by 8 moves the centroid by 1")

    run("O^(text^(markdown^(bash^(true)_bash)_markdown)_text)_O",
        reject="bash unavailable in the WASM profile")
    run("O^(javascript^($ref + 1)_javascript)_O", reject="Unknown binding: ref")
    print("PASS  Nested shell and missing reference rejected")

    data = """O^(
let x = javascript^("1 + 2")_javascript
let y = javascript^($x + "!" + "javascript" + "^(40 + 2)_" + "javascript")_javascript
text^($y)_text
)_O"""
    if run(data, statements=3, stages=2) != "1 + 2!javascript^(40 + 2)_javascript":
        raise SystemExit("A data splice did not stay literal")
    print("PASS  Both JavaScript and O syntax in data stayed literal")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc))
