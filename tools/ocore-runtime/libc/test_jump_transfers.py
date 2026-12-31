#!/usr/bin/env python3
"""Exercise input rejection by the ocore_jump_transfers diagnostic.

Use a trusted locally built example and trusted compare_jumps.py report.
Only the selected files are copied. The retained programs are never run.
Entry is explicit so test discovery never launches a process.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys


X86, ARM, RV = LANES = ("x86_64-sysv", "aarch64-aapcs64", "riscv64-lp64d")
STEMS = ("setjmp", "longjmp")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def read(path):
    require(path.resolve(strict=True) == path and path.is_file(), f"expected regular canonical file {path}")
    return path.read_bytes()


def pin(path):
    return dict(path=str(path), **digest(read(path)))


def command(report, root, tag):
    path = str(root / (tag + ".stdout"))
    row, = (r for r in report["commands"] if r["stdout"]["path"] == path)
    return row


def fixture(original, source, dest):
    """Rebase just the fixed inputs used by the diagnostic. No directory traversal."""
    report = copy.deepcopy(original)

    def clone(record, relative):
        path = source / relative
        data = read(path)
        require(record == dict(path=str(path), **digest(data)), f"wrong input pin {relative}")
        target = dest / relative
        target.write_bytes(data)
        record["path"] = str(target)

    def logs(lane, tag):
        row = command(report, source / lane, tag)
        require(row["cwd"] == str(source / lane), "wrong command directory")
        row["cwd"] = str(dest / lane)
        for stream in ("stdout", "stderr"):
            clone(row[stream], Path(lane) / (tag + "." + stream))

    logs("", "targets")
    for lane in LANES:
        (dest / lane).mkdir()
        files = report["lanes"][lane]["files"]
        for stem in STEMS:
            for suffix in (".s", ".o", ".S") if lane == RV else (".s", ".o"):
                name = stem + suffix
                clone(files[name], Path(lane) / name)
            for phase in ("source", "assemble", "preprocess") if lane == RV else ("source", "assemble"):
                logs(lane, phase + "-" + stem)
    return report


def repin(record, path, change):
    require(record == pin(path), "mutation is outside the selected fixture")
    data = read(path)
    revised = change(data)
    require(data != revised, "ineffective mutation")
    path.write_bytes(revised)
    record.update(digest(revised))


def add_backend(data):
    catalog = json.loads(data)
    catalog["targets"].append(dict(id="extra", architecture="extra", target="extra-unknown-none",
                                   assembler_triple="extra-unknown-none-elf",
                                   aliases=["extra-unknown-none", "extra-unknown-none-elf"]))
    return json.dumps(catalog).encode()


def drop_symbol(data):
    lines = data.splitlines(keepends=True)
    del lines[next(i for i, line in enumerate(lines) if line.lstrip().startswith(b".global"))]
    return b"".join(lines)


def cases():
    yield "baseline", None, None
    yield "missing-lane", "target set differs", lambda r, d: r["lanes"].pop(RV)
    yield "claimed-lowering", "qualification claim", lambda r, d: r.update(provider_assembly_lowered=True)
    yield "wrong-abi", "wrong frontend profile", lambda r, d: r["lanes"][ARM]["profile"].update(
        triple="x86_64-unknown-linux-musl")

    def cpp(r, d):
        command(r, d / RV, "preprocess-setjmp")["argv"][2] = "-march=rv64im"

    yield "wrong-cpp", "unexpected preprocess-setjmp command", cpp
    yield "duplicate-assembler", "unexpected assemble-longjmp command", lambda r, d: r["commands"].append(
        command(r, d / X86, "assemble-longjmp"))
    yield "wrong-environment", "unexpected source-setjmp command", lambda r, d: command(
        r, d / ARM, "source-setjmp")["environment"].update(PATH="")
    yield "missing-assembler", "missing assemble-longjmp", lambda r, d: r["commands"].remove(
        command(r, d / ARM, "assemble-longjmp"))
    yield "added-backend", "target set differs", lambda r, d: repin(
        command(r, d, "targets")["stdout"], d / "targets.stdout", add_backend)
    yield "changed-blob", "different Git blob", lambda r, d: repin(
        command(r, d / X86, "source-longjmp")["stdout"], d / X86 / "source-longjmp.stdout", lambda b: b[:-1])
    yield "changed-original", "different selected bytes longjmp.S", lambda r, d: repin(
        r["lanes"][RV]["files"]["longjmp.S"], d / RV / "longjmp.S", lambda b: b + b"\n")
    for lane in LANES:
        for stem in STEMS:
            name = stem + ".s"
            yield f"dropped-{lane}-{stem}", "different selected bytes " + name, lambda r, d, l=lane, n=name: repin(
                r["lanes"][l]["files"][n], d / l / n, drop_symbol)


def exercise(row, directory, example, reason):
    report = directory / "comparison.json"
    command_line = [str(example), "--comparison", str(report)]
    row.update(argv=command_line, cwd=str(directory), comparison=pin(report),
               expected=1 if reason else 0, reason=reason, status=None)
    stdout, stderr = directory / "example.stdout", directory / "example.stderr"
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            row["status"] = subprocess.run(command_line, cwd=directory, env=ENV, stdin=subprocess.DEVNULL,
                                           stdout=out, stderr=err, timeout=60).returncode
    finally:
        row.update(stdout=pin(stdout), stderr=pin(stderr))
    require(row["status"] == row["expected"], f"unexpected exit {row['status']}")
    if reason:
        require(not read(stdout) and reason in read(stderr).decode(), f"expected rejection for {reason}")
        return
    result = json.loads(read(stdout))
    require(not read(stderr) and result["schema"] == "ostadix.musl-jump-transfers/v1"
            and result["comparison"] == digest(read(report))
            and [(u["lane"], u["stem"]) for u in result["units"]] == [(l, s) for l in LANES for s in STEMS]
            and all(result[k] is False for k in ("provider_qualified", "runtime_accepted", "cpp_origin_map",
                                                 "executable")), "wrong baseline diagnostic")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--example", "--comparison", "--output"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    example, comparison = args.example.absolute(), args.comparison.absolute()
    out = args.output.resolve()
    require(not out.is_relative_to(comparison.parent), "use a new output outside the comparison")
    out.mkdir(parents=True)
    result = dict(schema="ostadix.musl-jump-input-controls/v1", status="FAILED", environment=ENV, cases={},
                  failures=[], provider_qualified=False, runtime_accepted=False)
    try:
        result.update(example=pin(example), comparison=pin(comparison), runner=pin(Path(__file__).resolve()))
        original = json.loads(read(comparison))
        require(set(original["lanes"]) == set(LANES), "missing or unsupported target")
        for label, reason, mutate in cases():
            directory = out / label
            directory.mkdir()
            row = result["cases"][label] = {}
            try:
                report = fixture(original, comparison.parent, directory)
                if mutate:
                    mutate(report, directory)
                (directory / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")
                exercise(row, directory, example, reason)
            except Exception as error:
                result["failures"].append(f"{label}: {type(error).__name__}: {error}")
        require(len(result["cases"]) == 17, "incomplete negative controls")
        require(pin(example) == result["example"] and pin(comparison) == result["comparison"], "inputs changed")
        if not result["failures"]:
            result["status"] = "INPUT_CONTROLS_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "controls.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], cases=len(result["cases"]), failures=result["failures"])))
    return int(result["status"] != "INPUT_CONTROLS_MATCH")


if __name__ == "__main__":
    sys.exit(main())
