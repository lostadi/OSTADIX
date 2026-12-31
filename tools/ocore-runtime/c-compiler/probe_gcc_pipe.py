#!/usr/bin/env python3
"""Reproduce the GCC cc1 -> GNU as pipe for the held glibc cxa_atexit.os.

Only use trusted local probe_cxa_atexit.py results, builds and tools. Linux,
bubblewrap and all original GCC prerequisites are required. The driver runs
once unchanged and once with -### for command inspection. Capture and replay
the selected pipeline in two fresh build copies. Output is evidence for a
future producer. No producer registration, translation, linking or execution
of the generated code. Existing Clang failures remain in the input report.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


SPEC = importlib.util.spec_from_file_location("gcc_pipe_inputs", Path(__file__).with_name("gcc_pipe_inputs.py"))
inputs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inputs)
probe = inputs.probe
pin, checked, require, exact = probe.pin, probe.checked, probe.require, probe.exact
tree = probe.glibc.tree_identity
# Reviewed, ordered driver-selected cc1 and GNU as argv, including driver
# defaults. No assembly or object digest is presumed portable across paths.
PIPELINE = {
    "aarch64-aapcs64": "096554470bd2ad83de2891aae9584b1ddda6a4e8f9eada95869945fc19fe873a",
    "riscv64-lp64d": "118684075d07d5e541ab8078e0de916fb3cab0b4816ef69e064caf682865d6c7",
    "x86_64-sysv": "a9ca69698446e1a2ff24a3b3a2e47e344bdb9133025096a6c99aa0949f090e64",
}


def plan_sha256(held, pipeline):
    """Only installation, build, source and selected sysroot locations vary."""
    roots = {held["mount"]: "{build}", str(Path(held["source"]["path"]).parent.parent): "{source}"}
    if Path(held["argv"][0]).parent != Path("/usr/bin"):
        roots[str(Path(held["argv"][0]).parent.parent)] = "{sdk-usr}"
        roots[probe.one(s.removeprefix("--sysroot=") for s in held["argv"] if s.startswith("--sysroot="))] = "{sysroot}"

    def relative(arg):
        for path in sorted(roots, key=len, reverse=True):
            arg = arg.replace(path, roots[path])
        return arg

    words = [[relative(arg) for arg in cmd] for cmd in pipeline]
    return hashlib.sha256(exact(words)).hexdigest()


def select(held, target, plan):
    """Parse a diagnostic, never a shell command. Refuse any other subprocess plan."""
    lines = plan.decode("utf-8").splitlines()
    require([s for s in lines if s.startswith("Target:")] ==
            ["Target: " + probe.linux.ROUTES[target][1] + "-linux-gnu"], "wrong GCC target")
    rows = [shlex.split(s) for s in lines if s[:1].isspace()]
    require(not any(token in word for row in rows for word in row
                    for token in ("{source}", "{build}", "{sdk-usr}", "{sysroot}")),
            "reserved path marker in GCC plan")
    require(len(rows) == 2 and rows[0][-3:] == ["-o", "-", "|"]
            and rows[1][-2:] == ["-o", held["argv"][held["argv"].index("-o") + 1]],
            "expected exactly one GCC frontend to assembler pipe")
    pipeline = [rows[0][:-1], rows[1]]
    require(plan_sha256(held, pipeline) == PIPELINE[target], "changed GCC subprocess plan")
    for name, argv in zip(("frontend", "assembler"), pipeline):
        require(Path(argv[0]).is_absolute() and pin(argv[0]) == held[name],
                "driver selected another " + name)
    return pipeline


def materialize(held, directory):
    """Only the private build copy will be writable below the original mountpoint."""
    mirror, build = Path(held["mirror"]), directory / "build"
    directory.mkdir()
    shutil.copytree(mirror, build, symlinks=True)
    require(tree(build) == held["private_build"], "copy differs from retained build")
    for key in ("object", "dependencies"):
        item = held[key]
        path = build / checked(item).relative_to(mirror)
        require(path.resolve(strict=True) == path and pin(path) == dict(item, path=str(path)),
                "crossed preexisting build output")
        path.unlink()
    return build


def command(directory, held, args, tool, assembly=None):
    sandbox = list(held["sandbox"])
    build, source = directory / "build", checked(held["source"]).parent
    sandbox[9], sandbox[13] = str(build), str(source)
    require(sandbox == ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                        "--bind", str(build), held["mount"], "--unshare-net", "--chdir", str(source), "--"],
            "unexpected GCC sandbox")
    require(pin(args[0]) == held[tool], "changed " + tool)
    row = dict(argv=sandbox + args, environment=held["environment"], cwd=str(directory), tool=held[tool])
    if assembly is not None:
        row["stdin"] = assembly
    return row


def logs(directory, name, tool):
    stdout, stderr = (pin(directory / (name + suffix)) for suffix in (".stdout", ".stderr"))
    require(bool(stdout["bytes"]) == (tool == "frontend")
            and bool(stderr["bytes"]) == (name == "plan"), "unexpected " + name + " output")
    return dict(status=0, stdout=stdout, stderr=stderr)


def invoke(results, directory, held, name, args, tool, assembly=None):
    row = command(directory, held, args, tool, assembly)
    results["commands"].append(row)
    data = b""
    if assembly is not None:
        _, data = probe.check.pinned_isa_buffer(assembly)
        require(data, "empty GNU assembler input")
    stdout, stderr = [directory / (name + suffix) for suffix in (".stdout", ".stderr")]
    with stdout.open("xb") as out, stderr.open("xb") as err:
        row["status"] = subprocess.run(row["argv"], env=row["environment"], cwd=directory,
                                       input=data, stdout=out, stderr=err).returncode
    row.update(stdout=pin(stdout), stderr=pin(stderr))
    require(row["status"] == 0, "failed " + name)
    logs(directory, name, tool)
    return row


def match(held, build):
    result = {}
    for key in ("object", "dependencies"):
        item = held[key]
        path = build / checked(item).relative_to(held["mirror"])
        result[key] = pin(path)
        require(result[key] == dict(item, path=str(path)), "replayed " + key + " differs")
    require(tree(build) == held["private_build"], "other build files changed")
    return result


def capture(result, directory, held, target):
    result["inputs"] = held
    driver = directory / "driver"
    build = materialize(held, driver)
    invoke(result, driver, held, "original", held["argv"], "producer")
    result["original"] = match(held, build)
    plan = invoke(result, driver, held, "plan", held["argv"] + ["-###"], "producer")
    frontend, assembler = select(held, target, probe.check.pinned_isa_buffer(plan["stderr"])[1])
    result["plan_sha256"] = PIPELINE[target]
    for name in ("capture", "repeat"):
        dest = directory / name
        build = materialize(held, dest)
        row = invoke(result, dest, held, "cc1", frontend, "frontend")
        result[name] = {"assembly": row["stdout"]}
        if name == "repeat":
            require(row["stdout"] == dict(result["capture"]["assembly"], path=row["stdout"]["path"]),
                    "cc1 output changed on repeat")
        invoke(result, dest, held, "as", assembler, "assembler", row["stdout"])
        result[name].update(match(held, build))


def recheck(result, directory, held, target):
    require(exact(held) == exact(result["inputs"]), "changed original provider inputs")
    expected = []

    def expect(root, label, args, tool, assembly=None):
        row = command(root, held, args, tool, assembly)
        row.update(logs(root, label, tool))
        expected.append(row)
        return row

    driver = directory / "driver"
    expect(driver, "original", held["argv"], "producer")
    require(exact(match(held, driver / "build")) == exact(result["original"]), "changed original outputs")
    plan = expect(driver, "plan", held["argv"] + ["-###"], "producer")
    frontend, assembler = select(held, target, probe.check.pinned_isa_buffer(plan["stderr"])[1])
    require(result["plan_sha256"] == PIPELINE[target], "changed plan identity")
    for name in ("capture", "repeat"):
        dest = directory / name
        assembly = expect(dest, "cc1", frontend, "frontend")["stdout"]
        expect(dest, "as", assembler, "assembler", assembly)
        require(exact(dict(match(held, dest / "build"), assembly=assembly)) == exact(result[name])
                and assembly["sha256"] == result["capture"]["assembly"]["sha256"],
                "changed pipeline outputs")
    require(exact(expected) == exact(result["commands"]), "changed GCC command or log")


def observe(out, directory):
    out["helpers"] = [pin(p) for p in (__file__, inputs.__file__, probe.__file__, "/usr/bin/bwrap")]
    setup = inputs.setup(checked(out["provider"]))
    out["provider_status"] = setup["report"]["status"]
    require(setup["report"]["lanes"].keys() == PIPELINE.keys() == probe.linux.ROUTES.keys(),
            "uncovered provider targets")
    for target in PIPELINE:
        result = out["lanes"][target] = dict(status="FAILED", commands=[])
        try:
            root = directory / target
            root.mkdir()
            capture(result, root, inputs.lane(setup, target), target)
            result["status"] = "PIPE_REPRODUCED"
        except Exception as exc:
            out["failures"].append(f"{target}: {type(exc).__name__}: {exc}")
    fresh = inputs.setup(checked(out["provider"]))
    for target, result in out["lanes"].items():
        if result["status"] == "PIPE_REPRODUCED":
            try:
                recheck(result, directory / target, inputs.lane(fresh, target), target)
            except Exception as exc:
                result["status"] = "FAILED"
                out["failures"].append(f"{target}: {type(exc).__name__}: {exc}")
    for item in [out["provider"], *out["helpers"]]:
        checked(item)
    if not out["failures"]:
        out["status"] = "GCC_PIPES_REPRODUCED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--provider", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.is_relative_to(args.provider.resolve().parent):
        parser.error("place output outside the provider directory")
    try:
        directory.mkdir()
    except OSError as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.glibc-gcc-pipe/v1", status="FAILED", failures=[], lanes={},
               scope="Original GCC compiler assembly and exact GNU assembler replay only.",
               registered_producer=False, verified_ocore_import=False, runtime_accepted=False,
               dependency_closure_complete=False, compiler_semantics_qualified=False, native_execution_qualified=False)
    try:
        probe.linux.linux.directory(directory)
        out["provider"] = pin(args.provider)
        observe(out, directory)
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "pipes.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"])))
    return 0 if out["status"] == "GCC_PIPES_REPRODUCED" else 2


if __name__ == "__main__":
    sys.exit(main())
