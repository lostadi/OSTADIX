#!/usr/bin/env python3
"""GNU as byte comparisons on trusted glibc cxa_atexit inputs from probe_gcc_pipe.py.

Run with the original local compiler checkout, retained SDK, Linux bubblewrap
and the matching capture helpers. Never execute a saved command or target object.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile


FLAGS = {
    "aarch64-aapcs64": ["--gdwarf-5", "-EL", "-mabi=lp64"],
    "riscv64-lp64d": ["--gdwarf-5", "--traditional-format", "-fpic",
                      "-march=rv64imafdc_zicsr_zifencei", "-march=rv64imafdc_zicsr_zifencei",
                      "-mabi=lp64d", "-misa-spec=20191213"],
}


def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def controls(key, data, expected, assemble, require):
    """Change one operand at a time, then repeat with all aliases in place."""
    require(key in FLAGS, "unexpected spelling target")
    require(assemble(data) == expected, "unchanged GCC stream differs")
    if key == "aarch64-aapcs64":
        rewrites = [(br'(\[(?:sp|x[0-9]+), )(-?(?:0|[1-9][0-9]*))(\]!?)', br'\1#\2\3', 15),
                    (br'(\blsl )([0-9]+)(?=\s*$)', br'\1#\2', 1)]
        mutants = [(b"[sp, -32]!", b"[sp, -48]!"), (b"[x3, 16]", b"[x3, 24]"), (b"lsl 5", b"lsl 4")]
    else:
        rewrites = [(br'\bsext\.w\s+([as][0-9]+),([as][0-9]+)', br'addiw\t\1,\2,0', 3)]
        mutants = []
    sites, changed, together = [], [], data
    for pattern, replacement, count in rewrites:
        matches = list(re.finditer(pattern, data, re.M))
        require(len(matches) == count, "unexpected GCC spelling count")
        for match in matches:
            start, end = match.span()
            alias = match.expand(replacement)
            same = assemble(data[:start] + alias + data[end:])
            require(same == expected, "single alias changed the complete ELF object")
            sites.append(dict(line=data.count(b"\n", 0, start)+1, start=start, end=end,
                              spelling=match.group().decode(), alias=alias.decode(), object=identity(same)))
            if key == "riscv64-lp64d":
                mutants.append((match.group(), match.expand(br'addi\t\1,\2,0'), start))
        together = re.sub(pattern, replacement, together, flags=re.M)
    require(assemble(together) == expected, "combined aliases differ")
    for before, after, *offset in mutants:
        at = offset[0] if offset else data.index(before)
        require(data[at:at+len(before)] == before, "expected negative site")
        other = assemble(data[:at] + after + data[at+len(before):])
        require(other != expected, "wrong instruction produced the reference object")
        changed.append(dict(start=at, spelling=before.decode(), replacement=after.decode(), object=identity(other)))
    return dict(stream=identity(data), object=identity(expected), all_spellings=identity(together),
                matched=sorted(sites, key=lambda site: site["line"]), different=changed)


def lane(probe, path, setup, report, key):
    require = probe.require
    saved = report["lanes"][key]
    held = probe.inputs.lane(setup, key)
    probe.recheck(saved, path.parent / key, held, key)
    require(saved["status"] == "PIPE_REPRODUCED" and held["blocked"]["stage"] == "clang",
            "missing producer record or original Clang rejection")
    data = probe.checked(saved["capture"]["assembly"]).read_bytes()
    expected = probe.checked(held["object"]).read_bytes()
    require(not re.search(br'^\s*\.(include|incbin)\s', data, re.M), "unexpected external assembly include")
    tool = probe.checked(held["assembler"])
    cwd = probe.checked(held["source"]).parent
    flags = FLAGS[key]
    for index in (3, 5):
        require(saved["commands"][index]["argv"][-len(flags)-2:-2] == flags, "unexpected target flags")

    def assemble(text):
        # No .include inputs. Use the original pinned assembler and ELF/ISA
        # flags, a read-only checkout and a dedicated writable output directory.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve(strict=True)
            obj = root / "trial.o"
            env = dict(PATH="/usr/bin:/bin", LC_ALL="C", LANG="C", TZ="UTC",
                       HOME=str(root), TMPDIR=str(root), LD_LIBRARY_PATH=str(tool.parents[1] / "lib/x86_64-linux-gnu"))
            args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                    "--bind", root, root, "--unshare-net", "--chdir", cwd, "--", tool, *flags, "-o", obj]
            result = subprocess.run(args, input=text, env=env, capture_output=True, timeout=20)
            require(result.returncode == 0 and result.stdout == result.stderr == b"" and not obj.is_symlink()
                    and obj.is_file() and obj.stat().st_nlink == 1, "GNU as control failed")
            return obj.read_bytes()

    comparison = controls(key, data, expected, assemble, require)
    probe.recheck(saved, path.parent / key, held, key)
    probe.checked(held["assembler"])
    return dict(target=key, flags=flags, assembler=identity(tool.read_bytes()),
                source=identity(probe.checked(held["source"]).read_bytes()), **comparison)


def inspect(probe, path):
    item = probe.pin(path)
    report = probe.inputs.read(item)
    helpers = [probe.pin(p) for p in (probe.__file__, probe.inputs.__file__, probe.probe.__file__, "/usr/bin/bwrap")]
    probe.require(report["schema"] == "ostadix.glibc-gcc-pipe/v1" and report["status"] == "GCC_PIPES_REPRODUCED"
                  and report["failures"] == [] and report["provider_status"] == "BLOCKED"
                  and probe.exact(report["helpers"]) == probe.exact(helpers)
                  and all(report[k] is False for k in ("registered_producer", "verified_ocore_import", "runtime_accepted",
                          "dependency_closure_complete", "compiler_semantics_qualified", "native_execution_qualified")),
                  "unexpected pipe report or checker inputs")
    setup = probe.inputs.setup(probe.checked(report["provider"]))
    probe.require(report["lanes"].keys() == setup["targets"].keys() == probe.PIPELINE.keys()
                  == probe.probe.linux.ROUTES.keys(), "incomplete GCC target set")
    for key in probe.PIPELINE.keys() - FLAGS.keys():
        saved = report["lanes"][key]
        probe.require(saved["status"] == "PIPE_REPRODUCED", "missing retained lane")
        probe.recheck(saved, path.parent / key, probe.inputs.lane(setup, key), key)
    results = [lane(probe, path, setup, report, key) for key in FLAGS]
    for pin in [item, *helpers, report["provider"]]:
        probe.checked(pin)
    return dict(report_sha256=item["sha256"], lanes=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("reports", type=Path, nargs="+", help="retained pipes.json files")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("probe_gcc_pipe.py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    print(json.dumps(dict(scope="GNU as whole-object spelling comparisons only. No producer, linking, execution or admission.",
                          runtime_accepted=False, verified_ocore_import=False, registered_producer=False,
                          reports=[inspect(helper, p.resolve(strict=True)) for p in args.reports]), indent=2))
