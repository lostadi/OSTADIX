#!/usr/bin/env python3
"""Build a bounded source-owned PAC/BTI compiler diagnostic and its reference.

One complete authored C unit passes the production olangc source recipe,
capture, import, verification, exact object reproduction and ELF inventory.
Both executables share a Clang observer and prebuilt glibc/GCC/CRT providers.
Neither a complete runtime source closure nor hardware execution is claimed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(path):
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path)}


def build(args):
    out = args.output.resolve()
    if out.exists():
        raise ValueError("output must be new")
    if sha(args.llvm_library) != args.llvm_sha256:
        raise ValueError("LLVM parser digest mismatch")
    if args.olangc.parent != args.ocorec.parent or args.ocorec.name != "ocorec":
        raise ValueError("production olangc requires its exact sibling ocorec")
    out.mkdir(mode=0o700)
    root = Path(__file__).resolve().parents[2]
    body = Path(__file__).with_name("aarch64-branch-body.c").resolve()
    observer = Path(__file__).with_name("aarch64-branch-observer.c").resolve()
    worker = root / "scripts/ocore_runtime_capture.py"
    pinned = [Path(__file__).resolve(), Path(sys.executable).resolve(), body, observer, worker,
              root / "scripts/ocore_llvm_import.py", root / "scripts/ocore_llvm_bitcode.py",
              root / "scripts/ocore_producer_registry.json",
              root / "tools/ocore-runtime/rust/payload_inventory.py", *[getattr(args, name) for name in
              ("clang", "clangxx", "llvm_nm", "ocorec", "olangc", "llvm_library", "linker", "readelf", "tar")]]
    providers = [args.sysroot / "usr/lib/aarch64-linux-gnu" / name for name in ("libc.a", "rcrt1.o", "crti.o", "crtn.o")]
    providers += [args.gcc_install_dir / name for name in ("libgcc.a", "libgcc_eh.a", "crtbeginS.o", "crtendS.o")]
    pinned += providers
    before = {str(path): sha(path) for path in pinned}
    report = {"schema": "ostadix.aarch64-branch-diagnostic-build/v1", "passed": False,
              "programs_executed": False, "steps": [], "binaries": {},
              "input_sha256": before, "full_runtime_source_closure_complete": False,
              "scope": "one complete authored protected C unit and shared reference observer"}
    for directory in (out / "home", out / "tmp"):
        directory.mkdir(mode=0o700)
    env = {"PATH": str(args.clang.parent) + os.pathsep + os.defpath,
           "HOME": str(out / "home"), "TMPDIR": str(out / "tmp"),
           "LC_ALL": "C", "LANG": "C"}
    report["build_environment"] = env

    def save():
        (out / "result.json").write_text(json.dumps(report, indent=2) + "\n")

    def run(name, argv, timeout=300):
        child = subprocess.Popen(list(map(str, argv)), cwd=out, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        timed_out = False
        try:
            raw_out, raw_err = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            raw_out, raw_err = child.communicate()
        stdout, stderr = out / (name + ".stdout"), out / (name + ".stderr")
        stdout.write_bytes(raw_out)
        stderr.write_bytes(raw_err)
        report["steps"].append({"name": name, "argv": list(map(str, argv)),
                                "status": child.returncode, "timed_out": timed_out, "stdout": record(stdout), "stderr": record(stderr)})
        save()
        if timed_out or child.returncode:
            raise ValueError("command failed: " + name)
        return raw_out.decode()

    try:
        version = run("clang-version", [args.clang, "--version"])
        version = re.search(r"clang version (\d+\.\d+\.\d+)", version).group(1)
        source, bundle = out / "selected-source", out / "source-bundle"
        source.mkdir()
        bundle.mkdir()
        (source / "body.c").write_bytes(body.read_bytes())
        flags = ["--target=aarch64-unknown-linux-gnu", "-O1", "-ffreestanding", "-fno-builtin",
                 "-fno-stack-protector", "-mbranch-protection=standard"]
        unit = {"id": "complete-protected-body", "kind": "clang", "source": "body.c",
                "role": "runtime", "build_step": "build-protected-body"}
        (source / "build.py").write_text(
            "import json,os,pathlib,subprocess,sys\n"
            "source=pathlib.Path(sys.argv[1]);flags=json.loads(sys.argv[2])\n"
            "subprocess.run([os.environ['CC'],*flags,'-c',str(source/'body.c'),'-o','body.o'],check=True)\n"
            "pathlib.Path('unit-inventory.json').write_text(json.dumps(" + repr({
                "schema": "ocore-runtime-unit-inventory-v1", "complete": True, "units": [unit]}) + "))\n")
        spec = importlib.util.spec_from_file_location("branch_capture_worker", worker)
        capture = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = capture
        spec.loader.exec_module(capture)
        tree = capture._archive_source_tree(source)
        archive = bundle / "authored-branch-diagnostic.tar"
        with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as tar:
            for path in sorted(source.iterdir()):
                info = tar.gettarinfo(str(path), arcname=path.name)
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ""
                info.mode = 0o644
                with path.open("rb") as stream:
                    tar.addfile(info, stream)
        archive_pin = record(archive)
        archive_pin["file"] = archive.name
        archive_pin.pop("path")
        recipe = {"schema": "ocore-runtime-recipe-v1", "name": "authored-aarch64-branch-diagnostic",
                  "source": {"kind": "original-archive-v1", "name": "authored-branch-diagnostic", "version": "1",
                      "url": "diagnostic:authored-branch-body", "archive": archive_pin,
                      "extractor": record(args.tar), "extraction": {"profile": "gnu-tar-strip-v1", "strip_components": 0},
                      "expected_tree_sha256": tree["sha256"], "source_date_epoch": 0,
                      "authentication": {"mode": "caller-pinned"}},
                  "toolchain": {"llvm_version": version}, "dependencies": [],
                  "commands": [{"name": "build-protected-body", "argv": [sys.executable,
                      "{source}/build.py", "{source}", json.dumps(flags)]}],
                  "coverage": {"required_units": [unit], "required_outputs": ["body.o"],
                               "require_full_unit_inventory": True, "audit_roots": ["{build}"]}}
        recipe_path = out / "recipe.json"
        recipe_path.write_text(json.dumps(recipe, indent=2) + "\n")
        product = out / "owned-product"
        run("production-source-lowering", [args.olangc, recipe_path, "--native-runtime", "--native-isa", "aarch64-unknown-none",
            "--native-runtime-output", "obj", "--native-runtime-source", bundle,
            "--native-runtime-cc", args.clang, "--native-runtime-cxx", args.clangxx,
            "--native-runtime-llvm-nm", args.llvm_nm, "--native-runtime-jobs", "1",
            "--llvm-library", args.llvm_library, "--llvm-sha256", args.llvm_sha256, "-o", product])
        coverage_path = product / "lowered/coverage.json"
        coverage = json.loads(coverage_path.read_text())
        if not all(coverage.get(key) is True for key in ("capture_complete", "unit_lowering_complete", "module_set_complete")):
            raise ValueError("production source/module-set closure incomplete")
        if len(coverage["units"]) != 1:
            raise ValueError("source unit inventory differs")
        unit_record = coverage["units"][0]
        inventory = unit_record["object_inventory"]
        if inventory["aarch64_branch_protection"]["feature_and_bits"] & 3 != 3:
            raise ValueError("source-protected BTI/PAC property missing")
        frames = inventory["exception_tables"]["aarch64_branch_frames"]
        if {row["function"] for row in frames} != {"protected_leaf", "protected_caller"} or len(frames) != 2 or any(not row["signed_before_sp_change"] or not row["autiasp_offsets"] for row in frames):
            raise ValueError("complete encoded protected frame inventory missing")
        objects = list((product / "lowered").glob("unit-*/*.o"))
        if len(objects) != 1:
            raise ValueError("owned unit must yield one object")
        owned = objects[0]
        reference = product / "build/body.o"
        report["source_lowering_receipt"] = record(coverage_path)
        report["object_inventory"] = inventory
        report["body_objects"] = {"owned": record(owned), "reference": record(reference)}
        observer_obj = out / "observer.o"
        run("shared-observer", [args.clang, "--target=aarch64-unknown-linux-gnu", "--sysroot=" + str(args.sysroot),
            "-O1", "-fno-stack-protector", "-c", observer, "-o", observer_obj])
        report["shared_clang_observer"] = record(observer_obj)
        generated_pins = {str(path): sha(path) for path in
                          (archive, recipe_path, coverage_path, owned, reference, observer_obj)}
        report["generated_input_sha256"] = generated_pins
        report["link_inputs"] = {}
        for name, obj in (("owned", owned), ("reference", reference)):
            binary = out / ("branch." + name)
            link_map = out / (name + ".link.map")
            link_argv = [args.clang, "--target=aarch64-unknown-linux-gnu", "--sysroot=" + str(args.sysroot),
                "--gcc-install-dir=" + str(args.gcc_install_dir), "-fuse-ld=" + str(args.linker), "-static-pie",
                "-Wl,-z,relro,-z,now,--trace", "-Wl,-Map=" + str(link_map), observer_obj, obj, "-o", binary]
            run(name + "-link-driver", [*link_argv, "-###"])
            trace = run(name + "-link", link_argv)
            loaded = set()
            for line in trace.splitlines():
                # LLD --trace emits absolute object paths or archive(member).
                if not line.startswith("/"):
                    raise ValueError("unexpected linker trace record: " + line)
                loaded.add(Path(line.split("(", 1)[0]).resolve(strict=True))
            expected = {path.resolve(strict=True) for path in [*providers, observer_obj, obj]}
            if loaded != expected:
                raise ValueError("actual linker inputs differ from the pinned provider and object set")
            report["link_inputs"][name] = {
                "link_map": record(link_map), "trace": record(out / (name + "-link.stdout")),
                "driver_invocation": record(out / (name + "-link-driver.stderr")),
                "providers": [record(path) for path in sorted(loaded - {observer_obj.resolve(), obj.resolve()})]}
            elf = binary.read_bytes()
            if elf[:6] != b"\x7fELF\x02\x01" or int.from_bytes(elf[16:18], "little") != 3 or int.from_bytes(elf[18:20], "little") != 183:
                raise ValueError("final diagnostic is not ELF64 AArch64 static PIE")
            dynamic = run(name + "-elf", [args.readelf, "-l", "-d", "-n", binary])
            if any(marker in dynamic for marker in ("TEXTREL", "INTERP", "(NEEDED)")):
                raise ValueError("unexpected dependency or text relocation")
            report["binaries"][name] = record(binary)
        if report["link_inputs"]["owned"]["providers"] != report["link_inputs"]["reference"]["providers"]:
            raise ValueError("owned and reference links selected different providers")
        report["remaining_prebuilt_providers"] = [record(path) for path in providers]
        if any(sha(Path(path)) != value for path, value in before.items()):
            raise ValueError("input changed during source-owned diagnostic build")
        if any(sha(Path(path)) != value for path, value in generated_pins.items()):
            raise ValueError("generated source/link input changed during diagnostic build")
        report["passed"] = True
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        save()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("clang", "clangxx", "llvm-nm", "ocorec", "olangc", "llvm-library", "readelf", "tar", "sysroot", "gcc-install-dir", "output"):
        parser.add_argument("--" + name, type=lambda value: Path(value).resolve(), required=True)
    # LLD selects its ELF driver from argv[0]; resolving ld.lld to lld loses it.
    parser.add_argument("--linker", type=lambda value: Path(value).absolute(), required=True)
    parser.add_argument("--llvm-sha256", required=True)
    build(parser.parse_args())
