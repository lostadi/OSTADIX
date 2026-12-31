#!/usr/bin/env python3
"""Build and exercise the two original musl process units on Linux."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CALLS = {"x86_64": ("102", "231", "60"), "aarch64": ("174", "94", "93"),
         "riscv64": ("174", "94", "93")}
UNITS = {"getuid": "src/unistd/getuid.c", "_Exit": "src/exit/_Exit.c"}
REGISTRY = ROOT / "crates/ostadix-api/src/ocore/common.rs"
COVERAGE = HERE.parent / "acceptance/isa_coverage.py"
SUITES = {"test_ocore_linux_syscall": 5, "test_ocore_linux_constant_range": 9}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def info(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as f:
        return dict(path=str(path), bytes=path.stat().st_size, sha256=hashlib.file_digest(f, 'sha256').hexdigest())


def pin(path):
    # Preserve compiler driver aliases such as clang++ in the plan.
    return dict(path=str(path.absolute()), sha256=info(path)['sha256'])


def check_units(isa, source, capture, packet, admission, lowered):
    """Bind both original sources to fresh products without trusting unit order."""
    def exact(value):
        # In particular a JSON true must not pass for arity or instruction 1.
        return json.dumps(value, sort_keys=True, allow_nan=False)

    reopened = lowered.parent / "source-group.native-ir.json"
    require(admission["schema"] == "ocore-source-group-readmission-v1" and admission["issues"] == []
            and admission["included_original_ir_body_consistency"] is True
            and admission["source_group_sha256"] == info(reopened)["sha256"]
            and exact(read(reopened)) == exact(packet)
            and all(admission[k] is False for k in ("runtime_complete", "artifact_complete",
                    "platform_resource_closure_complete", "native_execution_qualified",
                    "original_checkout_build_reverified")), "wrong or incomplete source readmission")
    component, = packet["components"]
    group = packet["module_set"]
    record, = group["components"]
    require(packet["format"] == "ocore-native-source-group-v1" and group["format"] == "ocore-native-module-set-v1"
            and component["name"] == packet["root"] == group["name"] == record["name"] == capture["name"]
            and exact(json.loads(component["capture_json"])) == exact(capture)
            and hashlib.sha256(component["capture_json"].encode()).hexdigest() ==
            component["capture_sha256"] == record["capture_sha256"], "wrong original capture or component")
    require(capture["schema"] == "ocore-runtime-capture-v1" and capture["source"]["path"] == str(source)
            and all(capture[k] is True for k in ("capture_complete", "unit_inventory_complete", "unit_roles_complete"))
            and capture["failed_required_units"] == capture["issues"] == [], "incomplete original capture")
    target = group["target"]
    require(target["triple"] == isa + "-unknown-linux-musl" and target["linux_syscall_profile"] == "linux_user_raw_v1",
            "wrong process target")
    coverage = read(lowered / "coverage.json")
    runtime = lowered / "runtime.native-ir.json"
    require(coverage["schema"] == "ocore-runtime-lowering-v1" and coverage["architecture"] == isa
            and coverage["output_kind"] == "obj" and coverage["issues"] == []
            and coverage["unit_lowering_complete"] is coverage["lowering_complete"] is True
            and all(coverage[k] is False for k in ("runtime_complete", "artifact_complete", "link_performed",
                                                  "dependency_closure_complete", "native_execution_qualified"))
            and coverage["input_sha256"] == info(runtime)["sha256"] and exact(read(runtime)) == exact(group),
            "wrong lowering receipt")
    ids = capture["lowering_unit_ids"]
    require(len(set(ids)) == len(ids) == len(UNITS) and sorted(record["unit_ids"]) == sorted(ids),
            "wrong number of lowering units")

    def indexed(rows, field):
        require(sorted(row[field] for row in rows) == sorted(ids), "unit IDs disagree")
        return {row[field]: row for row in rows}

    originals, products = {}, {}
    embedded = indexed(component["units"], "id")
    modules = indexed(group["modules"], "unit_id")
    imports = indexed(admission["units"], "id")
    outputs = indexed(coverage["units"], "unit_id")
    inventory = group["symbol_inventory"]
    requirements = admission["required_platform_interfaces"]
    require(inventory["platform_resource_closure_complete"] is False and len(requirements) == len(UNITS)
            and exact(inventory["required_platform_interfaces"]) == exact(requirements)
            and exact(coverage["symbol_inventory"]) == exact(inventory), "Linux platform requirements disagree")
    files = list(lowered.glob("unit-*/module.native-ir.json"))
    require(len(files) == len(UNITS), "expected two original native modules")
    names = {str(source / path): name for name, path in UNITS.items()}
    getuid, group_exit, thread_exit = CALLS[isa]
    expected = {"getuid": [(0, 0, getuid, 0)], "_Exit": [(0, 1, group_exit, 1), (1, 0, thread_exit, 1)]}
    for key, unit in indexed(capture["units"], "id").items():
        name = names.get(unit["source"]["path"])
        require(name and name not in originals and unit["kind"] == "clang" and unit["producer"] == "clang-llvm-v1"
                and type(unit["replay_exit_code"]) is int and unit["replay_exit_code"] == 0, "wrong original source or producer")
        require(exact(info(source / UNITS[name])) == exact(unit["source"]), "changed captured source")
        ir = unit["ir"]
        original = info(ir["path"])
        require(exact({k: ir[k] for k in original}) == exact(original)
                and ir["target_triple"] == target["triple"] and ir["data_layout"] == target["data_layout"]
                and exact(embedded[key]["input"]) == exact(ir)
                and bytes.fromhex(embedded[key]["original_ir_hex"]) == Path(ir["path"]).read_bytes(),
                "captured or embedded LLVM differs")
        fresh, module, output = imports[key], modules[key], outputs[key]
        preservation = fresh["source_inventory"]["preservation"]
        require(fresh["component"] == module["component"] == output["component"] == capture["name"]
                and fresh["fresh_typed_import_match"] is output["verified"] is output["lowered"] is True
                and fresh["metadata_diagnostics"]["validated"] is True
                and preservation["source"]["sha256"] == fresh["metadata_diagnostics"]["input_sha256"] == ir["sha256"]
                and preservation["mappings"]["functions"] == [name], "wrong unit readmission")
        mir = json.loads(module["native_ir"])
        require(hashlib.sha256(module["native_ir"].encode()).hexdigest() == module["sha256"]
                and mir["provenance"]["input_sha256"] == ir["sha256"] and exact(mir["target"]) == exact(target)
                and [f["name"] for f in mir["functions"]] == [name], "wrong original module")
        native, = [path for path in files if exact(pin(path)) == exact(output["module"])]
        obj = info(native.with_name("module.o"))
        require(exact(read(native)) == exact(mir) and exact(output["object"]) == exact(obj)
                and obj["bytes"] > 0, "changed lowered module or object")
        interface, = [r["interface"] for r in requirements if json.loads(r["module"]) == [capture["name"], key]]
        observed = output["object_inventory"]
        require(observed["platform_resource_closure_complete"] is False
                and exact(observed["required_platform_interfaces"]) == exact([interface])
                and [row["name"] for row in observed["definitions"]] == [name], "wrong object inventory")
        sites = [dict(function=name, block=block, instruction=index, constant_number=number, arity=arity)
                 for block, index, number, arity in expected[name]]
        actual = [(block["id"], i, inst["operation"]["number"]["bits"], len(inst["operation"]["arguments"]))
                  for block in mir["functions"][0]["blocks"] for i, inst in enumerate(block["instructions"])
                  if inst["operation"]["op"] == "linux_syscall"]
        require(exact(actual) == exact(expected[name]) and exact(interface) == exact(dict(
            schema="ocore.linux-provider-requirement/v1", architecture=isa, profile="linux_user_raw_v1",
            execution_environment="linux_compatible_user_process_v1", privilege="user_mode_only", sites=sites)),
            "incorrect Linux call inventory")
        originals[name] = original
        products[name] = dict(native=info(native), owned=obj)
    return originals, products


def build(args, isa, row):
    work = args.output / isa
    work.mkdir()
    recipe = HERE / (isa + ".recipe.json")
    plan = work / "provider-plan.json"
    packet = work / "built/source-group.native-ir.json"
    reopened = work / "reopened"
    compiler = args.bin_dir / "ocorec"
    driver = args.bin_dir / "olangc"

    def inputs():
        return [info(p) for p in (compiler, driver, args.llvm_library, recipe, HERE / "build_components.py",
                                  args.source / "Makefile", args.source / "arch" / isa / "syscall_arch.h",
                                  args.source / "src/internal/syscall.h",
                                  *(args.source / path for path in UNITS.values()))]

    def run(key, item, destination, *extra):
        argv = list(map(str, [driver, item, "--native-runtime", "--native-runtime-provider-plan", plan,
                              "--native-isa", isa + "-unknown-none", "--native-runtime-output", "obj",
                              "--llvm-library", args.llvm_library, "--llvm-sha256", tools["llvm_library"]["sha256"],
                              "-o", destination, *extra]))
        log = dict(argv=argv, cwd=str(work), exit=None)
        row["commands"].append(log)
        stdout, stderr = work / (key + ".stdout"), work / (key + ".stderr")
        with stdout.open('wb') as out, stderr.open('wb') as err:
            result = subprocess.run(argv, cwd=work, stdout=out, stderr=err, timeout=300)
        log.update(exit=result.returncode, stdout=info(stdout), stderr=info(stderr))
        require(result.returncode == 0, f"{isa} {key} failed. See {stderr}")

    row.update(isa=isa, ok=False, source_before=inputs(), commands=[])
    tools = dict(python=pin(Path(sys.executable).resolve()), llvm_library=pin(args.llvm_library),
                 compiler_sha256=info(compiler)["sha256"], rustc=pin(args.rust_bin / "rustc"),
                 cargo=pin(args.rust_bin / "cargo"), cc=pin(args.llvm_bin / "clang"),
                 cxx=pin(args.llvm_bin / "clang++"), llvm_nm=pin(args.llvm_bin / "llvm-nm"),
                 llvm_dis=pin(args.llvm_bin / "llvm-dis"))
    name = read(recipe)["name"]
    save(plan, dict(schema="ocore-native-provider-plan-v1", root=name, tools=tools,
                    components=[dict(id=name, recipe=pin(recipe), source=str(args.source), dependencies={})]))
    run("build", recipe, packet.parent, "--native-runtime-source", args.source,
        "--native-runtime-jobs", "1", "--linux-syscall-profile", "linux-user-raw-v1")
    run("readmit", packet, reopened)
    row["source_after"] = inputs()
    row["source_unchanged"] = row["source_after"] == row["source_before"]
    require(row["source_unchanged"], "build inputs changed")
    component = packet.parent / "component-000000"
    capture = component / "capture/report.json"
    admission = reopened / "source-readmission.json"
    originals, products = check_units(isa, args.source, read(capture), read(packet), read(admission),
                                      reopened / "lowered")
    for unit, path in UNITS.items():
        products[unit]["reference"] = info(component / "build/obj" / Path(path).with_suffix(".o"))
    row.update(ok=True, capture=info(capture), readmission=info(admission), products=products,
               reopened=info(reopened / "source-group.native-ir.json"),
               runtime=info(reopened / "lowered/runtime.native-ir.json"),
               coverage=info(reopened / "lowered/coverage.json"),
               originals=originals, packet=info(packet), plan=info(plan))
    receipt = work / "receipt.json"
    save(receipt, row)
    return dict(receipt=info(receipt), packet=row["packet"], plan=row["plan"], **products["_Exit"])


def catalog(binary):
    result = subprocess.run([binary, "--list-targets"], capture_output=True, check=True, timeout=60)
    table = json.loads(result.stdout)
    spec = importlib.util.spec_from_file_location("isa_coverage", COVERAGE)
    coverage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(coverage)
    coverage.validate_catalog(table)
    source = coverage.registry_catalog(REGISTRY.read_text())
    differences = coverage.catalog_differences(source, table)
    require(not differences, f"compiler targets differ from checkout: {differences}")
    return sorted(row["architecture"] for row in table["targets"])


def configure(args, report):
    require(sys.flags.optimize == 0, "run without Python optimization so test assertions execute")
    require(platform.system() == "Linux" and platform.machine() in CALLS, "requires a supported Linux host")
    require(info(args.previous_ocorec)["sha256"] == args.previous_sha256, "historical compiler SHA-256 mismatch")
    require(info(args.bin_dir / "ocorec")["sha256"] != args.previous_sha256, "expected two different compilers")
    architectures = catalog(args.bin_dir / "ocorec")
    report["canonical_architectures"] = architectures
    require(architectures == sorted(CALLS), "canonical targets differ from the process execution profiles")
    sys.path.insert(0, str(ROOT))
    from tests import test_ocore_linux_syscall as base
    require(Path(base.__file__).resolve() == ROOT / "tests/test_ocore_linux_syscall.py", "wrong test checkout")
    require(info(args.llvm_library)["sha256"] == base.LIB_SHA, "LLVM library SHA-256 mismatch")
    env = dict(OCOREC_BIN=args.bin_dir / "ocorec", OLANGC_BIN=args.bin_dir / "olangc",
               OCORE_MUSL_SOURCE=args.source, OCORE_TEST_RUST_BIN=args.rust_bin,
               OCORE_TEST_LLVM_BIN=args.llvm_bin, OCORE_LLVM_LIBRARY=args.llvm_library,
               OCORE_TEST_PREVIOUS_OCOREC=args.previous_ocorec,
               OCORE_TEST_PREVIOUS_OCOREC_SHA256=args.previous_sha256,
               OCORE_TEST_RANGE_PROCESS_PRODUCTS=args.output / "products.json",
               OCORE_TEST_PROCESS_CAPTURE=args.output / "originals.json",
               O_LANG_ROOT=ROOT, O_BACKENDS_DIR=ROOT / "backends")
    for isa in CALLS:
        if isa != platform.machine():
            env["OCORE_TEST_QEMU_" + isa.upper()] = args.qemu_bin / ("qemu-" + isa)
    os.environ.update({key: str(value) for key, value in env.items()})
    os.environ["PATH"] = os.pathsep.join([str(args.bin_dir), str(args.llvm_bin), os.environ["PATH"]])
    report["host"] = dict(system=platform.system(), architecture=platform.machine(), kernel=platform.release(),
                          cpu=next((line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text()
                                    .splitlines() if line.startswith(("model name", "Hardware"))), "unreported"))
    report["execution"] = {isa: ("native Linux user process" if isa == platform.machine() else "QEMU user")
                           for isa in CALLS}
    return [Path(sys.executable), args.previous_ocorec, args.llvm_library, Path(__file__), REGISTRY, COVERAGE,
            *[args.bin_dir / name for name in ("ocorec", "olangc")],
            *[args.rust_bin / name for name in ("rustc", "cargo")],
            *[args.llvm_bin / name for name in ("clang", "clang++", "ld.lld", "llvm-as",
                                               "llvm-dis", "llvm-nm", "llvm-readobj")],
            *[env["OCORE_TEST_QEMU_" + isa.upper()] for isa in CALLS if isa != platform.machine()],
            *[ROOT / "tests" / (name + ".py") for name in SUITES],
            *[HERE.parent / "linux-syscall" / (isa + ".getuid.recipe.json") for isa in CALLS],
            HERE.parent / "linux-syscall/build_getuid.py",
            ROOT / "src/bin/olangc/native_runtime/source_inventory.py", ROOT / "scripts/ocore_llvm_import.py"]


def confirm_evidence(value):
    # Walk only this process's in-memory records. Do not trust a manifest
    # reread after child execution to select the files or expected bytes.
    if isinstance(value, dict):
        if set(value) == {"path", "bytes", "sha256"}:
            require(info(value["path"]) == value, "evidence changed during comparison: " + value["path"])
        else:
            for item in value.values():
                confirm_evidence(item)
    elif isinstance(value, list):
        for item in value:
            confirm_evidence(item)


def run_checks(args, report):
    paths = configure(args, report)
    report["tools_before"] = [info(p) for p in paths]
    products = {}
    for isa in CALLS:
        row = {}
        report["targets"][isa] = row
        try:
            products[isa] = build(args, isa, row)
        except (OSError, ValueError, LookupError, TypeError, subprocess.SubprocessError) as exc:
            row.update(ok=False, error=str(exc))
    require(len(products) == len(CALLS), "one or more source builds or readmissions failed")
    save(args.output / "products.json", products)
    save(args.output / "originals.json", {isa: row["originals"] for isa, row in report["targets"].items()})
    report["manifests"] = [info(args.output / name) for name in ("products.json", "originals.json")]
    report["receipts"] = [entry["receipt"] for entry in products.values()]
    for name, count in SUITES.items():
        directory = args.output / name
        os.environ["OCORE_TEST_LINUX_SYSCALL_OUTPUT_DIR"] = str(directory)
        suite = unittest.defaultTestLoader.loadTestsFromName("tests." + name)
        log = args.output / (name + ".log")
        with log.open("w") as stream:
            result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
        good = (result.wasSuccessful() and result.testsRun == count and not result.skipped
                and not result.expectedFailures and not result.unexpectedSuccesses)
        report["suites"][name] = dict(passed=good, expected=count, ran=result.testsRun, log=info(log))
    report["tools_after"] = [info(p) for p in paths]
    require(report["tools_before"] == report["tools_after"], "tools changed during comparison")
    confirm_evidence(report)
    require(all(suite["passed"] for suite in report["suites"].values()), "component tests failed. See suite logs")


def main():
    parser = argparse.ArgumentParser(prog="o musl-process", allow_abbrev=False, description=(
        "Build unchanged musl getuid and _Exit, reopen both modules and run Linux child comparisons "
        "on x86-64, AArch64 and RV64GC. Uses the local kernel and foreign QEMU user processes. "
        "Only run trusted sources and tools. This checks two components, leaving runtime acceptance open."))
    for name, help_text in (
            ("source", "clean musl 1.2.5 Git checkout pinned by the recipes"),
            ("bin-dir", "matching ocorec and olangc directory"),
            ("llvm-bin", "LLVM 22.1.6 SDK bin directory"),
            ("llvm-library", "pinned LLVM 22.1.6 shared library from Rust 1.97.1"),
            ("rust-bin", "Rust 1.97.1 toolchain bin directory"),
            ("qemu-bin", "QEMU user bin directory for both foreign targets"),
            ("previous-ocorec", "separate historical ocorec built from 51a3602c"),
            ("output", "new directory for reports, commands, objects and test logs")):
        parser.add_argument("--" + name, type=lambda s: Path(s).absolute(), required=True, help=help_text)
    parser.add_argument("--previous-sha256", required=True, help="trusted SHA-256 of the historical compiler")
    parser.add_argument("--json", action="store_true", help="print one compact JSON summary")
    args = parser.parse_args()
    args.source = args.source.resolve()
    if args.output.is_symlink() or args.output.resolve().is_relative_to(args.source):
        parser.error("choose a new output directory outside the musl checkout")
    args.output = args.output.resolve()
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(str(exc))
    path = args.output / "process.json"
    report = dict(schema="ostadix.musl-process/v1", status="FAILED", targets={}, suites={},
                  runtime_accepted=False, all_isa_identity_qualified=False, platform_resource_closure_complete=False)
    try:
        run_checks(args, report)
        report["status"] = "COMPONENT_MATCH"
    except (OSError, ValueError, ImportError, LookupError, TypeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        save(path, report)
    summary = {key: report[key] for key in ("status", "runtime_accepted", "all_isa_identity_qualified",
                                            "platform_resource_closure_complete")}
    summary.update(report=info(path), tests_run=sum(s["ran"] for s in report["suites"].values()))
    if "error" in report:
        summary["error"] = report["error"]
    if args.json:
        print(json.dumps(summary, separators=(",", ":")))
    else:
        print(summary["status"], summary.get("error", "Two musl components only. Runtime acceptance remains open."))
        print("Report", path)
    return int(report["status"] != "COMPONENT_MATCH")


if __name__ == "__main__":
    sys.exit(main())
