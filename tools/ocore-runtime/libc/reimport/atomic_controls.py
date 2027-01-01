"""Exercise five LLVM atomic instructions outside the original musl inventory.

Use the same trusted ocorec and LLVM library as the atomic pilot. Keep
fresh compiler receipts, object bytes and missing-profile refusals in a
new output directory. These are compiler controls only.
"""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
import reimport
from build_inventory import PROFILES, info, run, write
from check_configure_probes import require
from check_function_abi import LAYOUTS, canonical


def source(isa):
    text = f'''target datalayout = "{LAYOUTS[isa]}"
target triple = "{PROFILES[isa]["triple"]}"
define i32 @atomic_probe(ptr %p, i32 %value) {{
entry:
  %v = load atomic i32, ptr %p acquire, align 4
  store atomic i32 %value, ptr %p release, align 4
  %old = atomicrmw add ptr %p, i32 %v acq_rel, align 4
  %pair = cmpxchg ptr %p, i32 %old, i32 %value seq_cst acquire, align 4
  fence seq_cst
  ret i32 %old
}}
'''
    if isa == "riscv64":
        text += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}\n'
    return text


def value(index):
    return dict(kind="value", id=index)


def expected_block():
    memory = dict(alignment=4, volatile=False, pointer=value(0), sync_scope=1)
    return dict(id=0, instructions=[
        dict(result=dict(id=2, ty=1), operation=dict(op="atomic_load", ordering="acquire", **memory)),
        dict(result=None, operation=dict(op="atomic_store", value=value(1), ordering="release", **memory)),
        dict(result=dict(id=3, ty=1), operation=dict(op="atomic_rmw", kind="add", value=value(2),
                                                     ordering="acq_rel", **memory)),
        dict(result=dict(id=4, ty=2), operation=dict(op="atomic_compare_exchange", weak=False,
                                                     expected=value(3), replacement=value(1),
                                                     success_ordering="seq_cst", failure_ordering="acquire", **memory)),
        dict(result=None, operation=dict(op="atomic_fence", ordering="seq_cst", sync_scope=1)),
    ], terminator=dict(op="return", value=value(3)))


def compare(module, source_hash, isa, profile):
    check.check_target(module["target"], profile)
    target = dict(triple=PROFILES[isa]["triple"], data_layout=LAYOUTS[isa], pointer_bits=64, little_endian=True,
                  abi="lp64d" if isa == "riscv64" else None, tls_profile=None,
                  atomic_profile="coherent_ram_v1" if profile else None)
    scopes = [dict(id=0, name=list(b"singlethread")), dict(id=1, name=[])]
    types = [dict(kind="pointer", address_space=0), dict(kind="int", bits=32),
             dict(kind="struct", fields=[1, 3], packed=False), dict(kind="int", bits=1)]
    signature = dict(params=[0, 1], result=1, abi="c", variadic=False, param_attributes=[[], []],
                     result_attributes=[], return_storage=None)
    fn = dict(name="atomic_probe", linkage="external", visibility="default", comdat=None, alignment=0,
              signature=signature, params=[dict(id=0, ty=0), dict(id=1, ty=1)], entry=0,
              blocks=[expected_block()], managed_method=None, intrinsic=None, exception_handling=None)
    expected = dict(format="ocore-native-module-v1", semantics="llvm_defined_behavior_v1", functions=[fn],
                    globals=[], aliases=[], comdats=[], atomic_sync_scopes=scopes, target=target, types=types,
                    noalias_metadata=dict(domains=[], scopes=[], lists=[], attachments=[]))
    body = {k: v for k, v in module.items() if k not in ("provenance", "name")}
    require(module["provenance"]["input_sha256"] == source_hash and canonical(body) == canonical(expected),
            "atomic compiler control changed")


def mutation_controls(module, source_hash, isa):
    changes = [dict(ordering="monotonic"), dict(volatile=True), dict(kind="sub"),
               dict(failure_ordering="monotonic"), dict(sync_scope=0)]
    for index in range(len(changes) + 1):
        changed = deepcopy(module)
        fn = changed["functions"][0]
        if index == len(changes):
            fn["signature"]["variadic"] = True
        else:
            fn["blocks"][0]["instructions"][index]["operation"].update(changes[index])
        try:
            compare(changed, source_hash, isa, check.ATOMIC)
        except ValueError:
            continue
        raise ValueError("modified atomic operation accepted")
    return len(changes) + 1


def lane(args, isa, llvm, scan):
    folder = args.output / isa
    folder.mkdir()
    path = folder / "probe.ll"
    path.write_text(source(isa))
    pin = info(path)
    sites = [dict(function="atomic_probe", block=0, instruction=i, opcode=op)
             for i, op in enumerate((27, 28, 57, 56, 55))]
    observed, _ = scan.parse(path.read_bytes(), isa, str(path), False)
    independent = check.llvm_atomic_sites(check.reader(llvm["path"], llvm["sha256"]), path,
                                          PROFILES[isa]["triple"], LAYOUTS[isa])
    require(observed == dict(llvm_atomic_instructions=sites, calls={}) and independent == sites,
            "atomic scanner missed a control instruction")
    result = dict(source=pin, llvm_atomic_instructions=sites)
    target = isa + "-unknown-none"
    cc = str(args.ocorec)
    for profile in (None, check.ATOMIC):
        name = profile or "default"
        base = folder / name
        base.mkdir()
        mir, receipt, obj = base / "module.mir", base / "receipt.json", base / "module.o"
        steps = result[name] = {}
        opts = ["--atomic-profile", profile] if profile else []
        steps["import"] = run([cc, str(path), "--input-kind", "llvm-ir", "--emit", "mir", "--target", target,
                               "--llvm-library", llvm["path"], "--llvm-sha256", llvm["sha256"], *opts,
                               "-o", str(mir)], check.ROOT, base / "import")
        require(steps["import"]["exit_code"] == 0, "atomic import failed")
        module = check.read(mir)
        require(module["name"] == str(path), "control source path changed")
        compare(module, pin["sha256"], isa, profile)
        steps["module"] = info(mir)
        steps["verify"] = run([cc, str(mir), "--input-kind", "native-ir", "--verify-native",
                               "--receipt", str(receipt)], check.ROOT, base / "verify")
        require(steps["verify"]["exit_code"] == 0, "atomic verification failed")
        check.check_verification(check.read(receipt), module, steps["module"]["sha256"])
        steps["receipt"] = info(receipt)
        steps["object"] = run([cc, str(mir), "--input-kind", "native-ir", "--target", target,
                               "--emit", "obj", "-o", str(obj)], check.ROOT, base / "object")
        if profile:
            require(steps["object"]["exit_code"] == 0, "atomic object emission failed")
            steps["elf"] = check.check_runtime.check_diagnostic_object(
                obj, dict(target=target, native_target=module["target"]))
            steps["mutations_refused"] = mutation_controls(module, pin["sha256"], isa)
        else:
            require(steps["object"]["exit_code"] == 1 and not obj.exists()
                    and "atomic lowering requires the explicit coherent_ram_v1" in (base / "object.stderr").read_text(),
                    "expected a missing-profile refusal")
        require(info(mir) == steps["module"] and info(path) == pin, "changed control input")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("pilot", "ocorec", "llvm-library", "output"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(), required=True)
    args = parser.parse_args()
    meta = check.read(args.pilot / "inputs.json")
    report = check.read(args.pilot / "report.json")
    check.check_meta(meta, report, args.pilot, True)
    compiler, llvm = meta["tools"][:2]
    require(check.run_profile(meta) == check.ATOMIC and report["status"] == "PROBE"
            and compiler == info(args.ocorec) and llvm == info(args.llvm_library),
            "use the original toolchain and atomic pilot")
    require(report["units"] == 30 and all(lane["required"] == 6 for lane in report["lanes"].values()),
            "expected the complete five-target atomic pilot")
    for pin in meta["tools"]:
        check.valid(pin, Path(pin["path"]))
    # Recheck every lane, including unsupported-target and assembly rows.
    argv = meta["argv"]
    [trust_path] = [Path(argv[i + 1] if arg == "--trust" else arg.split("=", 1)[1]).resolve()
                    for i, arg in enumerate(argv) if arg == "--trust" or arg.startswith("--trust=")]
    require(info(trust_path) in meta["tools"], "pilot trust input is unpinned")
    audit = argparse.Namespace(trust=check.read(trust_path), run=args.pilot)
    for pin in audit.trust["validation"]:
        check.valid(pin, Path(pin["path"]))
    for isa in PROFILES:
        require(report["lanes"][isa] == check.read(args.pilot / isa / "summary.json"), "pilot summary changed")
        check.inspect(audit, isa, meta)
    args.output.mkdir(parents=True, exist_ok=False)
    result = dict(schema="ostadix.atomic-compiler-controls/v1", compiler=compiler, llvm=llvm,
                  script=info(Path(__file__)), pilot=info(args.pilot / "report.json"), lanes={},
                  original_runtime_evidence=False, target_program_executed=False,
                  concurrency_qualified=False, runtime_accepted=False)
    scan = reimport.AtomicSites(args.llvm_library, llvm["sha256"])
    for isa in check.LOCATIONS:
        result["lanes"][isa] = lane(args, isa, llvm, scan)
    require(info(args.ocorec) == compiler and info(args.llvm_library) == llvm, "control tool changed")
    write(args.output / "report.json", result)
    print(json.dumps(dict(status="COMPILER_CONTROLS_MATCH", targets=list(result["lanes"]),
                          report_sha256=info(args.output / "report.json")["sha256"], runtime_accepted=False)))


if __name__ == "__main__":
    main()
