"""Reimport original, trusted static musl ABI ledgers from an OSTADIX checkout."""

import argparse
import concurrent.futures
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from types import SimpleNamespace

ROOT = Path.cwd().resolve()
LIBC = ROOT / "tools/ocore-runtime/libc"
NATIVE = ROOT / "src/bin/olangc/native_runtime"
sys.path[:0] = [str(LIBC), str(NATIVE), str(ROOT / "scripts"), str(LIBC.parent / "acceptance")]
from check_runtime import check_diagnostic_object
import audit_ilp32
import check_function_abi as abi
import source_inventory as independent
from build_inventory import PROFILES, MUSL_COMMIT, info, run, write
from check_configure_probes import require

local = threading.local()


def read(path):
    return json.loads(path.read_bytes())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pins(args):
    paths = [
        args.ocorec,
        args.llvm_library,
        Path(sys.executable),
        Path(__file__),
        LIBC / "build_inventory.py",
        LIBC / "check_function_abi.py",
        LIBC / "audit_ilp32.py",
        LIBC / "ilp32_layout.py",
        LIBC / "check_configure_probes.py",
        ROOT / "scripts/ocore_llvm_import.py",
        ROOT / "scripts/ocore_llvm_bitcode.py",
        ROOT / "scripts/ocore_runtime_capture.py",
        ROOT / "scripts/ocore_producer_registry.json",
        NATIVE / "source_inventory.py",
        ROOT / "tests/ocore_llvm_source_inventory.py",
    ]
    result = [info(p) for p in paths]
    require(result[1]["sha256"] == args.llvm_sha256, "LLVM library changed")
    require(result[-1]["sha256"] == result[-2]["sha256"], "Reader copies differ")
    extras = [
        args.trust,
        LIBC.parent / "acceptance/check_runtime.py",
        Path(shutil.which("clang")),
        Path(shutil.which("python3")),
    ]
    require(info(extras[-1]) == result[2], "PATH python3 differs from Reader")
    if args.reference:
        extras.append(args.reference)
    return result + [info(p) for p in extras]


def prepared(args, isa):
    folder = args.abi_dir / isa
    report = read(folder / "report.json")
    roles = read(folder / "roles.json")
    canonical_roles = abi.partition_receipt(folder)
    require(
        report["status"] == "ABI_RECORDED"
        and report["isa"] == roles["isa"] == isa
        and report["diagnostic_only"] is True
        and report["llvm_sha256"] == args.llvm_sha256
        and report["import_accepted"] is False
        and roles["status"] == "ROLES_CHECKED"
        and report["original_report"] == roles["original_report"]
        and report["original_inventory"] == roles["original_inventory"]
        and report["proposed_inventory_sha256"] == roles["proposed_inventory"]["sha256"]
        and report["failed_required_units"] == roles["failed_required_units"]
        and report["lowering_unit_ids"] == roles["partition"]["lowering_unit_ids"]
        and report["configure_ids"] == [x["unit_id"] for x in roles["partition"]["non_lowering_units"]],
        "ABI record does not match role partition",
    )
    receipts = {
        p: info(folder / p) for p in ("report.json", "roles.json", "proposed-inventory.json", "sites.jsonl")
    }
    require(receipts["sites.jsonl"]["sha256"] == report["sites_sha256"], "site ledger digest")
    trust = read(args.trust)
    require(trust["historical"] is bool(args.reference), "role provenance mode differs")
    if args.reference:
        require(trust["validation"][-1] == info(args.reference), "reference hash differs")
    proof = trust["profiles"][isa]
    require(sha(canonical_roles) == proof["canonical_roles_sha256"], "role partition differs")
    if args.reference:
        expected = read(args.reference)["profiles"][isa]
        require(
            all(
                proof[key] == expected[key]
                for key in ("report_sha256", "sites_sha256", "proposed_inventory_sha256")
            ),
            "scanner pins differ",
        )
    for file, key in (
        ("roles.json", "roles_sha256"),
        ("report.json", "report_sha256"),
        ("sites.jsonl", "sites_sha256"),
        ("proposed-inventory.json", "proposed_inventory_sha256"),
    ):
        require(receipts[file]["sha256"] == proof[key], "different role or ABI evidence")
    capture = Path(roles["original_report"]["path"]).parent
    build = Path(roles["original_inventory"]["path"]).parent
    require(info(capture / "report.json") == roles["original_report"], "original report changed")
    clang = Path(shutil.which("clang"))
    clang_sha256 = info(clang)["sha256"]
    journal = {p: info(p)["sha256"] for p in (capture / "events").glob("*.json")}
    rows = []
    originals = abi.read_originals(args.source, build, capture, roles, journal)
    seen = set()
    with (folder / "sites.jsonl").open("rb") as stream:
        for record, line in zip(originals, stream, strict=True):
            site = json.loads(line)
            require(
                all(site.get(k) == v for k, v in record.items()) and site["entry"] not in seen,
                "changed role, unit, source, capture or journal event",
            )
            seen.add(site["entry"])
            if record["kind"] == "c":
                # Check the pinned identity on every production event. The
                # capture report is hashed above and may exceed two GiB.
                event_bytes = (capture / "events" / (record["event"] + ".json")).read_bytes()
                event = json.loads(event_bytes)
                require(
                    sha(event_bytes) == record["event_sha256"]
                    and event["compiler"] == event["frontend"]["invoked_path"] == str(clang)
                    and event["frontend"]["sha256"] == clang_sha256,
                    "place the original Clang SDK bin first in PATH",
                )
                ir = record["ir"]
                require(
                    all(ir[k] == v for k, v in info(Path(ir["path"])).items())
                    and site["layout"]["triple"] == ir["target_triple"] == PROFILES[isa]["triple"]
                    and site["layout"]["data_layout"] == ir["data_layout"] == abi.LAYOUTS[isa]
                    and "error" not in site,
                    "stale LLVM input",
                )
            rows.append(dict(record, isa=isa, abi_row_sha256=sha(line)))
    require(
        Counter(r["kind"] for r in rows) == {"c": report["counts"]["c"], "assembly": report["counts"]["assembly"]},
        "missing required production units",
    )
    return rows, dict(
        receipts=receipts,
        original_report=roles["original_report"],
        original_inventory=roles["original_inventory"],
        counts=report["counts"],
        configure_ids=report["configure_ids"],
        failed_required_units=roles["failed_required_units"],
    )


def reader_stage(args, path, base, result):
    try:
        if not hasattr(local, "reader"):
            local.reader = independent.Reader(args.llvm_library, args.llvm_sha256)
        original = local.reader.read(path)
        out = base / "inventory.json"
        write(out, original)
        result["reader"] = dict(status="RECORDED", artifact=info(out))
        return original
    except Exception as exc:
        result["reader"] = dict(
            status="REFUSED" if isinstance(exc, independent.InventoryMismatch) else "ERROR",
            error_type=type(exc).__name__,
            diagnostic=str(exc),
        )
        return None


class AtomicSites(abi.typed.Reader):
    """Count LLVM instructions independently of whether O-core accepts the unit."""

    def record(self, context, module, isa, source):
        a = self.api
        require(a.GetTarget(module).decode() == PROFILES[isa]["triple"]
                and a.GetDataLayoutStr(module).decode() == abi.LAYOUTS[isa], "wrong atomic scan target")
        calls = Counter()
        sites = []
        for fn in a.sequence(a.GetFirstFunction, a.GetNextFunction, module):
            for bi, block in enumerate(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, fn)):
                for ii, ins in enumerate(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block)):
                    opcode = a.GetInstructionOpcode(ins)
                    if opcode in (27, 28, 55, 56, 57) and a.IsAtomic(ins):
                        sites.append(dict(function=a.name(fn), block=bi, instruction=ii, opcode=opcode))
                    if opcode not in abi.CALLS:
                        continue
                    callee = a.GetCalledValue(ins)
                    if a.IsAInlineAsm(callee):
                        calls["inline_assembly"] += 1
                    elif not a.IsAFunction(callee):
                        calls["indirect"] += 1
                    elif a.GetIntrinsicID(callee):
                        calls["intrinsic_call"] += 1
                    elif not a.GetFirstBasicBlock(callee):
                        calls["declaration"] += 1
                    else:
                        calls["definition"] += 1
        return dict(llvm_atomic_instructions=sites, calls=dict(calls))


def attempt(args, item):
    isa = item["isa"]
    base = args.output / isa / item["entry"]
    base.mkdir(parents=True, exist_ok=False)
    result = dict(item, status="FAILED", runtime_accepted=False)
    try:
        if item["kind"] == "assembly":
            result["status"] = "UNSUPPORTED_ASSEMBLY"
            return result
        ir = item["ir"]
        path = Path(ir["path"])
        require(all(ir[k] == v for k, v in info(path).items()), "IR changed")
        target = isa + "-unknown-none"
        if args.atomic_profile:
            if not hasattr(local, "atomic_reader"):
                local.atomic_reader = AtomicSites(args.llvm_library, args.llvm_sha256)
            # Inspect ILP32 inputs too. Only the registered LP64 targets
            # below receive a realization option at import.
            result["atomic_scan"], _ = local.atomic_reader.parse(path.read_bytes(), isa, item["source"], False)
        original = reader_stage(args, path, base, result)
        mir = base / "module.mir"
        if isa in audit_ilp32.LAYOUTS:
            result["id"] = item["entry"]
            settings = SimpleNamespace(**dict(vars(args), isa=isa, output=base.parent))
            result["ilp32_diagnostic"] = audit_ilp32.attempt(result, settings)
            result["import"] = result.pop("target_probe")
        else:
            require(isa in ("x86_64", "aarch64", "riscv64"), "unregistered target")
            options = []
            if args.linux_syscall_profile:
                result["linux_syscall_profile"] = args.linux_syscall_profile
                options = ["--linux-syscall-profile", args.linux_syscall_profile]
            elif args.tls_profile:
                result["tls_profile"] = args.tls_profile
                options = ["--tls-profile", args.tls_profile]
            elif args.atomic_profile:
                result["atomic_profile"] = args.atomic_profile
                options = ["--atomic-profile", args.atomic_profile]
            result["import"] = run(
                [
                    str(args.ocorec),
                    str(path),
                    "--input-kind",
                    "llvm-ir",
                    "--emit",
                    "mir",
                    "--target",
                    target,
                    "--llvm-library",
                    str(args.llvm_library),
                    "--llvm-sha256",
                    args.llvm_sha256,
                    *options,
                    "-o",
                    str(mir),
                ],
                ROOT,
                base / "import",
            )
        if result["import"]["exit_code"]:
            result["status"] = "IMPORT_REFUSED"
            return result
        result["module"] = info(mir)
        verification = base / "verification.json"
        result["verification"] = run(
            [
                str(args.ocorec),
                str(mir),
                "--input-kind",
                "native-ir",
                "--verify-native",
                "--receipt",
                str(verification),
            ],
            ROOT,
            base / "verify",
        )
        data = read(mir)
        require(
            data["provenance"]["input_sha256"] == ir["sha256"]
            and data["target"]["triple"] == ir["target_triple"]
            and data["target"]["data_layout"] == ir["data_layout"]
            and data["target"].get("linux_syscall_profile")
            == ("linux_user_raw_v1" if "linux_syscall_profile" in result else None)
            and data["target"].get("tls_profile")
            == ("linux_elf_static_nonpreemptive_v1" if "tls_profile" in result else None)
            and data["target"].get("atomic_profile")
            == ("coherent_ram_v1" if "atomic_profile" in result else None)
            and data["target"].get("wide_volatile_profile") is None,
            "native module identity changed",
        )
        if original is not None:
            try:
                proof = independent.check_inventory(original, data)
                write(base / "proof.json", proof)
                result["preservation"] = dict(status="MATCH", artifact=info(base / "proof.json"))
            except Exception as exc:
                result["preservation"] = dict(
                    status="REFUSED" if isinstance(exc, independent.InventoryMismatch) else "ERROR",
                    error_type=type(exc).__name__,
                    diagnostic=str(exc),
                )
        if result["verification"]["exit_code"]:
            result["status"] = "VERIFY_REFUSED"
            return result
        check = read(verification)
        require(
            check["verified"] is True
            and check["module_sha256"] == result["module"]["sha256"]
            and check["target"] == data["target"],
            "wrong verification receipt",
        )
        result["receipt"] = info(verification)
        obj = base / "module.o"
        result["object"] = run(
            [
                str(args.ocorec),
                str(mir),
                "--input-kind",
                "native-ir",
                "--target",
                target,
                "--emit",
                "obj",
                "-o",
                str(obj),
            ],
            ROOT,
            base / "object",
        )
        if result["object"]["exit_code"]:
            result["status"] = "OBJECT_REFUSED"
            return result
        result["object_artifact"] = info(obj)
        audit = check_diagnostic_object(obj, {"target": target, "native_target": data["target"]})
        require(audit["sha256"] == result["object_artifact"]["sha256"], "ELF identity changed")
        result["status"] = (
            "VERIFIED" if result.get("preservation", {}).get("status") == "MATCH" else "INVENTORY_REFUSED"
        )
    except Exception as exc:
        result["error_type"], result["error"] = type(exc).__name__, str(exc)
    finally:
        if "ir" in item:
            if info(Path(item["ir"]["path"]))["sha256"] != item["ir"]["sha256"]:
                result.update(status="FAILED", error="IR changed during import")
        result["artifacts"] = [info(p) for p in sorted(base.iterdir()) if p.is_file()]
        write(base / "result.json", result)
    return result


def summary(rows):
    counts = Counter()
    for result in rows:
        counts[result["status"]] += 1
        if "reader" in result:
            counts["reader_" + result["reader"]["status"]] += 1
        for stage in ("import", "verification", "object", "direct_import"):
            if stage in result:
                counts[stage + "_exit_" + str(result[stage]["exit_code"])] += 1
        if "preservation" in result:
            counts["preservation_" + result["preservation"]["status"]] += 1
        if "ilp32_diagnostic" in result:
            counts[result["ilp32_diagnostic"]] += 1
    return dict(counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source", "abi-dir", "output", "ocorec", "llvm-library", "trust", "reference"):
        parser.add_argument("--" + name, type=lambda x: Path(x).resolve(), required=name != "reference")
    parser.add_argument("--llvm-sha256", required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--probe", action="store_true")
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument(
        "--tls-profile",
        choices=["linux-elf-static-nonpreemptive-v1"],
        action="append",
        help="Import registered Linux targets with static ELF TLS. Never run target code.",
    )
    profiles.add_argument(
        "--linux-syscall-profile",
        choices=["linux-user-raw-v1"],
        action="append",
        help="Import every registered Linux target with the raw syscall profile. Never run target code.",
    )
    profiles.add_argument(
        "--atomic-profile",
        choices=["coherent-ram-v1"],
        action="append",
        help="Select coherent RAM on registered targets and count LLVM atomic instructions in all C inputs.",
    )
    args = parser.parse_args()
    if args.atomic_profile:
        if len(args.atomic_profile) != 1:
            parser.error("choose the atomic profile once")
        args.atomic_profile = args.atomic_profile[0]
    if args.linux_syscall_profile:
        if len(args.linux_syscall_profile) != 1:
            parser.error("choose the syscall profile once")
        args.linux_syscall_profile = args.linux_syscall_profile[0]
    if args.tls_profile:
        if len(args.tls_profile) != 1:
            parser.error("choose the TLS profile once")
        args.tls_profile = args.tls_profile[0]
    args.output.mkdir(parents=True, exist_ok=False)
    require(args.jobs > 0, "positive worker count required")
    require(
        subprocess.check_output(["git", "-C", str(args.source), "rev-parse", "HEAD"], text=True).strip()
        == MUSL_COMMIT
        and not subprocess.check_output(["git", "-C", str(args.source), "status", "--porcelain"]),
        "upstream source changed",
    )
    original = pins(args)
    meta = dict(
        schema="ostadix.musl-reimport-diagnostic/v1",
        argv=sys.argv,
        source_revision=MUSL_COMMIT,
        tools=original,
        probe=args.probe,
        jobs=args.jobs,
        cwd=str(ROOT),
        lanes={},
        target_program_executed=False,
        runtime_accepted=False,
        status="RUNNING",
    )
    if args.linux_syscall_profile:
        meta["linux_syscall_profile"] = args.linux_syscall_profile
    if args.tls_profile:
        meta["tls_profile"] = args.tls_profile
    if args.atomic_profile:
        meta["atomic_profile"] = args.atomic_profile
    write(args.output / "inputs.json", meta)
    all_results = []
    for isa in PROFILES:
        rows, receipts = prepared(args, isa)
        if args.probe:
            subset = [
                r
                for r in rows
                if r["source"]
                in ("src/stdio/fopencookie.c", "src/complex/conjl.c", "src/stdlib/abs.c", "crt/crt1.c")
            ]
            require(len(subset) == 4 and len({r["source"] for r in subset}) == 4, "unexpected pilot source set")
            if args.linux_syscall_profile:
                subset.append(next(r for r in rows if r["source"] == "src/stat/umask.c"))
            if args.tls_profile:
                subset.append(next(r for r in rows if r["source"] == "src/errno/__errno_location.c"))
            if args.atomic_profile:
                subset.append(next(r for r in rows if r["source"] == "src/thread/pthread_spin_trylock.c"))
            subset.append(next(r for r in rows if r["kind"] == "assembly"))
            rows = subset
        meta["lanes"][isa] = dict(receipts, required=len(rows))
        directory = args.output / isa
        write(directory / "inputs.json", meta["lanes"][isa])
        print(isa, len(rows), "ready", flush=True)
        lane = []
        with (
            (directory / "results.jsonl").open("x") as stream,
            concurrent.futures.ThreadPoolExecutor(args.jobs) as pool,
        ):
            for row in pool.map(lambda r: attempt(args, r), rows):
                lane.append(row)
                print(json.dumps(row, sort_keys=True, separators=(",", ":")), file=stream, flush=True)
                if len(lane) % 100 == 0:
                    print(
                        isa,
                        len(lane),
                        summary(lane),
                        "free MiB",
                        shutil.disk_usage(args.output).free // 1048576,
                        flush=True,
                    )
        require(len(lane) == len(rows), "incomplete lane")
        all_results.extend(lane)
        meta["lanes"][isa].update(counts=summary(lane), results=info(directory / "results.jsonl"))
        write(directory / "summary.json", meta["lanes"][isa])
        print(isa, len(lane), summary(lane), flush=True)
    meta["tools_stable"] = pins(args) == original
    meta["units"] = len(all_results)
    meta["counts"] = summary(all_results)
    meta["status"] = "PROBE" if args.probe else "RED"
    for isa in PROFILES:
        lane = meta["lanes"][isa]
        for pin in [lane["original_report"], lane["original_inventory"], *lane["receipts"].values()]:
            require(info(Path(pin["path"])) == pin, "changed ABI or capture input")
    counts = meta["counts"]
    if (
        any(
            counts.get(k)
            for k in ("FAILED", "OBJECT_REFUSED", "reader_ERROR", "preservation_ERROR", "unexpected result")
        )
        or not meta["tools_stable"]
    ):
        meta["status"] = "DIAGNOSTIC_ERRORS"
    write(args.output / "report.json", meta)
    print(meta["status"], meta["units"], counts, flush=True)
    return {"PROBE": 0, "RED": 1, "DIAGNOSTIC_ERRORS": 2}[meta["status"]]


if __name__ == "__main__":
    sys.exit(main())
