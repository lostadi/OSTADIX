"""Independent artifact and command audit of a musl reimport diagnostic."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path.cwd().resolve()
D = ROOT / "tools/ocore-runtime/libc"
sys.path[:0] = [str(D), str(D.parent / "acceptance")]
sys.path.insert(0, str(ROOT / "src/bin/olangc/native_runtime"))
import source_inventory as independent
import check_runtime
from build_inventory import PROFILES, info, MUSL_COMMIT
from check_function_abi import canonical
from check_configure_probes import require


def distinct(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate JSON field")
    return obj


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=distinct)


def valid(pin, path):
    require(pin == info(path), f"wrong file identity {path}")


def attest_stage(row, base, key, prefix, argv, cwd, exits):
    stage = row[key]
    require(
        stage == read(base / (prefix + ".json"))
        and stage["argv"] == list(map(str, argv))
        and stage["cwd"] == str(cwd)
        and type(stage["exit_code"]) is int
        and stage["exit_code"] in exits,
        f"wrong {key} command or exit",
    )
    for field in ("stdout", "stderr"):
        valid(stage[field], base / (prefix + "." + field))
    return stage["exit_code"]


def identity_check(row, site, isa):
    require(
        row["isa"] == isa
        and row["runtime_accepted"] is False
        and row["abi_row_sha256"] == sha256(canonical(site)).hexdigest()
        and all(row[k] == site[k] for k in ("entry", "source", "event", "event_sha256", "source_sha256", "kind")),
        "source, role or ABI record differs",
    )
    if site["kind"] == "assembly":
        require(
            row["status"] == "UNSUPPORTED_ASSEMBLY"
            and row["unsupported"] == site["unsupported"]
            and "import" not in row
            and "ir" not in row
            and not row["artifacts"],
            "assembly unsupported mismatch",
        )
    else:
        require(
            row["ir"] == site["ir"] and row["unit"] == site["unit"] == row["event"] + ":0",
            "captured C or input identity changed",
        )
        ir = row["ir"]
        require(
            ir["target_triple"] == PROFILES[isa]["triple"]
            and all(ir[k] == v for k, v in info(Path(ir["path"])).items()),
            "captured LLVM artifact changed",
        )


def check_verification(rec, module, digest):
    functions = [
        dict(
            name=f["name"],
            definition=bool(f["blocks"]),
            managed_method=f.get("managed_method"),
            intrinsic=f.get("intrinsic"),
        )
        for f in module["functions"]
    ]
    expected = dict(
        format="ocore-native-verification-v1",
        verifier="ocore-native-v1",
        scope="structural_ir_verification",
        verified=True,
        module_sha256=digest,
        target=module["target"],
        global_count=len(module["globals"]),
        functions=functions,
    )
    require(canonical(rec) == canonical(expected), "module verification receipt mismatch")


@lru_cache(maxsize=1)
def reader(library, sha256):
    return independent.Reader(Path(library), sha256)


def replay_inventory(inventory, source, llvm):
    # The raw inventory is key-sorted for storage. Reparse the pinned input
    # to recover original declaration order before comparing the proof.
    replay = reader(llvm["path"], llvm["sha256"]).read(source)
    require(canonical(inventory) == canonical(replay), "independent inventory differs")
    return replay


def replay_refusal(record, source, llvm):
    try:
        reader(llvm["path"], llvm["sha256"]).read(source)
    except Exception as exc:
        status = "REFUSED" if isinstance(exc, independent.InventoryMismatch) else "ERROR"
        # The legacy missing-SSA error included a process-local pointer value.
        same = str(exc) == record["diagnostic"]
        if isinstance(exc, KeyError) and str(exc).isdigit():
            same = record["diagnostic"].isdigit()
        require(
            record["status"] == status and record["error_type"] == type(exc).__name__ and same,
            "independent refusal changed",
        )
        return
    raise ValueError("claimed Reader refusal was not reproduced")


def check_preservation(proven, inventory, module):
    require(
        canonical(proven) == canonical(independent.check_inventory(inventory, module)),
        "independent preservation witness differs",
    )


def row_check(row, site, isa, base, pins):
    identity_check(row, site, isa)
    require(row == read(base / "result.json"), "stream and result disagree")
    actual = [info(path) for path in sorted(base.iterdir()) if path.is_file() and path.name != "result.json"]
    require(row["artifacts"] == actual, "local artifact inventory changed")
    if row["kind"] == "assembly":
        return
    compiler, llvm, python = pins[:3]
    cc = compiler["path"]
    machine = isa + "-unknown-none"
    probe = isa in ("i686", "armv7")
    ir = row["ir"]
    source = Path(ir["path"])
    module = base / "module.mir"
    options = ["--llvm-library", llvm["path"], "--llvm-sha256", llvm["sha256"]]
    argv = [cc, source, "--input-kind", "llvm-ir", "--emit", "mir", "--target", machine, *options, "-o", module]
    if probe:
        target = attest_stage(row, base, "import", "target", argv, D, {2})
        require(str(Path(sys.executable).resolve()) == python["path"], "different diagnostic Python")
        py = [
            sys.executable,
            "-EsB",
            ROOT / "scripts/ocore_llvm_import.py",
            source,
            *options,
            "-o",
            base / "module.json",
        ]
        attest_stage(row, base, "direct_import", "import", py, D, {1})
        why = "unsupported module flag " + ("NumRegisterParameters" if isa == "i686" else "min_enum_size")
        error = read(base / "import.stderr")["error"]
        require(
            f"unsupported target `{machine}`" in (base / "target.stderr").read_text()
            and row["ilp32_diagnostic"] == why == error["message"]
            and error["stage"] == "import",
            "wrong unregistered target diagnostics",
        )
    else:
        target = attest_stage(row, base, "import", "import", argv, ROOT, {0, 1})
    reader = row["reader"]
    pin = info(source)
    if reader["status"] == "RECORDED":
        valid(reader["artifact"], base / "inventory.json")
        inventory = replay_inventory(read(base / "inventory.json"), source, llvm)
        require(
            inventory["source"] == pin
            and inventory["llvm_library"] == llvm
            and inventory["target_triple"] == ir["target_triple"]
            and inventory["data_layout"] == ir["data_layout"],
            "independent source target mismatch",
        )
    else:
        require(
            reader["status"] in ("REFUSED", "ERROR") and reader["error_type"] and reader["diagnostic"],
            "missing Reader refusal",
        )
        replay_refusal(reader, source, llvm)
    if target:
        require(
            row["status"] == "IMPORT_REFUSED"
            and not ({"verification", "object", "module", "preservation"} & row.keys()),
            "false import success",
        )
        require((base / "import.stderr").stat().st_size > 0, "missing import error")
        return
    valid(row["module"], module)
    m = read(module)
    require(
        m["provenance"]["input_sha256"] == ir["sha256"]
        and m["target"]["triple"] == ir["target_triple"]
        and m["target"]["data_layout"] == ir["data_layout"],
        "MIR input, triple or layout changed",
    )
    receipt = base / "verification.json"
    verify = [cc, module, "--input-kind", "native-ir", "--verify-native", "--receipt", receipt]
    rejected = attest_stage(row, base, "verification", "verify", verify, ROOT, {0, 1})
    proof = row.get("preservation")
    if reader["status"] == "RECORDED":
        require(proof and proof["status"] in ("MATCH", "REFUSED", "ERROR"), "missing inventory comparison")
        if proof["status"] == "MATCH":
            valid(proof["artifact"], base / "proof.json")
            proven = read(base / "proof.json")
            check_preservation(proven, inventory, m)
            require(
                proven["source"] == pin
                and proven["llvm_library"] == llvm
                and not proven["provider_resolution_complete"]
                and not proven["executable_semantics_qualified"],
                "changed source witness or overclaim",
            )
        else:
            require(proof["diagnostic"] and proof["error_type"], "missing source witness failure")
    else:
        require(not proof, "inventory missing for purported comparison")
    if rejected:
        require(row["status"] == "VERIFY_REFUSED" and "object" not in row, "unchecked object")
        return
    valid(row["receipt"], receipt)
    rec = read(receipt)
    check_verification(rec, m, row["module"]["sha256"])
    require(
        row["status"]
        == (
            "OBJECT_REFUSED"
            if row["object"]["exit_code"]
            else "VERIFIED"
            if proof and proof["status"] == "MATCH"
            else "INVENTORY_REFUSED"
        ),
        "missing independent source evidence",
    )
    obj = base / "module.o"
    command = [cc, module, "--input-kind", "native-ir", "--target", machine, "--emit", "obj", "-o", obj]
    if not attest_stage(row, base, "object", "object", command, ROOT, {0, 1}):
        valid(row["object_artifact"], obj)
        inspected = check_runtime.check_diagnostic_object(obj, {"target": machine, "native_target": m["target"]})
        require(inspected["sha256"] == row["object_artifact"]["sha256"], "target ELF digest differs")
        return inspected


def check_meta(before, report, output, permit_probe):
    require(
        before["schema"] == "ostadix.musl-reimport-diagnostic/v1"
        and before["source_revision"] == MUSL_COMMIT
        and before["target_program_executed"] is False
        and before["runtime_accepted"] is False
        and before["lanes"] == {}
        and before["status"] == "RUNNING"
        and before["cwd"] == str(ROOT)
        and type(before["jobs"]) is int
        and before["jobs"] > 0
        and type(before["probe"]) is bool
        and before["probe"] == permit_probe,
        "invalid input scope or probe",
    )
    argv = before["argv"]
    require(
        ("--probe" in argv) == permit_probe
        and Path(argv[argv.index("--output") + 1]).resolve() == output.resolve(),
        "wrong command output or probe",
    )
    counts = report["counts"]
    status = "PROBE" if permit_probe else "RED"
    if any(
        counts.get(k)
        for k in ("FAILED", "OBJECT_REFUSED", "reader_ERROR", "preservation_ERROR", "unexpected result")
    ):
        status = "DIAGNOSTIC_ERRORS"
    expected = dict(
        before, status=status, tools_stable=True, units=report["units"], lanes=report["lanes"], counts=counts
    )
    require(
        report["lanes"].keys() == PROFILES.keys() and canonical(report) == canonical(expected),
        "altered report scope or status",
    )


def check_lane_inputs(inputs, isa, approval, llvm):
    pin = inputs["receipts"]["report.json"]
    raw = Path(pin["path"]).read_bytes()
    require(sha256(raw).hexdigest() == approval["report_sha256"], "wrong ABI record")
    report = json.loads(raw)
    require(llvm["sha256"] == report["llvm_sha256"], "untrusted LLVM library")
    require(
        report["isa"] == isa
        and approval["isa"] == isa
        and all(
            inputs[k] == report[k]
            for k in ("configure_ids", "failed_required_units", "original_report", "original_inventory", "counts")
        ),
        "wrong lane scope",
    )
    for name in ("original_report", "original_inventory"):
        valid(report[name], Path(report[name]["path"]))
    keys = {
        "report.json": "report_sha256",
        "roles.json": "roles_sha256",
        "sites.jsonl": "sites_sha256",
        "proposed-inventory.json": "proposed_inventory_sha256",
    }
    require(
        keys.keys() == inputs["receipts"].keys()
        and all(inputs["receipts"][file]["sha256"] == approval[key] for file, key in keys.items()),
        "wrong role or ABI digest",
    )


def object_status(item, elf):
    if "object" not in item:
        require(not elf and "object_artifact" not in item, "object without command")
        return "NOT_ATTEMPTED"
    if item["object"]["exit_code"]:
        require(not elf and "object_artifact" not in item, "object after refusal")
        return "OBJECT_REFUSED"
    require(elf and elf["sha256"] == item["object_artifact"]["sha256"], "missing object audit")
    return "ELF_CHECKED"


def pilot_set(sites):
    planned = {"src/stdio/fopencookie.c", "src/complex/conjl.c", "src/stdlib/abs.c", "crt/crt1.c"}
    wanted = {s["entry"] for s in sites.values() if s["source"] in planned and s["kind"] == "c"}
    require(
        len(wanted) == len(planned) and {sites[k]["source"] for k in wanted} == planned, "incomplete pilot scope"
    )
    wanted.add(next(s["entry"] for s in sites.values() if s["kind"] == "assembly"))
    return wanted


def rows(path):
    with path.open() as stream:
        for line in stream:
            yield json.loads(line, object_pairs_hook=distinct)


def inspect(args, isa, meta):
    folder = args.run / isa
    inputs = read(folder / "inputs.json")
    summary = read(folder / "summary.json")
    check_lane_inputs(inputs, isa, args.trust["profiles"][isa], meta["tools"][1])
    # The lane summary replaces scanner totals with measured phase counts.
    del inputs["counts"]
    require(all(summary[k] == v for k, v in inputs.items()), "changed input metadata")
    valid(summary["results"], folder / "results.jsonl")
    for pin in inputs["receipts"].values():
        valid(pin, Path(pin["path"]))
    key = Path(inputs["receipts"]["sites.jsonl"]["path"])
    with key.open() as stream:
        sites = {site["entry"]: site for site in map(json.loads, stream)}
    names = {p.name for p in folder.glob("native-source-*") if p.is_dir()}
    require(
        len(names) == inputs["required"] and names == (pilot_set(sites) if meta["probe"] else set(sites)),
        "missing original unit",
    )
    stats = Counter()
    outcomes = Counter()
    errors = []
    objects = []
    for item in rows(folder / "results.jsonl"):
        src = sites[item["entry"]]
        names.remove(item["entry"])
        case = folder / item["entry"]
        elf = row_check(item, src, isa, case, meta["tools"])
        outcomes[object_status(item, elf)] += 1
        if elf:
            objects.append(elf)
        stats[item["status"]] += 1
        if "reader" in item:
            stats["reader_" + item["reader"]["status"]] += 1
        if "preservation" in item:
            stats["preservation_" + item["preservation"]["status"]] += 1
        for phase in ("import", "direct_import", "verification", "object"):
            if phase in item:
                stats[f"{phase}_exit_{item[phase]['exit_code']}"] += 1
        if "ilp32_diagnostic" in item:
            stats[item["ilp32_diagnostic"]] += 1
        if item.get("reader", {}).get("status") == "ERROR" or item.get("preservation", {}).get("status") == "ERROR":
            errors.append(
                {k: item[k] for k in ("entry", "source", "status", "reader", "preservation") if k in item}
            )
    require(not names and dict(stats) == summary["counts"], "count or membership mismatch")
    return {
        "object_outcomes": dict(outcomes),
        "counts": dict(stats),
        "elf_count": len(objects),
        "objects": objects,
        "reader_errors": errors,
        "summary": info(folder / "summary.json"),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("isa", nargs="*")
    parser.add_argument("--trust", required=True, type=Path)
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    args.run = args.run.resolve()
    args.trust = read(args.trust)
    for pin in args.trust["validation"]:
        valid(pin, Path(pin["path"]))
    before = read(args.run / "inputs.json")
    require(info(Path(independent.__file__)) in before["tools"], "wrong independent Reader")
    for pin in before["tools"]:
        valid(pin, Path(pin["path"]))
    result = {}
    for isa in args.isa or PROFILES:
        result[isa] = inspect(args, isa, before)
        print(isa, result[isa]["counts"], result[isa]["elf_count"], flush=True)
    if not args.isa:
        report = read(args.run / "report.json")
        check_meta(before, report, args.run, args.probe)
        require(report["tools_stable"] is True and report["tools"] == before["tools"], "tool changed")
        require(
            all(report["lanes"][isa] == read(args.run / isa / "summary.json") for isa in PROFILES), "lane drift"
        )
        require(
            report["counts"] == dict(sum((Counter(row["counts"]) for row in result.values()), Counter())),
            "aggregate drift",
        )
        require(report["units"] == sum(report["lanes"][isa]["required"] for isa in PROFILES), "missing unit")
    with args.out.open("x") as stream:
        stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
