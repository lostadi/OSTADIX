"""Check original musl assembly and separately save new preprocessing evidence.

Run at the OSTADIX root with the original Clang SDK first on PATH and the
trusted ABI ledger and trust.py inputs used by reimport.py. Select --replay
to build a new directory, or --audit REPORT_SHA256 to check one in place
without invoking Clang. --reference selects the historical ledger. The
saved stages are diagnostic replays only. No target program runs here.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reimport import MUSL_COMMIT, PROFILES, abi, info, prepared, require, sha
from check import read, valid

CLANG = "b0b69815c3e6eec4a6b8eddbb4dfd4294a3a74472fee0b9f3258d0376f2069ad"
LLVM = "ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09"
# ELF class and machine, all production units, assembly units and .S subset.
LANES = {
    "x86_64": (2, 62, 1350, 32, 0),
    "aarch64": (2, 183, 1350, 16, 2),
    "riscv64": (2, 243, 1351, 12, 3),
    "i686": (1, 3, 1415, 72, 1),
    "armv7": (1, 40, 1421, 19, 6),
}
# Each pin binds every generated header, source, original object and command
# before any driver invocation. Only the source checkout prefix is variable.
INVENTORY = {
    "x86_64": "0b550fa104b0c86e25dbd8a3ed6905afa7758767a6f2dde64284ce8278d80b06",
    "aarch64": "4c3091c0280c00db7723c3400f60548e79942aa006538c354514245c3b7d1393",
    "riscv64": "5d7bcaec4aad11f600817c31bd4030e7a3ff9e6600e8bd47c7a63a2d5c55d9e0",
    "i686": "df66cd92567091e33b60f78875b840933aa5ed8ffc78713c18b2f9098b47cb35",
    "armv7": "55ef71cc46070c76a2a2de27efbbf258a8b2fb33f38902274ce2663deeab1dc4",
}
# Separate pins for the replayed stages, including all line markers.
STAGES = {
    "x86_64": "ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356",
    "aarch64": "c18e7bdf95292e200760f11ec90a7975d6f6beef163c21b16101a0d4c17b3c8b",
    "riscv64": "b4670a565ce11fafe25a53e81c70735ee252779902fa78ab6ef207e00452af7c",
    "i686": "622c670d14125f6e9dbcd1fca6f43bf8a07f2096fc0a0d99aa787c36c4609a6c",
    "armv7": "4663a5980deade23741e282710e625ef043de9eae6604645141858baf7cb1d3d",
}
HEADERS = ("obj/include/bits/alltypes.h", "obj/include/bits/syscall.h", "obj/src/internal/version.h")


def portable(text, source):
    prefix, marker = str(source) + "/", "$SOURCE/"
    encoded = text.replace(prefix, marker)
    require(encoded.replace(marker, prefix) == text, "ambiguous source marker")
    return encoded


def check_elf(path, isa, expected):
    data = path.read_bytes()
    width, machine = LANES[isa][:2]
    require(sha(data) == expected and data[:7] == b"\x7fELF" + bytes([width, 1, 1])
            and len(data) >= (64 if width == 2 else 52)
            and struct.unpack_from("<HH", data, 16) == (1, machine), "wrong object or ELF target")


def object_name(name, argv, source):
    rel = Path(name)
    require(rel.parts and rel.parts[0] in ("src", "crt") and ".." not in rel.parts and rel.suffix in (".s", ".S")
            and str(rel) == name, "invalid assembly source")
    obj = Path("obj") / rel.with_suffix(".o" if rel.parts[0] == "crt" else ".lo")
    require(argv[-4:] == ["-c", "-o", str(obj), str(source / name)]
            and argv.count("-o") == 1, "unexpected assembly output")
    return obj


def retained_blob(wrapper, directory, name, original):
    retained = wrapper["retained"]
    path = Path(retained["path"])
    require(path == directory / name and path.resolve() == path and path.stat().st_nlink == 1
            and wrapper["source_path"] == original["path"]
            and type(wrapper["bytes"]) is type(retained["bytes"]) is int
            and wrapper["bytes"] == retained["bytes"] == original["bytes"]
            and wrapper["sha256"] == retained["sha256"] == original["sha256"]
            and all(retained[k] == v for k, v in info(path).items()), "wrong original retention file")


def check_selection(record, selected):
    profile = "separate-explicit-output-v1" if selected else "unsupported-original-object-option-grammar"
    selection = dict(argv_grammar="paired-options-and-explicit-no-operand-flags-v1", profile=profile,
                     required=selected, selected_count=int(selected), selection_complete=selected)
    require(abi.canonical(record["original_object_selection"]) == abi.canonical(selection)
            and len(record["original_object_outputs"]) == int(selected), "unexpected original object selection")
    if selected:
        [candidate] = record["original_object_outputs"]
        require(candidate["eligible"] is True and candidate["before_identity"] is None
                and candidate["fresh_named_file_after_original_action"] is True
                and all(candidate[key] is False for key in ("producer_attribution_proven", "format_validated",
                        "target_abi_profile_admitted", "producer_source_consumption_proven")),
                "unexpected original object evidence")


def original(row, unit, observed, capture, build, args):
    name, entry = row["source"], row["entry"]
    require(re.fullmatch(r"native-source-[0-9]+", entry) and re.fullmatch(r"[a-f0-9]{32}", row["event"]),
            "invalid assembly identity")
    path = capture / "events" / (row["event"] + ".json")
    event = read(path)
    argv = unit["argv"]
    obj = build / object_name(name, argv, args.source)
    require(path.resolve() == path and info(path)["sha256"] == row["event_sha256"]
            and event["id"] == observed["event"] == row["event"]
            and entry == unit["id"] == observed["entry"]
            and unit["source_kind"] == "assembly" and event["sources"] == [unit["source"]]
            and event["argv"] == event["expanded_argv"] == argv and event["response_files"] == []
            and event["cwd"] == unit["directory"] == str(build) and unit["output"] == str(obj)
            and event["state"] == "finished" and type(event["exit_code"]) is int
            and type(observed["exit_code"]) is int and event["exit_code"] == observed["exit_code"] == 0
            and event["kind"] == "clang" and event["producer"] == "clang-llvm-v1"
            and event["compiler"] == event["frontend"]["invoked_path"] == str(args.clang)
            and event["frontend"]["sha256"] == CLANG and event["outputs"] == observed["native_outputs"],
            "assembly action differs from the original inventory")
    valid(unit["source"], args.source / name)
    [output] = event["outputs"]
    require(obj == obj.resolve() and all(output[k] == v for k, v in info(obj).items()), "changed original object")
    check_elf(obj, row["isa"], output["sha256"])
    [record] = event["assembly_capture_only"]
    [held] = record["sources"]
    problems = [p["code"] for p in record["problems"]]
    missing = ["CONFIGURED_ASSEMBLY_OUTPUT_MISSING"] if name.endswith(".S") else []
    stage = (dict(selection="unsupported-or-ambiguous-save-temps-layout", producer_attribution_proven=False,
                  retained=None) if missing else dict(selection="plain-assembly-source-bytes-only",
                  configured_stage_output_proven=False, include_incbin_closure_complete=False))
    require(record["schema"] == "ocore-original-assembly-action-capture-only-v1"
            and record["original_argv"] == record["expanded_argv"] == argv and record["response_files"] == []
            and record["cwd"] == event["cwd"] and record["compiler"] == event["compiler"]
            and record["frontend"] == event["frontend"] and record["original_action_terminal_known"] is True
            and type(record["native_exit_code"]) is type(record["additional_frontend_invocations"]) is int
            and record["additional_frontend_invocations"] == 0
            and record["original_event_id"] == row["event"] and record["native_exit_code"] == 0
            and record["original_command_replayed"] is False
            and problems in (missing, ["OBJECT_OUTPUT_SELECTION_UNSUPPORTED", *missing])
            and record["retention_passed"] is (not problems)
            and record["original_object_bytes_retained"] is (not problems)
            and held["source_path"] == str(args.source / name)
            and held["suffix"] == Path(name).suffix and abi.canonical(held["stage_candidate"]) == abi.canonical(stage)
            and record["closes"] and all(end["known"] is True for end in record["closes"])
            and record["custody"] and all(pin["passed"] is True for pin in record["custody"])
            and all(record[key] is False for key in
                    ("admission", "capture_complete", "import_available", "qualification", "target_abi_profile_admitted",
                     "compiler_source_consumption_proven", "full_native_environment_captured",
                     "include_incbin_generated_header_toolchild_closure_complete")),
            "unexpected original retention or gate")
    retained = held["source_retention"]["retained"]
    directory = Path(retained["path"]).parent
    require(directory.parent == capture / "assembly-capture-only" and re.fullmatch("[a-f0-9]{32}", directory.name),
            "unexpected original retention directory")
    retained_blob(held["source_retention"], directory, "source-000000" + Path(name).suffix, unit["source"])
    selected = "OBJECT_OUTPUT_SELECTION_UNSUPPORTED" not in problems
    check_selection(record, selected)
    if selected:
        [candidate] = record["original_object_outputs"]
        selector = candidate["selector"]
        require(selector["schema"] == "ocore-original-assembly-object-selector-v1"
                and selector["naming_profile"] == "separate-explicit-output-v1"
                and selector["original_event_id"] == row["event"]
                and selector["source_path"] == str(args.source / name)
                and selector["output_path"] == candidate["path"] == str(obj)
                and selector["explicit_output_argv_index"] == argv.index("-o"),
                "changed original object selector")
        retained_blob(candidate["retained"], directory, "object-000000.native", output)
    return dict(row, original_argv=argv, original_object=info(obj), original_problems=problems,
                original_retention_passed=record["retention_passed"], original_stage_retained=False)


def check_inventory(isa, source, headers, actions):
    inventory = {r["source"]: [r["source_sha256"], r["original_object"]["sha256"],
                               [portable(a, source) for a in r["original_argv"]]] for r in actions}
    require(len(inventory) == len(actions) == LANES[isa][3]
            and len({r["event"] for r in actions}) == len(actions)
            and sha(abi.canonical([headers, inventory])) == INVENTORY[isa], "assembly profile changed")


def inputs(args):
    git = ["git", "-C", str(args.source)]
    require(subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip() == MUSL_COMMIT
            and not subprocess.check_output(git + ["status", "--porcelain"]), "musl checkout changed")
    require(PROFILES.keys() == LANES.keys() == read(args.trust)["profiles"].keys(), "unknown or missing profile")
    require(args.clang.is_absolute() and info(args.clang)["sha256"] == CLANG, "original Clang SDK required")
    if args.reference:
        require(info(args.reference)["sha256"] == "684d0ec1fa1e9c507753e453b211d29e2c55f4b2ac85df890ad39321ed631109",
                "unknown historical ABI reference")
    kit = Path(__file__).resolve().parent
    helpers = [kit / "reimport.py", kit / "check.py", kit.parent / "check_function_abi.py",
               kit.parent / "check_configure_probes.py", kit.parent / "build_inventory.py"]
    result = dict(schema="ostadix.musl-assembly-replay/v1", source_revision=MUSL_COMMIT,
                  clang=info(args.clang), script=info(Path(__file__)), python=info(Path(sys.executable)),
                  trust=info(args.trust), helpers=[info(p) for p in helpers], lanes={},
                  capture_complete=False, assembly_lowered=False,
                  target_program_executed=False, native_execution_qualified=False, runtime_accepted=False)
    for isa in LANES:
        rows, receipts = prepared(args, isa)
        inv = Path(receipts["original_inventory"]["path"])
        valid(receipts["original_inventory"], inv)
        capture = Path(receipts["original_report"]["path"]).parent
        for directory in (args.source, args.abi_dir, capture, inv.parent):
            require(not args.output.is_relative_to(directory), "replay would write into original inputs")
        data = read(inv)
        headers = [info(inv.parent / p) for p in HEADERS]
        require(headers == data["original_generated_headers"], "changed generated headers")
        require(len(rows) == LANES[isa][2], "incomplete production journal")
        actions = [original(row, unit, observed, capture, inv.parent, args)
                   for row, unit, observed in zip(rows, data["original_source_units"],
                                                  data["observed_frontend_invocations"], strict=True)
                   if row["kind"] == "assembly"]
        check_inventory(isa, args.source, {Path(p["path"]).name: p["sha256"] for p in headers}, actions)
        result["lanes"][isa] = dict(receipts=receipts, generated_headers=headers, actions=actions)
    return result


def commands(root, action):
    argv = action["original_argv"]
    prefix, name = argv[:-4], argv[-1]
    obj = Path(argv[-2])
    stage = obj.with_suffix(".s")
    require(obj != stage, "stage and object overlap")
    yield "direct", root / "direct", argv, [obj]
    if name.endswith(".S"):
        saved = root / "saved"
        yield "save", saved, [*prefix, "-save-temps=obj", *argv[-4:]], [obj, stage]
        yield "preprocess", saved, [*prefix, "-E", name], []
        yield "reassemble", saved, [*prefix, "-c", str(stage), "-o", str(obj) + ".o"], [Path(str(obj) + ".o")]


def logs(root, action, label):
    base = root / "logs" / (action["entry"] + "-" + label)
    return [base.with_suffix(s) for s in (".stdout", ".stderr", ".json")]


def replay(args, plan):
    # Ignore compiler control variables such as CPATH and CCC_OVERRIDE_OPTIONS.
    env = dict(LC_ALL="C", PATH=str(args.clang.parent) + os.pathsep + os.defpath)
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    args.output.mkdir(parents=True, exist_ok=False)
    failures = []
    for isa, lane in plan["lanes"].items():
        root = args.output / isa
        (root / "logs").mkdir(parents=True)
        for mode in ("direct", "saved"):
            for name, header in zip(HEADERS, lane["generated_headers"], strict=True):
                target = root / mode / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(header["path"], target)
                require(info(target)["sha256"] == header["sha256"], "copied header differs")
        for action in lane["actions"]:
            for label, cwd, options, products in commands(root, action):
                for rel in products:
                    path = cwd / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    require(not path.exists() and not path.is_symlink(), "preexisting output")
                out, err, receipt = logs(root, action, label)
                argv = [str(args.clang), *options]
                with out.open("xb") as stdout, err.open("xb") as stderr:
                    result = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                                            stdout=stdout, stderr=stderr, env=env)
                receipt.write_bytes(abi.canonical(dict(argv=argv, cwd=str(cwd), exit_code=result.returncode)))
                if result.returncode != 0:
                    failures.append(str(receipt))
    require(not failures, "failed replay actions: " + repr(failures))


def tree(folder):
    paths = set()
    for path in folder.rglob("*"):
        require(not path.is_symlink(), "symbolic output alias")
        if not path.is_dir():
            require(path.is_file() and path.stat().st_nlink == 1, "non-regular or shared artifact")
            paths.add(path)
    return paths


def audit_action(args, root, action, stages, expected):
    result = {}
    for label, cwd, options, products in commands(root, action):
        out, err, receipt = logs(root, action, label)
        expected.update((out, err, receipt))
        cmd = dict(argv=[str(args.clang), *options], cwd=str(cwd), exit_code=0)
        require(receipt.read_bytes() == abi.canonical(cmd)
                and err.read_bytes() == b"" and (label == "preprocess" or out.read_bytes() == b""),
                "changed replay command, status or diagnostic")
        files = [info(receipt), info(out), info(err)]
        for rel in products:
            product = cwd / rel
            expected.add(product)
            files.append(info(product))
            if product.suffix != ".s":
                check_elf(product, action["isa"], action["original_object"]["sha256"])
        result[label] = files
    if "save" in result:
        stage = (root / "saved" / action["original_argv"][-2]).with_suffix(".s")
        preprocessed, _, _ = logs(root, action, "preprocess")
        data = stage.read_bytes()
        require(data and data == preprocessed.read_bytes(), "saved stage differs from -E output")
        # Raw bytes were compared first. Rebind the source prefix only for
        # checking the portable digest against an independent SDK run.
        stages[action["source"]] = sha(portable(data.decode(), args.source).encode())
    return result


def audit(args, plan):
    files = tree(args.output)
    expected = set()
    for isa, lane in plan["lanes"].items():
        root = args.output / isa
        for mode in ("direct", "saved"):
            for name, header in zip(HEADERS, lane["generated_headers"], strict=True):
                path = root / mode / name
                expected.add(path)
                require(info(path)["sha256"] == header["sha256"], "replay header differs")
        stages = {}
        for action in lane["actions"]:
            action["replay"] = audit_action(args, root, action, stages, expected)
        require(len(stages) == LANES[isa][4] and sha(abi.canonical(stages)) == STAGES[isa],
                "independent stage pins differ")
        lane.update(original_assembly_actions=len(lane["actions"]), replay_only_stages=len(stages))
    report = args.output / "report.json"
    if args.audit is not None:
        expected.add(report)
    require(files == expected, "missing or extra artifacts")
    plan.update(status="REPLAY_BYTES_MATCH", historical_stages_recovered=False)
    encoded = abi.canonical(plan)
    if args.audit is not None:
        require(report.read_bytes() == encoded and args.audit == sha(encoded), "report or audit digest differs")
    else:
        with report.open("xb") as stream:
            stream.write(encoded)
    return sha(encoded)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("source", "abi-dir", "trust", "reference", "output"):
        parser.add_argument("--" + flag, type=lambda p: Path(p).resolve(), required=flag != "reference")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--replay", action="store_true", help="compile in a new output directory")
    mode.add_argument("--audit", metavar="REPORT_SHA256", help="verify an existing replay without Clang execution")
    args = parser.parse_args()
    if args.audit is not None and not re.fullmatch("[a-f0-9]{64}", args.audit):
        parser.error("supply the lowercase SHA-256 printed by --replay")
    args.clang = Path(shutil.which("clang") or "missing")
    args.llvm_sha256 = LLVM
    plan = inputs(args)
    if args.replay:
        replay(args, plan)
        require(plan == inputs(args), "inputs changed during replay")
    digest = audit(args, plan)
    print(json.dumps(dict(status=plan["status"], audit=not args.replay, report_sha256=digest,
                          actions=sum(l["original_assembly_actions"] for l in plan["lanes"].values()),
                          replay_only_stages=sum(l["replay_only_stages"] for l in plan["lanes"].values()),
                          capture_complete=False, assembly_lowered=False, runtime_accepted=False)))


if __name__ == "__main__":
    main()
