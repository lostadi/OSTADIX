"""Independent artifact and command audit of a musl reimport diagnostic."""

import argparse
from collections import Counter
import ctypes
from functools import lru_cache
import json
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path.cwd().resolve()
D = ROOT / "tools/ocore-runtime/libc"
sys.path[:0] = [str(D), str(D.parent / "acceptance")]
NATIVE = ROOT / "src/bin/olangc/native_runtime"
CHECKOUT_HINT = (
    "Run from the OSTADIX checkout recorded as cwd in the replay's inputs.json. "
    "For MCP, set o_cli.cwd to that directory."
)
if not (NATIVE / "source_inventory.py").is_file():
    raise SystemExit(CHECKOUT_HINT)
sys.path.insert(0, str(NATIVE))
import source_inventory as independent
import check_runtime
from build_inventory import PROFILES, info, MUSL_COMMIT
from check_function_abi import LAYOUTS, canonical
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


SYSCALL = "linux-user-raw-v1"
TLS = "linux-elf-static-nonpreemptive-v1"
ATOMIC = "coherent-ram-v1"
PROFILE_FIELDS = {SYSCALL: "linux_syscall_profile", TLS: "tls_profile", ATOMIC: "atomic_profile"}
LOCATIONS = {"x86_64": "fs:0", "aarch64": "tpidr_el0", "riscv64": "tp"}


def option(profile):
    return "--" + PROFILE_FIELDS[profile].replace("_", "-")


def check_profile_fields(record, selected):
    present = {key: value for key, value in record.items() if key.endswith("_profile")}
    expected = {} if selected is None else {PROFILE_FIELDS[selected]: selected}
    require(present == expected, "missing or unexpected import profile")


def run_profile(meta):
    """Require an explicit, single policy on the original command line."""
    argv = meta["argv"]
    selected = None
    require(all(not a.split("=", 1)[0].endswith("-profile") or a.split("=", 1)[0] in
                {option(p) for p in PROFILE_FIELDS} for a in argv if a.startswith("--")), "unknown profile")
    for profile in PROFILE_FIELDS:
        flag = option(profile)
        for i, arg in enumerate(argv):
            if arg == flag:
                require(i + 1 < len(argv), "missing import profile value")
                value = argv[i + 1]
            elif arg.startswith(flag + "="):
                value = arg.split("=", 1)[1]
            else:
                continue
            require(selected is None and value == profile, "changed, duplicate or mixed import profile")
            selected = profile
    check_profile_fields(meta, selected)
    return selected


def unit_profile(row, isa, selected):
    # Assembly and unsupported-target probes never opt into realization profiles.
    require(isa in PROFILES and (isa in LOCATIONS or isa in ("i686", "armv7")), "unknown target")
    require(selected is None or selected in PROFILE_FIELDS, "unknown profile")
    applied = selected if row["kind"] == "c" and isa in LOCATIONS else None
    check_profile_fields(row, applied)
    require(("atomic_scan" in row) == (selected == ATOMIC and row["kind"] == "c"),
            "unexpected or missing LLVM atomic scan")
    return applied


def check_target(target, profile):
    require(profile is None or profile in PROFILE_FIELDS, "unregistered profile")
    require(
        target.get("linux_syscall_profile") == ("linux_user_raw_v1" if profile == SYSCALL else None)
        and target.get("tls_profile") == ("linux_elf_static_nonpreemptive_v1" if profile == TLS else None)
        and target.get("atomic_profile") == ("coherent_ram_v1" if profile == ATOMIC else None)
        and target.get("wide_volatile_profile") is None,
        "unexpected MIR import profile",
    )


def llvm_atomic_sites(api, path, triple, layout):
    """Use typed ordering on loads/stores and the three dedicated opcodes.

    The replay driver instead tests LLVMIsAtomic. Inspect even the modules
    rejected by the independent Reader or the O-core importer.
    """
    raw = path.read_bytes()
    context = api.ContextCreate()
    module, error = ctypes.c_void_p(), ctypes.c_void_p()
    # ParseIRInContext consumes this buffer even if parsing fails.
    buffer = api.CreateMemoryBufferWithMemoryRangeCopy(raw, len(raw), b"musl-atomic-sites")
    try:
        require(not api.ParseIRInContext(context, buffer, ctypes.byref(module), ctypes.byref(error))
                and not api.VerifyModule(module, 2, ctypes.byref(error)), "invalid atomic source module")
        require(api.GetTarget(module).decode() == triple and api.GetDataLayoutStr(module).decode() == layout,
                "atomic source target mismatch")
        sites = []
        for fn in api.sequence(api.GetFirstFunction, api.GetNextFunction, module):
            for bi, block in enumerate(api.sequence(api.GetFirstBasicBlock, api.GetNextBasicBlock, fn)):
                for ii, ins in enumerate(api.sequence(api.GetFirstInstruction, api.GetNextInstruction, block)):
                    op = api.GetInstructionOpcode(ins)
                    if op in (55, 56, 57) or (op in (27, 28) and api.GetOrdering(ins)):
                        sites.append(dict(function=api.name(fn), block=bi, instruction=ii, opcode=op))
        return sites
    finally:
        if error:
            api.DisposeMessage(error)
        if module:
            api.DisposeModule(module)
        api.ContextDispose(context)


def check_atomic_scan(row, site, llvm):
    ir = row["ir"]
    sites = llvm_atomic_sites(reader(llvm["path"], llvm["sha256"]), Path(ir["path"]),
                              ir["target_triple"], ir["data_layout"])
    # Recover call counts from the trusted ABI ledger. No equivalence is
    # inferred for inline assembly, compiler builtins or external callees.
    calls = Counter()
    for call in site["calls"]:
        kind = call["kind"]
        if kind == "direct":
            kind = site["functions"][call["target"]]["kind"]
        calls[kind] += 1
    expected = dict(llvm_atomic_instructions=sites, calls=dict(calls))
    require(canonical(row["atomic_scan"]) == canonical(expected), "LLVM atomic site or call ledger changed")
    # All five pinned musl captures lack these instructions. A new site
    # requires its own independent source-to-MIR proof before admission.
    require(not sites, "unexpected LLVM atomic instruction requires independent preservation evidence")


def atomic_summary(items):
    calls, modules, total = Counter(), 0, 0
    for item in items:
        if item["kind"] == "c":
            scan = item["atomic_scan"]
            modules += 1
            total += len(scan["llvm_atomic_instructions"])
            calls.update(scan["calls"])
    require(modules and not total, "empty or changed LLVM atomic inventory")
    return dict(c_modules=modules, llvm_atomic_instructions=total, calls=dict(calls),
                status="NO_LLVM_ATOMIC_INSTRUCTIONS", source_builtin_expansion_traced=False,
                inline_assembly_qualified=False, callee_closure_verified=False, concurrency_qualified=False)


def check_atomic_target(module, inventory=None):
    target = module["target"]
    check_target(target, ATOMIC)
    arch = target["triple"].split("-", 1)[0]
    require(arch in LOCATIONS, "unknown atomic target")
    expected = dict(triple=PROFILES[arch]["triple"], data_layout=LAYOUTS[arch], pointer_bits=64,
                    little_endian=True, abi="lp64d" if arch == "riscv64" else None, tls_profile=None,
                    atomic_profile="coherent_ram_v1")
    operations = {ins["operation"]["op"] for fn in module["functions"]
                  for block in fn["blocks"] for ins in block["instructions"]}
    # These original inputs have zero LLVM atomic instructions. A locked
    # InlineAsm call is a separate source operation. Require the independently
    # reconstructed call, exact scope names, SSA inputs and old-value projection.
    sites = inventory.get("x86_inline_atomics", []) if inventory is not None else []
    has_atomic = any(op.startswith("atomic_") or op == "fence" for op in operations)
    packets = [note for note in module["provenance"]["refinements"] if note.startswith("x86-inline-atomic")]
    if sites or has_atomic or packets or module["atomic_sync_scopes"] != []:
        require(arch == "x86_64" and sites and has_atomic and len(packets) == len(sites)
                and inventory["source"]["sha256"] == module["provenance"]["input_sha256"],
                "missing original inline atomic inventory or unexpected scope")
        try:
            independent.check_x86_inline_atomics(inventory, module)
        except (independent.InventoryMismatch, KeyError, TypeError, IndexError, ValueError, AttributeError) as exc:
            raise ValueError("changed inline atomic operation or source") from exc
    # Bind the target to the recorded strict FP policy, including modules
    # without strict FP. Source preservation is checked independently.
    notes = module["provenance"]["refinements"]
    require(sum(note.startswith("explicit coherent-ram-v1 ") for note in notes) == 1,
            "missing atomic realization contract")
    marks = {note.split(": strictfp-", 1)[1].split()[0] for note in notes if ": strictfp-" in note}
    strict = {"integer-v1": "integer_only_v1", "x87-byval-projection-v1": "x87_byval_projection_v1",
              "scalar-dynamic-mul-v1": ("scalar_dynamic_mul_register_barrier_v1"
                                        if "fp_register_barrier" in operations else "scalar_dynamic_mul_v1")}
    if marks:
        require(len(marks) == 1 and marks <= strict.keys(), "unexpected strict FP refinement")
        expected["strict_fp_profile"] = strict[marks.pop()]
    require(canonical(target) == canonical(expected), "invalid atomic target")


def check_fast_thread_reader(module, fn):
    """Only a local, fixed helper may enclose the C-convention register read."""
    name = fn["name"]
    signature = fn["signature"]
    require(
        fn["linkage"] == "internal" and signature["abi"] == "fastcc" and signature["variadic"] is False,
        "unexpected thread reader ABI",
    )
    # The independent Reader checks source call sites and callee metadata.
    # The receipt audit also checks all MIR references, including constant operands.
    for alias in module["aliases"]:
        require(alias["aliasee"] != name, "thread reader alias")
    for global_ in module["globals"]:
        for relocation in (global_.get("initializer") or {}).get("relocations", []):
            block = relocation.get("block") or {}
            require(relocation["symbol"] != name and block.get("function") != name, "thread reader relocation")

    def inspect(value, direct=None):
        if isinstance(value, list):
            for item in value:
                inspect(item)
        elif isinstance(value, dict):
            kind = value.get("kind")
            if kind in ("symbol", "symbol_offset") and value["name"] == name:
                require(
                    direct is not None and kind == "symbol"
                    and canonical(direct["signature"]) == canonical(signature)
                    and len(direct["args"]) == len(signature["params"])
                    and module["types"][value["ty"]] == dict(kind="pointer", address_space=0),
                    "expected a direct matching call to fastcc thread reader",
                )
            if kind == "block_address":
                require(value["function"] != name, "thread reader block address")
            for key, child in value.items():
                inspect(child, value if key == "callee" and value.get("op") == "call" else None)

    for caller in module["functions"]:
        inspect(caller["blocks"])


def thread_requirement(module):
    """Recover each original call site, excluding synthesized GEP temporaries from its ordinal."""
    sites = []
    for fn in module["functions"]:
        owner_checked = False
        for block in fn["blocks"]:
            for position, ins in enumerate(block["instructions"]):
                op = ins["operation"]
                if op["op"] != "linux_thread_read":
                    continue
                if not owner_checked and fn["signature"]["abi"] != "c":
                    check_fast_thread_reader(module, fn)
                    owner_checked = True
                source = op["source"]
                result = ins["result"]
                value = result["id"]
                require(type(value) is int and value >= 0, "invalid thread read result")
                ordinal = sum(
                    item.get("result") is None or item["result"]["id"] < value
                    for item in block["instructions"][:position]
                )
                site = dict(function=fn["name"], block=block["id"], source_instruction=ordinal)
                require(
                    source["schema"] == "ocore.llvm-linux-thread-read-source/v1"
                    and canonical(source["site"]) == canonical(site)
                    and type(source["calling_convention"]) is int and source["calling_convention"] == 0
                    and source["signature"]["abi"] == "c"
                    and source["signature"]["params"] == []
                    and source["signature"]["variadic"] is False
                    and source["signature"]["result"] == result["ty"]
                    and module["types"][result["ty"]] == dict(kind="int", bits=64),
                    "thread read site or call changed",
                )
                sites.append(dict(site=site, result=value))
    if not sites:
        return None
    t = module["target"]
    check_target(t, TLS)
    arch = t["triple"].split("-", 1)[0]
    require(
        arch in LOCATIONS
        and t["triple"] == PROFILES[arch]["triple"]
        and t["little_endian"] is True
        and t["pointer_bits"] == 64
        and t.get("abi") == ("lp64d" if arch == "riscv64" else None)
        and t.get("strict_fp_profile") == "integer_only_v1",
        "unexpected thread read target",
    )
    return dict(
        schema="ocore.linux-thread-reads/v1",
        architecture=arch,
        location=LOCATIONS[arch],
        execution_environment="linux_compatible_user_process_v1",
        privilege="user_mode_only",
        tls_profile=t["tls_profile"],
        sites=sites,
        stable_thread_pointer_required=True,
        readable_self_word_bytes=8 if arch == "x86_64" else 0,
        provider_qualified=False,
    )


def syscall_requirement(module):
    """Independently reconstruct the platform obligation, including dynamic calls."""
    sites = []
    for fn in module["functions"]:
        for block in fn["blocks"]:
            for position, ins in enumerate(block["instructions"]):
                op = ins["operation"]
                if op["op"] != "linux_syscall":
                    continue
                number = op["number"]
                literal = number["bits"] if number["kind"] == "int" else None
                require(number["kind"] != "int" or isinstance(literal, str), "invalid syscall number")
                sites.append(
                    dict(
                        function=fn["name"],
                        block=block["id"],
                        instruction=position,
                        arity=len(op["arguments"]),
                        constant_number=literal,
                    )
                )
    if not sites:
        return None
    target = module["target"]
    check_target(target, SYSCALL)
    return dict(
        schema="ocore.linux-provider-requirement/v1",
        architecture=target["triple"].split("-", 1)[0],
        profile="linux_user_raw_v1",
        execution_environment="linux_compatible_user_process_v1",
        privilege="user_mode_only",
        sites=sites,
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
    obligation = syscall_requirement(module)
    thread = thread_requirement(module)
    if thread is not None:
        obligation = thread
    if obligation is not None:
        expected["required_platform_interfaces"] = [obligation]
        expected["platform_resource_closure_complete"] = False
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


def replay_preservation_refusal(record, inventory, module):
    try:
        independent.check_inventory(inventory, module)
    except Exception as exc:
        status = "REFUSED" if isinstance(exc, independent.InventoryMismatch) else "ERROR"
        require(
            record == dict(status=status, error_type=type(exc).__name__, diagnostic=str(exc)),
            "independent preservation refusal changed",
        )
        return
    raise ValueError("claimed preservation refusal was not reproduced")


def row_check(row, site, isa, base, pins, selected=None):
    profile = unit_profile(row, isa, selected)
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
    if selected == ATOMIC:
        check_atomic_scan(row, site, llvm)
    module = base / "module.mir"
    options = ["--llvm-library", llvm["path"], "--llvm-sha256", llvm["sha256"]]
    if profile:
        options.extend([option(profile), profile])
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
    check_target(m["target"], profile)
    if profile == ATOMIC:
        check_atomic_target(m, inventory if reader["status"] == "RECORDED" else None)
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
            replay_preservation_refusal(proof, inventory, m)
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
    require(before.get("cwd") == str(ROOT), CHECKOUT_HINT)
    require(
        before["schema"] == "ostadix.musl-reimport-diagnostic/v1"
        and before["source_revision"] == MUSL_COMMIT
        and before["target_program_executed"] is False
        and before["runtime_accepted"] is False
        and before["lanes"] == {}
        and before["status"] == "RUNNING"
        and type(before["jobs"]) is int
        and before["jobs"] > 0
        and type(before["probe"]) is bool
        and before["probe"] == permit_probe,
        "invalid input scope or probe",
    )
    run_profile(before)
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
    require(
        counts == dict(sum((Counter(row["counts"]) for row in report["lanes"].values()), Counter())),
        "aggregate drift",
    )
    require(report["units"] == sum(row["required"] for row in report["lanes"].values()), "missing unit")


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


def pilot_set(sites, selected=None):
    planned = {"src/stdio/fopencookie.c", "src/complex/conjl.c", "src/stdlib/abs.c", "crt/crt1.c"}
    if selected == SYSCALL:
        planned.add("src/stat/umask.c")
    elif selected == TLS:
        planned.add("src/errno/__errno_location.c")
    elif selected == ATOMIC:
        planned.add("src/thread/pthread_spin_trylock.c")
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
    selected = run_profile(meta)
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
        len(names) == inputs["required"] and names == (pilot_set(sites, selected) if meta["probe"] else set(sites)),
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
        elf = row_check(item, src, isa, case, meta["tools"], selected)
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
    result = {
        "object_outcomes": dict(outcomes),
        "counts": dict(stats),
        "elf_count": len(objects),
        "objects": objects,
        "reader_errors": errors,
        "summary": info(folder / "summary.json"),
    }
    if selected == ATOMIC:
        result["atomic_scan"] = atomic_summary(rows(folder / "results.jsonl"))
    return result


def compare_inputs(before, baseline):
    """Allow only the standalone replay script to live at a separate revision."""
    require(
        run_profile(before) in PROFILE_FIELDS and run_profile(baseline) is None,
        "expected an opt-in replay and an original default run",
    )
    require(
        before["source_revision"] == baseline["source_revision"] == MUSL_COMMIT
        and not before["probe"]
        and not baseline["probe"],
        "full original inputs required",
    )
    for meta in (before, baseline):
        tools = meta["tools"]
        require(
            Path(tools[3]["path"]).name == "reimport.py"
            and Path(meta["argv"][0]).resolve() == Path(tools[3]["path"]),
            "unexpected replay driver",
        )
    require(
        before["tools"][:3] == baseline["tools"][:3] and before["tools"][4:] == baseline["tools"][4:],
        "compiler or source tool pins differ",
    )
    for option in ("--source", "--abi-dir"):
        a, b = before["argv"], baseline["argv"]
        require(a[a.index(option) + 1] == b[b.index(option) + 1], "changed baseline command inputs")


def compare_default(current, baseline, previous, isa):
    """Compare decisions without substituting one lane's successful results for another."""
    require(
        read(current / isa / "inputs.json") == read(baseline / isa / "inputs.json"),
        "different source or ABI ledger",
    )
    prior = previous["lanes"][isa]
    require(prior == read(baseline / isa / "summary.json"), "changed baseline summary")
    valid(prior["results"], baseline / isa / "results.jsonl")
    changes = []
    counts = Counter()
    for old, new in zip(rows(baseline / isa / "results.jsonl"), rows(current / isa / "results.jsonl"), strict=True):
        require(
            all(
                old[k] == new[k]
                for k in ("isa", "entry", "source", "abi_row_sha256", "event_sha256", "source_sha256")
            ),
            "paired ledger input differs",
        )
        counts[old["status"]] += 1
        if old["status"] != new["status"]:
            changes.append(
                dict(entry=old["entry"], source=old["source"], default=old["status"], selected=new["status"])
            )
    require(all(count == prior["counts"][key] for key, count in counts.items()), "changed baseline counts")
    return dict(
        report_sha256=info(baseline / "report.json")["sha256"],
        results_sha256=prior["results"]["sha256"],
        status_changes=changes,
    )


# A unit has one outcome. Reader, preservation and subprocess counters in
# the same ledger describe overlapping stages, not additional inputs.
OUTCOMES = (
    "VERIFIED", "IMPORT_REFUSED", "INVENTORY_REFUSED", "UNSUPPORTED_ASSEMBLY",
    "VERIFY_REFUSED", "OBJECT_REFUSED", "FAILED",
)


def audit_summary(args, report, checked, default_status=None):
    """Project the complete audit without changing its retained evidence."""
    targets = {}
    for isa, row in checked.items():
        states = {key: row["counts"].get(key, 0) for key in OUTCOMES}
        units = sum(states.values())
        require(units == report["lanes"][isa]["required"], "unknown or missing unit outcome")
        target = dict(units=units, counts=states, elf_count=row["elf_count"],
                      reader_error_count=len(row["reader_errors"]))
        if args.compare_default:
            target["status_change_count"] = len(row["compared_with_default"]["status_changes"])
        targets[isa] = target
    total = {key: sum(row[key] for row in targets.values()) for key in ("units", "elf_count", "reader_error_count")}
    total["counts"] = {key: sum(row["counts"][key] for row in targets.values()) for key in OUTCOMES}
    require(total["units"] == report["units"], "incomplete audit summary")
    steps = []
    summary = dict(
        schema="ostadix.musl-reimport-summary/v1",
        replay_status=report["status"], probe=report["probe"], profile=run_profile(report) or "default",
        report=str(args.run / "report.json"), audit=str(args.out.resolve()),
        target_program_executed=report["target_program_executed"], runtime_accepted=report["runtime_accepted"],
        totals=total, targets=targets, next_steps=steps,
    )
    if report["status"] == "DIAGNOSTIC_ERRORS":
        steps.append("Resolve diagnostic errors before relying on the inventory. Check reader_errors and failed stages.")
    for isa, row in targets.items():
        states = row["counts"]
        if report["status"] == "DIAGNOSTIC_ERRORS":
            if not (row["reader_error_count"] or states["OBJECT_REFUSED"] or states["FAILED"]):
                continue
        if states["VERIFIED"] != row["units"]:
            steps.append(f"Inspect non-VERIFIED rows in {args.run / isa / 'results.jsonl'} and their saved logs.")
            break
    if args.compare_default:
        require(default_status in ("RED", "DIAGNOSTIC_ERRORS"), "missing default replay status")
        summary["compared_with_default"] = dict(run=str(args.compare_default.resolve()), replay_status=default_status)
        if default_status == "DIAGNOSTIC_ERRORS":
            steps.append("Resolve the default replay's diagnostic errors before interpreting the comparison.")
        total["status_change_count"] = sum(row["status_change_count"] for row in targets.values())
        steps.append("Review compared_with_default.status_changes per target in the audit for gains and losses.")
    if report["status"] == "PROBE":
        steps.append("For the full replay, omit --probe from both commands and choose fresh output paths.")
    elif report["status"] == "RED":
        steps.append("Keep the replay RED. Provider closure and execution still require separate checks.")
    return summary


def summary_text(summary):
    scope = "pilot" if summary["probe"] else "full"
    lines = [
        f"musl {scope} replay {summary['replay_status']}   profile {summary['profile']}",
        f"Replay report  {summary['report']}",
        f"Audit written  {summary['audit']}",
    ]
    if "compared_with_default" in summary:
        baseline = summary["compared_with_default"]
        lines.append(f"Default replay {baseline['replay_status']}   {baseline['run']}")
    totals = summary["totals"]
    compare = "status_change_count" in totals
    heading = "Target      Units  VERIFIED  Checked ELFs  Unverified"
    lines.append(heading + ("  Status changes" if compare else ""))
    for name, row in [*summary["targets"].items(), ("Total", totals)]:
        units, verified = row["units"], row["counts"]["VERIFIED"]
        line = f"{name:<10}{units:7}{verified:10}{row['elf_count']:14}{units - verified:12}"
        lines.append(line + (f"{row['status_change_count']:16}" if compare else ""))
    other = [f"{key} {totals['counts'][key]}" for key in OUTCOMES[1:] if totals["counts"][key]]
    if other:
        lines.append("   ".join(other))
    if totals["reader_error_count"]:
        lines.append(f"Reader or preservation errors across these units  {totals['reader_error_count']}")
    lines.append("ELF checks can include units without independent source verification.")
    lines.append("No target program ran. The runtime remains unaccepted.")
    return "\n".join(lines + summary["next_steps"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("isa", nargs="*")
    parser.add_argument("--trust", required=True, type=Path)
    parser.add_argument("--probe", action="store_true")
    parser.add_argument(
        "--compare-default",
        type=Path,
        metavar="RUN",
        help="Also audit a matching complete default run and report every status change.",
    )
    parser.add_argument(
        "--summary", choices=("text", "json"),
        help="After writing the audit, print replay status, unit and ELF counts, paths and next steps "
             "instead of progress. Requires all targets. Supports --probe.",
    )
    args = parser.parse_args()
    if args.summary and args.isa:
        parser.error("--summary requires all targets. Omit the ISA filter.")
    args.run = args.run.resolve()
    args.trust = read(args.trust)
    for pin in args.trust["validation"]:
        valid(pin, Path(pin["path"]))
    before = read(args.run / "inputs.json")
    require(info(Path(independent.__file__)) in before["tools"], "wrong independent Reader")
    for pin in before["tools"]:
        valid(pin, Path(pin["path"]))
    if args.compare_default:
        baseline = args.compare_default.resolve()
        earlier = read(baseline / "inputs.json")
        previous = read(baseline / "report.json")
        check_meta(earlier, previous, baseline, False)
        compare_inputs(before, earlier)
        valid(earlier["tools"][3], Path(earlier["tools"][3]["path"]))
        require(not args.isa and not args.probe, "comparison requires two full runs")
    result = {}
    for isa in args.isa or PROFILES:
        result[isa] = inspect(args, isa, before)
        if args.compare_default:
            inspect(argparse.Namespace(run=baseline, trust=args.trust), isa, earlier)
            result[isa]["compared_with_default"] = compare_default(args.run, baseline, previous, isa)
        if not args.summary:
            print(isa, result[isa]["counts"], result[isa]["elf_count"], flush=True)
    if not args.isa:
        report = read(args.run / "report.json")
        check_meta(before, report, args.run, args.probe)
        require(report["tools_stable"] is True and report["tools"] == before["tools"], "tool changed")
        require(
            all(report["lanes"][isa] == read(args.run / isa / "summary.json") for isa in PROFILES), "lane drift"
        )
    if args.summary:
        summary = audit_summary(args, report, result, previous["status"] if args.compare_default else None)
    with args.out.open("x") as stream:
        stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
    if args.summary:
        print(summary_text(summary) if args.summary == "text" else json.dumps(summary))


if __name__ == "__main__":
    main()
