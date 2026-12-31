#!/usr/bin/env python3
"""Inspect one trusted local cxa_atexit.c readmission and its pinned glibc tree.

Keep all original files at their recorded paths. Use the extracted jump_host.py
source/ on x86-64 or jump_sources.py trees/glibc-2.39 on AArch64 and RV64.
Start with a retained Clang LLVM input and its matching verified native module
(e.g. probe_cxa_atexit.py --atomic-profile coherent-ram-v1 on x86-64).
Separate changed-flag experiments such as -fno-inline from original captures.

If you already have the successful readmit-unit directory, use it as UNIT and
run only the last command. Otherwise start at the repository root. Set LLVM
to the original .ll file and MODULE to the corresponding native JSON. Set
OCOREC, LLVM_LIBRARY and GLIBC to the compiler, LLVM library and source root.
With LLVM and its dependencies on PATH and LD_LIBRARY_PATH, choose new
directory names for UNIT and OUT. Start with fresh request and tool files.

export LLVM MODULE OCOREC LLVM_LIBRARY GLIBC

python3 - <<'PYTHON'
import hashlib, json, os
from pathlib import Path
def pin(path):
    p = Path(path).resolve()
    return dict(path=str(p), bytes=p.stat().st_size, sha256=hashlib.sha256(p.read_bytes()).hexdigest())
module = pin(os.environ["MODULE"])
target = json.loads(Path(module["path"]).read_bytes())["target"]
request = dict(schema="ocore-original-unit-readmission-request-v1", unit_id="cxa_atexit",
               original_unit=dict(original_llvm=pin(os.environ["LLVM"])), claimed_module=module,
               target=dict(native_target=target, target=target["triple"].split("-")[0]+"-unknown-none",
                           import_profiles={"--atomic-profile":"coherent-ram-v1"}))
tools = dict(schema="ocore-original-runtime-toolchain-v1",
             tools=dict(ocorec=pin(os.environ["OCOREC"]), llvm_library=pin(os.environ["LLVM_LIBRARY"]),
                        inventory_helper=pin("tests/ocore_llvm_source_inventory.py")),
             environment={k:os.environ[k] for k in ("PATH","LD_LIBRARY_PATH") if k in os.environ})
for name, data in [("request.json",request),("tools.json",tools)]:
    with open(name,"x") as out: json.dump(data,out)
PYTHON
o runtime-check readmit-unit request.json --tools tools.json --output "$UNIT"
o cxa-providers --readmission "$UNIT" --source "$GLIBC" --output "$OUT"

The last step only reads evidence and writes requirements.json. It runs no
recorded command and makes no claim about source flags, linking or execution.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("crt", Path(__file__).with_name("check_atexit_handle.py").resolve())
crt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(crt)
pin, checked, read, require, exact = crt.pin, crt.checked, crt.read, crt.require, crt.exact
MACHINES = {"x86_64": 62, "aarch64": 183, "riscv64": 243}
FILES = {"claimed_verification": "claimed-verification.json",
         "metadata_diagnostic_receipt": "llvm-metadata-diagnostics.receipt.json",
         "module": "fresh-original.native-ir.json", "verification": "verification.json",
         "source_inventory": "original.json", "preservation": "preservation.json",
         "original_ir_readmission": "readmission.json", "fresh_owned_diagnostic_object": "diagnostic.o"}
GATES = ("complete", "complete_olangc_artifact", "complete_original_inventory_admitted",
         "native_execution_qualified", "original_capture_admitted", "runtime_accepted", "runtime_complete")
# Source anchors in the pinned trees. Even a single matching spelling does
# not establish preprocessor selection, symbol resolution or provider ABI.
CANDIDATES = {
    "__GI___lll_lock_" + op + "_private": [
        ("nptl/lowlevellock.c", "hidden definition",
         "__lll_lock_" + op + "_private (int *futex)", "libc_hidden_def (__lll_lock_" + op + "_private)")]
    for op in ("wait", "wake")
}
CANDIDATES.update({
    "__libc_assert_fail": [("assert/__libc_assert_fail.c", "definition", "__libc_assert_fail (const char")],
    "__exit_funcs_done": [("stdlib/exit.c", "definition", "bool __exit_funcs_done = false;")],
    "calloc": [("malloc/malloc.c", "weak alias", "__libc_calloc (size_t n, size_t elem_size)",
                "strong_alias (__libc_calloc, __calloc) weak_alias (__libc_calloc, calloc)")],
    "__pointer_chk_guard": [("elf/rtld.c", "conditional alias", "#ifndef THREAD_SET_POINTER_GUARD",
                             "strong_alias (__pointer_chk_guard_local, __pointer_chk_guard)")],
    "__stack_chk_fail_local": [
        ("debug/stack_chk_fail.c", "alias", "strong_alias (__stack_chk_fail, __stack_chk_fail_local)"),
        ("debug/stack_chk_fail_local.c", "alternative definition", "__stack_chk_fail_local (void)")],
    "ocore.x86-fs-thread-context/v1": [
        ("sysdeps/unix/sysv/linux/x86_64/pointer_guard.h", "consumer", "^ ((tcbhead_t __seg_fs *)0)->pointer_guard"),
        ("elf/rtld.c", "conditional initialization", "THREAD_SET_POINTER_GUARD (pointer_chk_guard);")],
})


def candidates(root, name):
    result = []
    for file, role, *anchors in CANDIDATES.get(name, ()):
        item = pin(root / file)
        lines = crt.payload(item).decode().splitlines()
        matches = []
        for anchor in anchors:
            found = [i for i, line in enumerate(lines, 1) if line.strip().startswith(anchor)]
            require(found, "missing source anchor in " + file)
            matches.extend(found)
        result.append(dict(source=item, relative=file, role=role, lines=matches))
    return result


def undefined(elf):
    require(elf.symbols[0] == ("", 0, 0, 0, 0, 0), "bad null symbol")
    rows = {}
    for i, (name, info, other, section, value, size) in enumerate(elf.symbols[1:], 1):
        if section == 0:
            require(name and name not in rows and info >> 4 in (1, 2) and other < 4 and value == size == 0,
                    "ambiguous undefined symbol")
            rows[name] = dict(symbol_index=i, binding=info >> 4, type=info & 15,
                              visibility=other, relocations=[])
    total = 0
    for name, i in elf.index.items():
        kind = elf.sections[i][1]
        require(kind not in (9, 11, 19) and (kind != 2 or name == ".symtab"), "unexpected ELF table")
        if kind != 4:
            continue
        require(name.startswith(".rela.") and name[5:] in elf.index, "unexpected relocation section")
        size = elf.sections[elf.index[name[5:]]][5]
        for offset, info, addend in elf.relocations(name):
            total += 1
            index, kind = info >> 32, info & 0xffffffff
            require(index < len(elf.symbols) and offset < size, "invalid relocation")
            symbol = elf.symbols[index]
            if index and symbol[3] == 0:
                require(kind, "empty external relocation")
                rows[symbol[0]]["relocations"].append(dict(section=name[5:], offset=offset, type=kind, addend=addend))
    return rows, total


def operands(node):
    if isinstance(node, dict):
        if node.get("kind") == "symbol":
            yield node["name"]
        for item in node.values():
            yield from operands(item)
    elif isinstance(node, list):
        for item in node:
            yield from operands(item)


def references(module, source, rows):
    functions = source["functions"]
    defined = {name for name, f in functions.items() if f["defined"] is True}
    alias, = module["aliases"]
    signature = dict(kind="function", params=[dict(kind="pointer", address_space=0)] * 3,
                     result=dict(kind="int", bits=32), variadic=False)
    target = "__GI___cxa_atexit"
    require(exact(source["aliases"]) == exact({"__cxa_atexit": dict(
                type=signature, aliasee=target, alignment=0, offset=0, linkage="external", visibility="default")})
            and alias["name"] == "__cxa_atexit" and alias["aliasee"] == target
            and alias["visibility"] == "default" and alias["linkage"] == "external"
            and exact(functions[target]["type"]) == exact(signature)
            and functions[target]["linkage"] == "external" and functions[target]["visibility"] == "hidden",
            "wrong cxa_atexit alias binding")
    require(defined == {"__GI___cxa_atexit", "__internal_atexit", "__new_exitfn"}
            and len(module["functions"]) == len(functions)
            and exact({f["name"]: f["entry"] is not None for f in module["functions"]})
            == exact({n: f["defined"] for n, f in functions.items()}), "wrong cxa_atexit definitions")
    external = (set(functions) - defined) | {n for n, g in source["globals"].items() if g["initializer"] is None}
    declarations = {f["name"]: f for f in module["functions"] if f["entry"] is None}
    declarations.update({g["name"]: g for g in module["globals"] if g["initializer"] is None})
    require(external == declarations.keys() and external <= rows.keys(), "missing declared external")
    for name, row in rows.items():
        row.update(source_references=[], direct_calls=[], module_assembly=[])
        if name in external:
            decl = functions[name] if name in functions else source["globals"][name]
            fields = ("linkage", "visibility", "declaration_section")
            require(all(decl.get(k) == declarations[name].get(k) for k in fields)
                    and decl["linkage"] == "external" and row["binding"] == 1
                    and {"default": 0, "hidden": 2}[decl["visibility"]] == row["visibility"],
                    "wrong declaration or ELF visibility")
            row["declaration"] = {k: decl.get(k) for k in fields}
    for function in module["functions"]:
        name = function["name"]
        original = functions[name]
        refs = set(operands(function["blocks"]))
        require(sorted(refs) == sorted(original["symbol_references"]), "changed symbol references")
        for ref in refs & external:
            rows[ref]["source_references"].append(name)
        # These three observed profiles retain the original direct call positions.
        calls = [(b["id"], pos, i["operation"]["callee"]["name"]) for b in function["blocks"]
                 for pos, i in enumerate(b["instructions"]) if i["operation"]["op"] == "call"]
        sites = original["direct_call_sites"]
        require(exact(calls) == exact([(s["block"], s["source_instruction"], s["callee"]) for s in sites]),
                "changed calls")
        for block, pos, callee in calls:
            if callee in external:
                rows[callee]["direct_calls"].append(dict(function=name, block=block, source_instruction=pos))
    for statement in module["elf_module_symbols"]["statements"]:
        op = statement["operation"]
        name = op["target"] if op["kind"] == "assign" else op["symbol"]
        require(op["kind"] in ("assign", "hidden") and name in rows, "unbound assembly target")
        rows[name]["module_assembly"].append(op)
    require(all(rows[n]["source_references"] and rows[n]["relocations"] for n in external),
            "missing external reference or relocation")


def preservation(module, source, preserved):
    maps = preserved["mappings"]
    for kind in ("globals", "functions", "aliases"):
        names = [item["name"] for item in module[kind]]
        require(maps[kind] == names and set(names) == set(source[kind])
                and len(names) == len(source[kind]) and exact(preserved["counts"][kind]) == exact(len(names)),
                "changed " + kind + " inventory")
    require(maps["function_references"] == [
        dict(function=n, symbols=source["functions"][n]["symbol_references"]) for n in maps["functions"]],
        "changed preserved function references")


def verify_readmission(report):
    unit, tools = report["unit"], report["tools_before"]
    require(report["schema"] == "ocore-original-unit-readmission-result-v1"
            and report["status"] == "UNQUALIFIED_RUNTIME" and report["diagnostic_status"] == "PASS"
            and report["stage"] == "diagnostic-complete" and report["tools_and_request_stable"] is True
            and report["unit_readmission_complete"] is True and unit["status"] == "GREEN"
            and unit["complete_olangc_artifact"] is False and all(report[k] is False for k in GATES)
            and exact(tools) == exact(report["tools_after"])
            and exact(report["checker_before"]) == exact(report["checker_after"]), "incomplete or crossed readmission")
    request, config = read(report["request"]), read(report["toolchain"])
    require(request["schema"] == "ocore-original-unit-readmission-request-v1"
            and config["schema"] == "ocore-original-runtime-toolchain-v1" and exact(config["tools"]) == exact(tools)
            and request["unit_id"] == unit["id"] and exact(request["claimed_module"]) == exact(unit["claimed_module"])
            and exact([request["original_unit"]["original_llvm"]]) == exact(unit["original_inputs"]),
            "wrong request or toolchain")
    if "request_after" in report or "toolchain_after" in report:
        require(all(exact(report.get(k + "_after")) == exact(report[k]) for k in ("request", "toolchain")),
                "unstable final inputs")
    for item in [*tools.values(), report["checker_before"], unit["claimed_module"]]:
        checked(item)
    return request["target"]


def commands(report, directory, fresh, target):
    """Bind the six direct readmit-unit invocations without running saved argv."""
    d = directory.resolve(strict=True) / "unit"
    require(d.resolve(strict=True) == d, "redirected readmission directory")
    unit, tools = report["unit"], report["tools_before"]
    compiler, library = tools["ocorec"], tools["llvm_library"]
    claimed, native = unit["claimed_module"], unit["module"]
    source, = unit["original_inputs"]
    triple = target["target"]
    flags = [item for pair in target["import_profiles"].items() for item in pair]
    diagnostics = "--llvm-metadata-diagnostics"

    def verified(item):
        return [item["path"], "--input-kind", "native-ir", "--verify-native", "--receipt"]

    steps = [
        ("verify-claimed", verified(claimed) + [d / "claimed-verification.json"], claimed),
        ("canonicalize-claimed", [claimed["path"], "--input-kind", "native-ir", "--emit", "mir",
                                  "--target", triple, "-o", d / "claimed-canonical.native-ir.json"], None),
        ("metadata-diagnostics-help", ["--help"], None),
        ("import-original", [source["path"], "--input-kind", "llvm-ir", "--emit", "mir", "--target", triple,
                             "--llvm-library", library["path"], "--llvm-sha256", library["sha256"], "-o",
                             d / "fresh-original.native-ir.json", *flags, diagnostics,
                             d / "fresh-original.llvm-metadata-diagnostics.json"], None),
        ("verify-fresh", verified(native) + [d / "verification.json"], native),
        ("emit-fresh", [native["path"], "--input-kind", "native-ir", "--emit", "obj", "--target", triple,
                        "-o", d / "diagnostic.o"], None),
    ]
    rows = report["commands"]
    require(len(rows) == len(steps) and exact(rows[3]) == exact(fresh["fresh_import_command"]),
            "incomplete readmission commands or crossed LLVM import")
    for row, (name, args, verification) in zip(rows, steps):
        require(row["argv"] == [compiler["path"], *map(str, args)] and row["cwd"] == str(d)
                and exact(row["exit_code"]) == b"0", "wrong readmission command: " + name)
        for stream in ("stdout", "stderr"):
            path = d / (name + "." + stream)
            require(path.resolve(strict=True) == path and exact(pin(path)) == exact(row[stream]),
                    "wrong readmission log: " + name)
        stdout, stderr = (crt.payload(row[k]) for k in ("stdout", "stderr"))
        if verification:
            valid = stdout == f"ok {verification['sha256']}\n".encode() and not stderr
        elif name == "metadata-diagnostics-help":
            valid = diagnostics.encode() in stdout.split() and not stderr
        else:
            output = args[args.index("-o") + 1]
            valid = not stdout and stderr == f"ocorec: wrote {output}\n".encode()
        require(valid, "inconsistent readmission output: " + name)


def inventory(directory, root):
    result = pin(directory / "report.json")
    report = read(result)
    unit, tools = report["unit"], report["tools_before"]
    target = verify_readmission(report)
    bound = {key: pin(directory / "unit" / filename) for key, filename in FILES.items()}
    require(all(exact(unit[k]) == exact(v) for k, v in bound.items()), "crossed unit artifacts")
    module, source, verified, preserved, fresh = (read(bound[k]) for k in (
        "module", "source_inventory", "verification", "preservation", "original_ir_readmission"))
    original, = unit["original_inputs"]
    triple = module["target"]["triple"]
    arch = triple.split("-")[0]
    require(triple == arch + "-unknown-linux-gnu" and arch in MACHINES
            and target["target"] == arch + "-unknown-none" and target["import_profiles"] == {
                "--atomic-profile": "coherent-ram-v1"} and module["target"]["atomic_profile"] == "coherent_ram_v1"
            and exact(target["native_target"]) == exact(module["target"]) == exact(verified["target"])
            and source["target_triple"] == triple and source["data_layout"] == module["target"]["data_layout"],
            "mismatched Linux target or import profile")
    metadata = read(bound["metadata_diagnostic_receipt"])
    diagnostic = crt.check.validate_metadata_diagnostics(
        directory / "unit/fresh-original.llvm-metadata-diagnostics.json", module, original, tools["llvm_library"])
    require(exact(diagnostic) == exact(metadata["diagnostics"]) == exact(unit["metadata_diagnostics"])
            and exact(metadata["capability"]["compiler"]) == exact(tools["ocorec"])
            and metadata["capability"]["supported"] is True
            and all(exact(fresh[k]) == exact(unit[k]) for k in (
                "claimed_verification", "metadata_diagnostics", "metadata_diagnostic_receipt"))
            and exact(fresh["claimed_typed_canonical"]) == exact(pin(directory / "unit/claimed-canonical.native-ir.json"))
            and exact(read(fresh["claimed_typed_canonical"])) == exact(module)
            and exact(read(bound["claimed_verification"])) == exact(verified), "crossed metadata or canonical module")
    require(fresh["schema"] == "ocore-original-unit-body-readmission-v1" and fresh["same_typed_module"] is True
            and fresh["runtime_accepted"] is False and exact(fresh["original_inputs"]) == exact([original])
            and exact(fresh["claimed_module"]) == exact(unit["claimed_module"])
            and exact(fresh["fresh_module"]) == exact(bound["module"]) and exact(fresh["compiler"]) == exact(tools["ocorec"])
            and verified["verified"] is True and verified["scope"] == "structural_ir_verification"
            and verified["format"] == "ocore-native-verification-v1" and verified["verifier"] == "ocore-native-v1"
            and exact(verified["global_count"]) == exact(len(module["globals"]))
            and exact([(f["name"], f["definition"]) for f in verified["functions"]]) ==
            exact([(f["name"], f["entry"] is not None) for f in module["functions"]])
            and verified["module_sha256"] == bound["module"]["sha256"]
            and module["provenance"]["input_sha256"] == original["sha256"]
            and preserved["schema"] == "ocore-independent-source-inventory-v1"
            and preserved["executable_semantics_qualified"] is preserved["provider_resolution_complete"] is False
            and exact(source["source"]) == exact(preserved["source"]) == exact(original)
            and exact(source["llvm_library"]) == exact(preserved["llvm_library"]) == exact(fresh["parser"])
            == exact(tools["llvm_library"]), "inconsistent import or verification evidence")
    obj = bound["fresh_owned_diagnostic_object"]
    commands(report, directory, fresh, target)
    require(exact(metadata["capability"]["command"]) == exact(report["commands"][2])
            and exact(unit["diagnostic_object_profile"]) == exact(crt.check.check_diagnostic_object(checked(obj), target)),
            "crossed compiler capability or diagnostic object")
    elf = crt.Elf(crt.payload(obj), MACHINES[arch], 1)
    alias, body = elf.symbol("__cxa_atexit"), elf.symbol("__GI___cxa_atexit")
    require(alias[1:3] == (18, 0) and body[1:3] == (18, 2) and alias[3:] == body[3:]
            and body[3] == elf.index[".text"] and 0 < body[5] <= elf.sections[body[3]][5] - body[4],
            "wrong cxa_atexit alias")
    rows, total = undefined(elf)
    references(module, source, rows)
    preservation(module, source, preserved)
    interfaces = verified.get("required_platform_interfaces", [])
    if arch == "x86_64":
        # Check the recorded object profile only. No claim of runtime enforcement.
        text = elf.data(elf.index[".text"], 1)
        require(exact(module["x86_branch_protection"]) == exact(source["x86_branch_protection"])
                == exact(dict(cf_protection_branch=1, cf_protection_return=1))
                and elf.data(elf.index[".note.gnu.property"], 7) ==
                bytes.fromhex("040000001000000005000000474e5500020000c0040000000300000000000000")
                and all(text[v:v+4] == bytes.fromhex("f30f1efa") for _, t, _, _, v, _ in elf.symbols if t & 15 == 2),
                "wrong x86-64 landing pad or GNU property")
        interface, = interfaces
        require(interface["schema"] == "ocore.x86-fs-thread-context/v1" and interface["provider_qualified"] is False
                and interface["architecture"] == arch and interface["privilege"] == "user_mode_only"
                and interface["execution_environment"] == "linux_compatible_user_process_v1"
                and exact([interface[k] for k in ("address_space", "fs_base_alignment", "bytes_per_read")])
                == exact([257, 16, 8])
                and verified["platform_resource_closure_complete"] is False and interface["sites"]
                and exact(interface["sites"]) == exact(module["provenance"]["x86_fs_reads"]) == exact(source["x86_fs_reads"]),
                "unbound FS context")
    else:
        require(interfaces == [], "unexpected platform interface")
    tree = crt.imp.glibc.tree_identity(root)
    require(tree["sha256"] == (crt.gcc.HOST if arch == "x86_64" else crt.imp.glibc.SOURCE), "wrong glibc source tree")
    source_file = pin(root / "stdlib/cxa_atexit.c")
    # Supplement the SHA-256 tree pin with the file checksum in Clang debug metadata.
    checksum = hashlib.md5(crt.payload(source_file), usedforsecurity=False).hexdigest()
    llvm = crt.payload(original).decode()
    require('source_filename = "cxa_atexit.c"' in llvm.splitlines()
            and f'target triple = "{triple}"' in llvm.splitlines()
            and f'!DIFile(filename: "cxa_atexit.c", directory: "./stdlib", checksumkind: CSK_MD5, checksum: "{checksum}")' in llvm,
            "wrong cxa_atexit.c debug identity")
    for name, row in rows.items():
        row.update(candidates=candidates(root, name), provider="UNRESOLVED")
    checked(result)
    return dict(readmission=result, unit_id=unit["id"], original_llvm=original, glibc_tree=tree,
                llvm_noinline_attribute=any(line.startswith("attributes #") and "noinline" in line.split()
                                            for line in llvm.splitlines()),
                source=source_file, request=report["request"], toolchain=report["toolchain"], tools=tools,
                checker=report["checker_before"], files=bound, target=target, diagnostic_object=unit["diagnostic_object_profile"],
                undefined_symbols=rows, undefined_count=len(rows), relocation_count=total,
                undefined_with_relocations=sum(bool(row["relocations"]) for row in rows.values()),
                undefined_relocations=sum(len(row["relocations"]) for row in rows.values()),
                platform_interfaces=[dict(requirement=i, candidates=candidates(root, i["schema"])) for i in interfaces])


def main():
    parser = argparse.ArgumentParser(prog="o cxa-providers", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--readmission", type=Path, required=True, help="successful readmit-unit directory")
    parser.add_argument("--source", type=Path, required=True, help="matching pinned glibc source tree")
    parser.add_argument("--output", type=Path, required=True, help="new directory for requirements.json")
    parser.add_argument("--json", action="store_true", help="print compact counts and the saved report identity")
    args = parser.parse_args()
    try:
        directory, root, output = (p.resolve() for p in (args.readmission, args.source, args.output))
        if args.output.is_symlink() or output.exists() or root in output.parents or directory in output.parents:
            parser.error("choose a new output directory outside the inputs")
        output.mkdir()
    except (OSError, RuntimeError) as exc:
        parser.error(json.dumps(str(exc)))
    report = dict(schema="ocore-cxa-provider-requirements-v1", status="FAILED", helper=pin(__file__),
                  scope="Trusted local diagnostic object only. Source candidates and ELF references do not establish "
                        "build flags, provider selection, closure, ABI equivalence, linking or execution.",
                  provider_resolution_complete=False, runtime_accepted=False, native_execution_qualified=False)
    try:
        report.update(inventory(directory, root), status="INVENTORIED")
    except (crt.check.Unmet, ValueError, KeyError, TypeError, AttributeError, OSError, IndexError, OverflowError) as exc:
        report["error"] = str(exc)
    saved = output / "requirements.json"
    with saved.open("x", encoding="utf-8") as f:
        f.write(json.dumps(report, indent=2) + "\n")
    summary = {k: report[k] for k in (
        "status", "error", "undefined_count", "undefined_with_relocations", "undefined_relocations",
        "relocation_count", "provider_resolution_complete", "runtime_accepted", "native_execution_qualified"
    ) if k in report}
    summary["report"] = pin(saved)
    if args.json:
        print(json.dumps(summary))
    else:
        if report["status"] == "INVENTORIED":
            print(f'{report["undefined_count"]} undefined symbols, '
                  f'{report["undefined_with_relocations"]} referenced by relocations')
            for name, row in sorted(report["undefined_symbols"].items()):
                if row["relocations"]:
                    print(f'  {json.dumps(name)}  {len(row["relocations"])}')
            print("Provider resolution remains open.")
        else:
            print("Inventory failed", json.dumps(report["error"]))
        print("Report", json.dumps(str(saved)))
    return int(report["status"] != "INVENTORIED")


if __name__ == "__main__":
    raise SystemExit(main())
